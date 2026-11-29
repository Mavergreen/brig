//go:build linux

package session

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
)

// guiTiming is how often --gui looks for the user on the console after
// the reboot, and for how long. Auto-login took about 28 s from the
// in-guest restart.
var guiTiming = struct{ poll, wait time.Duration }{2 * time.Second, 5 * time.Minute}

// kcKey is the XOR key loginwindow reads /etc/kcpassword with.
var kcKey = []byte{0x7D, 0x89, 0x52, 0x23, 0xD2, 0xBC, 0xDD, 0xEA, 0xA3, 0xB9, 0x1F}

// kcpassword is /etc/kcpassword for pw: pw with at least one NUL,
// padded to a multiple of 12 bytes, XORed with the key repeated.
func kcpassword(pw string) []byte {
	b := []byte(pw)
	b = append(b, make([]byte, 12-len(b)%12)...)
	for i := range b {
		b[i] ^= kcKey[i%len(kcKey)]
	}
	return b
}

// newPassword is a random 20-character alphanumeric password: plain, so
// it is one word to dscl, and about 100 bits.
func newPassword() string { return rand.Text()[:20] }

// The --gui sequence's guest commands, over admin ssh.
const (
	kcScript = "umask 077; cat > /etc/kcpassword && chown root:wheel /etc/kcpassword && chmod 600 /etc/kcpassword"
	// Without these, the first auto-login stops at "Sign in with Your
	// Apple ID", with no Dock or Finder, over the desktop.
	setupAssistantScript = `set -e
mkdir -p "$HOME/Library/Preferences"
P="$HOME/Library/Preferences/com.apple.SetupAssistant"
defaults write "$P" DidSeeCloudSetup -bool true
defaults write "$P" LastSeenCloudProductVersion "$(sw_vers -productVersion)"
defaults write "$P" LastSeenBuddyBuildVersion "$(sw_vers -buildVersion)"
defaults write "$P" GestureMovieSeen none`
)

// gui logs the guest user in on the console: a random password (on
// stdin only, never on a command line, printed or stored; it lives in
// this function and the throwaway overlay), /etc/kcpassword and
// autoLoginUser, the user's SetupAssistant prefs, a reboot, and a wait
// for `who` to show the user on the console. It returns the user's
// loginwindow PID, whose bootstrap namespace the command runs in.
func (s *session) gui(ctx context.Context, uid int) (int, error) {
	u := s.o.User
	pw := newPassword()
	redact := strings.NewReplacer(pw, "[password]")
	// step runs e; with quiet, any "Error" in its output fails it too:
	// dscl's interactive mode prints "passwd: DS Error: ..." for a
	// command that failed and still exits 0.
	step := func(what string, quiet bool, e backend.ExecSpec) error {
		var out bytes.Buffer
		e.Stdout, e.Stderr = &out, &out
		code, err := s.vm.Exec(ctx, e)
		if err == nil && code != 0 {
			err = fmt.Errorf("exited %d", code)
		}
		if err == nil && quiet && strings.Contains(out.String(), "Error") {
			err = errors.New("it reported an error")
		}
		if err != nil {
			msg := redact.Replace(strings.TrimSpace(out.String()))
			return fmt.Errorf("--gui: %s: %s: %s", what, redact.Replace(err.Error()), msg)
		}
		return nil
	}
	if err := step("setting the guest user's password", true, backend.ExecSpec{
		Argv:  []string{"sudo", "-n", "/usr/bin/dscl", "."},
		Stdin: strings.NewReader("passwd /Users/" + u + " " + pw + "\n"),
	}); err != nil {
		return 0, err
	}
	s.guiLogin = true // the overlay now holds the password
	if err := step("writing /etc/kcpassword", false, backend.ExecSpec{
		Argv:  []string{"sudo", "-n", "/bin/sh", "-c", kcScript},
		Stdin: bytes.NewReader(kcpassword(pw)),
	}); err != nil {
		return 0, err
	}
	if err := step("setting autoLoginUser", false, backend.ExecSpec{
		Argv: []string{"sudo", "-n", "/usr/bin/defaults", "write", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser", u},
	}); err != nil {
		return 0, err
	}
	if err := step("writing the SetupAssistant prefs", false, backend.ExecSpec{
		User: u, Argv: []string{"/bin/sh", "-c", setupAssistantScript},
	}); err != nil {
		return 0, err
	}
	s.say("--gui: rebooting the guest to log %s in on the console", u)
	// ssh drops as the guest goes down: its exit says nothing.
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	s.vm.Exec(rctx, backend.ExecSpec{Argv: []string{"sudo", "-n", "/usr/local/sbin/guest-macosx-shutdown", "-r"},
		Stdout: io.Discard, Stderr: io.Discard})
	cancel()
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}

	deadline := time.Now().Add(guiTiming.wait)
	seen := false // who has shown the user on the console
	for {
		if onConsole(ctx, s.vm, u) {
			seen = true
			if pid := loginwindow(ctx, s.vm, uid); pid > 0 {
				return pid, nil
			}
		}
		if time.Now().After(deadline) {
			if seen {
				return 0, fmt.Errorf("--gui: %s is on the console but no loginwindow runs as uid %d; is the image's uid for %s right? run brig setup", u, uid, u)
			}
			return 0, fmt.Errorf("--gui: who did not show %s console within %s of the reboot; watch the screen at VNC %s, or rerun with --keep and read serial.log in the kept session dir", u, guiTiming.wait, s.vm.ScreenAddr())
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(guiTiming.poll):
		}
	}
}

// probe runs an admin command, giving up on a guest still rebooting.
func probe(ctx context.Context, vm backend.Session, argv ...string) (string, bool) {
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := vm.Exec(pctx, backend.ExecSpec{Argv: argv, Stdout: &out, Stderr: io.Discard})
	return out.String(), err == nil && code == 0
}

// onConsole says whether `who` shows user on the console.
func onConsole(ctx context.Context, vm backend.Session, user string) bool {
	out, ok := probe(ctx, vm, "/usr/bin/who")
	if !ok {
		return false
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) >= 2 && f[0] == user && f[1] == "console" {
			return true
		}
	}
	return false
}

// loginwindow is the PID of the loginwindow running as uid, or 0.
func loginwindow(ctx context.Context, vm backend.Session, uid int) int {
	out, ok := probe(ctx, vm, "/bin/ps", "-axo", "pid=,uid=,ucomm=")
	if !ok {
		return 0
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 || f[2] != "loginwindow" || f[1] != strconv.Itoa(uid) {
			continue
		}
		if pid, err := strconv.Atoi(f[0]); err == nil && pid > 0 {
			return pid
		}
	}
	return 0
}

// errForge is --forge's refusal.
var errForge = errors.New("--forge needs git in the guest, which the image does not have yet: it waits on a family git product")
