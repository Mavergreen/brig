//go:build linux

package session

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
	"github.com/Mavergreen/brig/internal/image"
	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/preset"
)

// guiGuest answers the --gui sequence's admin commands the way a 10.9
// guest does: no console user until after the reboot, then the user on
// the console with loginwindow (pid 84) running as them.
type guiGuest struct {
	t        *testing.T
	rebooted bool
	whos     int
	pw       string // what dscl was given on stdin
	kc       []byte // what /etc/kcpassword was given on stdin
	kcScript string
	dsclFail bool
	dsError  bool // dscl prints a DS Error but exits 0, as interactive mode does
	never    bool // the user never reaches the console
	noLW     bool // the user is on the console, but no loginwindow runs as them
}

func (g *guiGuest) admin(e backend.ExecSpec) (int, error) {
	in := ""
	if e.Stdin != nil {
		b, _ := io.ReadAll(e.Stdin)
		in = string(b)
	}
	switch {
	case slices.Contains(e.Argv, "/usr/bin/dscl"):
		f := strings.Fields(in)
		if len(f) != 3 || f[0] != "passwd" || f[1] != "/Users/"+testUser {
			g.t.Errorf("dscl stdin %q is not passwd /Users/%s PW", in, testUser)
		} else {
			g.pw = f[2]
		}
		if g.dsError {
			fmt.Fprintf(e.Stdout, "> passwd: DS Error: -14090 (eDSAuthFailed)\n> ")
		}
		if g.dsclFail {
			fmt.Fprintf(e.Stdout, "> %s\npasswd: DS Error: -14009 (eDSUnknownNodeName)\n", in)
			return 1, nil
		}
	case slices.Contains(e.Argv, "/bin/sh") && strings.Contains(strings.Join(e.Argv, " "), "/etc/kcpassword"):
		g.kc, g.kcScript = []byte(in), e.Argv[len(e.Argv)-1]
	case slices.Contains(e.Argv, "/usr/local/sbin/guest-macosx-shutdown"):
		g.rebooted = true
		return 255, fmt.Errorf("qemu: ssh to the guest failed (or the command exited 255)")
	case e.Argv[0] == "/usr/bin/who":
		g.whos++
		if g.rebooted && !g.never && g.whos > 1 {
			fmt.Fprintf(e.Stdout, "%s  console  Nov 28 05:24\nbrigadmin ttys000  Nov 28 05:25\n", testUser)
		}
	case e.Argv[0] == "/bin/ps":
		if g.noLW {
			fmt.Fprintf(e.Stdout, "   1     0 launchd\n  77     0 loginwindow\n  90   %d Dock\n", testUID)
			break
		}
		fmt.Fprintf(e.Stdout, "   1     0 launchd\n  77     0 loginwindow\n  84   %d loginwindow\n  90   %d Dock\n", testUID, testUID)
	}
	return 0, nil
}

func (e *env) gui(o *Options) *guiGuest {
	g := &guiGuest{t: e.t}
	e.b.admin = g.admin
	o.GUI = true
	saved := guiTiming
	guiTiming.poll, guiTiming.wait = time.Millisecond, 2*time.Second
	e.t.Cleanup(func() { guiTiming = saved })
	return g
}

// kcDecode undoes the kcpassword XOR.
func kcDecode(b []byte) string {
	key := []byte{0x7D, 0x89, 0x52, 0x23, 0xD2, 0xBC, 0xDD, 0xEA, 0xA3, 0xB9, 0x1F}
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ key[i%len(key)]
	}
	return string(out)
}

func TestGUISequence(t *testing.T) {
	e := newEnv(t)
	o := e.options(preset.Run(nil), "screencapture", "-x", "/tmp/s.png")
	g := e.gui(&o)
	if code, err := e.run(o); err != nil || code != 0 {
		t.Fatalf("Run: %d, %v\n%s", code, err, e.out)
	}
	var got []string
	for _, ev := range e.rec.list() {
		if len(got) > 0 && got[len(got)-1] == ev && ev == "admin /usr/bin/who" {
			continue
		}
		got = append(got, ev)
	}
	want := []string{"hostcheck", "image", "serve ws.sock", "start",
		"admin /usr/bin/dscl", "admin /bin/sh", "admin /usr/bin/defaults", "user /bin/sh -c",
		"admin /usr/local/sbin/guest-macosx-shutdown", "admin /usr/bin/who", "admin /bin/ps",
		"mount " + workspaceIP, "files", "exec bsexec 84", "admin /bin/sync", "stop", "discard"}
	if !slices.Equal(got, want) {
		t.Errorf("order:\n got %v\nwant %v", got, want)
	}
	if g.whos < 2 {
		t.Errorf("who ran %d times; the wait did not poll", g.whos)
	}
	// --gui implies --screen.
	if !e.b.specs[0].Screen || !strings.Contains(e.out.String(), "VNC: 127.0.0.1:5910") {
		t.Errorf("screen %v, output:\n%s", e.b.specs[0].Screen, e.out)
	}
	// The password: random, alphanumeric, the same in kcpassword.
	if len(g.pw) < 16 || strings.Trim(g.pw, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") != "" {
		t.Errorf("password %d chars, not alphanumeric", len(g.pw))
	}
	if len(g.kc)%12 != 0 || len(g.kc) <= len(g.pw) {
		t.Errorf("kcpassword is %d bytes for a %d-char password; want padded to a multiple of 12, with a NUL", len(g.kc), len(g.pw))
	}
	if d := kcDecode(g.kc); d != g.pw+strings.Repeat("\x00", len(g.kc)-len(g.pw)) {
		t.Errorf("kcpassword does not decode to the password")
	}
	for _, w := range []string{"umask 077", "cat > /etc/kcpassword", "chown root:wheel /etc/kcpassword", "chmod 600 /etc/kcpassword"} {
		if !strings.Contains(g.kcScript, w) {
			t.Errorf("kcpassword script lacks %q:\n%s", w, g.kcScript)
		}
	}
	e.b.mu.Lock()
	var autologin, setup backend.ExecSpec
	for _, x := range e.b.execs {
		switch {
		case slices.Contains(x.Argv, "/usr/bin/defaults"):
			autologin = x
		case x.User == testUser && !isCommand(x) && x.Argv[1] == "-c":
			setup = x
		}
	}
	e.b.mu.Unlock()
	if w := []string{"sudo", "-n", "/usr/bin/defaults", "write", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser", testUser}; !slices.Equal(autologin.Argv, w) {
		t.Errorf("autologin %q, want %q", autologin.Argv, w)
	}
	for _, w := range []string{"com.apple.SetupAssistant", "DidSeeCloudSetup -bool true", "LastSeenCloudProductVersion", "LastSeenBuddyBuildVersion", "GestureMovieSeen none"} {
		if !strings.Contains(setup.Argv[2], w) {
			t.Errorf("SetupAssistant script lacks %q:\n%s", w, setup.Argv[2])
		}
	}
	x := e.b.agentExec(t)
	if x.User != testUser || x.Bootstrap != 84 || !slices.Contains(x.Argv, "screencapture") {
		t.Errorf("command user %q bootstrap %d argv %q", x.User, x.Bootstrap, x.Argv)
	}
	if strings.Contains(e.out.String(), "auto-login password") {
		t.Errorf("a discarded session warned about its overlay:\n%s", e.out)
	}
}

// The password goes to the guest on stdin only: never in an argv or env
// (the guest's process list, brig's logs), any writer, an error, or any
// file brig leaves, even when a step fails and echoes its input.
func TestGUIPasswordNeverLogged(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("dscl fails %v", fail), func(t *testing.T) {
			e := newEnv(t)
			o := e.options(preset.Run(nil), "true")
			o.Keep = true
			g := e.gui(&o)
			g.dsclFail = fail
			_, err := e.run(o)
			if fail != (err != nil) {
				t.Fatalf("Run: %v\n%s", err, e.out)
			}
			if g.pw == "" {
				t.Fatal("dscl was given no password")
			}
			if err != nil && strings.Contains(err.Error(), g.pw) {
				t.Errorf("the error carries the password: %v", err)
			}
			if strings.Contains(e.out.String(), g.pw) {
				t.Errorf("the output carries the password")
			}
			e.b.mu.Lock()
			for i, x := range e.b.execs {
				all := strings.Join(x.Argv, " ")
				for k, v := range x.Env {
					all += " " + k + "=" + v
				}
				if strings.Contains(all, g.pw) {
					t.Errorf("exec %d's argv or env carries the password: %q", i, x.Argv)
				}
				if slices.Contains(x.Argv, "/usr/bin/dscl") && !slices.Equal(x.Argv, []string{"sudo", "-n", "/usr/bin/dscl", "."}) {
					t.Errorf("dscl argv %q", x.Argv)
				}
			}
			e.b.mu.Unlock()
			kc := string(g.kc)
			for _, root := range []string{e.d.State, e.d.Data, e.d.Config, e.home, e.folder} {
				filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
					if err != nil || d.IsDir() {
						return nil
					}
					b, _ := os.ReadFile(p)
					if bytes.Contains(b, []byte(g.pw)) || kc != "" && bytes.Contains(b, []byte(kc)) {
						t.Errorf("%s carries the password", p)
					}
					return nil
				})
			}
			// A password dscl never set is not in the overlay.
			want := 1
			if fail {
				want = 0
			}
			if n := strings.Count(e.out.String(), "auto-login password"); n != want {
				t.Errorf("--keep warned %d times about the overlay's password, want %d:\n%s", n, want, e.out)
			}
		})
	}
}

func TestGUIRefusesWithoutFixedResolution(t *testing.T) {
	e := newEnv(t)
	o := e.options(preset.Run(nil), "true")
	e.gui(&o)
	deps.image = func(paths.Dirs, string) (string, image.Manifest, error) {
		m := testManifest()
		m.Resolution = ""
		return "/nonexistent/prepared.qcow2", m, nil
	}
	_, err := e.run(o)
	if err == nil || !strings.Contains(err.Error(), image.Resolution) {
		t.Fatalf("Run: %v; want a refusal naming %s", err, image.Resolution)
	}
	if len(e.b.specs) != 0 {
		t.Error("a VM started")
	}
}

func TestGUIGivesUpWithoutConsole(t *testing.T) {
	e := newEnv(t)
	o := e.options(preset.Run(nil), "true")
	g := e.gui(&o)
	g.never = true
	guiTiming.wait = 50 * time.Millisecond
	_, err := e.run(o)
	if err == nil || !strings.Contains(err.Error(), testUser+" console") {
		t.Fatalf("Run: %v; want a timeout naming %s console", err, testUser)
	}
	if slices.Contains(e.rec.list(), "exec bsexec 84") || slices.Contains(e.rec.list(), "exec") {
		t.Error("the command ran")
	}
	if e.b.stops != 1 {
		t.Errorf("stops %d", e.b.stops)
	}
}

// The guest has no git, and .git is read-only, so nothing there can
// push.
func TestForgeWaitsForGuestGit(t *testing.T) {
	e := newEnv(t)
	o := e.options(preset.Run(nil), "true")
	o.Forge = true
	_, err := e.run(o)
	if err == nil || !strings.Contains(err.Error(), "git in the guest") || !strings.Contains(err.Error(), "git product") {
		t.Fatalf("Run: %v", err)
	}
	if len(e.b.specs) != 0 {
		t.Error("a VM started")
	}
}

// dscl's interactive mode exits 0 when its command fails: the step reads
// its output, and stops there, before the reboot.
func TestGUIRefusesDSError(t *testing.T) {
	e := newEnv(t)
	o := e.options(preset.Run(nil), "true")
	g := e.gui(&o)
	g.dsError = true
	_, err := e.run(o)
	if err == nil || !strings.Contains(err.Error(), "setting the guest user's password") || !strings.Contains(err.Error(), "DS Error") {
		t.Fatalf("Run: %v; want the password step's DS Error", err)
	}
	if g.rebooted {
		t.Error("rebooted after a failed password")
	}
	if strings.Contains(err.Error(), g.pw) {
		t.Error("the error carries the password")
	}
}

func TestGUINoLoginwindowSaysSo(t *testing.T) {
	e := newEnv(t)
	o := e.options(preset.Run(nil), "true")
	g := e.gui(&o)
	g.noLW = true
	guiTiming.wait = 50 * time.Millisecond
	_, err := e.run(o)
	want := fmt.Sprintf("%s is on the console but no loginwindow runs as uid %d", testUser, testUID)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Run: %v; want %q", err, want)
	}
	if strings.Contains(err.Error(), "did not show") {
		t.Errorf("reported a console timeout: %v", err)
	}
}

// The timeout names a way to look: the screen, and the serial log a
// --keep run keeps.
func TestGUIConsoleTimeoutNamesAFix(t *testing.T) {
	e := newEnv(t)
	o := e.options(preset.Run(nil), "true")
	g := e.gui(&o)
	g.never = true
	guiTiming.wait = 50 * time.Millisecond
	_, err := e.run(o)
	if err == nil {
		t.Fatal("ran")
	}
	for _, w := range []string{"127.0.0.1:5910", "--keep", "serial.log"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("timeout %q does not name %s", err, w)
		}
	}
}

// A discard that fails leaves the overlay, with its password.
func TestGUIDiscardFailureWarns(t *testing.T) {
	e := newEnv(t)
	o := e.options(preset.Run(nil), "true")
	e.gui(&o)
	e.b.failDiscard = true
	if _, err := e.run(o); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(e.out.String(), "auto-login password"); n != 1 {
		t.Errorf("warned %d times, want once:\n%s", n, e.out)
	}
}
