//go:build vm

package qemu

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
	"github.com/Mavergreen/brig/internal/hostcheck"
	"github.com/Mavergreen/brig/internal/paths"
)

// TestVMColdBoot boots BRIG_TEST_IMAGE (never written: the session runs on
// an overlay) as BRIG_TEST_USER (default brigadmin) with BRIG_TEST_KEY.
func TestVMColdBoot(t *testing.T) {
	image, key := os.Getenv("BRIG_TEST_IMAGE"), os.Getenv("BRIG_TEST_KEY")
	if image == "" || key == "" {
		t.Skip("set BRIG_TEST_IMAGE and BRIG_TEST_KEY")
	}
	if err := hostcheck.Check(hostcheck.Root("/"), exec.LookPath); err != nil {
		t.Fatalf("host check: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()

	// A host service only a guestfwd can reach.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			fmt.Fprintln(c, "brig-forward-ok")
			c.Close()
		}
	}()

	// Local disk, short enough for the monitor socket.
	tmp, err := os.MkdirTemp("", "brig-vm-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	uuid, mac := backend.NewIdentity()
	spec := backend.SessionSpec{
		ID: paths.NewSessionID(), UUID: uuid, MAC: mac,
		Image: image, Dir: filepath.Join(tmp, "session"), AdminKey: key,
		Forwards: []backend.Forward{{GuestIP: "10.0.2.100", GuestPort: 7000, HostAddr: l.Addr().String()}},
	}
	b := New(Config{AdminUser: os.Getenv("BRIG_TEST_USER")})

	t0 := time.Now()
	s, err := b.Start(ctx, spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	q := s.(*session)
	defer q.kill() // whatever happens, no QEMU of ours outlives the test
	t.Logf("cold boot to ssh: %.1f s (QEMU pid %d, ssh port %d, uuid %s, mac %s)",
		time.Since(t0).Seconds(), q.pid, q.sshPort, uuid, mac)

	run := func(e backend.ExecSpec) (int, string) {
		t.Helper()
		var out, errb bytes.Buffer
		e.Stdout, e.Stderr = &out, &errb
		t0 := time.Now()
		code, err := s.Exec(ctx, e)
		if err != nil {
			t.Fatalf("Exec %q: %v: %s", e.Argv, err, errb.String())
		}
		t.Logf("Exec %q as %q: exit %d in %.1f s", e.Argv, e.User, code, time.Since(t0).Seconds())
		return code, strings.TrimSpace(out.String())
	}

	if code, v := run(backend.ExecSpec{Argv: []string{"sw_vers", "-productVersion"}}); code != 0 || v != "10.9.5" {
		t.Errorf("sw_vers -productVersion: exit %d, %q; want 0, 10.9.5", code, v)
	} else {
		t.Logf("sw_vers -productVersion: %s", v)
	}
	// Why Exec doesn't use sudo -i: it leaves $ for the login shell to expand.
	_, out := run(backend.ExecSpec{Argv: []string{"sh", "-c", `sudo -V | head -1; sudo -n -u root -i -- echo '$HOME'`}})
	t.Logf("guest sudo, and sudo -i echo '$HOME': %q", out)
	code, out := run(backend.ExecSpec{User: "root", Env: map[string]string{"BRIG_X": "a 'b' c"},
		Argv: []string{"sh", "-c", `echo "$BRIG_X"; id -un`}})
	if code != 0 || out != "a 'b' c\nroot" {
		t.Errorf("Exec through sudo: exit %d, %q", code, out)
	}
	if code, _ := run(backend.ExecSpec{Argv: []string{"sh", "-c", "exit 7"}}); code != 7 {
		t.Errorf("exit 7: got %d", code)
	}
	if code, out := run(backend.ExecSpec{Argv: []string{"nc", "-w", "10", "10.0.2.100", "7000"}}); code != 0 || out != "brig-forward-ok" {
		t.Errorf("guestfwd: exit %d, %q", code, out)
	}
	// curl exits 7 (couldn't connect) or 28 (timed out) when it can't get out.
	if code, _ := run(backend.ExecSpec{Argv: []string{"curl", "-s", "-m", "5", "-o", "/dev/null", "http://1.1.1.1/"}}); code != 7 && code != 28 {
		t.Errorf("restrict=on: curl http://1.1.1.1/ exited %d, want 7 or 28", code)
	}

	in := filepath.Join(tmp, "in")
	back := filepath.Join(tmp, "back")
	if err := os.WriteFile(in, []byte("brig copy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.CopyIn(ctx, in, "/tmp/brig-copy"); err != nil {
		t.Errorf("CopyIn: %v", err)
	} else if err := s.CopyOut(ctx, "/tmp/brig-copy", back); err != nil {
		t.Errorf("CopyOut: %v", err)
	} else if b, _ := os.ReadFile(back); string(b) != "brig copy\n" {
		t.Errorf("round trip: %q", b)
	}
	if s.ScreenAddr() != "" {
		t.Errorf("ScreenAddr %q without Screen", s.ScreenAddr())
	}

	t1 := time.Now()
	if err := s.Stop(ctx); err != nil {
		t.Errorf("Stop: %v", err)
	}
	t.Logf("Stop: %.1f s, ended by %s", time.Since(t1).Seconds(), q.stoppedBy)
	if q.stoppedBy != "guest" {
		t.Errorf("Stop ended QEMU by %s, want the guest's own shutdown", q.stoppedBy)
	}
	if err := syscall.Kill(q.pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("QEMU pid %d still there after Stop (kill 0: %v)", q.pid, err)
	}
	if err := s.Discard(); err != nil {
		t.Errorf("Discard: %v", err)
	}
	if _, err := os.Stat(spec.Dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("session dir %s survived Discard (%v)", spec.Dir, err)
	}
}
