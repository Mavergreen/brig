//go:build vm && linux

package workspace

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
	"github.com/Mavergreen/brig/internal/backend/qemu"
	"github.com/Mavergreen/brig/internal/hostcheck"
	"github.com/Mavergreen/brig/internal/paths"
)

// killOurQEMU is the last resort if Stop failed: it kills the PID in this
// session's own pidfile, and only if that process was started on this
// session's overlay.
func killOurQEMU(t *testing.T, dir string) {
	b, err := os.ReadFile(filepath.Join(dir, "qemu.pid"))
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return
	}
	cmdline, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil || !bytes.Contains(cmdline, []byte(filepath.Join(dir, "overlay.qcow2"))) {
		return
	}
	t.Logf("killing our QEMU pid %d", pid)
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

// TestVMWorkspaceMount boots BRIG_TEST_IMAGE (never written: the session
// runs on an overlay) as BRIG_TEST_USER with BRIG_TEST_KEY, mounts a host
// folder served by Serve, and checks what the guest can and can't change.
// The box has no other user, so BRIG_TEST_USER is the guest user too.
func TestVMWorkspaceMount(t *testing.T) {
	image, key, user := os.Getenv("BRIG_TEST_IMAGE"), os.Getenv("BRIG_TEST_KEY"), os.Getenv("BRIG_TEST_USER")
	if image == "" || key == "" || user == "" {
		t.Skip("set BRIG_TEST_IMAGE, BRIG_TEST_KEY and BRIG_TEST_USER")
	}
	if err := hostcheck.Check(hostcheck.Root("/"), exec.LookPath); err != nil {
		t.Fatalf("host check: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()

	// Local disk, short enough for the monitor socket.
	tmp, err := os.MkdirTemp("", "brig-ws-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	work := filepath.Join(tmp, "work")
	put(t, work, ".git/HEAD", "ref: refs/heads/main\n")
	put(t, work, ".git/config", "[core]\n")
	put(t, work, ".git/hooks/README", "orig")
	if err := os.MkdirAll(filepath.Join(work, ".git/refs"), 0o755); err != nil {
		t.Fatal(err)
	}
	put(t, work, "sub/README", "")
	put(t, work, "evil/hooks/pre-commit", "#!/bin/sh\necho pwned\n")

	// The server listens on a socket in the 0700 session dir.
	sessionDir := filepath.Join(tmp, "session")
	if err := os.Mkdir(sessionDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// The first user on a 10.9 box is 501:20 (staff); checked below.
	owner := Owner{UID: 501, GID: 20}
	sock, stop, err := Serve(ctx, filepath.Join(sessionDir, "nfs.sock"), work, Folder{}, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := stop(); err != nil {
			t.Errorf("stop: %v", err)
		}
	}()

	uuid, mac := backend.NewIdentity()
	spec := backend.SessionSpec{
		ID: paths.NewSessionID(), UUID: uuid, MAC: mac,
		Image: image, Dir: sessionDir, AdminKey: key,
		Forwards: []backend.Forward{{GuestIP: "10.0.2.101", GuestPort: 2049, HostAddr: sock}},
	}
	b := qemu.New(qemu.Config{AdminUser: user, AgentUser: user})
	t0 := time.Now()
	s, err := b.Start(ctx, spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer killOurQEMU(t, spec.Dir)
	defer func() {
		sctx, scancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer scancel()
		if err := s.Stop(sctx); err != nil {
			t.Errorf("Stop: %v", err)
		}
		if err := s.Discard(); err != nil {
			t.Errorf("Discard: %v", err)
		}
	}()
	t.Logf("cold boot to ssh: %.1f s", time.Since(t0).Seconds())

	run := func(script string) (int, string) {
		t.Helper()
		var out, errb bytes.Buffer
		code, err := s.Exec(ctx, backend.ExecSpec{Argv: []string{"sh", "-c", script}, Stdout: &out, Stderr: &errb})
		if err != nil {
			t.Fatalf("Exec %q: %v: %s", script, err, errb.String())
		}
		o := strings.TrimSpace(out.String() + errb.String())
		t.Logf("$ %s\n  exit %d: %s", script, code, o)
		return code, o
	}

	if code, out := run("echo $(id -u):$(id -g)"); code != 0 || out != "501:20" {
		t.Fatalf("guest user is %q; Owner here assumes 501:20", out)
	}

	const w = "/private/tmp/brig-ws"
	t1 := time.Now()
	if err := s.Mount(ctx, "10.0.2.101", w); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	t.Logf("Mount: %.1f s", time.Since(t1).Seconds())

	// .git is read-only to the guest, and nothing named .git can be
	// made. ACCESS makes each write fail at open, so none exits 0.
	for _, script := range []string{
		"touch .git/hooks/x",
		"echo pwned >> .git/config",
		"echo x > .git/index",
		"echo ../stage > .git/commondir",
		"mkdir .git/refs/new",
		"rm .git/HEAD",
		"mv .git old",
		"ln -s ../evil sub/.git",
		"mkdir sub/.git",
	} {
		if code, _ := run("cd " + w + " && " + script); code == 0 {
			t.Errorf("%s succeeded", script)
		}
	}
	for _, rel := range []string{".git/hooks/x", ".git/index", ".git/commondir", ".git/refs/new", "old", "sub/.git"} {
		if _, err := os.Lstat(filepath.Join(work, rel)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("host has %s (%v)", rel, err)
		}
	}
	if got := hostRead(t, work, ".git/config"); got != "[core]\n" {
		t.Errorf("host .git/config = %q", got)
	}
	if got := hostRead(t, work, ".git/HEAD"); got != "ref: refs/heads/main\n" {
		t.Errorf("host .git/HEAD = %q", got)
	}

	if code, out := run("echo hi > " + w + "/a.txt && cat " + w + "/a.txt"); code != 0 || out != "hi" {
		t.Errorf("ordinary write: exit %d, %q", code, out)
	}
	if got := hostRead(t, work, "a.txt"); got != "hi\n" {
		t.Errorf("host a.txt = %q", got)
	}

	// git's lockfile dance, with the mmap read that got ESTALE in the first measurements.
	py := `import os, mmap
d = '` + w + `'
open(d + '/index', 'w').write('old')
for i in range(3):
    f = open(d + '/index.lock', 'w'); f.write('v%d' % i); f.flush(); os.fsync(f.fileno()); f.close()
    os.rename(d + '/index.lock', d + '/index')
    g = open(d + '/index'); m = mmap.mmap(g.fileno(), 0, access=mmap.ACCESS_READ)
    assert m[:] == 'v%d' % i, m[:]
    m.close(); g.close()
print('rename-over ok')`
	if code, out := run("python -c \"$(cat <<'EOF'\n" + py + "\nEOF\n)\""); code != 0 || !strings.HasSuffix(out, "rename-over ok") {
		t.Errorf("rename-over: exit %d, %q", code, out)
	}
	if got := hostRead(t, work, "index"); got != "v2" {
		t.Errorf("host index = %q, want v2", got)
	}

	if code, _ := run("cd " + w + " && ln a.txt b.txt && ls -li a.txt b.txt"); code != 0 {
		t.Error("ln a.txt b.txt failed")
	}
	ai, _ := os.Stat(filepath.Join(work, "a.txt"))
	if bi, err := os.Stat(filepath.Join(work, "b.txt")); err != nil || !os.SameFile(ai, bi) {
		t.Errorf("b.txt is not a hard link to a.txt on the host (%v)", err)
	}

	if code, out := run("stat -f %u:%g " + w + "/a.txt"); code != 0 || out != "501:20" {
		t.Errorf("guest sees a.txt owned by %q, want 501:20", out)
	}
	if st := ai.Sys().(*syscall.Stat_t); int(st.Uid) != os.Getuid() {
		t.Errorf("host a.txt owned by %d, want %d", st.Uid, os.Getuid())
	}

	if code, _ := run("sudo -n umount " + w); code != 0 {
		t.Error("umount failed")
	}
}
