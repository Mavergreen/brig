package qemu

import (
	"context"
	"errors"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
	"github.com/Mavergreen/brig/internal/testtmp"
)

// stubbed are the host programs no unit test may run for real: the ones
// the code under test runs, and the names that would harm the host. Each is
// stubbed to fail unless a test says otherwise.
var stubbed = map[string]string{
	"ssh":                `exit 255`,
	"scp":                `exit 1`,
	"qemu-img":           `exit 1`,
	"qemu-system-x86_64": `exit 1`,
	"sudo":               `exit 1`,
	"shutdown":           `exit 1`,
	"reboot":             `exit 1`,
	"halt":               `exit 1`,
	"poweroff":           `exit 1`,
	"systemctl":          `exit 1`,
	"kill":               `exit 1`,
	"date":               `exit 1`,
}

// writeStubs writes a #!/bin/sh script per name into dir. They only print,
// touch or count, and exit; none passes anything through to a real tool.
func writeStubs(dir string, scripts map[string]string) error {
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			return err
		}
	}
	return nil
}

// fakeTools puts the default stubs, overridden by scripts, first on PATH
// for this test.
func fakeTools(t *testing.T, scripts map[string]string) {
	t.Helper()
	bin := t.TempDir()
	all := maps.Clone(stubbed)
	maps.Copy(all, scripts)
	if err := writeStubs(bin, all); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func startSpec(dir string) backend.SessionSpec {
	return backend.SessionSpec{
		ID: "test", UUID: "0c7d4f2e-1111-4222-8333-444455556666", MAC: "52:54:00:aa:bb:cc",
		Image: "/nonexistent/box_0.img", Dir: dir, AdminKey: "/nonexistent/key",
	}
}

const touchOverlay = `for a; do last=$a; done; : > "$last"`

// A failed Start leaves a Dir it didn't create, and the caller's files.
func TestStartFailureKeepsCallersDir(t *testing.T) {
	fakeTools(t, map[string]string{"qemu-img": `echo "qemu-img: boom" >&2; exit 1`})
	dir := filepath.Join(testtmp.Short(t), "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(dir, "ssh-material")
	if err := os.WriteFile(mine, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{}).Start(context.Background(), startSpec(dir)); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("Start: %v, want qemu-img's failure", err)
	}
	if _, err := os.Stat(mine); err != nil {
		t.Errorf("the caller's file is gone: %v", err)
	}
}

// A Dir Start created is removed when Start fails.
func TestStartFailureRemovesDirItMade(t *testing.T) {
	fakeTools(t, map[string]string{"qemu-img": `exit 1`})
	dir := filepath.Join(testtmp.Short(t), "s")
	if _, err := New(Config{}).Start(context.Background(), startSpec(dir)); err == nil {
		t.Fatal("Start succeeded")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Dir %s survived a failed Start (%v)", dir, err)
	}
}

// When the port retries run out, the error carries QEMU's words.
func TestStartPortTakenExhausted(t *testing.T) {
	count := filepath.Join(t.TempDir(), "count")
	fakeTools(t, map[string]string{
		"qemu-img": touchOverlay,
		"qemu-system-x86_64": `echo x >> '` + count + `'
echo "qemu-system-x86_64: -netdev user: Could not set up host forwarding rule 'tcp:127.0.0.1:1-:22'" >&2
exit 1`,
	})
	_, err := New(Config{}).Start(context.Background(), startSpec(filepath.Join(testtmp.Short(t), "s")))
	if !errors.Is(err, errPortTaken) {
		t.Fatalf("Start: %v, want errPortTaken", err)
	}
	if !strings.Contains(err.Error(), "Could not set up host forwarding rule") {
		t.Errorf("error %q lacks QEMU's log", err)
	}
	if strings.Contains(err.Error(), "VNC") {
		t.Errorf("error %q mentions VNC without Screen", err)
	}
	if b, _ := os.ReadFile(count); strings.Count(string(b), "x") != 3 {
		t.Errorf("QEMU ran %d times, want 3", strings.Count(string(b), "x"))
	}
}

// With Screen, the port-taken error names the VNC display too.
func TestStartPortTakenNamesVNCWithScreen(t *testing.T) {
	fakeTools(t, map[string]string{
		"qemu-img":           touchOverlay,
		"qemu-system-x86_64": `echo "qemu-system-x86_64: -vnc 127.0.0.1:10: Failed to find an available port: Address already in use" >&2; exit 1`,
	})
	s := startSpec(filepath.Join(testtmp.Short(t), "s"))
	s.Screen = true
	_, err := New(Config{}).Start(context.Background(), s)
	if !errors.Is(err, errPortTaken) || !strings.Contains(err.Error(), "VNC display") {
		t.Fatalf("Start: %v, want errPortTaken naming the VNC display", err)
	}
}

// QEMU leads its own process group, so a Ctrl-C or hangup at brig's
// terminal reaches brig, which stops it, and never QEMU directly.
func TestStartQEMUOwnProcessGroup(t *testing.T) {
	stat := filepath.Join(t.TempDir(), "stat")
	fakeTools(t, map[string]string{
		"qemu-img":           touchOverlay,
		"qemu-system-x86_64": `cat /proc/$$/stat > '` + stat + `'; exit 1`,
	})
	New(Config{}).Start(context.Background(), startSpec(filepath.Join(testtmp.Short(t), "s")))
	b, err := os.ReadFile(stat)
	if err != nil {
		t.Fatal(err)
	}
	// pid (comm) state ppid pgrp ...
	pid := strings.Fields(string(b))[0]
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(f) < 3 || f[2] != pid {
		t.Errorf("QEMU pid %s is in process group %v, want its own", pid, f)
	}
}

// A comma in a firmware path is refused before anything runs.
func TestStartRefusesCommaFirmware(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	fakeTools(t, map[string]string{"qemu-img": `: > '` + marker + `'; exit 1`})
	b := New(Config{Firmware: Firmware{Code: "/fw,v2/C.fd", Vars: "/fw/V.fd", OpenCore: "/fw/oc.img"}})
	_, err := b.Start(context.Background(), startSpec(filepath.Join(testtmp.Short(t), "s")))
	if err == nil || !strings.Contains(err.Error(), "comma") {
		t.Fatalf("Start: %v, want a comma refusal", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("qemu-img ran despite the bad firmware path")
	}
}

// UUID and MAC go into QEMU options, so they must be what they say.
func TestValidate(t *testing.T) {
	fw := Firmware{Code: "/fw/C.fd", Vars: "/fw/V.fd", OpenCore: "/fw/oc.img"}
	if err := validate(startSpec("/d"), fw); err != nil {
		t.Fatalf("good spec: %v", err)
	}
	unix := startSpec("/d")
	unix.Forwards = []backend.Forward{{GuestIP: "10.0.2.101", GuestPort: 2049, HostAddr: "/d/nfs.sock"}}
	if err := validate(unix, fw); err != nil {
		t.Fatalf("unix-socket forward: %v", err)
	}
	sock := func(p string) func(*backend.SessionSpec, *Firmware) {
		return func(s *backend.SessionSpec, _ *Firmware) {
			s.Forwards = []backend.Forward{{GuestIP: "10.0.2.101", GuestPort: 2049, HostAddr: p}}
		}
	}
	for name, mod := range map[string]func(*backend.SessionSpec, *Firmware){
		"MAC injection":   func(s *backend.SessionSpec, _ *Firmware) { s.MAC = "52:54:00:aa:bb:cc,romfile=x" },
		"MAC short":       func(s *backend.SessionSpec, _ *Firmware) { s.MAC = "52:54:00:aa:bb" },
		"UUID injection":  func(s *backend.SessionSpec, _ *Firmware) { s.UUID = "0c7d4f2e-1111-4222-8333-444455556666,x" },
		"UUID shape":      func(s *backend.SessionSpec, _ *Firmware) { s.UUID = "not-a-uuid" },
		"Vars comma":      func(_ *backend.SessionSpec, f *Firmware) { f.Vars = "/a,b/V.fd" },
		"OpenCore comma":  func(_ *backend.SessionSpec, f *Firmware) { f.OpenCore = "/a,b/oc.img" },
		"AdminKey empty":  func(s *backend.SessionSpec, _ *Firmware) { s.AdminKey = "" },
		"ID comma":        func(s *backend.SessionSpec, _ *Firmware) { s.ID = "a,b" },
		"ID space":        func(s *backend.SessionSpec, _ *Firmware) { s.ID = "a b" },
		"ID slash":        func(s *backend.SessionSpec, _ *Firmware) { s.ID = "a/b" },
		"socket comma":    sock("/d/a,b.sock"),
		"socket colon":    sock("/d/a:b.sock"),
		"socket space":    sock("/d/a b.sock"),
		"socket unclean":  sock("/d/../e/nfs.sock"),
		"socket long":     sock("/" + strings.Repeat("a", 120) + "/nfs.sock"),
		"socket relative": sock("d/nfs.sock"),
	} {
		s, f := startSpec("/d"), fw
		mod(&s, &f)
		if err := validate(s, f); err == nil {
			t.Errorf("%s: validate passed", name)
		}
	}
}

// fakeGuest is a session whose "QEMU" is a sleep of d seconds.
func fakeGuest(t *testing.T, seconds string, stopTimeout time.Duration) *session {
	t.Helper()
	cmd := exec.Command("sleep", seconds)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	q := &session{
		cfg:   Config{StopTimeout: stopTimeout},
		spec:  backend.SessionSpec{Dir: testtmp.Short(t), AdminKey: "/nonexistent/key"},
		admin: "nobody", sshPort: 1,
		cmd: cmd, pid: cmd.Process.Pid, exited: make(chan struct{}),
	}
	go func() { q.waitErr = cmd.Wait(); close(q.exited) }()
	t.Cleanup(q.kill)
	return q
}

// With a live ctx, Stop waits for the guest to end on its own.
func TestStopLiveContextWaitsForGuest(t *testing.T) {
	fakeTools(t, nil)
	q := fakeGuest(t, "1", 10*time.Second)
	if err := q.Stop(context.Background()); err != nil {
		t.Errorf("Stop: %v", err)
	}
	if q.stoppedBy != "guest" {
		t.Errorf("stopped by %s, want guest", q.stoppedBy)
	}
}

// Cancelling ctx mid-wait forces the stop: no monitor here, so SIGKILL,
// promptly rather than after StopTimeout.
func TestStopCancelMidWaitKills(t *testing.T) {
	fakeTools(t, nil)
	q := fakeGuest(t, "60", 60*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	t0 := time.Now()
	if err := q.Stop(ctx); err == nil {
		t.Error("Stop: nil, want an error saying QEMU was killed")
	}
	if d := time.Since(t0); d > 5*time.Second {
		t.Errorf("Stop took %s after a cancel at 300ms", d)
	}
	if q.stoppedBy != "kill" || q.running() {
		t.Errorf("stopped by %s, running %v; want kill, false", q.stoppedBy, q.running())
	}
}

// A cancelled ctx quits QEMU from the monitor when it answers, and never
// tries the guest's shutdown.
func TestStopCancelledUsesMonitor(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ssh-ran")
	fakeTools(t, map[string]string{"ssh": `: > '` + marker + `'; exit 255`})
	q := fakeGuest(t, "60", 60*time.Second)
	l, err := net.Listen("unix", filepath.Join(q.spec.Dir, "mon.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() { // a monitor that does what quit does
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 16)
		if n, _ := c.Read(b); strings.HasPrefix(string(b[:n]), "quit") {
			q.cmd.Process.Kill()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	q.Stop(ctx)
	if q.stoppedBy != "monitor" {
		t.Errorf("stopped by %s, want monitor", q.stoppedBy)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("ran the guest shutdown over ssh despite a cancelled ctx")
	}
}

// Host paths are absolute (a colon isn't a remote host), and "--"
// ends scp's options.
func TestCopyArgs(t *testing.T) {
	q := &session{admin: "brigadmin", sshPort: 40022, spec: backend.SessionSpec{Dir: "/d", AdminKey: "/k"}}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	out, err := q.copyArgs(false, "out:1.txt", "/tmp/x")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--", "brigadmin@127.0.0.1:/tmp/x", filepath.Join(wd, "out:1.txt")}
	if got := out[len(out)-3:]; !slices.Equal(got, want) {
		t.Errorf("CopyOut operands %q, want %q", got, want)
	}
	in, err := q.copyArgs(true, "-rf", "/tmp/y")
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"--", filepath.Join(wd, "-rf"), "brigadmin@127.0.0.1:/tmp/y"}
	if got := in[len(in)-3:]; !slices.Equal(got, want) {
		t.Errorf("CopyIn operands %q, want %q", got, want)
	}
}
