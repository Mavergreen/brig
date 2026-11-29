//go:build linux && !vm

package qemu

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
)

// The fake QEMU is this test binary, run by the qemu-system-x86_64 stub
// with FAKE_QEMU_LOG set (TestMain hands it over): it writes its pidfile,
// records its argv beside it, and answers the HMP monitor the way a QEMU
// resuming a saved state does. Nothing it does reaches a real VM.
func init() {
	fakeMain = func() int { return fakeQEMU(flag.Args()) }
}

func fakeLog(format string, args ...any) {
	f, err := os.OpenFile(os.Getenv("FAKE_QEMU_LOG"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, format+"\n", args...)
}

func fakeQEMU(args []string) int {
	var pidfile, mon string
	incoming := false
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "-pidfile":
			pidfile = args[i+1]
		case "-monitor":
			mon = strings.TrimSuffix(strings.TrimPrefix(args[i+1], "unix:"), ",server,nowait")
		case "-incoming":
			incoming = true
		}
	}
	dir := filepath.Dir(pidfile)
	// Whole or not at all: a test may be reading it.
	tmp := filepath.Join(dir, ".fake-argv")
	os.WriteFile(tmp, []byte(strings.Join(args, "\n")+"\n"), 0o600)
	os.Rename(tmp, filepath.Join(dir, "fake-argv"))
	if incoming && os.Getenv("FAKE_QEMU_LOADFAIL") != "" {
		fmt.Fprint(os.Stderr, "qemu-system-x86_64: load of migration failed: Invalid argument\nqemu-system-x86_64: error while loading state section id 2(ram)\n")
		return 1
	}
	if ms, _ := strconv.Atoi(os.Getenv("FAKE_QEMU_DELAY_MS")); ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	os.WriteFile(pidfile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
	l, err := net.Listen("unix", mon)
	if err != nil {
		return 1
	}
	inmigrate, _ := strconv.Atoi(os.Getenv("FAKE_QEMU_INMIGRATE"))
	status := "running"
	if incoming {
		status = "paused (inmigrate)"
	}
	quit := make(chan struct{})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			fmt.Fprint(c, "QEMU 9.2.0 monitor - type 'help' for more information\r\n(qemu) ")
			sc := bufio.NewScanner(c)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				// QEMU's readline echoes the line with terminal escapes.
				fmt.Fprintf(c, "%s\x1b[K\r\n", line)
				switch {
				case line == "info status":
					if status == "paused (inmigrate)" {
						if inmigrate > 0 {
							inmigrate--
						} else {
							status = "paused"
						}
					}
					fakeLog("info status: %s", status)
					fmt.Fprintf(c, "VM status: %s\r\n", status)
				case line == "cont":
					if status == "paused" {
						status = "running"
						fakeLog("cont")
					} else {
						fakeLog("cont lost (%s)", status)
					}
				case line == "stop":
					status = "paused"
					fakeLog("stop")
				case strings.HasPrefix(line, "migrate "):
					fakeLog("%s", line)
				case line == "info migrate":
					fmt.Fprint(c, "Migration status: completed\r\n")
				case strings.HasPrefix(line, "set_password vnc "):
					// for the test to compare; a real QEMU keeps it in memory
					os.WriteFile(filepath.Join(dir, "fake-vncpw"), []byte(strings.TrimPrefix(line, "set_password vnc ")), 0o600)
				case line == "quit":
					fakeLog("quit")
					close(quit)
					return
				}
				fmt.Fprint(c, "(qemu) ")
			}
			c.Close()
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case <-quit:
	case <-sig:
	}
	return 0
}

// fast is a fast-start fixture: an image dir with a prepared image, a
// booted overlay and its saved state, brig's State, and the fakes.
type fast struct {
	t                    *testing.T
	state, img, log, bin string
	saved                backend.Saved
	notes                *[]string
}

const savedRAM = "saved RAM"

func newFast(t *testing.T) *fast { return newFastAt(t, "img") }

// newFastAt keeps the image in a dir named img.
func newFastAt(t *testing.T, img string) *fast {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "brig-fs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	f := &fast{t: t, state: filepath.Join(root, "s"), img: filepath.Join(root, img), log: filepath.Join(root, "log"), notes: new([]string)}
	for _, d := range []string{f.img, filepath.Join(f.state, "sessions")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"prepared.qcow2": "", "booted.qcow2": "", "booted.state": savedRAM} {
		if err := os.WriteFile(filepath.Join(f.img, name), []byte(body), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256([]byte(savedRAM))
	f.saved = backend.Saved{
		State: filepath.Join(f.img, "booted.state"), Disk: filepath.Join(f.img, "booted.qcow2"),
		SHA256: hex.EncodeToString(sum[:]), UUID: "7114d6b0-0000-4000-8000-000000000001", MAC: "52:54:00:b1:00:01",
	}
	t.Setenv("FAKE_QEMU_LOG", f.log)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fakeTools(t, map[string]string{
		"qemu-img":           `echo "qemu-img $*" >> '` + f.log + `'; ` + touchOverlay,
		"qemu-system-x86_64": `exec '` + exe + `' -- "$@"`,
		"ssh": `for a; do last=$a; done
fails=${FAKE_SSH_FAILS:-0}; n=$(cat '` + f.log + `.sshn' 2>/dev/null || echo 0)
if [ "$n" -lt "$fails" ]; then echo $((n+1)) > '` + f.log + `.sshn'; echo "refused: no sshd yet" >> '` + f.log + `'; exit 255; fi
hangs=${FAKE_SSH_HANGS:-0}; h=$(cat '` + f.log + `.sshh' 2>/dev/null || echo 0)
if [ "$h" -lt "$hangs" ]; then echo $((h+1)) > '` + f.log + `.sshh'; echo "hung: sshd not answering" >> '` + f.log + `'; exec sleep 5; fi
echo "ssh $last" >> '` + f.log + `'
case "$last" in *dev/random*) echo "reseed $(wc -c | tr -d ' ')" >> '` + f.log + `';; esac
exit 0`,
	})
	return f
}

func (f *fast) backend() backend.Backend {
	return New(Config{
		AgentUser: "tester", State: f.state,
		Firmware:    Firmware{Code: filepath.Join(f.img, "C.fd"), Vars: filepath.Join(f.img, "V.fd"), OpenCore: filepath.Join(f.img, "oc.img")},
		BootTimeout: 20 * time.Second,
		Note:        func(s string) { *f.notes = append(*f.notes, s) },
	})
}

// spec is a session of brig's, with its own fresh identity, offered the
// saved state.
func (f *fast) spec(id string) backend.SessionSpec {
	uuid, mac := backend.NewIdentity()
	saved := f.saved
	return backend.SessionSpec{
		ID: id, UUID: uuid, MAC: mac, Image: filepath.Join(f.img, "prepared.qcow2"),
		Dir: filepath.Join(f.state, "sessions", id), AdminKey: "/nonexistent/key", Saved: &saved,
	}
}

func (f *fast) start(s backend.SessionSpec) backend.Session {
	f.t.Helper()
	vm, err := f.backend().Start(context.Background(), s)
	if err != nil {
		f.t.Fatalf("Start: %v\n%s", err, f.logText())
	}
	f.t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		vm.Stop(ctx)
	})
	return vm
}

func (f *fast) logText() string {
	b, _ := os.ReadFile(f.log)
	return string(b)
}

// argvOf is the fake QEMU's arguments for the session in dir. A cold
// boot's fake ssh answers at once, so they may come a moment later.
func argvOf(t *testing.T, dir string) []string {
	t.Helper()
	var b []byte
	var err error
	for range 500 {
		if b, err = os.ReadFile(filepath.Join(dir, "fake-argv")); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func after(argv []string, flag string) string {
	if i := slices.Index(argv, flag); i >= 0 && i+1 < len(argv) {
		return argv[i+1]
	}
	return ""
}

func (f *fast) wantFast(s backend.SessionSpec) {
	f.t.Helper()
	argv := argvOf(f.t, s.Dir)
	if got, want := after(argv, "-incoming"), "exec:cat "+quote(f.saved.State); got != want {
		f.t.Errorf("-incoming %q, want %q", got, want)
	}
	if got := after(argv, "-uuid"); got != f.saved.UUID {
		f.t.Errorf("-uuid %s, want the saved state's %s", got, f.saved.UUID)
	}
	if !slices.Contains(argv, "e1000-82545em,netdev=net0,mac="+f.saved.MAC) {
		f.t.Errorf("no e1000 with the saved MAC %s in %q", f.saved.MAC, argv)
	}
}

func (f *fast) wantCold(s backend.SessionSpec) {
	f.t.Helper()
	argv := argvOf(f.t, s.Dir)
	if slices.Contains(argv, "-incoming") {
		f.t.Errorf("a cold boot has -incoming: %q", argv)
	}
	if got := after(argv, "-uuid"); got != s.UUID {
		f.t.Errorf("-uuid %s, want the session's own %s", got, s.UUID)
	}
	if !slices.Contains(argv, "e1000-82545em,netdev=net0,mac="+s.MAC) {
		f.t.Errorf("no e1000 with the session's MAC %s in %q", s.MAC, argv)
	}
	if !strings.Contains(f.logText(), "-b "+filepath.Join(f.img, "prepared.qcow2")+" "+filepath.Join(s.Dir, "overlay.qcow2")) {
		f.t.Errorf("the cold overlay is not over prepared.qcow2:\n%s", f.logText())
	}
}

func TestFastStartWhenFree(t *testing.T) {
	f := newFast(t)
	s := f.spec("a")
	f.start(s)
	f.wantFast(s)
	if b, err := os.ReadFile(filepath.Join(s.Dir, identityFile)); err != nil || strings.TrimSpace(string(b)) != f.saved.UUID {
		t.Errorf("the session dir's identity record is %q (%v), want %s", b, err, f.saved.UUID)
	}
	if len(*f.notes) != 0 {
		t.Errorf("the fast path said %q, want nothing", *f.notes)
	}
}

// A second concurrent session never shares the identity: it cold boots
// with its own.
func TestColdBootWhenUUIDInUse(t *testing.T) {
	f := newFast(t)
	a, b := f.spec("a"), f.spec("b")
	f.start(a)
	f.start(b)
	f.wantFast(a)
	f.wantCold(b)
	if ua, ub := after(argvOf(t, a.Dir), "-uuid"), after(argvOf(t, b.Dir), "-uuid"); ua == ub {
		t.Errorf("both sessions have UUID %s", ua)
	}
	if _, err := os.Stat(filepath.Join(b.Dir, identityFile)); err == nil {
		t.Error("the cold session records that it holds the image's identity")
	}
	if len(*f.notes) != 0 {
		t.Errorf("an identity in use said %q, want nothing", *f.notes)
	}
}

// Once the holder is gone (its QEMU no longer runs), the identity is free.
func TestFastStartAfterHolderGone(t *testing.T) {
	f := newFast(t)
	a := f.spec("a")
	vm := f.start(a)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	vm.Stop(ctx)
	b := f.spec("b")
	f.start(b)
	f.wantFast(b)
}

func TestColdBootWhenNoState(t *testing.T) {
	f := newFast(t)
	if err := os.Remove(f.saved.State); err != nil {
		t.Fatal(err)
	}
	s := f.spec("a")
	f.start(s)
	f.wantCold(s)
	if len(*f.notes) != 1 {
		t.Errorf("notes %q, want one line", *f.notes)
	}
}

func TestColdBootWhenStateHashMismatch(t *testing.T) {
	f := newFast(t)
	f.saved.SHA256 = strings.Repeat("0", 64)
	s := f.spec("a")
	f.start(s)
	f.wantCold(s)
	if len(*f.notes) != 1 || !strings.Contains((*f.notes)[0], "match") {
		t.Errorf("notes %q, want one line about the mismatch", *f.notes)
	}
}

// A changed state file is hashed again, not taken on an earlier check.
func TestStateChangedAfterCheckIsRehashed(t *testing.T) {
	f := newFast(t)
	a := f.spec("a")
	vm := f.start(a)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	vm.Stop(ctx)
	if err := os.Chmod(f.saved.State, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.saved.State, []byte("saved RAX"), 0o644); err != nil {
		t.Fatal(err)
	}
	b := f.spec("b")
	f.start(b)
	f.wantCold(b)
}

// The RAM state belongs to the disk as it was saved, so a fast session's
// overlay is over booted.qcow2, never prepared.qcow2.
func TestFastStartUsesBootedOverlay(t *testing.T) {
	f := newFast(t)
	s := f.spec("a")
	f.start(s)
	want := "-b " + f.saved.Disk + " " + filepath.Join(s.Dir, "overlay.qcow2")
	if !strings.Contains(f.logText(), want) {
		t.Errorf("qemu-img did not make the overlay over booted.qcow2 (%q):\n%s", want, f.logText())
	}
	if !slices.Contains(argvOf(t, s.Dir), "id=target,if=none,format=qcow2,detect-zeroes=unmap,discard=unmap,file="+filepath.Join(s.Dir, "overlay.qcow2")) {
		t.Error("QEMU does not run on the session's overlay")
	}
}

// An early cont is silently lost, so cont waits for exactly "paused".
func TestResumeWaitsForPaused(t *testing.T) {
	f := newFast(t)
	t.Setenv("FAKE_QEMU_INMIGRATE", "3")
	f.start(f.spec("a"))
	log := f.logText()
	if strings.Contains(log, "cont lost") {
		t.Errorf("cont was sent before the state was loaded:\n%s", log)
	}
	if n := strings.Count(log, "info status: paused (inmigrate)"); n != 3 {
		t.Errorf("saw %d inmigrate statuses, want 3:\n%s", n, log)
	}
	if !regexp.MustCompile(`(?m)^info status: paused\n(.*\n)*cont$`).MatchString(log) {
		t.Errorf("no cont after a plain paused:\n%s", log)
	}
}

// After cont and before anything else uses the guest: its clock from the
// host's, in UTC, then its RNG reseeded from the host's.
func TestResumeSetsClockAndReseeds(t *testing.T) {
	f := newFast(t)
	t.Setenv("FAKE_SSH_FAILS", "2") // sshd not up yet: the probe retries
	vm := f.start(f.spec("a"))
	if err := vm.Mount(context.Background(), "10.0.2.101", "/Users/tester/work/p"); err != nil {
		t.Fatal(err)
	}
	var order []string
	var clock string
	for _, line := range strings.Split(f.logText(), "\n") {
		switch {
		case line == "cont":
			order = append(order, "cont")
		case strings.Contains(line, "/bin/date -u "):
			order = append(order, "clock")
			clock = line
		case strings.HasPrefix(line, "reseed "):
			n, _ := strconv.Atoi(strings.TrimPrefix(line, "reseed "))
			if n < 64 {
				t.Errorf("reseeded with %d bytes, want at least 64", n)
			}
			order = append(order, "reseed")
		case strings.Contains(line, "mount_nfs"):
			order = append(order, "mount")
		case strings.HasPrefix(line, "ssh "):
			order = append(order, "other guest command")
		}
	}
	if n := strings.Count(f.logText(), "refused: no sshd yet"); n != 2 {
		t.Errorf("ssh was refused %d times, want the 2 the stub refuses before it answers", n)
	}
	if want := []string{"cont", "clock", "reseed", "mount"}; !slices.Equal(order, want) {
		t.Errorf("order %q, want %q:\n%s", order, want, f.logText())
	}
	m := regexp.MustCompile(`/bin/date -u (\d{12}\.\d{2})`).FindStringSubmatch(clock)
	if m == nil {
		t.Fatalf("no date -u [[[mm]dd]HH]MM[[cc]yy][.ss] in %q", clock)
	}
	got, err := time.Parse("010215042006.05", m[1])
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(got); d < -2*time.Second || d > 5*time.Second {
		t.Errorf("set the guest clock to %s, %s from the host's UTC", got, d)
	}
}

// brig setup's last step: stop, save the RAM beside the image, quit.
func TestSaveState(t *testing.T) {
	f := newFastAt(t, "img dir") // a data dir with a space works too
	s := f.spec("setup")
	s.Saved = nil
	vm := f.start(s)
	path := filepath.Join(f.img, "new.state")
	if err := vm.(interface {
		SaveState(context.Context, string) error
	}).SaveState(context.Background(), path); err != nil {
		t.Fatalf("SaveState: %v\n%s", err, f.logText())
	}
	want := "stop\ninfo status: paused\nmigrate \"exec:cat > '" + path + "'\"\nquit\n"
	if !strings.Contains(f.logText(), want) {
		t.Errorf("monitor log lacks %q:\n%s", want, f.logText())
	}
	if q := vm.(*session); q.running() {
		t.Error("QEMU still runs after SaveState")
	}
	if err := vm.Stop(context.Background()); err != nil {
		t.Errorf("Stop after SaveState: %v", err)
	}
}

// Two sessions starting at once: the lock lets exactly one resume, even
// while the first's QEMU has yet to write its pidfile.
func TestConcurrentStartsResumeOnce(t *testing.T) {
	f := newFast(t)
	t.Setenv("FAKE_QEMU_DELAY_MS", "300")
	specs := []backend.SessionSpec{f.spec("a"), f.spec("b")}
	errs := make(chan error, 2)
	for _, s := range specs {
		go func() {
			vm, err := f.backend().Start(context.Background(), s)
			if err == nil {
				t.Cleanup(func() {
					ctx, cancel := context.WithCancel(context.Background())
					cancel()
					vm.Stop(ctx)
				})
			}
			errs <- err
		}()
	}
	for range specs {
		if err := <-errs; err != nil {
			t.Fatalf("Start: %v", err)
		}
	}
	n := 0
	for _, s := range specs {
		if slices.Contains(argvOf(t, s.Dir), "-incoming") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d sessions resumed the saved state, want exactly 1", n)
	}
}

// A data dir with a space in it still fast starts: the paths are quoted.
func TestFastStartWithSpaceInPath(t *testing.T) {
	f := newFastAt(t, "img dir")
	s := f.spec("a")
	f.start(s)
	f.wantFast(s)
	if len(*f.notes) != 0 {
		t.Errorf("notes %q, want none", *f.notes)
	}
}

// A failed resume says so in one line, keeps its QEMU log as resume.log,
// and cold boots.
func TestResumeFailureNoteAndLog(t *testing.T) {
	f := newFast(t)
	t.Setenv("FAKE_QEMU_LOADFAIL", "1")
	s := f.spec("a")
	f.start(s)
	for range 500 { // the cold QEMU rewrites fake-argv once it runs
		if !slices.Contains(argvOf(t, s.Dir), "-incoming") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.wantCold(s)
	if len(*f.notes) != 1 || strings.Contains((*f.notes)[0], "\n") || !strings.Contains((*f.notes)[0], "cold booting") {
		t.Errorf("notes %q, want one line ending in cold booting", *f.notes)
	}
	b, err := os.ReadFile(filepath.Join(s.Dir, "resume.log"))
	if err != nil || !strings.Contains(string(b), "load of migration failed") {
		t.Errorf("resume.log %q (%v), want the failed resume's QEMU log", b, err)
	}
}

// The overlay holds the session's disk writes: only the user reads it.
func TestOverlayPrivate(t *testing.T) {
	for name, saved := range map[string]bool{"fast": true, "cold": false} {
		f := newFast(t)
		s := f.spec("a")
		if !saved {
			s.Saved = nil
		}
		f.start(s)
		fi, err := os.Stat(filepath.Join(s.Dir, "overlay.qcow2"))
		if err != nil {
			t.Fatal(err)
		}
		if m := fi.Mode().Perm(); m != 0o600 {
			t.Errorf("%s: overlay mode %o, want 600", name, m)
		}
	}
}

// A screen gets a random 8-character VNC password, set over the monitor
// after QEMU starts, on a resumed session and on a cold boot alike. It
// is on no argv and in no file brig keeps.
func TestScreenPasswordSetOverTheMonitor(t *testing.T) {
	f := newFast(t)
	seen := map[string]bool{}
	for _, id := range []string{"a", "b"} { // a resumes; b cold boots, the identity held
		s := f.spec(id)
		s.Screen = true
		vm := f.start(s)
		pw := vm.ScreenPassword()
		if len(pw) != 8 || seen[pw] {
			t.Fatalf("%s: password %q", id, pw)
		}
		seen[pw] = true
		var got []byte
		for range 500 {
			if got, _ = os.ReadFile(filepath.Join(s.Dir, "fake-vncpw")); len(got) > 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if string(got) != pw {
			t.Errorf("%s: the monitor set %q, the session says %q", id, got, pw)
		}
		if strings.Contains(strings.Join(argvOf(t, s.Dir), " "), pw) {
			t.Errorf("%s: the password is on QEMU's argv", id)
		}
		ents, _ := os.ReadDir(s.Dir)
		for _, e := range ents {
			if e.Name() == "fake-vncpw" || e.IsDir() {
				continue
			}
			if b, _ := os.ReadFile(filepath.Join(s.Dir, e.Name())); strings.Contains(string(b), pw) {
				t.Errorf("%s: the password is in %s", id, e.Name())
			}
		}
		if strings.Contains(f.logText(), pw) || strings.Contains(strings.Join(*f.notes, "\n"), pw) {
			t.Errorf("%s: the password is in a log or note", id)
		}
	}
}

// A session's MAC record names the MAC its VM really has: the saved one
// when it resumes, its own when it cold boots.
func TestMACRecordFollowsTheVM(t *testing.T) {
	f := newFast(t)
	a, b := f.spec("a"), f.spec("b")
	for _, s := range []backend.SessionSpec{a, b} {
		os.MkdirAll(s.Dir, 0o700)
		os.WriteFile(filepath.Join(s.Dir, backend.MACFile), []byte(s.MAC+"\n"), 0o600)
	}
	f.start(a)
	f.start(b) // the identity is held: b cold boots
	for s, want := range map[string]string{a.Dir: f.saved.MAC, b.Dir: b.MAC} {
		if got, _ := os.ReadFile(filepath.Join(s, backend.MACFile)); strings.TrimSpace(string(got)) != want {
			t.Errorf("%s records %q, want %s", s, got, want)
		}
	}
}

// An ssh probe that hangs until its timeout (a resumed guest whose sshd
// isn't answering yet) is retried like a refused one, not taken for a
// failed resume.
func TestResumeProbeRetriesATimeout(t *testing.T) {
	f := newFast(t)
	saved := probeTimeout
	probeTimeout = 300 * time.Millisecond
	defer func() { probeTimeout = saved }()
	t.Setenv("FAKE_SSH_HANGS", "1")
	s := f.spec("a")
	f.start(s)
	f.wantFast(s)
	if !strings.Contains(f.logText(), "hung: sshd not answering") {
		t.Fatalf("the probe never hung:\n%s", f.logText())
	}
	if len(*f.notes) != 0 {
		t.Errorf("a hung probe made the session cold boot: %q", *f.notes)
	}
}
