package image

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Mavergreen/brig/internal/backend"
	"github.com/Mavergreen/brig/internal/pidfile"
)

// fakeBackend records what provision does to its one session, and what
// was still in the session dir when the session stopped.
type fakeBackend struct {
	spec       backend.SessionSpec
	failAt     int // the Exec that fails (1-based); 0: none
	execs      int
	stops      int
	dirAtStop  bool
	sockAtStop bool
	users      []string
	uidOut     string // what id -u prints; "" means "502\n"
}

func (b *fakeBackend) Start(_ context.Context, s backend.SessionSpec) (backend.Session, error) {
	b.spec = s
	return &fakeSession{b: b}, nil
}

type fakeSession struct{ b *fakeBackend }

func (s *fakeSession) Exec(_ context.Context, e backend.ExecSpec) (int, error) {
	s.b.execs++
	s.b.users = append(s.b.users, e.User)
	if s.b.execs == s.b.failAt {
		return 0, errors.New("exec failed")
	}
	if len(e.Argv) == 3 && e.Argv[0] == "id" && e.Stdout != nil {
		io.WriteString(e.Stdout, s.b.uidOut)
	}
	return 0, nil
}
func (s *fakeSession) CopyIn(context.Context, string, string) error  { return nil }
func (s *fakeSession) CopyOut(context.Context, string, string) error { return nil }
func (s *fakeSession) Mount(context.Context, string, string) error   { return nil }
func (s *fakeSession) ScreenAddr() string                            { return "" }
func (s *fakeSession) ScreenPassword() string                        { return "" }
func (s *fakeSession) Discard() error                                { return nil }
func (s *fakeSession) Stop(context.Context) error {
	s.b.stops++
	_, err := os.Stat(s.b.spec.Dir)
	s.b.dirAtStop = err == nil
	fi, err := os.Stat(s.b.spec.Forwards[0].HostAddr)
	s.b.sockAtStop = err == nil && fi.Mode()&os.ModeSocket != 0
	return nil
}

func runProvision(t *testing.T, b *fakeBackend) (string, int, error) {
	t.Helper()
	if b.uidOut == "" {
		b.uidOut = "502\n"
	}
	d := testDirs(t)
	say := func(string, ...any) {}
	return provision(context.Background(), b, d, "/nonexistent/disk", "/nonexistent/key", "someone",
		[]Pin{{Name: "longboat", Asset: "longboat.pkg"}}, t.TempDir(), say, io.Discard)
}

// On failure the guest stops while its session dir and the proxy's
// socket are still there, and only then does the dir go.
func TestProvisionStopsBeforeItRemoves(t *testing.T) {
	for failAt := 1; failAt <= 4; failAt++ {
		b := &fakeBackend{failAt: failAt}
		if _, _, err := runProvision(t, b); err == nil {
			t.Fatalf("exec %d failing: provision succeeded", failAt)
		}
		if b.stops != 1 || !b.dirAtStop || !b.sockAtStop {
			t.Errorf("exec %d failing: stops %d, dir at stop %v, socket at stop %v", failAt, b.stops, b.dirAtStop, b.sockAtStop)
		}
		if _, err := os.Stat(b.spec.Dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("exec %d failing: session dir left: %v", failAt, err)
		}
	}
}

func TestProvisionKeepsTheOverlayOnSuccess(t *testing.T) {
	b := &fakeBackend{}
	overlay, uid, err := runProvision(t, b)
	if err != nil {
		t.Fatal(err)
	}
	if uid != 502 {
		t.Errorf("uid %d, want the 502 id -u printed", uid)
	}
	if b.stops != 1 || overlay != filepath.Join(b.spec.Dir, "overlay.qcow2") {
		t.Fatalf("stops %d, overlay %s", b.stops, overlay)
	}
	if _, err := os.Stat(b.spec.Dir); err != nil {
		t.Fatalf("session dir gone: %v", err)
	}
	// brig records itself there first, so a sweep can tell a dead setup's
	// dir from a live one's.
	if pid, ok := pidfile.Running(filepath.Join(b.spec.Dir, "brig.pid")); !ok || pid != os.Getpid() {
		t.Errorf("the setup dir's brig.pid: %d, %v", pid, ok)
	}
	if !strings.HasPrefix(filepath.Base(b.spec.Dir), "setup-") {
		t.Errorf("setup dir %s is not <State>/setup-*", b.spec.Dir)
	}
	var asUser bool
	for _, u := range b.users {
		if u == "agent" {
			t.Fatal("an exec ran as agent")
		}
		asUser = asUser || u == "someone"
	}
	if !asUser {
		t.Fatal("nothing ran as the guest user")
	}
}

// removeOthers leaves a box dir whose lock another build holds.
func TestRemoveOthersSkipsALockedDir(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"keep", "held", "stale"} {
		if err := os.Mkdir(filepath.Join(dir, n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.OpenFile(filepath.Join(dir, "held", ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if err := removeOthers(dir, "keep"); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]bool{"keep": true, "held": true, "stale": false} {
		if _, err := os.Stat(filepath.Join(dir, n)); (err == nil) != want {
			t.Errorf("%s: present %v, want %v", n, err == nil, want)
		}
	}
}

// The guest scripts follow the user's name; none names a fixed user.
func TestGuestScriptsFollowTheUser(t *testing.T) {
	for name, s := range map[string]string{"userScript": userScript("someone"), "offlineScript": offlineScript("someone")} {
		if !strings.Contains(s, "U=someone\n") || !strings.Contains(s, "H=/Users/someone\n") {
			t.Errorf("%s doesn't set the user", name)
		}
		if strings.Contains(s, "/Users/agent") || strings.Contains(s, " agent:") || strings.Contains(s, "-u agent") {
			t.Errorf("%s names the agent user", name)
		}
	}
	if !strings.Contains(offlineScript("someone"), "K=/Users/someone/Library/brig-prewarm\n") {
		t.Error("prewarm dir")
	}
}

// A uid provision can't read is a failed build, not a manifest without one.
func TestProvisionRefusesAnUnreadableUID(t *testing.T) {
	for _, out := range []string{"nope\n", "0\n", "-3\n"} {
		if _, _, err := runProvision(t, &fakeBackend{uidOut: out}); err == nil {
			t.Errorf("id -u printing %q: provision succeeded", out)
		}
	}
}
