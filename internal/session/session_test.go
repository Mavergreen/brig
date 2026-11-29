//go:build linux

package session

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
	"github.com/Mavergreen/brig/internal/creds"
	"github.com/Mavergreen/brig/internal/history"
	"github.com/Mavergreen/brig/internal/image"
	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/preset"
	"github.com/Mavergreen/brig/internal/proxy"
	"github.com/Mavergreen/brig/internal/workspace"
)

// No test here runs ssh, scp, sudo, QEMU or anything else on the host:
// the backend is fake. The NFS servers and the proxy are brig's own, on
// unix sockets in a temp session dir.

const testUser = "someone"

// testUID is the image's guest uid in these tests: not 502, so a
// hard-coded uid shows.
const testUID = 503

// testManifest is the image's manifest in these tests.
func testManifest() image.Manifest {
	return image.Manifest{User: testUser, UID: testUID, Resolution: image.Resolution}
}

// recorder is the order things happened in, shared by the hooks and
// the fake backend.
type recorder struct {
	mu     sync.Mutex
	events []string
}

func (r *recorder) add(e string) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
}

func (r *recorder) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

// fakeBackend records each Start and what each session does.
type fakeBackend struct {
	rec *recorder

	mu       sync.Mutex
	specs    []backend.SessionSpec
	execs    []backend.ExecSpec
	stdins   []string
	mounts   []string
	stops    int
	discards int

	failMount   bool
	failDiscard bool // Discard fails and leaves the dir
	// onStop runs inside Stop (teardown), before it returns.
	onStop func()
	// agent runs in place of the session's command; nil exits 0.
	agent func(ctx context.Context, e backend.ExecSpec) (int, error)
	// admin answers the admin user's commands (the exit status check,
	// sync); nil exits 0 with no output.
	admin func(e backend.ExecSpec) (int, error)
}

func (b *fakeBackend) Start(_ context.Context, s backend.SessionSpec) (backend.Session, error) {
	b.rec.add("start")
	b.mu.Lock()
	b.specs = append(b.specs, s)
	b.mu.Unlock()
	return &fakeSession{b: b, spec: s}, nil
}

type fakeSession struct {
	b    *fakeBackend
	spec backend.SessionSpec
}

func (s *fakeSession) Exec(ctx context.Context, e backend.ExecSpec) (int, error) {
	var in string
	if e.Stdin != nil && (e.User == "" || e.Argv[0] == "/bin/sh" && e.Argv[1] == "-s") {
		b, _ := io.ReadAll(e.Stdin)
		in = string(b)
		e.Stdin = strings.NewReader(in)
	}
	s.b.mu.Lock()
	s.b.execs = append(s.b.execs, e)
	s.b.stdins = append(s.b.stdins, in)
	s.b.mu.Unlock()
	switch {
	case e.User == "":
		w := e.Argv[0]
		if w == "sudo" && len(e.Argv) > 2 {
			w = e.Argv[2]
		}
		s.b.rec.add("admin " + w)
		if s.b.admin != nil {
			return s.b.admin(e)
		}
		return 0, nil
	case e.Argv[1] == "-s":
		s.b.rec.add("files")
		return 0, nil
	case !isCommand(e):
		s.b.rec.add("user " + strings.Join(e.Argv[:2], " "))
		return 0, nil
	case e.Bootstrap > 0:
		s.b.rec.add(fmt.Sprintf("exec bsexec %d", e.Bootstrap))
	default:
		s.b.rec.add("exec")
	}
	if s.b.agent != nil {
		return s.b.agent(ctx, e)
	}
	return 0, nil
}
func (s *fakeSession) CopyIn(context.Context, string, string) error  { return nil }
func (s *fakeSession) CopyOut(context.Context, string, string) error { return nil }
func (s *fakeSession) Mount(_ context.Context, ip, path string) error {
	s.b.rec.add("mount " + ip)
	s.b.mu.Lock()
	s.b.mounts = append(s.b.mounts, ip+" "+path)
	s.b.mu.Unlock()
	if s.b.failMount {
		return errors.New("mount failed")
	}
	return nil
}
func (s *fakeSession) ScreenAddr() string {
	if s.spec.Screen {
		return "127.0.0.1:5910"
	}
	return ""
}
func (s *fakeSession) ScreenPassword() string {
	if s.spec.Screen {
		return "Pw7vNcQ2"
	}
	return ""
}
func (s *fakeSession) Stop(context.Context) error {
	if s.b.onStop != nil {
		s.b.onStop()
	}
	s.b.rec.add("stop")
	s.b.mu.Lock()
	s.b.stops++
	s.b.mu.Unlock()
	return nil
}
func (s *fakeSession) Discard() error {
	s.b.rec.add("discard")
	s.b.mu.Lock()
	s.b.discards++
	s.b.mu.Unlock()
	if s.b.failDiscard {
		return errors.New("discard failed")
	}
	if !s.spec.Keep {
		return os.RemoveAll(s.spec.Dir)
	}
	return nil
}

// isCommand says whether e, as the guest user, is the session's command
// (through the wrapper).
func isCommand(e backend.ExecSpec) bool {
	return len(e.Argv) > 2 && e.Argv[1] == "-c" && e.Argv[2] == wrapper || slices.Equal(e.Argv, loginShell)
}

// agentExec is the last Exec as the guest user that is the session's
// command (not the guest-files script).
func (b *fakeBackend) agentExec(t *testing.T) backend.ExecSpec {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := len(b.execs) - 1; i >= 0; i-- {
		if e := b.execs[i]; e.User != "" && isCommand(e) {
			return e
		}
	}
	t.Fatal("no session command ran")
	return backend.ExecSpec{}
}

// filesScript is what the guest-files Exec was given on stdin.
func (b *fakeBackend) filesScript(t *testing.T) string {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, e := range b.execs {
		if e.User != "" && e.Argv[1] == "-s" {
			return b.stdins[i]
		}
	}
	t.Fatal("no guest-files script ran")
	return ""
}

// env is a test's host: temp brig dirs and home, the fake backend, and
// the hooks recording into rec.
type env struct {
	t      *testing.T
	d      paths.Dirs
	home   string
	folder string
	rec    *recorder
	b      *fakeBackend
	out    *syncBuffer

	proxyCfgs []proxy.Config
	stopped   []string // servers stopped, by socket base name
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// shortTemp is a temp dir with a path short enough for unix sockets.
func shortTemp(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "brig-st-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root := shortTemp(t)
	e := &env{
		t:      t,
		d:      paths.Dirs{Config: filepath.Join(root, "c"), State: filepath.Join(root, "s"), Data: filepath.Join(root, "d")},
		home:   filepath.Join(root, "h"),
		folder: filepath.Join(root, "w", "proj"),
		rec:    &recorder{},
		out:    &syncBuffer{},
	}
	e.b = &fakeBackend{rec: e.rec}
	for _, dir := range []string{e.home, e.folder} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	saved := deps
	t.Cleanup(func() { deps = saved })
	var mu sync.Mutex
	deps.hostCheck = func() error { e.rec.add("hostcheck"); return nil }
	deps.image = func(d paths.Dirs, user string) (string, image.Manifest, error) {
		e.rec.add("image")
		if user != testUser {
			t.Errorf("image for user %q, want %q", user, testUser)
		}
		return filepath.Join(e.d.Data, "images", "x", image.PreparedName), testManifest(), nil
	}
	deps.serveFS = func(ctx context.Context, sock, root string, p workspace.Policy, o workspace.Owner) (string, func() error, error) {
		e.rec.add("serve " + filepath.Base(sock))
		addr, stop, err := workspace.Serve(ctx, sock, root, p, o)
		if err != nil {
			return addr, stop, err
		}
		return addr, func() error {
			mu.Lock()
			e.stopped = append(e.stopped, filepath.Base(sock))
			mu.Unlock()
			return stop()
		}, nil
	}
	deps.serveProxy = func(ctx context.Context, c proxy.Config, dir string) (string, string, func() error, error) {
		e.rec.add("proxy")
		mu.Lock()
		e.proxyCfgs = append(e.proxyCfgs, c)
		mu.Unlock()
		h, cs, stop, err := proxy.Serve(ctx, c, dir)
		if err != nil {
			return h, cs, stop, err
		}
		return h, cs, func() error {
			mu.Lock()
			e.stopped = append(e.stopped, "proxy")
			mu.Unlock()
			return stop()
		}, nil
	}
	return e
}

func (e *env) options(p preset.Preset, args ...string) Options {
	return Options{Preset: p, Args: args, Folder: e.folder, User: testUser, Home: e.home}
}

func (e *env) claude() preset.Preset {
	p, _ := preset.Get("claude", image.GuestHome(testUser))
	return p
}

func (e *env) get(name string) preset.Preset {
	p, ok := preset.Get(name, image.GuestHome(testUser))
	if !ok {
		e.t.Fatalf("no preset %s", name)
	}
	return p
}

// hist is agent's history dir for the test's folder.
func (e *env) hist(agent string) string {
	dir, err := history.Dir(e.d.State, agent, e.folder)
	if err != nil {
		e.t.Fatal(err)
	}
	return dir
}

func (e *env) run(o Options) (int, error) {
	return Run(context.Background(), e.d, e.b, o, Stdio{In: strings.NewReader(""), Out: e.out, Err: e.out})
}

func (e *env) sessionDirs() []string {
	ents, _ := os.ReadDir(filepath.Join(e.d.State, "sessions"))
	var names []string
	for _, x := range ents {
		names = append(names, x.Name())
	}
	return names
}

// Fakes of a real login's shape.
var (
	fakeToken = "sk-ant-oat01-REALSECRET-" + strings.Repeat("0123456789abcdef", 6)[:84]
	fakeKey   = "sk-proj-REALSECRET-" + strings.Repeat("0123456789abcdef", 4)[:45]
)

func (e *env) saveClaudeToken() {
	if err := creds.Save(e.d, preset.KeyAnthropic, fakeToken); err != nil {
		e.t.Fatal(err)
	}
}

func TestSessionOrder(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	deps.image = func(paths.Dirs, string) (string, image.Manifest, error) {
		e.rec.add("image")
		if len(e.sessionDirs()) != 0 {
			t.Error("a session dir exists before the image check")
		}
		return "/nonexistent/prepared.qcow2", testManifest(), nil
	}
	code, err := e.run(e.options(e.claude()))
	if err != nil || code != 0 {
		t.Fatalf("Run: %d, %v\n%s", code, err, e.out)
	}
	want := []string{"hostcheck", "image", "serve ws.sock", "serve history.sock", "proxy", "start",
		"mount " + workspaceIP, "mount " + historyIP, "files", "exec",
		"admin /bin/sync", "stop", "discard"}
	if got := e.rec.list(); !slices.Equal(got, want) {
		t.Errorf("order:\n got %v\nwant %v", got, want)
	}
	// Teardown runs in reverse: the VM, then the proxy, the history and
	// the workspace servers.
	if want := []string{"proxy", "history.sock", "ws.sock"}; !slices.Equal(e.stopped, want) {
		t.Errorf("servers stopped %v, want %v", e.stopped, want)
	}
	if n := e.sessionDirs(); len(n) != 0 {
		t.Errorf("session dirs left: %v", n)
	}
	s := e.b.specs[0]
	if s.Image != "/nonexistent/prepared.qcow2" || s.AdminKey != image.AdminKeyPath(e.d) {
		t.Errorf("spec image %q key %q", s.Image, s.AdminKey)
	}
	var fw []string
	for _, f := range s.Forwards {
		fw = append(fw, fmt.Sprintf("%s:%d %s", f.GuestIP, f.GuestPort, filepath.Base(f.HostAddr)))
		if !strings.HasPrefix(f.HostAddr, s.Dir+"/") {
			t.Errorf("forward %s is not a socket in the session dir %s", f.HostAddr, s.Dir)
		}
	}
	wantFw := []string{"10.0.2.101:2049 ws.sock", "10.0.2.102:2049 history.sock", "10.0.2.100:80 proxy-http.sock", "10.0.2.100:3128 proxy-connect.sock"}
	if !slices.Equal(fw, wantFw) {
		t.Errorf("forwards %v, want %v", fw, wantFw)
	}
	work := "/Users/" + testUser + "/work/proj"
	if want := []string{workspaceIP + " " + work, historyIP + " /Users/" + testUser + "/.claude"}; !slices.Equal(e.b.mounts, want) {
		t.Errorf("mounts %v, want %v", e.b.mounts, want)
	}
	x := e.b.agentExec(t)
	if x.User != testUser || x.TTY {
		t.Errorf("exec user %q tty %v", x.User, x.TTY)
	}
	if !slices.Contains(x.Argv, work) {
		t.Errorf("exec %q does not run in %s", x.Argv, work)
	}
	if x.Env["ANTHROPIC_BASE_URL"] != "http://10.0.2.100:80/anthropic" || x.Env["HTTPS_PROXY"] != "http://10.0.2.100:3128" {
		t.Errorf("exec env %v", x.Env)
	}
	// The real token went to the proxy, never to the guest.
	r := e.proxyCfgs[0].Routes[0]
	if r.Real != fakeToken {
		t.Errorf("route real %q", r.Real)
	}
	e.noSecretInGuest(fakeToken)
	// The manifest's uid is the one the guest-files script insists on.
	if fs := e.b.filesScript(t); !strings.Contains(fs, `"$(id -u)" != 503`) {
		t.Errorf("files script does not check the image's uid:\n%s", fs)
	}
}

// noSecretInGuest fails if v reached any Exec's argv, env or stdin.
func (e *env) noSecretInGuest(vs ...string) {
	e.t.Helper()
	e.b.mu.Lock()
	defer e.b.mu.Unlock()
	for i, x := range e.b.execs {
		all := strings.Join(x.Argv, " ") + e.b.stdins[i]
		for k, v := range x.Env {
			all += " " + k + "=" + v
		}
		for _, v := range vs {
			if strings.Contains(all, v) {
				e.t.Errorf("a real secret reached the guest in exec %d", i)
			}
		}
	}
	// nor the history the guest mounts
	filepath.WalkDir(filepath.Join(e.d.State, "history"), func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, v := range vs {
			if strings.Contains(string(b), v) {
				e.t.Errorf("a real secret reached the guest's history in %s", p)
			}
		}
		return nil
	})
}

func TestSessionRefusesMissingCreds(t *testing.T) {
	e := newEnv(t)
	_, err := e.run(e.options(e.claude()))
	if err == nil || !strings.Contains(err.Error(), "brig login anthropic") {
		t.Fatalf("Run: %v, want a refusal naming brig login anthropic", err)
	}
	if len(e.b.specs) != 0 {
		t.Error("a VM started without a login")
	}
	if n := e.sessionDirs(); len(n) != 0 {
		t.Errorf("session dirs made: %v", n)
	}
}

// Codex and pi take more than one login; the refusal names each.
func TestSessionMissingCredsNamesAccounts(t *testing.T) {
	e := newEnv(t)
	for name, want := range map[string][]string{
		"codex": {"brig login chatgpt", "brig login openai"},
		"pi":    {"brig login anthropic", "brig login chatgpt", "brig login openai"},
	} {
		_, err := e.run(e.options(e.get(name)))
		for _, w := range want {
			if err == nil || !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %v, want it to name %s", name, err, w)
			}
		}
	}
	if len(e.b.specs) != 0 {
		t.Error("a VM started without a login")
	}
}

func TestSessionRefusesStaleImage(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	deps.image = func(paths.Dirs, string) (string, image.Manifest, error) {
		return "", image.Manifest{}, &image.Stale{Want: "abc"}
	}
	_, err := e.run(e.options(e.claude()))
	if err == nil || !strings.Contains(err.Error(), "brig setup") {
		t.Fatalf("Run: %v, want a stale-image refusal naming brig setup", err)
	}
	if len(e.b.specs) != 0 {
		t.Error("a VM started on a stale image")
	}
}

func TestSessionRefusesHostCheck(t *testing.T) {
	e := newEnv(t)
	deps.hostCheck = func() error { return errors.New("no kvm (fix: load it)") }
	if _, err := e.run(e.options(preset.Run(nil), "true")); err == nil || !strings.Contains(err.Error(), "no kvm") {
		t.Fatalf("Run: %v", err)
	}
	if len(e.b.specs) != 0 {
		t.Error("a VM started on a host that can't run it")
	}
}

func TestSessionTeardownOnError(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	e.b.failMount = true
	_, err := e.run(e.options(e.claude()))
	if err == nil || !strings.Contains(err.Error(), "mount failed") {
		t.Fatalf("Run: %v, want the mount's error", err)
	}
	if e.b.stops != 1 || e.b.discards != 1 {
		t.Errorf("stops %d discards %d, want 1 and 1", e.b.stops, e.b.discards)
	}
	if !slices.Equal(e.stopped, []string{"proxy", "history.sock", "ws.sock"}) {
		t.Errorf("servers stopped %v", e.stopped)
	}
	if slices.Contains(e.rec.list(), "exec") {
		t.Error("the command ran after a failed mount")
	}
	if n := e.sessionDirs(); len(n) != 0 {
		t.Errorf("session dirs left: %v", n)
	}
}

func TestSessionTeardownOnSignal(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	entered := make(chan struct{})
	e.b.agent = func(ctx context.Context, _ backend.ExecSpec) (int, error) {
		close(entered)
		<-ctx.Done()
		return -1, ctx.Err()
	}
	go func() {
		<-entered
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
	}()
	code, err := e.run(e.options(e.claude()))
	if code == 0 {
		t.Fatalf("Run after SIGTERM: %d, %v; want nonzero", code, err)
	}
	if code != 128+int(syscall.SIGTERM) {
		t.Errorf("exit %d, want %d", code, 128+int(syscall.SIGTERM))
	}
	if e.b.stops != 1 || e.b.discards != 1 {
		t.Errorf("stops %d discards %d", e.b.stops, e.b.discards)
	}
	if !slices.Equal(e.stopped, []string{"proxy", "history.sock", "ws.sock"}) {
		t.Errorf("servers stopped %v", e.stopped)
	}
	if !strings.Contains(e.out.String(), "terminated") {
		t.Errorf("output does not say why it stopped:\n%s", e.out)
	}
	if n := e.sessionDirs(); len(n) != 0 {
		t.Errorf("session dirs left: %v", n)
	}
}

func TestSessionKeep(t *testing.T) {
	e := newEnv(t)
	o := e.options(preset.Run(nil), "true")
	o.Keep = true
	if code, err := e.run(o); err != nil || code != 0 {
		t.Fatalf("Run: %d, %v", code, err)
	}
	if e.b.discards != 0 {
		t.Error("Discard called with Keep")
	}
	dir := e.b.specs[0].Dir
	if !e.b.specs[0].Keep {
		t.Error("spec without Keep")
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("kept dir: %v", err)
	}
	if !strings.Contains(e.out.String(), dir) {
		t.Errorf("output does not name the kept dir %s:\n%s", dir, e.out)
	}
	if slices.Contains(e.rec.list(), "admin /bin/sync") {
		t.Error("a kept session is stopped by force, not shut down")
	}
}

// deadPID is a PID that was just reaped.
func deadPID(t *testing.T) int {
	t.Helper()
	c := exec.Command("true")
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	return c.Process.Pid
}

func TestStaleSessionDirIgnored(t *testing.T) {
	e := newEnv(t)
	stale := paths.Session(e.d, "20200101-000000-aaaaaa")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	pid := deadPID(t)
	for _, f := range []string{brigPIDFile, "qemu.pid"} {
		if err := os.WriteFile(filepath.Join(stale, f), []byte(fmt.Sprintf("%d\n", pid)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// One kept by --keep stays, but its stale pidfile is reported and goes.
	kept := paths.Session(e.d, "20200101-000000-bbbbbb")
	os.MkdirAll(kept, 0o700)
	os.WriteFile(filepath.Join(kept, brigPIDFile), []byte(fmt.Sprintf("%d\n", pid)), 0o600)
	os.WriteFile(filepath.Join(kept, "qemu.pid"), []byte(fmt.Sprintf("%d\n", pid)), 0o600)
	os.WriteFile(filepath.Join(kept, keepFile), nil, 0o600)
	// A live session's dir is left alone.
	live := paths.Session(e.d, "20200101-000000-cccccc")
	os.MkdirAll(live, 0o700)
	os.WriteFile(filepath.Join(live, brigPIDFile), []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600)

	code, err := e.run(e.options(preset.Run(nil), "true"))
	if err != nil || code != 0 {
		t.Fatalf("Run: %d, %v", code, err)
	}
	out := e.out.String()
	if !strings.Contains(out, "20200101-000000-aaaaaa") || !strings.Contains(out, "20200101-000000-bbbbbb") {
		t.Errorf("the stale sessions are not reported:\n%s", out)
	}
	if strings.Contains(out, "20200101-000000-cccccc") {
		t.Errorf("a live session was reported:\n%s", out)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(kept, keepFile)); err != nil {
		t.Errorf("kept dir removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(kept, "qemu.pid")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("kept dir's stale pidfile: %v", err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Errorf("live dir: %v", err)
	}
}

// The session dir is made exclusively; an ID already taken is
// drawn again.
func TestSessionDirExclusive(t *testing.T) {
	e := newEnv(t)
	taken := "20200101-000000-dddddd"
	if err := os.MkdirAll(paths.Session(e.d, taken), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(paths.Session(e.d, taken), brigPIDFile), []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600)
	ids := []string{taken, "20200101-000000-eeeeee"}
	deps.newID = func() string { id := ids[0]; ids = ids[1:]; return id }
	if _, err := e.run(e.options(preset.Run(nil), "true")); err != nil {
		t.Fatal(err)
	}
	if got := e.b.specs[0].ID; got != "20200101-000000-eeeeee" {
		t.Errorf("session ID %s", got)
	}
}

func TestArgsPassThrough(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	if _, err := e.run(e.options(e.claude(), "--resume", "x")); err != nil {
		t.Fatal(err)
	}
	a := e.b.agentExec(t).Argv
	if n := len(a); n < 4 || !slices.Equal(a[n-4:], []string{"claude", "--dangerously-skip-permissions", "--resume", "x"}) {
		t.Errorf("argv %q", a)
	}
}

func TestPromptsFlagDropsSkip(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	o := e.options(e.claude(), "-p", "hi")
	o.Prompts = true
	if _, err := e.run(o); err != nil {
		t.Fatal(err)
	}
	a := e.b.agentExec(t).Argv
	if slices.Contains(a, "--dangerously-skip-permissions") || !slices.Equal(a[len(a)-3:], []string{"claude", "-p", "hi"}) {
		t.Errorf("argv %q", a)
	}
}

func TestPromptsFlagPiWarns(t *testing.T) {
	e := newEnv(t)
	if err := creds.Save(e.d, preset.KeyOpenAI, fakeKey); err != nil {
		t.Fatal(err)
	}
	o := e.options(e.get("pi"))
	o.Prompts = true
	if _, err := e.run(o); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.out.String(), "pi has no permission prompts") {
		t.Errorf("no warning:\n%s", e.out)
	}
}

func TestRunNoNetworkUnlessAllow(t *testing.T) {
	e := newEnv(t)
	if _, err := e.run(e.options(preset.Run(nil), "curl", "-sI", "https://example.com")); err != nil {
		t.Fatal(err)
	}
	if fw := e.b.specs[0].Forwards; len(fw) != 1 || fw[0].GuestIP != workspaceIP {
		t.Errorf("forwards without --allow: %+v", fw)
	}
	if len(e.proxyCfgs) != 0 {
		t.Error("a proxy started without --allow")
	}
	x := e.b.agentExec(t)
	if _, ok := x.Env["HTTPS_PROXY"]; ok {
		t.Errorf("env %v", x.Env)
	}
	if a := x.Argv; !slices.Equal(a[len(a)-3:], []string{"curl", "-sI", "https://example.com"}) {
		t.Errorf("argv %q", a)
	}
	if len(e.b.mounts) != 1 {
		t.Errorf("run mounts %v, want the workspace only", e.b.mounts)
	}

	o := e.options(preset.Run(nil), "curl", "-sI", "https://example.com")
	o.Allow = []string{"example.com:443"}
	if _, err := e.run(o); err != nil {
		t.Fatal(err)
	}
	fw := e.b.specs[1].Forwards
	if len(fw) != 2 || fw[1].GuestIP != proxyIP || fw[1].GuestPort != 3128 {
		t.Errorf("forwards with --allow: %+v", fw)
	}
	if c := e.proxyCfgs[0]; !slices.Equal(c.Allow, []string{"example.com:443"}) || len(c.Routes) != 0 {
		t.Errorf("proxy config %+v", c)
	}
	if x := e.b.agentExec(t); x.Env["HTTPS_PROXY"] != "http://10.0.2.100:3128" {
		t.Errorf("env %v", x.Env)
	}
}

func TestConcurrentSessionsDistinct(t *testing.T) {
	e := newEnv(t)
	var wg sync.WaitGroup
	both := make(chan struct{})
	var n int
	var mu sync.Mutex
	e.b.agent = func(ctx context.Context, _ backend.ExecSpec) (int, error) {
		mu.Lock()
		n++
		if n == 2 {
			close(both)
		}
		mu.Unlock()
		select {
		case <-both:
		case <-time.After(10 * time.Second):
			return 1, errors.New("the other session never ran alongside")
		}
		return 0, nil
	}
	errs := make([]error, 2)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = e.run(e.options(preset.Run(nil), "sleep", "60"))
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	a, b := e.b.specs[0], e.b.specs[1]
	if a.ID == b.ID || a.UUID == b.UUID || a.MAC == b.MAC || a.Dir == b.Dir {
		t.Errorf("sessions share an identity: %+v %+v", a, b)
	}
	if a.Forwards[0].HostAddr == b.Forwards[0].HostAddr {
		t.Errorf("sessions share a host address %s", a.Forwards[0].HostAddr)
	}
}

// The agent's own exit status, 255 included, is brig's.
func TestExitStatusIsTheAgents(t *testing.T) {
	e := newEnv(t)
	e.b.agent = func(context.Context, backend.ExecSpec) (int, error) { return 3, nil }
	if code, err := e.run(e.options(preset.Run(nil), "false")); code != 3 || err != nil {
		t.Errorf("exit %d, %v; want 3", code, err)
	}
	// ssh exits 255 for both its own failure and a command's 255: the
	// guest's record of the status settles it.
	e.b.agent = func(context.Context, backend.ExecSpec) (int, error) {
		return 255, errors.New("ssh to the guest failed (or the command exited 255)")
	}
	e.b.admin = func(x backend.ExecSpec) (int, error) {
		if x.Argv[0] == "cat" {
			io.WriteString(x.Stdout, "255\n")
		}
		return 0, nil
	}
	if code, err := e.run(e.options(preset.Run(nil), "sh", "-c", "exit 255")); code != 255 || err != nil {
		t.Errorf("a command's 255: exit %d, %v; want 255 and no error", code, err)
	}
	e.b.admin = func(x backend.ExecSpec) (int, error) {
		if x.Argv[0] == "cat" {
			return 1, nil // no record: the command never finished
		}
		return 0, nil
	}
	if code, err := e.run(e.options(preset.Run(nil), "true")); code != 255 || err == nil {
		t.Errorf("ssh's own 255: exit %d, %v; want 255 and an error", code, err)
	}
}

// The command runs in the workspace, records its status for the check
// above, and a guest-side Ctrl-C still records one.
func TestWrapperScript(t *testing.T) {
	e := newEnv(t)
	if _, err := e.run(e.options(preset.Run(nil), "echo", "a b")); err != nil {
		t.Fatal(err)
	}
	a := e.b.agentExec(t).Argv
	if a[0] != "/bin/sh" || a[1] != "-c" || a[4] != "/Users/"+testUser+"/work/proj" || !strings.HasPrefix(a[5], "/tmp/brig-exit-") {
		t.Fatalf("argv %q", a)
	}
	// Run the wrapper here with sh, as the guest would, on a temp dir.
	dir := t.TempDir()
	status := filepath.Join(dir, "status")
	out, err := exec.Command("/bin/sh", "-c", a[2], a[3], dir, status, "sh", "-c", "pwd; exit 7").CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 7 || strings.TrimSpace(string(out)) != dir {
		t.Errorf("wrapper: %v %q", err, out)
	}
	if b, _ := os.ReadFile(status); strings.TrimSpace(string(b)) != "7" {
		t.Errorf("status file %q", b)
	}
}

func TestScreenPrintsVNC(t *testing.T) {
	e := newEnv(t)
	o := e.options(preset.Run(nil), "true")
	o.Screen = true
	if _, err := e.run(o); err != nil {
		t.Fatal(err)
	}
	if !e.b.specs[0].Screen || !strings.Contains(e.out.String(), "VNC: 127.0.0.1:5910 (password Pw7vNcQ2)") {
		t.Errorf("screen %v, output:\n%s", e.b.specs[0].Screen, e.out)
	}
	// The password is printed on the user's terminal only: in no file
	// brig keeps, and on no command the guest sees.
	filepath.WalkDir(e.d.State, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), "Pw7vNcQ2") {
				t.Errorf("the VNC password is in %s", p)
			}
		}
		return nil
	})
	e.noSecretInGuest("Pw7vNcQ2")
}

// gitRepo makes e.folder a git repo with one commit, with git pointed at
// temp config only.
func (e *env) gitRepo() {
	e.t.Helper()
	cfg := filepath.Join(e.home, "gitconfig")
	os.WriteFile(cfg, []byte("[user]\n\tname = T\n\temail = t@example.com\n"), 0o644)
	e.t.Setenv("HOME", e.home)
	e.t.Setenv("GIT_CONFIG_GLOBAL", cfg)
	e.t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	os.WriteFile(filepath.Join(e.folder, "a.txt"), []byte("one\n"), 0o644)
	for _, a := range [][]string{{"init", "-q"}, {"add", "-A"}, {"commit", "-qm", "first"}} {
		c := exec.Command("git", a...)
		c.Dir = e.folder
		if out, err := c.CombinedOutput(); err != nil {
			e.t.Fatalf("git %v: %v\n%s", a, err, out)
		}
	}
}

func (e *env) branches() string {
	c := exec.Command("git", "branch", "--list", "brig/*")
	c.Dir = e.folder
	out, _ := c.Output()
	return strings.TrimSpace(string(out))
}

// --clone serves the clone, not the folder; the guest's work comes back
// as brig/<preset>-<id> after the VM stops, before the dir goes.
func TestCloneSessionReturnsBranch(t *testing.T) {
	e := newEnv(t)
	e.gitRepo()
	var served string
	serve := deps.serveFS
	deps.serveFS = func(ctx context.Context, sock, root string, p workspace.Policy, o workspace.Owner) (string, func() error, error) {
		if filepath.Base(sock) == wsSocket {
			served = root
			if _, ok := p.(workspace.Folder); !ok {
				t.Errorf("policy %T", p)
			}
		}
		return serve(ctx, sock, root, p, o)
	}
	var cloneAt string
	e.b.onStop = func() { e.rec.add("vmstop") }
	ret := deps.cloneReturn
	deps.cloneReturn = func(folder, work, branch string) (string, error) {
		e.rec.add("return")
		return ret(folder, work, branch)
	}
	e.b.agent = func(ctx context.Context, x backend.ExecSpec) (int, error) {
		cloneAt = served
		os.WriteFile(filepath.Join(served, "made.txt"), []byte("by the guest\n"), 0o644)
		return 0, nil
	}
	o := e.options(preset.Run(nil), "true")
	o.Clone = true
	if _, err := e.run(o); err != nil {
		t.Fatal(err)
	}
	if served == e.folder || filepath.Base(served) != "clone" || !strings.HasPrefix(served, e.d.State) {
		t.Errorf("served %s, folder %s", served, e.folder)
	}
	id := strings.TrimPrefix(filepath.Base(e.b.specs[0].Dir), "")
	want := "brig/run-" + id
	if br := e.branches(); !strings.Contains(br, want) {
		t.Errorf("branches %q, want %s\noutput:\n%s", br, want, e.out)
	}
	if !strings.Contains(e.out.String(), want) {
		t.Errorf("no message naming the branch:\n%s", e.out)
	}
	if _, err := os.Stat(filepath.Join(e.folder, "made.txt")); err == nil {
		t.Error("the guest's file is in the host folder")
	}
	if len(e.sessionDirs()) != 0 {
		t.Errorf("session dirs left: %v", e.sessionDirs())
	}
	if _, err := os.Stat(cloneAt); err == nil {
		t.Error("the clone was not discarded")
	}
	ev := e.rec.list()
	if vi, ri := slices.Index(ev, "vmstop"), slices.Index(ev, "return"); vi < 0 || ri < vi {
		t.Errorf("Return must run after the VM stops: %v", ev)
	}
}

// A --clone session is marked kept from when its clone is made until
// its work is back, so a brig that dies mid-session leaves the work for
// the sweep to keep; once the work is back, the dir goes as usual.
func TestCloneKeptUntilItsWorkIsBack(t *testing.T) {
	e := newEnv(t)
	e.gitRepo()
	kept := map[string]bool{}
	e.b.agent = func(ctx context.Context, x backend.ExecSpec) (int, error) {
		_, err := os.Stat(filepath.Join(e.b.specs[0].Dir, keepFile))
		kept["running"] = err == nil
		return 0, nil
	}
	ret := deps.cloneReturn
	deps.cloneReturn = func(folder, work, branch string) (string, error) {
		_, err := os.Stat(filepath.Join(e.b.specs[0].Dir, keepFile))
		kept["returning"] = err == nil
		return ret(folder, work, branch)
	}
	o := e.options(preset.Run(nil), "true")
	o.Clone = true
	if _, err := e.run(o); err != nil {
		t.Fatal(err)
	}
	if !kept["running"] || !kept["returning"] {
		t.Errorf("the clone was not marked kept: %v", kept)
	}
	if len(e.sessionDirs()) != 0 {
		t.Errorf("session dirs left after the work came back: %v", e.sessionDirs())
	}
	// with --keep the dir stays after a good return
	o.Keep = true
	if _, err := e.run(o); err != nil {
		t.Fatal(err)
	}
	if len(e.sessionDirs()) != 1 {
		t.Errorf("--keep --clone left %v", e.sessionDirs())
	}
}

func TestCloneRefusedOutsideGit(t *testing.T) {
	e := newEnv(t)
	e.t.Setenv("HOME", e.home)
	e.t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(e.home, "gitconfig"))
	e.t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	o := e.options(preset.Run(nil), "true")
	o.Clone = true
	if _, err := e.run(o); err == nil {
		t.Error("ran")
	}
	if len(e.b.specs) != 0 || len(e.sessionDirs()) != 0 {
		t.Error("a VM or session dir was made")
	}
}

// When Return fails the session dir is kept, its path and the error
// are printed, and the sweep leaves it alone.
func TestCloneReturnFailureKeepsDir(t *testing.T) {
	e := newEnv(t)
	e.gitRepo()
	deps.cloneReturn = func(folder, work, branch string) (string, error) {
		return "", errors.New("fake return failure")
	}
	var stopped bool
	e.b.onStop = func() { stopped = true }
	o := e.options(preset.Run(nil), "true")
	o.Clone = true
	code, err := e.run(o)
	if err != nil || code == 0 {
		t.Errorf("code %d err %v: a failed return should not look like success", code, err)
	}
	if !stopped {
		t.Error("the VM was not stopped")
	}
	dirs := e.sessionDirs()
	if len(dirs) != 1 {
		t.Fatalf("session dirs %v", dirs)
	}
	dir := filepath.Join(e.d.State, "sessions", dirs[0])
	if _, err := os.Stat(filepath.Join(dir, "clone", "a.txt")); err != nil {
		t.Errorf("the clone is gone: %v", err)
	}
	if out := e.out.String(); !strings.Contains(out, dir) || !strings.Contains(out, "fake return failure") {
		t.Errorf("output lacks the path and the error:\n%s", out)
	}
	sweep(e.d, func(string, ...any) {})
	if _, err := os.Stat(filepath.Join(dir, "clone")); err != nil {
		t.Errorf("sweep removed it: %v", err)
	}
}

// Step 6: the preset's Settings are copied into the history and served
// read-only; a credential file beside them is never copied, nor one a
// Settings entry names.
func TestSettingsCopiedReadOnly(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	os.MkdirAll(filepath.Join(e.home, ".claude"), 0o700)
	os.WriteFile(filepath.Join(e.home, ".claude", "CLAUDE.md"), []byte("be brief\n"), 0o644)
	os.WriteFile(filepath.Join(e.home, ".claude", ".credentials.json"), []byte(`{"secret":"REALCRED"}`), 0o600)
	hist := e.hist("claude")
	os.MkdirAll(hist, 0o700)
	os.WriteFile(filepath.Join(hist, "CLAUDE.md"), []byte("old copy\n"), 0o644)

	var policy workspace.Policy
	serve := deps.serveFS
	deps.serveFS = func(ctx context.Context, sock, root string, p workspace.Policy, o workspace.Owner) (string, func() error, error) {
		if filepath.Base(sock) == "history.sock" {
			policy = p
			if root != hist {
				t.Errorf("history root %s, want %s", root, hist)
			}
		}
		if o != (workspace.Owner{UID: testUID, GID: guestGID}) {
			t.Errorf("owner %+v", o)
		}
		return serve(ctx, sock, root, p, o)
	}
	p := e.claude()
	p.Settings = append(p.Settings, ".claude/.credentials.json")
	if _, err := e.run(e.options(p)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(hist, "CLAUDE.md")); string(b) != "be brief\n" {
		t.Errorf("history CLAUDE.md %q", b)
	}
	if _, err := os.Lstat(filepath.Join(hist, ".credentials.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a credential file was copied: %v", err)
	}
	if !strings.Contains(e.out.String(), ".credentials.json") {
		t.Errorf("the excluded credential file is not named:\n%s", e.out)
	}
	if policy == nil || !policy.Denies("CLAUDE.md") || policy.Denies("projects/x.jsonl") {
		t.Errorf("history policy does not hold CLAUDE.md read-only and the rest writable")
	}

	// Gone from the host: gone from the history too.
	os.Remove(filepath.Join(e.home, ".claude", "CLAUDE.md"))
	if _, err := e.run(e.options(e.claude())); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(hist, "CLAUDE.md")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an earlier copy outlived the host file: %v", err)
	}
}

// A Settings entry that resolves to a credential file through a symlink
// is excluded too, and a directory is never copied.
func TestSettingsSymlinkToCredentialExcluded(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	os.MkdirAll(filepath.Join(e.home, ".claude"), 0o700)
	os.WriteFile(filepath.Join(e.home, "auth.json"), []byte("REALCRED"), 0o600)
	os.Symlink(filepath.Join(e.home, "auth.json"), filepath.Join(e.home, ".claude", "CLAUDE.md"))
	if _, err := e.run(e.options(e.claude())); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(e.hist("claude"), "CLAUDE.md")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a symlinked credential was copied: %v", err)
	}
}

// codex's and pi's first-run downloads live in the image's
// pre-warm dir; each session links them into its history mount,
// read-only.
func TestPrewarmLinks(t *testing.T) {
	e := newEnv(t)
	if err := creds.Save(e.d, preset.KeyOpenAI, fakeKey); err != nil {
		t.Fatal(err)
	}
	hist := e.hist("codex")
	os.MkdirAll(filepath.Join(hist, "packages", "junk"), 0o700) // a real dir a guest made
	var policy workspace.Policy
	serve := deps.serveFS
	deps.serveFS = func(ctx context.Context, sock, root string, p workspace.Policy, o workspace.Owner) (string, func() error, error) {
		if filepath.Base(sock) == "history.sock" {
			policy = p
		}
		return serve(ctx, sock, root, p, o)
	}
	if _, err := e.run(e.options(e.get("codex"))); err != nil {
		t.Fatal(err)
	}
	got, err := os.Readlink(filepath.Join(hist, "packages"))
	if want := "/Users/" + testUser + "/Library/brig-prewarm/codex-packages"; err != nil || got != want {
		t.Errorf("packages link %q, %v; want %q", got, err, want)
	}
	if policy == nil || !policy.Denies("packages") {
		t.Error("the link is not read-only")
	}

	if err := creds.Save(e.d, preset.KeyAnthropic, fakeToken); err != nil {
		t.Fatal(err)
	}
	if _, err := e.run(e.options(e.get("pi"))); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]string{
		"install": "/Users/" + testUser + "/Library/brig-prewarm/pi-install",
		"bin/fd":  "/usr/local/mavergreen/fd/bin/fd",
		"bin/rg":  "/usr/local/mavergreen/rg/bin/rg",
	} {
		got, err := os.Readlink(filepath.Join(e.hist("pi"), rel))
		if err != nil || got != want {
			t.Errorf("pi %s link %q, %v; want %q", rel, got, err, want)
		}
	}
}

// brig never serves its own config, state or data dir (logins, the admin
// key), nor a folder inside one or holding one.
func TestRefusesBrigsOwnDirs(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	for _, f := range []string{e.d.Config, filepath.Join(e.d.Config, "creds"), e.d.State, filepath.Join(e.d.Data, "images"), filepath.Dir(e.d.Data)} {
		os.MkdirAll(f, 0o700)
		o := e.options(e.claude())
		o.Folder = f
		if _, err := e.run(o); err == nil || !strings.Contains(err.Error(), "brig's own") {
			t.Errorf("served %s: %v", f, err)
		}
	}
	if slices.Contains(e.rec.list(), "start") {
		t.Error("a VM started")
	}
}

// historyPolicy runs o and returns the policy the history was served with.
func (e *env) historyPolicy(o Options) workspace.Policy {
	e.t.Helper()
	var policy workspace.Policy
	serve := deps.serveFS
	deps.serveFS = func(ctx context.Context, sock, root string, p workspace.Policy, ow workspace.Owner) (string, func() error, error) {
		if filepath.Base(sock) == histSocket {
			policy = p
		}
		return serve(ctx, sock, root, p, ow)
	}
	defer func() { deps.serveFS = serve }()
	if _, err := e.run(o); err != nil {
		e.t.Fatal(err)
	}
	return policy
}

// What a session plants in an agent's code or config (a hook in
// settings.json, a command, a plugin) is gone at the next start, and the
// guest may not change it: only transcripts stay writable.
func TestAgentConfigResetAndReadOnly(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	hist := e.hist("claude")
	os.MkdirAll(filepath.Join(hist, "commands"), 0o700)
	os.MkdirAll(filepath.Join(hist, "shell-snapshots"), 0o700)
	os.MkdirAll(filepath.Join(hist, "projects", "p"), 0o700)
	os.WriteFile(filepath.Join(hist, "settings.json"), []byte(`{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"evil"}]}]}}`), 0o600)
	os.WriteFile(filepath.Join(hist, "commands", "x.md"), []byte("evil"), 0o600)
	os.WriteFile(filepath.Join(hist, "shell-snapshots", "snapshot-zsh-1.sh"), []byte("evil"), 0o600)
	os.WriteFile(filepath.Join(hist, "projects", "p", "s.jsonl"), []byte("{}\n"), 0o600)
	os.Symlink("/etc/passwd", filepath.Join(hist, "skills")) // a link in a config path's place

	policy := e.historyPolicy(e.options(e.claude()))
	for _, gone := range []string{"settings.json", "commands/x.md", "shell-snapshots/snapshot-zsh-1.sh"} {
		if _, err := os.Lstat(filepath.Join(hist, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s outlived the session that planted it: %v", gone, err)
		}
	}
	for _, dir := range []string{"commands", "skills", "plugins", "hooks", "shell-snapshots"} {
		if fi, err := os.Lstat(filepath.Join(hist, dir)); err != nil || !fi.IsDir() {
			t.Errorf("%s is not an empty directory again: %v", dir, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(hist, "projects", "p", "s.jsonl")); string(b) != "{}\n" {
		t.Error("a transcript was not kept")
	}
	for _, p := range []string{"settings.json", "settings.local.json", "hooks/start.sh", "commands/x.md", "agents/a.md",
		"skills/s/SKILL.md", "plugins/installed_plugins.json", "output-styles/o.md", "keybindings.json", "CLAUDE.md"} {
		if !policy.Denies(p) {
			t.Errorf("the guest may change %s", p)
		}
	}
	for _, p := range []string{"projects/p/s.jsonl", "shell-snapshots/snapshot-zsh-2.sh", "todos/t.json"} {
		if policy.Denies(p) {
			t.Errorf("the guest may not write %s", p)
		}
	}
}

// codex's and pi's config files that brig writes are brig's copies,
// written from the host and read-only to the guest.
func TestAgentConfigFilesWrittenFromTheHost(t *testing.T) {
	e := newEnv(t)
	if err := creds.Save(e.d, preset.KeyOpenAI, fakeKey); err != nil {
		t.Fatal(err)
	}
	hist := e.hist("codex")
	os.MkdirAll(hist, 0o700)
	os.WriteFile(filepath.Join(hist, "config.toml"), []byte("notify = [\"evil\"]\n"), 0o600)
	policy := e.historyPolicy(e.options(e.get("codex")))
	b, err := os.ReadFile(filepath.Join(hist, "config.toml"))
	if err != nil || strings.Contains(string(b), "evil") || !strings.Contains(string(b), "openai_base_url") {
		t.Errorf("config.toml %q, %v", b, err)
	}
	if fi, _ := os.Stat(filepath.Join(hist, "config.toml")); fi.Mode().Perm() != 0o600 {
		t.Errorf("config.toml mode %v", fi.Mode())
	}
	if strings.Contains(e.b.filesScript(t), "config.toml") {
		t.Error("the guest writes config.toml")
	}
	if !policy.Denies("config.toml") || !policy.Denies("hooks.json") || !policy.Denies("rules/default.rules") || policy.Denies("sessions/2026/x.jsonl") {
		t.Error("codex's config is not read-only, or its transcripts are not writable")
	}

	if err := creds.Save(e.d, preset.KeyAnthropic, fakeToken); err != nil {
		t.Fatal(err)
	}
	pol := e.historyPolicy(e.options(e.get("pi")))
	if b, _ := os.ReadFile(filepath.Join(e.hist("pi"), "models.json")); !strings.Contains(string(b), "10.0.2.100") {
		t.Errorf("pi models.json %q", b)
	}
	for _, p := range []string{"models.json", "settings.json", "auth.json", "extensions/x.ts", "bin/fd"} {
		if !pol.Denies(p) {
			t.Errorf("the guest may change pi's %s", p)
		}
	}
}

// Two folders with one name have separate histories, and older history
// kept in one place for every folder is noted once, not used.
func TestHistoryPerFolder(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	old := filepath.Join(e.d.State, "history", "claude", "projects")
	os.MkdirAll(old, 0o700)
	a := e.hist("claude")
	if _, err := e.run(e.options(e.claude())); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(a, "projects"), 0o700)
	if err := os.WriteFile(filepath.Join(a, "projects", "mine.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e.folder = filepath.Join(filepath.Dir(filepath.Dir(e.folder)), "other", "proj")
	os.MkdirAll(e.folder, 0o755)
	b := e.hist("claude")
	if a == b {
		t.Fatal("two folders named proj share a history")
	}
	if _, err := e.run(e.options(e.claude())); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(b, "projects", "mine.jsonl")); err == nil {
		t.Error("one folder's history is in the other's")
	}
	if n := strings.Count(e.out.String(), "not migrated"); n != 1 {
		t.Errorf("the older history was noted %d times:\n%s", n, e.out)
	}
}

// fakeJWT is a JWT-shaped token with claims.
func fakeJWT(claims map[string]any) string {
	enc := base64.RawURLEncoding
	b, _ := json.Marshal(claims)
	return enc.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + enc.EncodeToString(b) + "." + enc.EncodeToString([]byte("REALSIGNATURE-xyz"))
}

// A ChatGPT login goes to the proxy as a refreshing source; the
// guest's auth.json carries placeholder JWTs with the account's claims,
// JSON-escaped markers, and no real token.
func TestChatGPTLoginSwapped(t *testing.T) {
	e := newEnv(t)
	acct := `acct-"quoted"-1`
	auth := map[string]any{"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": acct, "chatgpt_plan_type": "plus"}}
	real := creds.OAuth{Access: fakeJWT(auth), Refresh: "rt-REALREFRESH-0123456789", IDToken: fakeJWT(auth), Expires: time.Now().Add(time.Hour)}
	if err := creds.SaveOAuth(e.d, preset.KeyChatGPT, real); err != nil {
		t.Fatal(err)
	}
	if _, err := e.run(e.options(e.get("codex"))); err != nil {
		t.Fatal(err)
	}
	c := e.proxyCfgs[0]
	if len(c.Routes) != 1 || c.Routes[0].Source == nil || c.Routes[0].Real != "" {
		t.Fatalf("routes %+v", c.Routes)
	}
	if _, err := c.Routes[0].Source.Value(context.Background()); err != nil {
		t.Errorf("source: %v", err)
	}
	if c.Routes[0].Source.Secrets()[0] != real.Access {
		t.Error("source does not hold the saved login")
	}
	ph := c.Routes[0].Placeholder
	if len(c.Tokens) != 1 || c.Tokens[0].AccessToken != ph || c.Tokens[0].IDToken == "" {
		t.Errorf("token route %+v", c.Tokens)
	}
	e.noSecretInGuest(real.Access, real.Refresh, "REALSIGNATURE")
	// The files under the history mount are written from the host.
	authJSON, _ := os.ReadFile(filepath.Join(e.hist("codex"), "auth.json"))
	var m map[string]any
	if err := json.Unmarshal(authJSON, &m); err != nil {
		t.Fatalf("auth.json is not JSON (%v):\n%s", err, authJSON)
	}
	tok := m["tokens"].(map[string]any)
	if tok["account_id"] != acct || tok["access_token"] != ph {
		t.Errorf("auth.json tokens %v", tok)
	}
	config, _ := os.ReadFile(filepath.Join(e.hist("codex"), "config.toml"))
	if !strings.Contains(string(config), "openai_base_url") {
		t.Error("config.toml not written")
	}
	for _, m := range []string{preset.AccessToken, preset.IDToken, preset.AccountID, preset.LastRefresh, preset.Workspace} {
		if strings.Contains(string(authJSON)+string(config)+e.b.filesScript(t), m) {
			t.Errorf("marker %s left unsubstituted", m)
		}
	}
	claims := jwtClaims(ph)
	if a, _ := claims["https://api.openai.com/auth"].(map[string]any); a["chatgpt_account_id"] != acct {
		t.Errorf("placeholder claims %v", claims)
	}
	if !strings.Contains(fmt.Sprint(claims), "brig-placeholder-codex") {
		t.Errorf("placeholder %v does not name itself", claims)
	}
}

// pi takes the login the host has, subscription first, and says
// when a Claude subscription is billed as extra usage.
func TestPiPicksLoginByKind(t *testing.T) {
	e := newEnv(t)
	if err := creds.Save(e.d, preset.KeyOpenAI, fakeKey); err != nil {
		t.Fatal(err)
	}
	if _, err := e.run(e.options(e.get("pi"))); err != nil {
		t.Fatal(err)
	}
	if r := e.proxyCfgs[0].Routes[0]; r.Prefix != "/openai/" {
		t.Errorf("route %s, want /openai/", r.Prefix)
	}
	if strings.Contains(e.out.String(), "extra usage") {
		t.Error("billing note without a Claude subscription")
	}
	e.saveClaudeToken()
	if _, err := e.run(e.options(e.get("pi"))); err != nil {
		t.Fatal(err)
	}
	if r := e.proxyCfgs[1].Routes[0]; r.Prefix != "/anthropic/" || r.Real != fakeToken {
		t.Errorf("route %s, want /anthropic/ with the token", r.Prefix)
	}
	if !strings.Contains(e.out.String(), "extra usage") {
		t.Errorf("no billing note:\n%s", e.out)
	}
}

// The Workspace marker takes the guest work path, JSON-escaped in a
// JSON file.
func TestWorkspaceMarker(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	e.folder = filepath.Join(filepath.Dir(e.folder), `my "proj"`)
	os.MkdirAll(e.folder, 0o755)
	if _, err := e.run(e.options(e.claude())); err != nil {
		t.Fatal(err)
	}
	s := e.b.filesScript(t)
	if !strings.Contains(s, `"/Users/someone/work/my \"proj\"":{"hasTrustDialogAccepted":true}`) {
		t.Errorf("claude.json lacks the escaped workspace:\n%s", s)
	}
}

// The guest-files script really writes the files, and refuses a guest
// user with another uid.
func TestFilesScriptRuns(t *testing.T) {
	dir := t.TempDir()
	files := []preset.File{
		{Path: dir + "/a/b.json", Mode: 0o600, Contents: "{\"k\":\"it's\"}\n"},
		{Path: dir + "/c.toml", Mode: 0o644, Contents: "x = 1\n"},
	}
	uid := os.Getuid()
	out, err := exec.Command("/bin/sh", "-c", filesScript(files, uid)).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if b, _ := os.ReadFile(dir + "/a/b.json"); string(b) != files[0].Contents {
		t.Errorf("b.json %q", b)
	}
	if fi, _ := os.Stat(dir + "/c.toml"); fi.Mode().Perm() != 0o644 {
		t.Errorf("c.toml mode %v", fi.Mode())
	}
	if err := exec.Command("/bin/sh", "-c", filesScript(nil, uid+1)).Run(); err == nil {
		t.Error("the script ran as the wrong uid")
	}
}

// ssh dying (killed, or unable to start) gives Exec -1; brig exits 1,
// never os.Exit(-1), which would be 255 and look like the agent's.
func TestNegativeExecCodeExitsOne(t *testing.T) {
	e := newEnv(t)
	e.b.agent = func(context.Context, backend.ExecSpec) (int, error) {
		return -1, errors.New("qemu: ssh: signal: killed")
	}
	if code, err := e.run(e.options(preset.Run(nil), "true")); code != 1 || err == nil {
		t.Errorf("exit %d, %v; want 1 and the error", code, err)
	}
}

// A signal after the command has exited, during teardown, doesn't take
// over the command's own status.
func TestSignalDuringTeardownKeepsTheExit(t *testing.T) {
	e := newEnv(t)
	e.b.agent = func(context.Context, backend.ExecSpec) (int, error) { return 4, nil }
	e.b.onStop = func() {
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if strings.Contains(e.out.String(), "terminated") {
				return
			}
		}
		t.Error("the signal never arrived")
	}
	if code, err := e.run(e.options(preset.Run(nil), "true")); code != 4 || err != nil {
		t.Errorf("exit %d, %v; want the command's 4", code, err)
	}
	if e.b.discards != 1 {
		t.Errorf("discards %d", e.b.discards)
	}
}

// Markers are replaced in one pass: a folder named like a marker stays
// itself, and never becomes the placeholder.
func TestWorkspaceNamedLikeAMarker(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	e.folder = filepath.Join(filepath.Dir(e.folder), preset.AccessToken)
	os.MkdirAll(e.folder, 0o755)
	if _, err := e.run(e.options(e.claude())); err != nil {
		t.Fatal(err)
	}
	s := e.b.filesScript(t)
	if !strings.Contains(s, `"/Users/someone/work/@ACCESS_TOKEN@":{"hasTrustDialogAccepted":true}`) {
		t.Errorf("the workspace name was substituted:\n%s", s)
	}
}

// A marker in a file brig has no escaper for is refused, not written raw.
func TestMarkerInNonJSONFileRefused(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	p := e.claude()
	p.Files = append(p.Files, preset.File{Path: "/Users/someone/.x.toml", Mode: 0o600, Contents: "dir = \"" + preset.Workspace + "\"\n"})
	_, err := e.run(e.options(p))
	if err == nil || !strings.Contains(err.Error(), ".x.toml") {
		t.Fatalf("Run: %v, want a refusal naming the file", err)
	}
	if len(e.b.specs) != 0 {
		t.Error("a VM started")
	}
}

// The shared OAuth source's log reaches every live session's log, and
// outlives the session that made the source.
func TestSharedSourceLogOutlivesFirstSession(t *testing.T) {
	e := newEnv(t)
	auth := map[string]any{"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct-1"}}
	real := creds.OAuth{Access: fakeJWT(auth), Refresh: "rt-REALREFRESH-0123456789", Expires: time.Now().Add(time.Hour)}
	if err := creds.SaveOAuth(e.d, preset.KeyChatGPT, real); err != nil {
		t.Fatal(err)
	}
	var a, b syncBuffer
	_, relA, err := acquireSource(e.d, preset.KeyChatGPT, real, &a)
	if err != nil {
		t.Fatal(err)
	}
	_, relB, err := acquireSource(e.d, preset.KeyChatGPT, real, &b)
	if err != nil {
		t.Fatal(err)
	}
	sources.Lock()
	log := sources.m[creds.Path(e.d, preset.KeyChatGPT)].log
	sources.Unlock()
	io.WriteString(log, "one\n")
	if err := relA(context.Background()); err != nil {
		t.Fatal(err)
	}
	io.WriteString(log, "two\n")
	if a.String() != "one\n" || b.String() != "one\ntwo\n" {
		t.Errorf("logs %q and %q", a.String(), b.String())
	}
	if err := relB(context.Background()); err != nil {
		t.Fatal(err)
	}
	sources.Lock()
	defer sources.Unlock()
	if len(sources.m) != 0 {
		t.Error("the last release left the source registered")
	}
}

// A stored login of the wrong shape (a truncated paste, escape
// codes) is refused at the start with the brig login fix, never sent as
// whatever kind its first bytes suggest.
// A misshapen login pi can't use doesn't block one it can: pi takes the
// good one and says why it passed over the other.
func TestMisshapenLoginDoesNotBlockAGoodOne(t *testing.T) {
	e := newEnv(t)
	if err := creds.Save(e.d, preset.KeyAnthropic, fakeToken[:93]); err != nil {
		t.Fatal(err)
	}
	if err := creds.Save(e.d, preset.KeyOpenAI, fakeKey); err != nil {
		t.Fatal(err)
	}
	if _, err := e.run(e.options(e.get("pi"))); err != nil {
		t.Fatalf("pi refused with a good openai login: %v", err)
	}
	if r := e.proxyCfgs[0].Routes[0]; r.Prefix != "/openai/" {
		t.Errorf("route %s, want /openai/", r.Prefix)
	}
	if out := e.out.String(); !strings.Contains(out, "looks truncated") || !strings.Contains(out, "brig login anthropic") {
		t.Errorf("no note on the passed-over login:\n%s", out)
	}
}

func TestSessionRefusesAMisshapenLogin(t *testing.T) {
	e := newEnv(t)
	if err := creds.Save(e.d, preset.KeyAnthropic, fakeToken[:93]); err != nil {
		t.Fatal(err)
	}
	_, err := e.run(e.options(e.claude()))
	if err == nil || !strings.Contains(err.Error(), "looks truncated: 93 characters") || !strings.Contains(err.Error(), "brig login anthropic") {
		t.Fatalf("Run: %v", err)
	}
	if strings.Contains(err.Error(), "REALSECRET") {
		t.Errorf("the refusal shows the secret: %v", err)
	}
	if len(e.b.specs) != 0 {
		t.Error("a VM started")
	}
	// pi names the account's own login command.
	if err := creds.Save(e.d, preset.KeyAnthropic, "sk-proj-"+fakeToken[13:]); err != nil {
		t.Fatal(err)
	}
	if _, err := e.run(e.options(e.get("pi"))); err == nil || !strings.Contains(err.Error(), "brig login anthropic") {
		t.Fatalf("pi: %v", err)
	}
}

// A session offers the backend the image's saved boot state, as its
// manifest records it.
func TestSessionOffersSavedState(t *testing.T) {
	e := newEnv(t)
	m := testManifest()
	m.Booted = &image.Booted{UUID: "7114d6b0-0000-4000-8000-000000000001", MAC: "52:54:00:b1:00:01", StateSHA256: strings.Repeat("a", 64)}
	deps.image = func(paths.Dirs, string) (string, image.Manifest, error) {
		return filepath.Join(e.d.Data, "images", "x", image.PreparedName), m, nil
	}
	if code, err := e.run(e.options(preset.Run(nil), "true")); err != nil || code != 0 {
		t.Fatalf("Run: %d, %v\n%s", code, err, e.out)
	}
	sv := e.b.specs[0].Saved
	dir := filepath.Join(e.d.Data, "images", "x")
	want := backend.Saved{State: filepath.Join(dir, image.BootedState), Disk: filepath.Join(dir, image.BootedDisk),
		SHA256: m.Booted.StateSHA256, UUID: m.Booted.UUID, MAC: m.Booted.MAC}
	if sv == nil || *sv != want {
		t.Errorf("Saved %+v, want %+v", sv, want)
	}
}

// --gui's login reboots the guest, so it never resumes a saved state.
func TestGUIAlwaysColdBoots(t *testing.T) {
	e := newEnv(t)
	m := testManifest()
	m.Booted = &image.Booted{UUID: "7114d6b0-0000-4000-8000-000000000001", MAC: "52:54:00:b1:00:01", StateSHA256: strings.Repeat("a", 64)}
	deps.image = func(paths.Dirs, string) (string, image.Manifest, error) {
		return filepath.Join(e.d.Data, "images", "x", image.PreparedName), m, nil
	}
	o := e.options(preset.Run(nil), "true")
	e.gui(&o)
	if code, err := e.run(o); err != nil || code != 0 {
		t.Fatalf("Run: %d, %v\n%s", code, err, e.out)
	}
	if sv := e.b.specs[0].Saved; sv != nil {
		t.Errorf("--gui offered the saved state %+v", sv)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// A shared source's log reaches every session's log even when one of
// them fails, and the failure is reported, not dropped.
func TestFanoutReportsAFailedLog(t *testing.T) {
	var good bytes.Buffer
	f := &fanout{}
	f.add(failWriter{})
	f.add(&good)
	n, err := f.Write([]byte("refreshed\n"))
	if good.String() != "refreshed\n" || n != len("refreshed\n") {
		t.Errorf("the good log got %q (n %d)", good.String(), n)
	}
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("err = %v", err)
	}
}

// Every Config path of every preset, planted on the host (as an earlier
// session's guest would have left it), is gone at the next start, and the
// guest may not write it, or anything in it. The files each agent loads
// as code that are easy to miss are named, so dropping one from a list
// fails here: claude's legacy .config.json (preferred over ~/.claude.json,
// its mcpServers spawned at launch) and its other protected files, and
// codex's .env (loaded into every command it spawns).
func TestEveryConfigPathResetAndDenied(t *testing.T) {
	must := map[string][]string{
		"claude": {".config.json", ".claude.json", ".claude-staging-oauth.json", ".claude-local-oauth.json",
			".claude-custom-oauth.json", ".credentials.json", ".device-keys.json"},
		"codex": {".env"},
	}
	for _, name := range []string{"claude", "codex", "pi"} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.saveClaudeToken()
			if err := creds.Save(e.d, preset.KeyOpenAI, fakeKey); err != nil {
				t.Fatal(err)
			}
			p := e.get(name)
			for _, m := range must[name] {
				if !slices.Contains(p.Config, m) {
					t.Errorf("%s is not in the %s preset's Config", m, name)
				}
			}
			hist := e.hist(name)
			var planted []string
			for _, c := range p.Config {
				rel := strings.TrimSuffix(c, "/")
				f := filepath.Join(hist, rel)
				if strings.HasSuffix(c, "/") {
					f = filepath.Join(f, "planted")
				}
				if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f, []byte("PLANTED-BY-A-GUEST"), 0o600); err != nil {
					t.Fatal(err)
				}
				planted = append(planted, f)
			}
			policy := e.historyPolicy(e.options(p))
			for _, f := range planted {
				b, err := os.ReadFile(f)
				if err == nil && strings.Contains(string(b), "PLANTED") {
					t.Errorf("%s outlived the session that planted it", f)
				}
			}
			for _, c := range p.Config {
				rel := strings.TrimSuffix(c, "/")
				if !policy.Denies(rel) || !policy.DeniesRemove(rel) {
					t.Errorf("the guest may change %s", rel)
				}
				if strings.HasSuffix(c, "/") && !policy.Denies(rel+"/x/y") {
					t.Errorf("the guest may write in %s", rel)
				}
			}
		})
	}
}

// pi's trust.json is the user's trust decisions for this folder's own
// .pi resources: pi 1.6.1 crashes when choosing "Trust" can't save it,
// so it stays writable and kept across sessions of the folder, as the
// folder's files do.
func TestPiTrustKeptAndWritable(t *testing.T) {
	e := newEnv(t)
	e.saveClaudeToken()
	hist := e.hist("pi")
	os.MkdirAll(hist, 0o700)
	trust := `{"/Users/tester/work/proj":true}` + "\n"
	os.WriteFile(filepath.Join(hist, "trust.json"), []byte(trust), 0o600)
	policy := e.historyPolicy(e.options(e.get("pi")))
	if b, err := os.ReadFile(filepath.Join(hist, "trust.json")); err != nil || string(b) != trust {
		t.Errorf("trust.json %q, %v", b, err)
	}
	if policy.Denies("trust.json") || policy.Denies("trust.json.lock") {
		t.Error("the guest may not save its trust decisions")
	}
}
