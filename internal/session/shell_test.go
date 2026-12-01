//go:build linux

package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
	"github.com/Mavergreen/brig/internal/preset"
	"golang.org/x/sys/unix"
)

// openPTY opens a pseudo-terminal pair.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no ptys: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(); s.Close() })
	return m, s
}

// syncBuf is a buffer safe to fill from one goroutine and read from another.
type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// testID is the session the shell tests' shells are started for.
const testID = "20261129-120000-ab12"

// shellRun is the guest user's login shell, run here by bash on a pty
// of its own as it is in the guest under ssh's, with a home brig's
// session script has written runFile and profileBlock into. It reads
// that home's .bash_profile as a login shell does, but not the host's
// /etc/profile: the guest's is not the host's.
type shellRun struct {
	t       *testing.T
	master  *os.File
	out     *syncBuf
	home    string
	status  string
	rc      string
	bash    string
	cmd     *exec.Cmd
	done    chan struct{}
	waitErr error
}

func startShell(t *testing.T, keys string, command ...string) *shellRun {
	t.Helper()
	return startShellFor(t, testID, keys, command...)
}

// testBash is the bash the shell tests run: $BRIG_TEST_BASH (another
// version, as a guest or a CI runner has it), else the one on PATH.
func testBash() (string, error) {
	if b := os.Getenv("BRIG_TEST_BASH"); b != "" {
		return b, nil
	}
	return exec.LookPath("bash")
}

// startShellFor starts the shell with runEnv set to id ("": unset).
func startShellFor(t *testing.T, id, keys string, command ...string) *shellRun {
	t.Helper()
	bash, err := testBash()
	if err != nil {
		t.Skip("no bash")
	}
	home := t.TempDir()
	work := filepath.Join(home, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	// as brig setup leaves it, plus a prompt to wait for
	if err := os.WriteFile(filepath.Join(home, ".bash_profile"), []byte("PS1='P$ '\nexport PS1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &shellRun{t: t, bash: bash, out: &syncBuf{}, home: home, status: filepath.Join(home, "status"), done: make(chan struct{})}
	r.rc = filepath.Join(t.TempDir(), "login")
	if err := os.WriteFile(r.rc, []byte("set +o posix\n. ~/.bash_profile\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for range 2 { // appended once
		prep := exec.Command("/bin/sh", "-c", shellScript(home, testID, work, r.status, keys, command))
		if out, err := prep.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	m, s := openPTY(t)
	r.master = m
	r.cmd = exec.Command(bash, r.login()...)
	r.cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "TERM=dumb", "ENV=" + r.rc}
	if id != "" {
		r.cmd.Env = append(r.cmd.Env, runEnv+"="+id)
	}
	r.cmd.Dir = home
	r.cmd.Stdin, r.cmd.Stdout, r.cmd.Stderr = s, s, s
	r.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := r.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	copied := make(chan struct{})
	go func() { io.Copy(r.out, m); close(copied) }()
	go func() { r.waitErr = r.cmd.Wait(); m.Close(); <-copied; close(r.done) }()
	t.Cleanup(func() {
		select {
		case <-r.done:
		default:
			syscall.Kill(-r.cmd.Process.Pid, syscall.SIGKILL)
			<-r.done
		}
		// A job the shell hung up on as it exited can still be writing
		// its record in home; let the session's last process go before
		// t.TempDir removes home.
		waitSessionGone(t, r.cmd.Process.Pid)
	})
	return r
}

// sessionMembers is the pids whose session is sid, read from /proc.
func sessionMembers(sid int) []int {
	var pids []int
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		// after "(comm)": state ppid pgrp session
		s := string(b)
		f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
		if len(f) > 3 && f[3] == strconv.Itoa(sid) {
			pids = append(pids, pid)
		}
	}
	return pids
}

// waitSessionGone waits up to 5s for every process of the shell's
// session to exit; what is left then is killed and the test fails.
func waitSessionGone(t *testing.T, sid int) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		left := sessionMembers(sid)
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			for _, pid := range left {
				syscall.Kill(pid, syscall.SIGKILL)
			}
			t.Errorf("session %d still had processes %v after 5s", sid, left)
			time.Sleep(200 * time.Millisecond)
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// enterIfRunning presses Enter if the shell hasn't exited a moment
// after a kill at its prompt. A dying job can be reaped only after
// PROMPT_COMMAND has looked (most often on one CPU), and bash up to 5.2
// looks again only at the next prompt.
func (r *shellRun) enterIfRunning() {
	select {
	case <-r.done:
	case <-time.After(2 * time.Second):
		r.send("\n")
	}
}

// login is the arguments for an interactive bash that starts as
// loginShell does, from ~/.bash_profile, but reads none of the host's
// startup files (/etc/profile, and Debian's /etc/bash.bashrc, which
// even --rcfile reads): started POSIX, it reads only $ENV, r.rc, which
// leaves POSIX mode and reads the profile.
func (r *shellRun) login() []string { return []string{"--posix", "-i"} }

func (r *shellRun) send(s string) { r.master.Write([]byte(s)) }

// waitOut waits for s in the shell's output after from, and returns
// where it ends.
func (r *shellRun) waitOut(from int, s string) int {
	r.t.Helper()
	for end := time.Now().Add(10 * time.Second); ; {
		o := r.out.String()
		if i := strings.Index(o[min(from, len(o)):], s); i >= 0 {
			return from + i + len(s)
		}
		if time.Now().After(end) {
			r.t.Fatalf("no %q after %d in the output %q", s, from, o)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// exit waits for the shell and returns its exit status.
func (r *shellRun) exit() int {
	r.t.Helper()
	select {
	case <-r.done:
	case <-time.After(10 * time.Second):
		r.t.Fatalf("the shell is still running; output %q", r.out)
	}
	var ee *exec.ExitError
	if errors.As(r.waitErr, &ee) {
		return ee.ExitCode()
	}
	if r.waitErr != nil {
		r.t.Fatal(r.waitErr)
	}
	return 0
}

// The shell runs the command and exits with its status, in the work dir.
func TestLoginShellStatus(t *testing.T) {
	for _, c := range []struct {
		cmd  []string
		want int
	}{
		{[]string{"sh", "-c", "exit 7"}, 7},
		{[]string{"true"}, 0},
		{[]string{"no-such-command-here"}, 127},
		{[]string{"sh", "-c", "kill -TERM $$"}, 143},
	} {
		r := startShell(t, "", c.cmd...)
		if code := r.exit(); code != c.want {
			t.Errorf("%q: exit %d, want %d; output %q", c.cmd, code, c.want, r.out)
		}
	}
	r := startShell(t, "", "pwd")
	if r.exit() != 0 || !strings.Contains(r.out.String(), filepath.Join(r.home, "work")) {
		t.Errorf("pwd: %q", r.out)
	}
}

// Ctrl-Z stops the command and leaves the user at the shell's prompt;
// fg resumes it, and its end ends the shell.
func TestLoginShellStopAndFG(t *testing.T) {
	r := startShell(t, "", "sh", "-c", `echo up; read x; echo "got $x"; exit 3`)
	i := r.waitOut(0, "up")
	r.send("\x1a")
	i = r.waitOut(i, "Stopped")
	i = r.waitOut(i, "P$ ")
	if n := strings.Count(r.out.String(), "Stopped"); n != 1 {
		t.Errorf("told %d times the command stopped: %q", n, r.out)
	}
	r.send("echo $((6*7))\n")
	i = r.waitOut(i, "42")
	r.send("fg\n")
	time.Sleep(200 * time.Millisecond)
	r.send("hi\n")
	r.waitOut(i, "got hi")
	if code := r.exit(); code != 3 {
		t.Errorf("exit %d; output %q", code, r.out)
	}
}

// Leaving the shell with the command stopped ends it: bash hangs it up,
// and the status is 128+SIGHUP.
func TestLoginShellExitWhileStopped(t *testing.T) {
	r := startShell(t, "", "sh", "-c", "echo up; sleep 30")
	i := r.waitOut(0, "up")
	r.send("\x1a")
	i = r.waitOut(i, "P$ ")
	r.send("exit\n")
	i = r.waitOut(i, "P$ ") // There are stopped jobs.
	r.send("exit\n")
	if code := r.exit(); code != 129 {
		t.Errorf("exit %d; output %q", code, r.out)
	}
}

// kill -9 %1 at the prompt (or the guest killing the command outright)
// ends the shell then, with the status the kill gave.
func TestLoginShellKillJobOutright(t *testing.T) {
	r := startShell(t, "", "sh", "-c", "echo up; sleep 30")
	i := r.waitOut(0, "up")
	r.send("\x1a")
	r.waitOut(i, "P$ ")
	r.send("kill -9 %1\n")
	r.enterIfRunning()
	if code := r.exit(); code != 137 {
		t.Errorf("exit %d; output %q", code, r.out)
	}
}

// Other signals sent to the stopped command give their own status,
// whether bash still has it or (5.3, having told the user) not.
func TestLoginShellSignalJob(t *testing.T) {
	for sig, want := range map[string]int{"HUP": 129, "QUIT": 131, "USR1": 138, "TERM": 143} {
		r := startShell(t, "", "sh", "-c", "echo up; sleep 30")
		i := r.waitOut(0, "up")
		r.send("\x1a")
		r.waitOut(i, "P$ ")
		r.send("kill -" + sig + " %1; kill -CONT %1\n")
		r.enterIfRunning()
		if code := r.exit(); code != want {
			t.Errorf("%s: exit %d, want %d; output %q", sig, code, want, r.out)
		}
	}
}

// When the command ends, the shell exits at once with its status though
// the user has a job of their own stopped (bash 3.2 would refuse), and
// hangs that job up.
func TestLoginShellExitHangsUpUserJobs(t *testing.T) {
	r := startShell(t, "", "sh", "-c", `echo up; read x; exit 5`)
	i := r.waitOut(0, "up")
	r.send("\x1a")
	i = r.waitOut(i, "P$ ")
	pidf := filepath.Join(r.home, "user-job")
	r.send("sh -c 'echo $$ > " + pidf + "; exec sleep 300'\n")
	time.Sleep(300 * time.Millisecond)
	r.send("\x1a")
	i = r.waitOut(i, "Stopped")
	r.waitOut(i, "P$ ")
	b, err := os.ReadFile(pidf)
	if err != nil {
		t.Fatal(err)
	}
	var pid int
	fmt.Sscan(string(b), &pid)
	r.send("fg %1\n")
	time.Sleep(200 * time.Millisecond)
	r.send("go\n")
	if code := r.exit(); code != 5 {
		t.Errorf("exit %d; output %q", code, r.out)
	}
	for end := time.Now().Add(5 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("the user's stopped job %d outlived the shell", pid)
		}
	}
}

// Only the shell brig starts, which carries the session's ID, runs the
// command: another interactive login shell (Terminal.app in the guest,
// or after a failed session on a kept overlay) is just a shell.
func TestLoginShellOnlyBrigs(t *testing.T) {
	for _, id := range []string{"", "20261129-120000-ffff", "../" + testID} {
		r := startShellFor(t, id, "", "sh", "-c", "echo RAN-COMMAND")
		i := r.waitOut(0, "P$ ")
		r.send("echo shell-$((1+1)); exit 4\n")
		r.waitOut(i, "shell-2")
		if code := r.exit(); code != 4 || strings.Contains(r.out.String(), "RAN-COMMAND") {
			t.Errorf("%q: exit %d; output %q", id, code, r.out)
		}
		if _, err := os.Stat(filepath.Join(r.home, runFile+testID)); err != nil {
			t.Errorf("%q: the session's runFile is gone: %v", id, err)
		}
	}
}

// kill %1 at the prompt ends the command, and the shell with its
// status, at the next prompt.
func TestLoginShellKillJob(t *testing.T) {
	r := startShell(t, "", "sh", "-c", "echo up; sleep 30")
	i := r.waitOut(0, "up")
	r.send("\x1a")
	i = r.waitOut(i, "P$ ")
	r.send("kill %1\n")
	r.waitOut(i, "Terminated")
	r.send("\n")
	if code := r.exit(); code != 143 {
		t.Errorf("exit %d; output %q", code, r.out)
	}
}

// Another login shell opened later doesn't run the command again.
func TestLoginShellOnce(t *testing.T) {
	r := startShell(t, "", "sh", "-c", "echo RAN-COMMAND; sleep 30")
	i := r.waitOut(0, "RAN-COMMAND")
	r.send("\x1a")
	i = r.waitOut(i, "P$ ")
	r.send(r.bash + " " + strings.Join(r.login(), " ") + "\n")
	i = r.waitOut(i, "P$ ")
	r.send("echo inner-$((1+1))-${" + runEnv + "-unset}; exit\n")
	i = r.waitOut(i, "inner-2-unset")
	r.waitOut(i, "P$ ")
	r.send("kill %1\n")
	time.Sleep(300 * time.Millisecond)
	r.send("\n")
	r.exit()
	if n := strings.Count(r.out.String(), "RAN-COMMAND\r\n"); n != 1 {
		t.Errorf("ran %d times: %q", n, r.out)
	}
	if _, err := os.Stat(filepath.Join(r.home, runFile+testID)); err == nil {
		t.Error("runFile left behind")
	}
}

// The guest's terminal gets the host terminal's editing keys; words
// stty mustn't get are refused whole.
func TestLoginShellKeys(t *testing.T) {
	r := startShell(t, "erase ^H kill ^X werase undef", "stty", "-a")
	r.exit()
	o := r.out.String()
	for _, w := range []string{"erase = ^H", "kill = ^X", "werase = <undef>"} {
		if !strings.Contains(o, w) {
			t.Errorf("no %q in %q", w, o)
		}
	}
	if s := runScript("/w", "/s", "erase ^H; rm -rf / kill ^X", nil); strings.Contains(s, "stty") {
		t.Errorf("stty given %q", s)
	}
	if s := runScript("/w", "/s", "", []string{"a b", "$HOME"}); !strings.Contains(s, `~/.brig-command 'a b' '$HOME'`) {
		t.Errorf("command line in %q", s)
	}
}

// fakeTerm is the host terminal, recording what is done to it.
type fakeTerm struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeTerm) add(c string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
}

func (f *fakeTerm) list() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, " ")
}

func (f *fakeTerm) Keys() string      { return "erase ^H kill ^X" }
func (f *fakeTerm) ResetModes() error { f.add("resetmodes"); return nil }
func (f *fakeTerm) Restore(flush bool) error {
	if flush {
		f.add("restore-flush")
	} else {
		f.add("restore")
	}
	return nil
}

// callWriter records what is written as a fakeTerm call, to order it
// among the terminal's.
type callWriter struct{ f *fakeTerm }

func (w callWriter) Write(p []byte) (int, error) {
	w.f.add("say " + strings.TrimSpace(string(p)))
	return len(p), nil
}

// On a terminal, the command is the guest user's interactive login
// shell, given the terminal itself, after the guest-files script has
// written the command, with the host's keys, for it to run once.
func TestSessionTTYLoginShell(t *testing.T) {
	e := newEnv(t)
	in := strings.NewReader("")
	Run(context.Background(), e.d, e.b, e.options(preset.Run(nil), "make", "it"),
		Stdio{In: in, Out: e.out, Err: e.out, TTY: true, Term: &fakeTerm{}})
	x := e.b.agentExec(t)
	if strings.Join(x.Argv, " ") != "/bin/bash -il" || !x.TTY || x.Stdin != in || x.User == "" {
		t.Errorf("exec %q tty %v user %q", x.Argv, x.TTY, x.User)
	}
	var script string
	for _, s := range e.b.stdins {
		if strings.Contains(s, runFile) {
			script = s
		}
	}
	id := x.Env[runEnv]
	if len(e.b.specs) != 1 || id == "" || id != e.b.specs[0].ID {
		t.Errorf("the shell's %s is %q, not the session's ID", runEnv, id)
	}
	for _, w := range []string{quote(profileBlock), "/" + runFile + id + "'", "stty erase", "^X", "brig-command make it", "/tmp/brig-exit-"} {
		if !strings.Contains(script, w) {
			t.Errorf("no %q in the guest-files script %q", w, script)
		}
	}
}

// Without a terminal nothing of the login shell is written.
func TestSessionPipedNoLoginShell(t *testing.T) {
	e := newEnv(t)
	Run(context.Background(), e.d, e.b, e.options(preset.Run(nil), "cat"),
		Stdio{In: strings.NewReader("x"), Out: e.out, Err: e.out})
	x := e.b.agentExec(t)
	if x.Argv[0] != "/bin/sh" || x.TTY {
		t.Errorf("exec %q tty %v", x.Argv, x.TTY)
	}
	for _, s := range e.b.stdins {
		if strings.Contains(s, runFile) {
			t.Errorf("guest-files script %q", s)
		}
	}
}

func TestTermModes(t *testing.T) {
	for _, c := range []struct {
		name string
		out  []string
		want bool
	}{
		{"none", []string{"plain text"}, false},
		{"on", []string{"\x1b[?1049h\x1b[?2004h"}, true},
		{"on then off", []string{"\x1b[?2004h", "x\x1b[?2004l"}, false},
		{"split", []string{"a\x1b[?10", "49h"}, true},
		{"untracked", []string{"\x1b[?12h\x1b[2J\x1b[31m"}, false},
		{"cursor hidden", []string{"\x1b[?25l"}, true},
		{"cursor shown", []string{"\x1b[?25h"}, false},
		{"keypad", []string{"\x1b="}, true},
		{"keypad off", []string{"\x1b=", "\x1b>"}, false},
		{"kitty push", []string{"\x1b[>1u"}, true},
		{"kitty pop", []string{"\x1b[>1u\x1b[<u"}, false},
		{"kitty zero", []string{"\x1b[>-3u"}, false},
	} {
		m := newTermModes()
		for _, o := range c.out {
			m.Write([]byte(o))
		}
		if got := m.left(); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A session that ends with modes on resets them; one whose command
// turned its modes off itself doesn't. The terminal is put back either
// way, dropping what was typed for the guest when ssh died (255) or
// couldn't run: ssh didn't put the terminal back, and the keys left are
// raw ones nobody read.
func TestSessionResetsLeftModes(t *testing.T) {
	for _, c := range []struct {
		out  string
		code int
		err  error
		want string
	}{
		{"\x1b[?1049h\x1b[?1000h", 137, nil, "resetmodes restore"},
		{"\x1b[?1049h\x1b[?1049l", 137, nil, "restore"},
		{"", 255, nil, "restore-flush"},
		{"", 1, errors.New("no ssh"), "restore-flush"},
	} {
		e := newEnv(t)
		term := &fakeTerm{}
		e.b.agent = func(ctx context.Context, x backend.ExecSpec) (int, error) {
			io.WriteString(x.Stdout, c.out)
			return c.code, c.err
		}
		Run(context.Background(), e.d, e.b, e.options(preset.Run(nil), "true"),
			Stdio{In: strings.NewReader(""), Out: e.out, Err: e.out, TTY: true, Term: term})
		if got := term.list(); got != c.want {
			t.Errorf("%q: calls %q, want %q", c.out, got, c.want)
		}
	}
}

// A signal's message while a TUI holds the terminal comes out after the
// mode reset and the terminal's restore, not onto the alternate screen
// the reset takes away.
func TestSignalMessageAfterRestore(t *testing.T) {
	e := newEnv(t)
	term := &fakeTerm{}
	e.b.agent = func(ctx context.Context, x backend.ExecSpec) (int, error) {
		io.WriteString(x.Stdout, "\x1b[?1049h")
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond) // a message said at once would be in by now
		return 255, ctx.Err()
	}
	code, _ := Run(context.Background(), e.d, e.b, e.options(preset.Run(nil), "true"),
		Stdio{In: strings.NewReader(""), Out: e.out, Err: callWriter{term}, TTY: true, Term: term})
	got := term.list()
	if code != 143 || !strings.HasPrefix(got, "resetmodes restore-flush say brig: terminated; stopping the session") {
		t.Errorf("exit %d, calls %q", code, got)
	}
}

// A session a signal ended resets the terminal's modes even when the
// tracker saw none (a TUI may set them in ways it doesn't follow), and
// drops what was typed for the guest.
func TestSessionSignalResetsModes(t *testing.T) {
	e := newEnv(t)
	term := &fakeTerm{}
	e.b.agent = func(ctx context.Context, x backend.ExecSpec) (int, error) {
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		<-ctx.Done()
		return 255, ctx.Err()
	}
	Run(context.Background(), e.d, e.b, e.options(preset.Run(nil), "true"),
		Stdio{In: strings.NewReader(""), Out: e.out, Err: e.out, TTY: true, Term: term})
	if got := term.list(); !strings.HasPrefix(got, "resetmodes restore-flush") {
		t.Errorf("calls %q", got)
	}
}

// A guest can't grow the tracker: a flood of kitty pushes (millions,
// invisible on screen) keeps its stack at maxKitty, the newest kept,
// and memory flat; and a split sequence carries at most maxCarry bytes.
func TestTermModesBounded(t *testing.T) {
	m := newTermModes()
	chunk := []byte(strings.Repeat("\x1b[>1u", 10000))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range 300 { // 3 million pushes
		m.Write(chunk)
	}
	m.Write([]byte("\x1b[>5u"))
	runtime.GC()
	runtime.ReadMemStats(&after)
	if len(m.kitty) != maxKitty || m.kitty[maxKitty-1] != 5 {
		t.Errorf("kitty stack %d, top %v", len(m.kitty), m.kitty[len(m.kitty)-1])
	}
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 1<<20 {
		t.Errorf("heap grew %d bytes", grew)
	}
	m.Write([]byte("\x1b[?" + strings.Repeat("1", 1000)))
	if len(m.carry) > maxCarry {
		t.Errorf("carry %d bytes", len(m.carry))
	}
}

// slowWriter is a terminal slow to take each write.
type slowWriter struct{ b *syncBuf }

func (w slowWriter) Write(p []byte) (int, error) {
	time.Sleep(30 * time.Millisecond)
	return w.b.Write(p)
}

// The signal path's messages come out in the order said, all of them
// before Run returns, even on a slow terminal.
func TestSignalMessagesInOrder(t *testing.T) {
	e := newEnv(t)
	e.b.agent = func(ctx context.Context, x backend.ExecSpec) (int, error) {
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		<-ctx.Done()
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.Sleep(50 * time.Millisecond)
		return 255, ctx.Err()
	}
	var errOut syncBuf
	Run(context.Background(), e.d, e.b, e.options(preset.Run(nil), "true"),
		Stdio{In: strings.NewReader(""), Out: e.out, Err: slowWriter{&errOut}})
	got := errOut.String()
	first := strings.Index(got, "terminated; stopping the session")
	second := strings.Index(got, "terminated again; forcing the VM off")
	if first < 0 || second < first {
		t.Errorf("messages %q", got)
	}
}

// newSayer is a session with only its printer, writing to a channel
// that blocks until a test reads it (a stalled terminal).
func newSayer() (*session, chan string) {
	out := make(chan string)
	s := &session{}
	s.sayWrite = func(m string) { out <- m }
	s.say = func(format string, args ...any) { s.emit(fmt.Sprintf(format, args...), true) }
	return s, out
}

// The signal path never waits on a stalled terminal: past what the
// printer holds, its messages are dropped, and after the drain all of
// them are.
func TestSayLaterNeverBlocks(t *testing.T) {
	defer func(w time.Duration) { sayDrainWait = w }(sayDrainWait)
	sayDrainWait = 50 * time.Millisecond
	s, out := newSayer()
	drain := s.startSay()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range sayBuffer + 10 {
			s.sayLater("m%d", i)
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sayLater blocked on a stalled terminal")
	}
	// The printer holds sayBuffer, plus one more if it took the first
	// while the rest came; the others are dropped.
	var got []string
	for quiet := false; !quiet; {
		select {
		case m := <-out:
			got = append(got, m)
		case <-time.After(200 * time.Millisecond):
			quiet = true
		}
	}
	if n := len(got); n < sayBuffer || n > sayBuffer+1 {
		t.Errorf("printed %d: %q", n, got)
	}
	for i := range min(len(got), sayBuffer) {
		if got[i] != fmt.Sprintf("m%d", i) {
			t.Errorf("printed %q", got)
			break
		}
	}
	drain()
	finished := make(chan struct{})
	go func() { s.sayLater("late"); close(finished) }()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("sayLater blocked after the drain")
	}
	select {
	case m := <-out:
		t.Errorf("printed %q after the drain", m)
	case <-time.After(100 * time.Millisecond):
	}
}

// Teardown's messages and the signal path's come out in the order said.
func TestSayInOrder(t *testing.T) {
	s, out := newSayer()
	drain := s.startSay()
	go func() {
		s.sayLater("signal")
		s.say("teardown")
		s.sayLater("signal again")
		s.say("teardown again")
	}()
	var got []string
	for range 4 {
		got = append(got, <-out)
	}
	drain()
	if strings.Join(got, ",") != "signal,teardown,signal again,teardown again" {
		t.Errorf("printed %q", got)
	}
}
