// Package qemu is brig's backend on a Linux KVM host: each session runs
// on a fresh copy-on-write overlay, resuming the image's saved boot state
// when it can and otherwise cold booting the prepared image, on a
// user-mode network that reaches only the forwards brig names.
package qemu

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
)

// Config is the backend's guest and host facts.
type Config struct {
	AdminUser   string        // guest user brig sshes in as; default "brigadmin"
	AgentUser   string        // owner of a Mount, the guest user (named after the host user); no default
	Firmware    Firmware      // zero: FirmwareBeside(the session's Image)
	BootTimeout time.Duration // QEMU start until ssh answers; default 300 s
	StopTimeout time.Duration // guest shutdown until QEMU exits; default 60 s
	// State is brig's State dir: the lock that hands out a saved state's
	// identity is there, and its session dirs under sessions/. "" never
	// resumes a saved state.
	State string
	// Note says one line to the user (a cold boot where a saved state
	// was wanted); nil says nothing.
	Note func(string)
}

type qemuBackend struct{ cfg Config }

// New returns a Backend with cfg's zero fields defaulted.
func New(cfg Config) backend.Backend {
	if cfg.AdminUser == "" {
		cfg.AdminUser = "brigadmin"
	}
	if cfg.BootTimeout <= 0 {
		cfg.BootTimeout = 300 * time.Second
	}
	if cfg.StopTimeout <= 0 {
		cfg.StopTimeout = 60 * time.Second
	}
	if cfg.Note == nil {
		cfg.Note = func(string) {}
	}
	return &qemuBackend{cfg: cfg}
}

type session struct {
	cfg        Config
	spec       backend.SessionSpec
	admin      string
	sshPort    int
	vncDisplay int
	vncPass    string // set over the monitor; on no argv and in no log

	incoming string   // -incoming: the saved state this QEMU resumes, or ""
	mon      *monitor // the monitor, held from QEMU's start until resumed

	cmd     *exec.Cmd
	pid     int           // QEMU's PID, the only process Stop ever signals
	t0      time.Time     // when QEMU started
	exited  chan struct{} // closed when QEMU has exited and been reaped
	waitErr error         // QEMU's exit, once exited is closed

	stopOnce  sync.Once
	stopErr   error
	stoppedBy string // "guest", "monitor" or "kill": how Stop ended QEMU
}

// sunPathMax is the room for a unix socket path, NUL included, on Linux.
const sunPathMax = 108

var (
	safeAddr   = regexp.MustCompile(`^[A-Za-z0-9.:\[\]_-]+$`)
	safeSocket = regexp.MustCompile(`^/[A-Za-z0-9._+/-]+$`)
	envKey     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	idRE       = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	uuidRE     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	macRE      = regexp.MustCompile(`^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$`)
)

// validate refuses what would break, or inject into, QEMU's comma-parsed
// options.
func validate(s backend.SessionSpec, fw Firmware) error {
	for name, v := range map[string]string{
		"ID": s.ID, "UUID": s.UUID, "MAC": s.MAC,
		"Image": s.Image, "Dir": s.Dir, "AdminKey": s.AdminKey,
	} {
		if v == "" {
			return fmt.Errorf("qemu: SessionSpec.%s is empty", name)
		}
	}
	if !idRE.MatchString(s.ID) {
		return fmt.Errorf("qemu: session ID %q: only letters, digits, '.', '_' and '-'", s.ID)
	}
	if !uuidRE.MatchString(s.UUID) {
		return fmt.Errorf("qemu: UUID %q is not a UUID", s.UUID)
	}
	if !macRE.MatchString(s.MAC) {
		return fmt.Errorf("qemu: MAC %q is not six hex octets", s.MAC)
	}
	for _, p := range []string{s.Image, s.Dir, fw.Code, fw.Vars, fw.OpenCore} {
		if strings.ContainsAny(p, ",") {
			return fmt.Errorf("qemu: %q: QEMU options can't carry a comma", p)
		}
	}
	for _, f := range s.Forwards {
		if !safeAddr.MatchString(f.GuestIP) || f.GuestPort <= 0 {
			return fmt.Errorf("qemu: forward %+v is not ip, port and host:port or socket path", f)
		}
		if strings.HasPrefix(f.HostAddr, "/") {
			// socat parses ':' and ',' in its address, and -netdev ','.
			if !safeSocket.MatchString(f.HostAddr) || filepath.Clean(f.HostAddr) != f.HostAddr || len(f.HostAddr) >= sunPathMax {
				return fmt.Errorf("qemu: forward socket %q must be a clean absolute path of letters, digits and ._+-/ under %d bytes", f.HostAddr, sunPathMax)
			}
		} else if !safeAddr.MatchString(f.HostAddr) {
			return fmt.Errorf("qemu: forward %+v is not ip, port and host:port or socket path", f)
		}
	}
	if n := len(filepath.Join(s.Dir, "mon.sock")); n >= sunPathMax {
		return fmt.Errorf("qemu: session dir %s is too long for its monitor socket (%d bytes, max %d); brig keeps session dirs under XDG_STATE_HOME: set it to a shorter path", s.Dir, n, sunPathMax-1)
	}
	return nil
}

// sessionFiles are the files Start makes in Dir.
var sessionFiles = []string{"overlay.qcow2", "qemu.log", "serial.log", "qemu.pid", "mon.sock", "known_hosts", identityFile, resumeLog}

// resumeLog keeps a failed resume's qemu.log when the session cold boots.
const resumeLog = "resume.log"

// oneLine is err's first line.
func oneLine(err error) string {
	line, _, _ := strings.Cut(err.Error(), "\n")
	return line
}

// Start makes Dir, an overlay over Image, boots QEMU on it and waits for ssh.
// With Saved, when that state is intact, Config.State is set and no live
// session holds its identity, it instead resumes the saved state on an
// overlay over Saved.Disk, with Saved's identity (fastStart). If the
// guest never answers, it kills QEMU and says why. A failed Start
// removes Dir if it made it, else only the files it made there; with Keep,
// nothing.
func (b *qemuBackend) Start(ctx context.Context, s backend.SessionSpec) (backend.Session, error) {
	img, err := filepath.Abs(s.Image)
	if err != nil {
		return nil, err
	}
	s.Image = img
	fw := b.cfg.Firmware
	if fw == (Firmware{}) {
		fw = FirmwareBeside(img)
	}
	if err := validate(s, fw); err != nil {
		return nil, err
	}
	_, statErr := os.Stat(s.Dir)
	madeDir := errors.Is(statErr, os.ErrNotExist)
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	fail := func(err error) (backend.Session, error) {
		switch {
		case s.Keep:
		case madeDir:
			os.RemoveAll(s.Dir)
		default:
			for _, f := range sessionFiles {
				os.Remove(filepath.Join(s.Dir, f))
			}
		}
		return nil, err
	}
	if s.Saved != nil {
		q, err := b.fastStart(ctx, s, fw)
		if q != nil {
			if err := q.lockScreen(ctx); err != nil {
				q.kill()
				return fail(err)
			}
			return q, nil
		}
		if err != nil {
			if ctx.Err() != nil {
				return fail(err)
			}
			// The cold boot's QEMU starts a new qemu.log; keep this one.
			if os.Rename(filepath.Join(s.Dir, "qemu.log"), filepath.Join(s.Dir, resumeLog)) == nil {
				b.cfg.Note(fmt.Sprintf("resuming the saved boot state failed (%s; QEMU's log is %s); cold booting", oneLine(err), filepath.Join(s.Dir, resumeLog)))
			} else {
				b.cfg.Note(fmt.Sprintf("resuming the saved boot state failed (%s); cold booting", oneLine(err)))
			}
		}
		for _, f := range []string{identityFile, "overlay.qcow2"} {
			os.Remove(filepath.Join(s.Dir, f))
		}
		if _, err := os.Stat(filepath.Join(s.Dir, backend.MACFile)); err == nil {
			// the cold boot takes the MAC drawn for it after all
			if err := os.WriteFile(filepath.Join(s.Dir, backend.MACFile), []byte(s.MAC+"\n"), 0o600); err != nil {
				return fail(err)
			}
		}
	}
	if err := makeOverlay(ctx, img, s.Dir); err != nil {
		return fail(err)
	}
	q, err := b.launchRetrying(ctx, s, fw, "", func(q *session) error { return q.waitSSH(ctx, time.Second) })
	if err != nil {
		return fail(err)
	}
	if err := q.lockScreen(ctx); err != nil {
		q.kill()
		return fail(err)
	}
	return q, nil
}

// vncPassLen is the most VNC's authentication uses.
const vncPassLen = 8

// lockScreen gives a Screen's VNC server a fresh random password over the
// monitor. Until then QEMU's password=on refuses every client, so no other
// local user can reach the screen. The password goes only to the user's
// terminal (ScreenPassword); the monitor's echo of the command is read
// and dropped.
func (q *session) lockScreen(ctx context.Context) error {
	if !q.spec.Screen {
		return nil
	}
	pw, err := randomPassword(vncPassLen)
	if err != nil {
		return err
	}
	m, err := q.dialMonitor(ctx)
	if err != nil {
		return err
	}
	defer m.c.Close()
	out, err := m.cmd("set_password vnc "+pw, 30*time.Second)
	if err != nil {
		return errors.New("qemu: setting the VNC password over the monitor failed")
	}
	// The echo of the command is the only line a success prints.
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.Contains(l, "set_password") {
			return errors.New("qemu: QEMU refused the VNC password")
		}
	}
	q.vncPass = pw
	return nil
}

// randomPassword is n letters and digits from crypto/rand.
func randomPassword(n int) (string, error) {
	const set = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return "", err
		}
		b[i] = set[k.Int64()]
	}
	return string(b), nil
}

// makeOverlay makes Dir/overlay.qcow2 over base, readable by the user
// alone: it holds the guest's disk writes. qemu-img keeps the mode of a
// file that is there.
func makeOverlay(ctx context.Context, base, dir string) error {
	overlay := filepath.Join(dir, "overlay.qcow2")
	f, err := os.OpenFile(overlay, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = f.Chmod(0o600)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, overlay).CombinedOutput(); err != nil {
		return fmt.Errorf("qemu: qemu-img create: %v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// launchRetrying starts QEMU and waits for ready, which kills QEMU when
// it fails. The host ports are picked free but not held, so another
// process can take one before QEMU binds it; QEMU then exits saying so,
// and only that is retried.
func (b *qemuBackend) launchRetrying(ctx context.Context, s backend.SessionSpec, fw Firmware, incoming string, ready func(*session) error) (*session, error) {
	for attempt := 1; ; attempt++ {
		q, err := b.launch(s, fw, incoming)
		if err == nil {
			err = ready(q)
		}
		if err == nil {
			return q, nil
		}
		if !errors.Is(err, errPortTaken) || attempt == 3 {
			return nil, err
		}
	}
}

var errPortTaken = errors.New("a host port QEMU was given was taken")

// portTaken are QEMU's words when a hostfwd or VNC port is already bound.
var portTaken = []string{"Could not set up host forwarding rule", "Failed to find an available port"}

// launch starts QEMU on Dir's overlay, resuming the saved state at
// incoming when that is not "".
func (b *qemuBackend) launch(s backend.SessionSpec, fw Firmware, incoming string) (*session, error) {
	q := &session{cfg: b.cfg, spec: s, admin: b.cfg.AdminUser, incoming: incoming, exited: make(chan struct{})}
	var err error
	if q.sshPort, err = freePort(); err != nil {
		return nil, err
	}
	if s.Screen {
		if q.vncDisplay, err = freeVNCDisplay(); err != nil {
			return nil, err
		}
	}
	for _, f := range []string{"qemu.pid", "mon.sock", "serial.log"} {
		os.Remove(filepath.Join(s.Dir, f))
	}
	logf, err := os.Create(filepath.Join(s.Dir, "qemu.log"))
	if err != nil {
		return nil, err
	}
	defer logf.Close()
	q.cmd = exec.Command("qemu-system-x86_64", argvWith(s, fw, q.sshPort, q.vncDisplay, incoming)...)
	q.cmd.Stdout, q.cmd.Stderr = logf, logf
	// Its own process group: a Ctrl-C or hangup at brig's terminal goes
	// to brig, which stops QEMU itself (guest first), not to QEMU.
	q.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := q.cmd.Start(); err != nil {
		return nil, fmt.Errorf("qemu: %w", err)
	}
	q.pid = q.cmd.Process.Pid
	go func() {
		q.waitErr = q.cmd.Wait()
		close(q.exited)
	}()
	q.t0 = time.Now()
	return q, nil
}

// exitedErr says why QEMU exited before the guest was up: errPortTaken
// when a port it was given was taken.
func (q *session) exitedErr(before string) error {
	log := q.tail("qemu.log")
	for _, p := range portTaken {
		if strings.Contains(log, p) {
			ports := fmt.Sprintf("ssh port %d", q.sshPort)
			if q.spec.Screen {
				ports += fmt.Sprintf(", VNC display %d", q.vncDisplay)
			}
			return fmt.Errorf("qemu: %w (%s)\n%s", errPortTaken, ports, log)
		}
	}
	return fmt.Errorf("qemu: QEMU exited (%v) before %s\n%s%s", q.waitErr, before, log, q.tail("serial.log"))
}

// waitSSH waits, trying every interval, until BootTimeout after QEMU
// started for the guest to answer ssh. It kills QEMU if it never does.
func (q *session) waitSSH(ctx context.Context, interval time.Duration) error {
	deadline := q.t0.Add(q.cfg.BootTimeout)
	for {
		select {
		case <-q.exited:
			return q.exitedErr("the guest answered ssh")
		case <-ctx.Done():
			q.kill()
			return ctx.Err()
		default:
		}
		if q.ping(ctx) {
			return nil
		}
		if time.Now().After(deadline) {
			q.kill()
			return fmt.Errorf("qemu: the guest did not answer ssh within %s\n%s%s", q.cfg.BootTimeout, q.tail("serial.log"), q.tail("qemu.log"))
		}
		select {
		case <-time.After(interval):
		case <-q.exited:
		case <-ctx.Done():
		}
	}
}

// ping says whether the admin user's ssh answers.
func (q *session) ping(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return sshCommand(ctx, false, "ssh", append(q.sshArgs(false), "true")...).Run() == nil
}

// tail is the end of a file in Dir, labeled, or "" when it is empty.
func (q *session) tail(name string) string {
	b, _ := os.ReadFile(filepath.Join(q.spec.Dir, name))
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > 30 {
		lines = lines[len(lines)-30:]
	}
	s := strings.Join(lines, "\n")
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return "--- end of " + name + " ---\n" + s + "\n"
}

// kill SIGKILLs QEMU by the PID brig started it with, and reaps it.
func (q *session) kill() {
	select {
	case <-q.exited:
		return
	default:
	}
	q.cmd.Process.Kill()
	<-q.exited
}

func (q *session) running() bool {
	select {
	case <-q.exited:
		return false
	default:
		return true
	}
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func freeVNCDisplay() (int, error) {
	for d := 10; d < 100; d++ {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", 5900+d))
		if err == nil {
			l.Close()
			return d, nil
		}
	}
	return 0, errors.New("qemu: no free VNC display on 127.0.0.1 between :10 and :99")
}

// sshCommand is ssh or scp, which dies with brig where it can (Linux),
// in a process group of its own unless tty (see sshAttr).
func sshCommand(ctx context.Context, tty bool, name string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, name, args...)
	c.SysProcAttr = sshAttr(tty)
	return c
}

func (q *session) ssh(ctx context.Context, tty bool, line string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	c := sshCommand(ctx, tty, "ssh", append(q.sshArgs(tty), line)...)
	c.Stdin, c.Stdout, c.Stderr = stdin, stdout, stderr
	err := c.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee) && ee.ExitCode() == 255:
		return 255, fmt.Errorf("qemu: ssh to the guest failed (or the command exited 255)")
	case errors.As(err, &ee) && ee.ExitCode() >= 0:
		return ee.ExitCode(), nil
	default:
		return -1, fmt.Errorf("qemu: ssh: %w", err)
	}
}

// Exec runs e in the guest over the admin user's ssh, through sudo when
// e.User is someone else. A nonzero exit is not an error.
func (q *session) Exec(ctx context.Context, e backend.ExecSpec) (int, error) {
	if len(e.Argv) == 0 {
		return -1, errors.New("qemu: Exec with no Argv")
	}
	for k := range e.Env {
		if !envKey.MatchString(k) {
			return -1, fmt.Errorf("qemu: environment name %q", k)
		}
	}
	return q.ssh(ctx, e.TTY, remoteCommand(q.admin, e), e.Stdin, e.Stdout, e.Stderr)
}

func (q *session) scp(ctx context.Context, args []string) error {
	out, err := sshCommand(ctx, false, "scp", args...).CombinedOutput()
	if err != nil {
		n := len(args)
		return fmt.Errorf("qemu: scp %s %s: %v: %s", args[n-2], args[n-1], err, bytes.TrimSpace(out))
	}
	return nil
}

func (q *session) guest(path string) string { return q.admin + "@127.0.0.1:" + path }

// copyArgs are scp's arguments between host and guest, either way. The
// host path is made absolute, so a colon in it can't name a remote host
// and a leading "-" can't be an option.
func (q *session) copyArgs(toGuest bool, host, guest string) ([]string, error) {
	h, err := filepath.Abs(host)
	if err != nil {
		return nil, err
	}
	if toGuest {
		return q.scpArgs(h, q.guest(guest)), nil
	}
	return q.scpArgs(q.guest(guest), h), nil
}

// CopyIn copies host to guest as the admin user.
func (q *session) CopyIn(ctx context.Context, host, guest string) error {
	a, err := q.copyArgs(true, host, guest)
	if err != nil {
		return err
	}
	return q.scp(ctx, a)
}

// CopyOut copies guest to host as the admin user.
func (q *session) CopyOut(ctx context.Context, guest, host string) error {
	a, err := q.copyArgs(false, host, guest)
	if err != nil {
		return err
	}
	return q.scp(ctx, a)
}

// Mount mounts the NFSv3 export a Forward serves at guestIP on guestPath,
// owned by Config.AgentUser (the guest user, named after the host user).
func (q *session) Mount(ctx context.Context, guestIP, guestPath string) error {
	if q.cfg.AgentUser == "" {
		return errors.New("qemu: Mount needs Config.AgentUser, the guest user who owns the mount")
	}
	var out bytes.Buffer
	code, err := q.ssh(ctx, false, mountCommand(guestIP, guestPath, q.cfg.AgentUser), nil, &out, &out)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("qemu: mount %s:/ on %s exited %d: %s", guestIP, guestPath, code, bytes.TrimSpace(out.Bytes()))
	}
	return nil
}

// ScreenAddr is VNC's host address, or "" without Screen.
func (q *session) ScreenAddr() string {
	if !q.spec.Screen {
		return ""
	}
	return fmt.Sprintf("127.0.0.1:%d", 5900+q.vncDisplay)
}

// ScreenPassword is VNC's password, or "" without Screen.
func (q *session) ScreenPassword() string { return q.vncPass }

// Stop shuts the guest down and waits up to StopTimeout for QEMU to exit;
// failing that it quits QEMU from the monitor (10 s), and failing that
// SIGKILLs the recorded PID.
//
// ctx is the force lever: while it is live Stop takes the graceful steps,
// and once it is done, at any point, Stop skips to the monitor quit and
// then SIGKILL. So a caller passes a fresh ctx on the first Ctrl-C (say
// context.WithoutCancel of the signal ctx, with its own cancel) and cancels
// it on the second; an already-done ctx means "force now". A Stop that
// had to force says so in its error.
func (q *session) Stop(ctx context.Context) error {
	q.stopOnce.Do(func() { q.stopErr = q.stop(ctx) })
	return q.stopErr
}

func (q *session) stop(ctx context.Context) error {
	if !q.running() {
		q.stoppedBy = "guest"
		return nil
	}
	if ctx.Err() == nil {
		sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		q.ssh(sctx, false, "sudo -n /usr/local/sbin/guest-macosx-shutdown -h", nil, io.Discard, io.Discard)
		cancel()
		select {
		case <-q.exited:
			q.stoppedBy = "guest"
			return nil
		case <-time.After(q.cfg.StopTimeout):
		case <-ctx.Done():
		}
	}
	why := fmt.Sprintf("the guest did not shut down within %s", q.cfg.StopTimeout)
	if ctx.Err() != nil {
		why = "the stop was forced"
	}
	if c, err := net.DialTimeout("unix", filepath.Join(q.spec.Dir, "mon.sock"), 5*time.Second); err == nil {
		io.WriteString(c, "quit\n")
		var ok bool
		select {
		case <-q.exited:
			ok = true
		case <-time.After(10 * time.Second):
		}
		c.Close()
		if ok {
			q.stoppedBy = "monitor"
			return fmt.Errorf("qemu: %s; QEMU quit from the monitor", why)
		}
	}
	q.kill()
	q.stoppedBy = "kill"
	return fmt.Errorf("qemu: %s and QEMU did not quit from the monitor; killed pid %d", why, q.pid)
}

// Discard removes Dir unless Keep. QEMU must have stopped.
func (q *session) Discard() error {
	if q.running() {
		return errors.New("qemu: Discard of a running session; Stop it first")
	}
	if q.spec.Keep {
		return nil
	}
	return os.RemoveAll(q.spec.Dir)
}
