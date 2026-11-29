package qemu

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
	"github.com/Mavergreen/brig/internal/pidfile"
)

// Fast start: a session resumes the image's
// saved, booted, clean state, with a fresh overlay over the disk it was
// saved with, instead of cold booting. A resumed guest keeps the saved
// UUID and MAC (QEMU migrates both), so only one live session may resume
// it at a time; the others cold boot with their own identity.

// identityFile in a session dir records that its QEMU resumed the saved
// state and so holds the image's identity.
const identityFile = "identity"

// identityLock, in brig's State, is held while a session decides whether
// the identity is free and until its QEMU shows that it holds it.
const identityLock = "identity.lock"

// reseedBytes of host randomness go into a resumed guest's /dev/random:
// every resumed session starts from the same saved RNG state, and 10.9's
// Yarrow takes writes as entropy.
const reseedBytes = 256

// fastStart resumes s.Saved when it can. It returns nil, nil when the
// session should cold boot without comment (its identity is in use), and
// says so through Note when the saved state is missing or wrong; an
// error means a resume was tried and failed, and QEMU is gone.
func (b *qemuBackend) fastStart(ctx context.Context, s backend.SessionSpec, fw Firmware) (*session, error) {
	sv := s.Saved
	if b.cfg.State == "" || (s.CPUs != 0 && s.CPUs != defaultCPUs) || (s.MemMB != 0 && s.MemMB != defaultMemMB) {
		return nil, nil // the state was saved with the defaults
	}
	if why := checkSaved(sv); why != "" {
		b.cfg.Note(why + "; cold booting")
		return nil, nil
	}
	unlock, err := lockIdentity(ctx, b.cfg.State)
	if err != nil || unlock == nil {
		return nil, err
	}
	held := true
	release := func() {
		if held {
			unlock()
			held = false
		}
	}
	defer release()
	if identityHeld(filepath.Join(b.cfg.State, "sessions"), sv.UUID) {
		return nil, nil
	}
	if err := os.WriteFile(filepath.Join(s.Dir, identityFile), []byte(sv.UUID+"\n"), 0o600); err != nil {
		return nil, err
	}
	// The VM takes the saved MAC, not the one drawn for it.
	if err := os.WriteFile(filepath.Join(s.Dir, backend.MACFile), []byte(sv.MAC+"\n"), 0o600); err != nil {
		return nil, err
	}
	if err := makeOverlay(ctx, sv.Disk, s.Dir); err != nil {
		return nil, err
	}
	rs := s
	rs.UUID, rs.MAC, rs.Image = sv.UUID, sv.MAC, sv.Disk
	// Once the monitor answers, QEMU has made its devices and network and
	// its pidfile is there, so another session sees the identity held.
	var st string
	q, err := b.launchRetrying(ctx, rs, fw, sv.State, func(q *session) (err error) {
		st, err = q.firstStatus(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	release()
	if err := q.resume(ctx, st); err != nil {
		q.kill()
		return nil, err
	}
	return q, nil
}

// checkSaved is why sv can't be resumed, or "". It checks the paths are
// absolute and the files there; it doesn't make them safe for a shell or
// the monitor: whatever passes sv.State or sv.Disk on must quote it
// (quote, for -incoming's exec:) or filter it as SaveState does.
func checkSaved(sv *backend.Saved) string {
	switch {
	case sv.SHA256 == "":
		return "the image has no saved boot state"
	case !uuidRE.MatchString(sv.UUID) || !macRE.MatchString(sv.MAC):
		return "the image's manifest records its saved boot state's identity wrongly"
	case !filepath.IsAbs(sv.State) || !filepath.IsAbs(sv.Disk):
		return "the saved boot state's paths are not absolute"
	}
	for _, p := range []string{sv.State, sv.Disk} {
		if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
			return "the saved boot state is missing (" + p + ")"
		}
	}
	if !stateMatches(sv.State, sv.SHA256) {
		return "the saved boot state doesn't match the image's manifest"
	}
	return ""
}

// verifiedSuffix names the record, beside a state file, that it was last
// hashed while it had this sha256 and these stat facts (device, inode,
// size, mtime, ctime). A changed file has a new ctime, which no one but
// root can set, so it is hashed again. Hashing 1.1 GiB takes about 3 s
// on this host's CPU, twice the resume itself.
const verifiedSuffix = ".verified"

// stateMatches says whether path's sha256 is want, from its record when
// the file hasn't changed since, else by hashing it.
func stateMatches(path, want string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	if key := statKey(fi); key != "" {
		if b, err := os.ReadFile(path + verifiedSuffix); err == nil && string(b) == want+" "+key+"\n" {
			return true
		}
	}
	got, err := StateSHA256(path)
	return err == nil && got == want
}

// StateSHA256 hashes a saved state file and records the result beside
// it, so a session needn't hash it again while it is unchanged.
func StateSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	after, err := f.Stat()
	if err != nil {
		return "", err
	}
	if key := statKey(before); key != "" && key == statKey(after) {
		writeAtomic(path+verifiedSuffix, []byte(sum+" "+key+"\n")) // best effort
	}
	return sum, nil
}

func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// lockIdentity takes the identity lock, waiting up to 30 s for another
// session's start to let go of it. It returns nil, nil when it can't.
func lockIdentity(ctx context.Context, state string) (func(), error) {
	if err := os.MkdirAll(state, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(state, identityLock), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			f.Close()
			return nil, nil
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// identityHeld says whether a live session under sessions holds uuid: its
// dir records it, and its pidfile's process is running and is the QEMU
// that wrote that pidfile with that UUID (as the sweep checks).
func identityHeld(sessions, uuid string) bool {
	ents, err := os.ReadDir(sessions)
	if err != nil {
		return false
	}
	for _, e := range ents {
		dir := filepath.Join(sessions, e.Name())
		b, err := os.ReadFile(filepath.Join(dir, identityFile))
		if err != nil || strings.TrimSpace(string(b)) != uuid {
			continue
		}
		pf := filepath.Join(dir, "qemu.pid")
		if pid := pidfile.Read(pf); pid > 0 && pidfile.Alive(pid) && isQEMU(pid, pf, uuid) {
			return true
		}
	}
	return false
}

// monitor is a connection to QEMU's human monitor.
type monitor struct {
	c net.Conn
	r *bufio.Reader
}

const prompt = "(qemu) "

// dialMonitor connects to the session's monitor once QEMU makes it, and
// reads up to the first prompt. It gives up when QEMU exits, ctx ends or
// BootTimeout passes since QEMU started.
func (q *session) dialMonitor(ctx context.Context) (*monitor, error) {
	sock := filepath.Join(q.spec.Dir, "mon.sock")
	for {
		if c, err := net.Dial("unix", sock); err == nil {
			m := &monitor{c: c, r: bufio.NewReader(c)}
			if _, err := m.read(q.cfg.BootTimeout); err != nil {
				c.Close()
				return nil, err
			}
			return m, nil
		}
		select {
		case <-q.exited:
			return nil, q.exitedErr("its monitor answered")
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
		if time.Since(q.t0) > q.cfg.BootTimeout {
			return nil, fmt.Errorf("qemu: QEMU's monitor did not answer within %s", q.cfg.BootTimeout)
		}
	}
}

// read is the monitor's output up to its next prompt.
func (m *monitor) read(timeout time.Duration) (string, error) {
	m.c.SetReadDeadline(time.Now().Add(timeout))
	var out []byte
	for !bytes.HasSuffix(out, []byte(prompt)) {
		b, err := m.r.ReadByte()
		if err != nil {
			return string(out), fmt.Errorf("qemu: reading QEMU's monitor: %w", err)
		}
		out = append(out, b)
	}
	return string(out[:len(out)-len(prompt)]), nil
}

// cmd runs one monitor command and returns what it printed.
func (m *monitor) cmd(line string, timeout time.Duration) (string, error) {
	if _, err := io.WriteString(m.c, line+"\n"); err != nil {
		return "", fmt.Errorf("qemu: writing to QEMU's monitor: %w", err)
	}
	return m.read(timeout)
}

var statusRE = regexp.MustCompile(`VM status: ([^\r\n]*)`)

// status is what `info status` says the VM is: "running", "paused",
// "paused (inmigrate)" and so on.
func (m *monitor) status() (string, error) {
	out, err := m.cmd("info status", 30*time.Second)
	if err != nil {
		return "", err
	}
	s := statusRE.FindStringSubmatch(out)
	if s == nil {
		return "", fmt.Errorf("qemu: info status said %q", out)
	}
	return strings.TrimSpace(s[1]), nil
}

// firstStatus waits for the monitor's first answer, keeping the
// connection for resume. It kills QEMU when it fails.
func (q *session) firstStatus(ctx context.Context) (string, error) {
	m, err := q.dialMonitor(ctx)
	if err == nil {
		var st string
		if st, err = m.status(); err == nil {
			q.mon = m
			return st, nil
		}
		m.c.Close()
	}
	if ctx.Err() == nil {
		select { // QEMU quitting mid-start says why (a port taken, say)
		case <-q.exited:
			err = q.exitedErr("its monitor answered")
		case <-time.After(time.Second):
		}
	}
	q.kill()
	return "", err
}

// resume waits for the saved state to finish loading (exactly "paused":
// a cont sent during "paused (inmigrate)" is silently lost), conts, waits
// for ssh, and sets the guest's clock and reseeds its RNG before anything
// else touches it.
func (q *session) resume(ctx context.Context, st string) error {
	m := q.mon
	defer func() { m.c.Close(); q.mon = nil }()
	deadline := q.t0.Add(q.cfg.BootTimeout)
	for st != "paused" {
		if st != "paused (inmigrate)" {
			return fmt.Errorf("qemu: the saved state did not load: VM status %s\n%s", st, q.tail("qemu.log"))
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("qemu: the saved state did not load within %s", q.cfg.BootTimeout)
		}
		select {
		case <-q.exited:
			return q.exitedErr("the saved state loaded")
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
		var err error
		if st, err = m.status(); err != nil {
			return err
		}
	}
	if _, err := m.cmd("cont", 30*time.Second); err != nil {
		return err
	}
	if st, err := m.status(); err != nil || st != "running" {
		return fmt.Errorf("qemu: after cont the VM is %q (%v)", st, err)
	}
	// The first guest command sets the clock and reseeds the RNG, and it
	// is the readiness probe too: until sshd answers, ssh exits 255.
	for {
		code, err := q.setClockAndReseed(ctx)
		switch {
		case err == nil && code == 0:
			return nil
		case code != 255:
			return err
		case time.Now().After(deadline):
			return fmt.Errorf("qemu: the resumed guest did not answer ssh within %s\n%s", q.cfg.BootTimeout, q.tail("qemu.log"))
		}
		select {
		case <-q.exited:
			return q.exitedErr("the resumed guest answered ssh")
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// probeTimeout bounds each try of the first guest command; tests shorten
// it.
var probeTimeout = 20 * time.Second

// setClockAndReseed sets the guest's clock from the host's, in UTC, and
// writes host randomness into its /dev/random, in one ssh. Its exit is
// 255 when ssh could not reach the guest, or timed out trying.
func (q *session) setClockAndReseed(ctx context.Context) (int, error) {
	seed := make([]byte, reseedBytes)
	if _, err := rand.Read(seed); err != nil {
		return -1, err
	}
	// date takes whole seconds: the nearest one.
	now := time.Now().UTC().Add(500 * time.Millisecond).Truncate(time.Second)
	line := "sudo -n /bin/date -u " + now.Format("010215042006.05") + " >/dev/null && cat > /dev/random"
	var out bytes.Buffer
	actx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	code, err := q.ssh(actx, false, line, bytes.NewReader(seed), &out, &out)
	if code == -1 && actx.Err() != nil && ctx.Err() == nil {
		// timed out, not stopped: as unreachable as a refusal
		return 255, fmt.Errorf("qemu: ssh to the resumed guest did not answer within %s", probeTimeout)
	}
	if err == nil && code != 0 {
		err = fmt.Errorf("qemu: setting the resumed guest's clock and reseeding its RNG exited %d: %s", code, bytes.TrimSpace(out.Bytes()))
	}
	return code, err
}

var migrateStatusRE = regexp.MustCompile(`(?im)^\s*(?:migration )?status:\s*(\S+)`)

// SaveState stops the guest, saves its RAM and devices to path for a
// later session to resume, and quits QEMU. The session's overlay is then
// the disk that state belongs to.
func (q *session) SaveState(ctx context.Context, path string) error {
	// The path goes, single-quoted for the shell, into the monitor's
	// double-quoted string, where a backslash is an escape.
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "'\"\\\n\r") {
		return fmt.Errorf("qemu: state path %q must be absolute, without quotes, backslashes or newlines", path)
	}
	m, err := q.dialMonitor(ctx)
	if err != nil {
		return err
	}
	defer m.c.Close()
	if _, err := m.cmd("stop", 30*time.Second); err != nil {
		return err
	}
	if st, err := m.status(); err != nil || st != "paused" {
		return fmt.Errorf("qemu: after stop the VM is %q (%v)", st, err)
	}
	// Without -d the monitor answers once the migration has ended.
	if _, err := m.cmd(`migrate "exec:cat > '`+path+`'"`, 10*time.Minute); err != nil {
		return err
	}
	out, err := m.cmd("info migrate", 30*time.Second)
	if err != nil {
		return err
	}
	if s := migrateStatusRE.FindStringSubmatch(out); s == nil || s[1] != "completed" {
		return fmt.Errorf("qemu: saving the state did not complete: %s", strings.TrimSpace(out))
	}
	io.WriteString(m.c, "quit\n")
	select {
	case <-q.exited:
	case <-time.After(30 * time.Second):
		q.kill()
	}
	q.stopOnce.Do(func() { q.stoppedBy = "monitor" })
	return nil
}
