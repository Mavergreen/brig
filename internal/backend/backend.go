// Package backend is what brig needs from a VM: start one session, run
// commands in it, move files, mount the workspace, stop it.
package backend

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/Mavergreen/brig/internal/pidfile"
)

// Forward makes HostAddr reachable from the guest at GuestIP:GuestPort.
// HostAddr is host:port, or the absolute path of a unix socket.
type Forward struct {
	GuestIP   string
	GuestPort int
	HostAddr  string
}

// SessionSpec is one session's VM.
type SessionSpec struct {
	ID, UUID, MAC string
	CPUs, MemMB   int
	Image         string // prepared image the overlay backs onto
	Dir           string // the session dir (overlay, pidfile, serial log, ssh files)
	AdminKey      string // host path of the admin user's private key
	Forwards      []Forward
	Screen        bool
	Keep          bool
	// Saved is the image's saved, booted, clean state, which the session
	// resumes instead of cold booting when it can; nil always cold boots.
	Saved *Saved
}

// Saved is a running guest stopped and saved at the login window by brig
// setup: its RAM in State and its disk, frozen, in Disk. A resumed guest
// keeps the saved UUID and MAC, whatever the command line says, so they
// are the session's identity while it lasts; SHA256 is State's, from the
// image's manifest ("" when the image has none).
type Saved struct {
	State, Disk string
	SHA256      string
	UUID, MAC   string
}

// ExecSpec is one command in the guest. An empty User is the admin user.
// A nonzero Bootstrap runs it in that process's launchd bootstrap
// namespace (launchctl bsexec), where a logged-in user's loginwindow
// gives it the window server.
type ExecSpec struct {
	User           string
	Bootstrap      int
	Argv           []string
	Env            map[string]string
	TTY            bool
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

// Session is a running VM.
type Session interface {
	Exec(ctx context.Context, e ExecSpec) (exit int, err error)
	CopyIn(ctx context.Context, host, guest string) error
	CopyOut(ctx context.Context, guest, host string) error
	Mount(ctx context.Context, guestIP, guestPath string) error // NFSv3 from a Forward, as root
	ScreenAddr() string                                         // "" unless Screen
	ScreenPassword() string                                     // VNC's password, "" unless Screen; never logged
	Stop(ctx context.Context) error                             // guest shutdown, then QEMU quit
	Discard() error                                             // remove Dir unless Keep
}

// Backend starts sessions.
type Backend interface {
	Start(ctx context.Context, s SessionSpec) (Session, error)
}

var issued = struct {
	sync.Mutex
	macs map[string]bool
}{macs: map[string]bool{}}

// NewIdentity returns a fresh random UUID and the MAC derived from it.
// Within one process neither repeats: the MAC has only 24 random bits (1000
// draws collide about 3% of the time), so a UUID whose MAC this process
// already issued is drawn again. Across processes, DrawIdentity keeps
// MACs apart. A repeated random v4 UUID is not a practical concern.
func NewIdentity() (uuid, mac string) {
	issued.Lock()
	defer issued.Unlock()
	for {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		b[6] = b[6]&0x0f | 0x40 // version 4
		b[8] = b[8]&0x3f | 0x80 // RFC 4122 variant
		uuid = fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
		if mac = MACFor(uuid); !issued.macs[mac] {
			issued.macs[mac] = true
			return uuid, mac
		}
	}
}

// MACFor is 52:54:00 plus the first 3 bytes of sha256(uuid), as hfs-vm.sh
// derives it.
func MACFor(uuid string) string {
	h := sha256.Sum256([]byte(uuid))
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", h[0], h[1], h[2])
}

// MACFile records, in a session or setup dir, the MAC its VM was given.
const MACFile = "mac"

// newIdentity is NewIdentity; tests replace it.
var newIdentity = NewIdentity

// DrawIdentity draws a fresh identity for the VM whose dir is dir, under
// <state>, whose MAC is none of avoid (the image's own) and none recorded
// by another session or setup dir whose brig is alive, and records it in
// dir. A lock on <state>/mac.lock makes the draw and the record one step
// for every brig process, so concurrent VMs never share a MAC.
func DrawIdentity(state, dir string, avoid ...string) (uuid, mac string, err error) {
	if err := os.MkdirAll(state, 0o700); err != nil {
		return "", "", err
	}
	f, err := os.OpenFile(filepath.Join(state, "mac.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return "", "", err
	}
	taken := map[string]bool{}
	for _, m := range avoid {
		taken[strings.ToLower(m)] = true
	}
	sessions, _ := filepath.Glob(filepath.Join(state, "sessions", "*", MACFile))
	setups, _ := filepath.Glob(filepath.Join(state, "setup-*", MACFile))
	for _, p := range append(sessions, setups...) {
		other := filepath.Dir(p)
		if other == filepath.Clean(dir) {
			continue
		}
		if _, alive := pidfile.Running(filepath.Join(other, "brig.pid")); !alive {
			continue
		}
		if b, err := os.ReadFile(p); err == nil {
			taken[strings.ToLower(strings.TrimSpace(string(b)))] = true
		}
	}
	for range 1000 {
		uuid, mac = newIdentity()
		if !taken[mac] {
			return uuid, mac, os.WriteFile(filepath.Join(dir, MACFile), []byte(mac+"\n"), 0o600)
		}
	}
	return "", "", errors.New("backend: no free MAC after 1000 draws")
}
