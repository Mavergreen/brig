//go:build linux

package session

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Mavergreen/brig/internal/paths"
)

// fresh is how long a session dir without brig.pid is taken to be one
// another brig is still making.
const fresh = 10 * time.Minute

// sweep looks only in brig's own session dirs, <State>/sessions/*, for
// what a brig that died (SIGKILL, a crash, a power cut) left behind, and
// reports each: a QEMU still running from its pidfile is killed, once
// its command line shows it is that session's; a stale pidfile goes; the
// dir goes too, unless --keep kept it. A session whose brig is alive is
// left alone.
func sweep(d paths.Dirs, say func(string, ...any)) {
	root := filepath.Join(d.State, "sessions")
	ents, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		brig := readPID(filepath.Join(dir, brigPIDFile))
		if brig == 0 {
			if fi, err := e.Info(); err != nil || time.Since(fi.ModTime()) < fresh {
				continue
			}
		} else if alive(brig) {
			continue
		}
		qpid := filepath.Join(dir, "qemu.pid")
		if q := readPID(qpid); q != 0 {
			if alive(q) && ourQEMU(q, qpid) {
				syscall.Kill(q, syscall.SIGKILL)
				say("session %s: its brig is gone but its QEMU (pid %d) was running; killed it", e.Name(), q)
			} else if !alive(q) {
				say("session %s: stale QEMU pidfile (pid %d is not running)", e.Name(), q)
			} else {
				say("session %s: stale QEMU pidfile (pid %d is now another process; left alone)", e.Name(), q)
			}
			os.Remove(qpid)
		}
		if _, err := os.Stat(filepath.Join(dir, keepFile)); err == nil {
			continue
		}
		if brig != 0 {
			say("session %s: its brig (pid %d) is gone; removing %s", e.Name(), brig, dir)
		} else {
			say("session %s: never finished starting; removing %s", e.Name(), dir)
		}
		os.RemoveAll(dir)
	}
}

// readPID is the PID in a pidfile, or 0.
func readPID(p string) int {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// alive says whether pid is a running process (one of anyone's).
func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// ourQEMU says whether pid, read from the session's pidfile, is still
// the QEMU that wrote it: its command line names that pidfile. A PID
// reused by anything else fails this, and is never signalled.
func ourQEMU(pid int, pidfile string) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return false
	}
	return bytes.Contains(b, []byte("\x00-pidfile\x00"+pidfile+"\x00"))
}
