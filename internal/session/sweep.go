//go:build linux

package session

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/pidfile"
)

// fresh is how long a session dir without brig.pid is taken to be one
// another brig is still making.
const fresh = 10 * time.Minute

// sweep looks only in brig's own dirs, <State>/sessions/* and brig
// setup's <State>/setup-*, for what a brig that died (SIGKILL, a crash, a
// power cut) left behind, and reports each: a QEMU still running from its
// pidfile is killed, once its command line shows it is that dir's; a
// stale pidfile goes; the dir goes too, unless it is kept (--keep, or a
// --clone whose work has not come back yet). A dir whose brig is alive is
// left alone. A setup's packer, from its record, is killed with its
// process group the same way.
func sweep(d paths.Dirs, say func(string, ...any)) {
	sessions, _ := filepath.Glob(filepath.Join(d.State, "sessions", "*"))
	setups, _ := filepath.Glob(filepath.Join(d.State, "setup-*"))
	for _, dir := range sessions {
		sweepDir(dir, "session "+filepath.Base(dir), true, say)
	}
	for _, dir := range setups {
		sweepDir(dir, "brig setup's "+filepath.Base(dir), false, say)
	}
}

// Sweep is sweep, reporting to w.
func Sweep(d paths.Dirs, w io.Writer) {
	sweep(d, func(f string, a ...any) { fmt.Fprintf(w, "brig: "+f+"\n", a...) })
}

// sweepDir sweeps one dir, named what in reports. Without a brig.pid it
// goes only if unfinished may be true and it is older than fresh (a setup
// dir records brig before anything else, and one from an older brig that
// didn't is left alone).
func sweepDir(dir, what string, unfinished bool, say func(string, ...any)) {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return
	}
	brig, alive := pidfile.Running(filepath.Join(dir, brigPIDFile))
	if brig == 0 {
		if !unfinished || time.Since(fi.ModTime()) < fresh {
			return
		}
	} else if alive {
		return
	}
	sweepPacker(filepath.Join(dir, pidfile.PackerFile), what, say)
	qpid := filepath.Join(dir, "qemu.pid")
	if q := pidfile.Read(qpid); q != 0 {
		if pidfile.Alive(q) && ourQEMU(q, qpid) {
			syscall.Kill(q, syscall.SIGKILL)
			say("%s: its brig is gone but its QEMU (pid %d) was running; killed it", what, q)
		} else if !pidfile.Alive(q) {
			say("%s: stale QEMU pidfile (pid %d is not running)", what, q)
		} else {
			say("%s: stale QEMU pidfile (pid %d is now another process; left alone)", what, q)
		}
		os.Remove(qpid)
	}
	if _, err := os.Stat(filepath.Join(dir, keepFile)); err == nil {
		if fi, err := os.Stat(filepath.Join(dir, "clone")); err == nil && fi.IsDir() {
			say("%s: its brig is gone; its --clone work is kept in %s: copy out what you want, then delete %s", what, filepath.Join(dir, "clone"), dir)
		}
		return
	}
	if brig != 0 {
		say("%s: its brig (pid %d) is gone; removing %s", what, brig, dir)
	} else {
		say("%s: never finished starting; removing %s", what, dir)
	}
	os.RemoveAll(dir)
}

// sweepPacker kills the process group of the packer recorded at p, which
// brig setup started leading a group of its own (its plugins and their
// QEMU are in it), when that is still the packer that started then: its
// start time matches the record, its command is packer, and it leads its
// group. Anything else holding the PID is left alone.
func sweepPacker(p, what string, say func(string, ...any)) {
	pid, alive := pidfile.Running(p)
	if pid == 0 {
		return
	}
	switch {
	case !pidfile.Alive(pid):
		say("%s: stale packer record (pid %d is not running)", what, pid)
	case alive && ourPacker(pid):
		syscall.Kill(-pid, syscall.SIGKILL)
		say("%s: its brig is gone but its packer (pid %d) was running; killed it and its process group", what, pid)
	default:
		say("%s: stale packer record (pid %d is now another process; left alone)", what, pid)
	}
	os.Remove(p)
}

// ourPacker says whether pid runs a command named packer and leads its
// own process group, as brig setup starts it.
func ourPacker(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return false
	}
	argv0, _, _ := bytes.Cut(b, []byte{0})
	if filepath.Base(string(argv0)) != "packer" {
		return false
	}
	pg, err := syscall.Getpgid(pid)
	return err == nil && pg == pid
}

// ourQEMU says whether pid, read from the pidfile at path, is still the
// QEMU that wrote it: its command line names that pidfile. A PID reused
// by anything else fails this, and is never signalled.
func ourQEMU(pid int, path string) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return false
	}
	return bytes.Contains(b, []byte("\x00-pidfile\x00"+path+"\x00"))
}
