// Package pidfile reads the pidfiles brig and QEMU write in a session or
// setup dir, writes brig's own, and says whether their processes run, for
// the sweep and the fast-start identity check alike.
package pidfile

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Read is the PID in pidfile p, or 0: QEMU's (the PID alone) or brig's
// own record (the PID and its start time).
func Read(p string) int {
	pid, _ := read(p)
	return pid
}

func read(p string) (pid int, start string) {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, ""
	}
	f := strings.Fields(string(b))
	if len(f) == 0 || len(f) > 2 {
		return 0, ""
	}
	n, err := strconv.Atoi(f[0])
	if err != nil || n <= 0 {
		return 0, ""
	}
	if len(f) == 2 {
		start = f[1]
	}
	return n, start
}

// PackerFile names, in a setup dir, the record of the packer brig setup
// runs, which leads its own process group.
const PackerFile = "packer.pid"

// Record writes this process's PID and start time to p.
func Record(p string) error { return RecordPID(p, os.Getpid()) }

// RecordPID writes pid and its start time to p.
func RecordPID(p string, pid int) error {
	return os.WriteFile(p, []byte(strconv.Itoa(pid)+" "+startTime(pid)+"\n"), 0o600)
}

// Running is the PID recorded in p, and whether that process still runs:
// its PID is alive and, when p records a start time, the process holding
// the PID started then, so a reused PID doesn't count.
func Running(p string) (int, bool) {
	pid, start := read(p)
	if pid == 0 || !Alive(pid) {
		return pid, false
	}
	return pid, start == "" || startTime(pid) == start
}

// startTime is pid's start time in clock ticks after boot (field 22 of
// /proc/<pid>/stat), or "" when it can't be read.
func startTime(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return ""
	}
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 {
		return ""
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 {
		return ""
	}
	return f[19] // state is field 3, so field 22 is the 20th after the name
}

// Alive says whether pid is a running process (one of anyone's).
func Alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
