//go:build linux

package session

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/paths"
)

// startOwn starts a process this test owns, in a process group of its
// own, and makes sure the group is gone and reaped at the end.
func startOwn(t *testing.T, name string, args ...string) *exec.Cmd {
	t.Helper()
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }()
	t.Cleanup(func() {
		syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		<-done
	})
	return c
}

// zombieOrGone says whether pid has exited (reaped or not).
func zombieOrGone(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return true
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	return len(f) > 0 && f[0] == "Z"
}

func staleDir(t *testing.T, d paths.Dirs, id string, qemuPID int) string {
	t.Helper()
	dir := paths.Session(d, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, brigPIDFile), []byte(fmt.Sprintf("%d\n", deadPID(t))), 0o600)
	os.WriteFile(filepath.Join(dir, "qemu.pid"), []byte(fmt.Sprintf("%d\n", qemuPID)), 0o600)
	return dir
}

// The sweep kills a live process from a dead brig's pidfile only when
// its command line names that very pidfile, as QEMU's does; a PID now
// held by anything else is never signalled.
func TestSweepKillsOnlyItsOwnQEMU(t *testing.T) {
	d := paths.Dirs{State: shortTemp(t)}
	ours := paths.Session(d, "20200101-000000-111111")
	pidfile := filepath.Join(ours, "qemu.pid")
	// $0 and $1 put "-pidfile <path>" in sh's command line, as QEMU's.
	q := startOwn(t, "/bin/sh", "-c", "sleep 30; :", "-pidfile", pidfile)
	staleDir(t, d, "20200101-000000-111111", q.Process.Pid)
	other := startOwn(t, "sleep", "30")
	staleDir(t, d, "20200101-000000-222222", other.Process.Pid)

	var said []string
	sweep(d, func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) })

	for deadline := time.Now().Add(5 * time.Second); !zombieOrGone(q.Process.Pid); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the session's own QEMU was not killed")
		}
	}
	if zombieOrGone(other.Process.Pid) {
		t.Error("a process that only reused a recorded PID was signalled")
	}
	out := strings.Join(said, "\n")
	if !strings.Contains(out, fmt.Sprintf("QEMU (pid %d) was running; killed it", q.Process.Pid)) {
		t.Errorf("the kill is not reported:\n%s", out)
	}
	if !strings.Contains(out, fmt.Sprintf("pid %d is now another process", other.Process.Pid)) {
		t.Errorf("the reused PID is not reported:\n%s", out)
	}
	for _, id := range []string{"20200101-000000-111111", "20200101-000000-222222"} {
		if _, err := os.Stat(paths.Session(d, id)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", id, err)
		}
	}
}
