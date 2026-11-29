//go:build linux

package session

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/pidfile"
	"github.com/Mavergreen/brig/internal/testtmp"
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
	d := paths.Dirs{State: testtmp.Short(t)}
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

// A dead brig's --clone work is never swept: the clone is marked kept
// from the moment it is made, and the sweep says where it is.
func TestSweepKeepsADeadBrigsClone(t *testing.T) {
	d := paths.Dirs{State: testtmp.Short(t)}
	dir := staleDir(t, d, "20200101-000000-333333", deadPID(t))
	os.MkdirAll(filepath.Join(dir, "clone"), 0o700)
	os.WriteFile(filepath.Join(dir, "clone", "work.txt"), []byte("hours of it"), 0o600)
	os.WriteFile(filepath.Join(dir, keepFile), nil, 0o600)
	var said []string
	sweep(d, func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) })
	if b, err := os.ReadFile(filepath.Join(dir, "clone", "work.txt")); err != nil || string(b) != "hours of it" {
		t.Fatalf("the clone's work is gone: %v", err)
	}
	if out := strings.Join(said, "\n"); !strings.Contains(out, filepath.Join(dir, "clone")) {
		t.Errorf("the sweep doesn't say where the work is:\n%s", out)
	}
}

// A brig.pid whose PID is alive but now another process's (its start
// time differs) is a dead brig's.
func TestSweepSeesAReusedBrigPID(t *testing.T) {
	d := paths.Dirs{State: testtmp.Short(t)}
	dir := staleDir(t, d, "20200101-000000-444444", deadPID(t))
	os.WriteFile(filepath.Join(dir, brigPIDFile), []byte(fmt.Sprintf("%d 1\n", os.Getpid())), 0o600)
	sweep(d, func(string, ...any) {})
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a session whose brig PID was reused is not swept: %v", err)
	}
}

// brig setup's own dirs, <State>/setup-*, are swept as sessions are: a
// dead setup's QEMU is killed when its command line names that dir's
// pidfile, and the dir goes; a live setup's is left alone.
func TestSweepSetupDirs(t *testing.T) {
	d := paths.Dirs{State: testtmp.Short(t)}
	dead := filepath.Join(d.State, "setup-1234")
	live := filepath.Join(d.State, "setup-5678")
	for _, dir := range []string{dead, live} {
		os.MkdirAll(dir, 0o700)
	}
	pf := filepath.Join(dead, "qemu.pid")
	q := startOwn(t, "/bin/sh", "-c", "sleep 30; :", "-pidfile", pf)
	os.WriteFile(filepath.Join(dead, brigPIDFile), []byte(fmt.Sprintf("%d\n", deadPID(t))), 0o600)
	os.WriteFile(pf, []byte(fmt.Sprintf("%d\n", q.Process.Pid)), 0o600)
	os.WriteFile(filepath.Join(live, brigPIDFile), []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600)

	var said []string
	sweep(d, func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) })
	for deadline := time.Now().Add(5 * time.Second); !zombieOrGone(q.Process.Pid); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the dead setup's QEMU was not killed")
		}
	}
	if _, err := os.Stat(dead); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the dead setup's dir is left: %v", err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Errorf("a live setup's dir went: %v", err)
	}
	if out := strings.Join(said, "\n"); !strings.Contains(out, "setup-1234") || strings.Contains(out, "setup-5678") {
		t.Errorf("reports:\n%s", out)
	}
}

// A setup whose brig was SIGKILLed leaves packer running, leading its own
// process group (its plugins and its QEMU in it). The sweep kills that
// group, once the recorded PID is still the packer that started then and
// leads its group; a PID that is now anything else is left alone.
func TestSweepKillsADeadSetupsPacker(t *testing.T) {
	d := paths.Dirs{State: testtmp.Short(t)}
	bin := t.TempDir()
	fake := filepath.Join(bin, "packer")
	if err := os.Symlink("/bin/sh", fake); err != nil {
		t.Fatal(err)
	}
	dead := filepath.Join(d.State, "setup-1111")
	other := filepath.Join(d.State, "setup-2222")
	for _, dir := range []string{dead, other} {
		os.MkdirAll(dir, 0o700)
		os.WriteFile(filepath.Join(dir, brigPIDFile), []byte(fmt.Sprintf("%d\n", deadPID(t))), 0o600)
	}
	childFile := filepath.Join(bin, "child")
	pk := startOwn(t, fake, "-c", "sleep 30 & echo $! > "+childFile+"; wait")
	var child int
	for deadline := time.Now().Add(5 * time.Second); child == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the fake packer started no child")
		}
		b, _ := os.ReadFile(childFile)
		child, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if err := pidfile.RecordPID(filepath.Join(dead, pidfile.PackerFile), pk.Process.Pid); err != nil {
		t.Fatal(err)
	}
	notPacker := startOwn(t, "/bin/sh", "-c", "sleep 30; :")
	pidfile.RecordPID(filepath.Join(other, pidfile.PackerFile), notPacker.Process.Pid)

	var said []string
	sweep(d, func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) })
	for deadline := time.Now().Add(5 * time.Second); !zombieOrGone(pk.Process.Pid) || !zombieOrGone(child); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the dead setup's packer group was not killed")
		}
	}
	if zombieOrGone(notPacker.Process.Pid) {
		t.Error("a process that isn't packer was killed")
	}
	if out := strings.Join(said, "\n"); !strings.Contains(out, "packer") {
		t.Errorf("reports:\n%s", out)
	}
}
