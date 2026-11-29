package pidfile

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestRead(t *testing.T) {
	dir := t.TempDir()
	for body, want := range map[string]int{"123\n": 123, " 42 ": 42, "": 0, "x": 0, "-5": 0, "0": 0} {
		p := filepath.Join(dir, "pid")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := Read(p); got != want {
			t.Errorf("Read(%q) = %d, want %d", body, got, want)
		}
	}
	if got := Read(filepath.Join(dir, "none")); got != 0 {
		t.Errorf("Read(missing) = %d", got)
	}
}

func TestAlive(t *testing.T) {
	if !Alive(os.Getpid()) {
		t.Error("this process is not alive")
	}
	if Alive(1 << 30) {
		t.Error("an impossible PID is alive")
	}
}

// A recorded process carries its start time, so a PID that a later
// process reuses no longer reads as running.
func TestRecordAndRunning(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "brig.pid")
	if err := Record(p); err != nil {
		t.Fatal(err)
	}
	if got := Read(p); got != os.Getpid() {
		t.Errorf("Read of a record = %d, want %d", got, os.Getpid())
	}
	if pid, ok := Running(p); !ok || pid != os.Getpid() {
		t.Errorf("Running = %d, %v; want this process", pid, ok)
	}
	// this PID, but another start time: a reused PID
	os.WriteFile(p, []byte(strconv.Itoa(os.Getpid())+" 1\n"), 0o600)
	if _, ok := Running(p); ok {
		t.Error("a reused PID reads as running")
	}
	// an older record without a start time goes by the PID
	os.WriteFile(p, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
	if _, ok := Running(p); !ok {
		t.Error("a PID-only record of a live process reads as not running")
	}
	if _, ok := Running(filepath.Join(dir, "none")); ok {
		t.Error("a missing record reads as running")
	}
}
