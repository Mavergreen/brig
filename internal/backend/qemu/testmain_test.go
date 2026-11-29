//go:build !vm

package qemu

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain stubs every host program the unit tests could reach (ssh, scp,
// sudo, shutdown, QEMU) first on PATH for the whole package, so a test that
// forgets fakeTools still runs no real one. The vm build, which boots a real
// guest, leaves PATH alone.
func TestMain(m *testing.M) {
	if os.Getenv("FAKE_QEMU_LOG") != "" && fakeMain != nil {
		flag.Parse()
		os.Exit(fakeMain())
	}
	dir, err := os.MkdirTemp("", "brig-stubs-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := writeStubs(dir, stubbed); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// fakeMain, when a test file sets it, is what this binary does when run
// as the fake QEMU (FAKE_QEMU_LOG set) instead of the tests.
var fakeMain func() int

// mustBeStubbed are the programs a unit test could reach, plus the names
// that would harm the host if a test ever ran them for real.
var mustBeStubbed = []string{
	"ssh", "scp", "sudo", "qemu-img", "qemu-system-x86_64",
	"shutdown", "reboot", "halt", "poweroff", "systemctl", "kill", "date",
}

// Every one of them resolves, and to a stub.
func TestNoRealToolsReachable(t *testing.T) {
	for _, name := range mustBeStubbed {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Errorf("%s: no stub on PATH (%v)", name, err)
			continue
		}
		if !strings.HasPrefix(filepath.Base(filepath.Dir(p)), "brig-stubs-") {
			t.Errorf("%s resolves to %s, not a stub", name, p)
		}
	}
}
