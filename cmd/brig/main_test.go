package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// brig --version prints the stamped version, or dev when unstamped.
func TestVersion(t *testing.T) {
	for _, arg := range []string{"--version", "version"} {
		var out, errb strings.Builder
		if code := command([]string{arg}, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "brig dev") || errb.Len() != 0 {
			t.Errorf("%s: exit %d, out %q, err %q", arg, code, out.String(), errb.String())
		}
	}
	saved := version
	defer func() { version = saved }()
	version = "20261128.1"
	var out strings.Builder
	if command([]string{"--version"}, &out, &out); out.String() != "brig 20261128.1\n" {
		t.Errorf("stamped: %q", out.String())
	}
}

// The release build's -ldflags -X main.version reaches --version.
func TestVersionStampedByLdflags(t *testing.T) {
	if testing.Short() {
		t.Skip("builds brig")
	}
	bin := filepath.Join(t.TempDir(), "brig")
	b := exec.Command("go", "build", "-trimpath", "-ldflags", "-X main.version=20991231.7", "-o", bin, ".")
	if out, err := b.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err := exec.Command(bin, "--version").Output()
	if err != nil || string(out) != "brig 20991231.7\n" {
		t.Fatalf("%q, %v", out, err)
	}
}
