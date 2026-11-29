package testtmp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The dir is under /tmp even when TMPDIR is long, and leaves room for a
// session dir and a socket in it.
func TestShortIgnoresTMPDIR(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), strings.Repeat("d", 60)))
	var dir string
	t.Run("inner", func(t *testing.T) {
		dir = Short(t)
		if !strings.HasPrefix(dir, "/tmp/") || len(dir) > 24 {
			t.Errorf("dir %q", dir)
		}
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			t.Errorf("stat %v", err)
		}
	})
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("%s left behind: %v", dir, err)
	}
}
