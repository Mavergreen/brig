//go:build linux

package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A temp file swapped for a symlink between brig's write and its rename
// (a concurrent session's guest, through the shared history) is caught:
// what the rename put at dst is not the file brig wrote, so it is removed
// and the start fails.
func TestWriteAtomicCatchesASwappedTemp(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "evil.toml"), []byte("notify = [\"evil\"]\n"), 0o600)
	dst := filepath.Join(dir, "config.toml")
	saved := beforeRename
	defer func() { beforeRename = saved }()
	beforeRename = func(tmp string) {
		os.Remove(tmp)
		os.Symlink("evil.toml", tmp)
	}
	err := writeAtomic(dst, []byte("brig's\n"), 0o600)
	if err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		t.Errorf("the swapped-in link is still at %s: %v", dst, err)
	}
	beforeRename = func(string) {}
	if err := writeAtomic(dst, []byte("brig's\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(dst); !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode())
	}
}
