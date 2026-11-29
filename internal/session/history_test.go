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
	pinned := false
	beforeRename = func(tmp string) {
		pinned = heldOpen(t, tmp)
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
	// The check compares inodes, and a filesystem that hands a freed
	// inode straight back (ext4) would give the link the temp file's:
	// brig holds the file open, so its inode can't be freed.
	if !pinned {
		t.Error("the temp file was not held open across the rename")
	}
	beforeRename = func(string) {}
	if err := writeAtomic(dst, []byte("brig's\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(dst); !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode())
	}
}

// heldOpen says whether this process has path's file open.
func heldOpen(t *testing.T, path string) bool {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("no /proc/self/fd: %v", err)
	}
	for _, fd := range fds {
		if o, err := os.Stat(filepath.Join("/proc/self/fd", fd.Name())); err == nil && os.SameFile(o, fi) {
			return true
		}
	}
	return false
}
