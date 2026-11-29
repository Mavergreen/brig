//go:build linux

package workspace

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-billy/v5"

	nfs "github.com/Mavergreen/brig/internal/third_party/go-nfs"
)

// A guest's SYMLINK carries a mode (10.9 sends one), which the server
// applies after creating the link. A symlink has no mode or times of its
// own on Linux, so applying them would act on its target: an EIO for a
// dangling link (made on the host, reported failed to the guest; found
// by hand in a real session) and a changed target otherwise.
func TestSymlinkAttributesLeaveTheTarget(t *testing.T) {
	root := t.TempDir()
	put(t, root, "target", "x")
	if err := os.Chmod(filepath.Join(root, "target"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Unix(1_000_000_000, 0)
	if err := os.Chtimes(filepath.Join(root, "target"), old, old); err != nil {
		t.Fatal(err)
	}
	fs := guarded(t, root, Folder{})
	mode := uint32(0o755)
	now := time.Now()
	sa := nfs.SetFileAttributes{SetMode: &mode, SetMtime: &now, SetAtime: &now}
	for link, to := range map[string]string{"dangling": "nowhere", "live": "target"} {
		if err := fs.Symlink(to, link); err != nil {
			t.Fatalf("symlink %s: %v", link, err)
		}
		if err := sa.Apply(fs.(billy.Change), fs, link); err != nil {
			t.Errorf("attributes on the new symlink %s: %v", link, err)
		}
	}
	fi, err := os.Stat(filepath.Join(root, "target"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 || !fi.ModTime().Equal(old) {
		t.Errorf("the link's attributes changed its target: %v %v", fi.Mode(), fi.ModTime())
	}
}

// A hard link to a symlink would carry its relative target to another
// directory, where it can lead out of the folder: a link made at depth
// 2 to ../../x is in the root, but hard-linked at the root it points two
// levels above. Link refuses any symlink; a file still links.
func TestLinkOfSymlinkRefused(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	put(t, root, "a/f", "x")
	fs := guarded(t, root, Folder{})
	linker := fs.(interface{ Link(string, string) error })
	if err := fs.Symlink("../../x", "a/b/l"); err != nil {
		t.Fatalf("symlink a/b/l -> ../../x: %v", err)
	}
	if err := fs.Rename("a/b/l", "l2"); err == nil {
		t.Error("rename moved the symlink out")
	}
	if err := linker.Link("a/b/l", "l3"); err == nil {
		t.Fatal("link made root/l3 -> ../../x")
	}
	if _, err := os.Lstat(filepath.Join(root, "l3")); !os.IsNotExist(err) {
		t.Fatalf("l3 exists: %v", err)
	}
	if err := linker.Link("a/f", "f2"); err != nil {
		t.Fatalf("link of a plain file: %v", err)
	}
	a, _ := os.Stat(filepath.Join(root, "a", "f"))
	b, _ := os.Stat(filepath.Join(root, "f2"))
	if !os.SameFile(a, b) {
		t.Error("f2 is not a hard link to a/f")
	}
}

// A directory made with mode 0 would lock the guest out of it, and stay
// in the user's folder unremovable without a chmod: mkdir keeps the
// owner's read and search bits, as Chmod does.
func TestMkdirKeepsOwnerReadSearch(t *testing.T) {
	root := t.TempDir()
	fs := guarded(t, root, Folder{})
	if err := fs.MkdirAll("z", 0); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"z"} {
		fi, err := os.Stat(filepath.Join(root, d))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o500 != 0o500 {
			t.Errorf("%s made with mode %v", d, fi.Mode().Perm())
		}
	}
	if err := os.RemoveAll(filepath.Join(root, "z")); err != nil {
		t.Errorf("the host can't remove it: %v", err)
	}
}
