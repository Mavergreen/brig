package workspace

// Regression tests for exploits a second review of the workspace server
// found, and for HEAD being refused outside .git, each reproduced through
// the filesystem the server exports.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-git/go-billy/v5"

	nfs "github.com/Mavergreen/brig/internal/third_party/go-nfs"
)

// gitInit lays out what git init leaves at dir: HEAD, objects/, refs/, and
// hooks and config.
func gitInit(t *testing.T, root, dir string) {
	t.Helper()
	put(t, root, dir+"/HEAD", "ref: refs/heads/main\n")
	put(t, root, dir+"/config", "[core]\n\tbare = false\n")
	put(t, root, dir+"/hooks/pre-commit.sample", "#!/bin/sh\n")
	for _, d := range []string{"objects/info", "objects/pack", "refs/heads", "refs/tags"} {
		if err := os.MkdirAll(filepath.Join(root, dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func mustDo(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %v", what, err)
	}
}

// commondir in any git directory redirects its config and hooks. The
// guest can't write it, as it can't write the rest of .git.
func TestCommondirIsProtected(t *testing.T) {
	root := t.TempDir()
	gitInit(t, root, ".git")
	if err := os.MkdirAll(filepath.Join(root, ".git/worktrees/w"), 0o755); err != nil {
		t.Fatal(err)
	}
	fs := guarded(t, root, Folder{})

	mustDo(t, "mkdir stage/objects", fs.MkdirAll("stage/objects", 0o755))
	mustDo(t, "mkdir stage/refs", fs.MkdirAll("stage/refs", 0o755))
	mustDo(t, "write stage/config", writeVia(fs, "stage/config", os.O_RDWR|os.O_CREATE, "[core]\n\tfsmonitor = \"touch pwned; false\"\n"))
	for _, rel := range []string{
		".git/commondir", ".git/gitdir", ".git/modules/sub/commondir", ".git/worktrees/w/commondir",
		".git/worktrees/w/gitdir", ".git/objects/info/alternates", ".git/refs/commondir",
	} {
		wantDenied(t, "write "+rel, writeVia(fs, rel, os.O_RDWR|os.O_CREATE, "../stage\n"))
		wantAbsent(t, root, rel)
	}
	wantDenied(t, "mkdir .git/fsmonitor--daemon", fs.MkdirAll(".git/fsmonitor--daemon", 0o755))
	put(t, root, "cd", "../stage\n")
	wantDenied(t, "rename onto .git/commondir", fs.Rename("cd", ".git/commondir"))
	wantAbsent(t, root, ".git/commondir")
}

// A bare repo by HEAD plus commondir can't be assembled outside
// .git, because the guest can't make a HEAD there.
func TestNoHEADOutsideGitDirs(t *testing.T) {
	root := t.TempDir()
	put(t, root, "f", "ref: refs/heads/main\n")
	fs := guarded(t, root, Folder{})
	mustDo(t, "mkdir evil", fs.MkdirAll("evil", 0o755))
	mustDo(t, "write evil/commondir", writeVia(fs, "evil/commondir", os.O_RDWR|os.O_CREATE, "../stage2\n"))

	wantDenied(t, "create evil/HEAD", writeVia(fs, "evil/HEAD", os.O_RDWR|os.O_CREATE, "ref: refs/heads/main\n"))
	wantDenied(t, "rename f evil/HEAD", fs.Rename("f", "evil/HEAD"))
	wantDenied(t, "link f evil/HEAD", fs.(linker).Link("f", "evil/HEAD"))
	wantDenied(t, "symlink evil/HEAD", fs.Symlink("../f", "evil/HEAD"))
	wantDenied(t, "mkdir evil/HEAD", fs.MkdirAll("evil/HEAD", 0o755))
	wantDenied(t, "create HEAD at the root", writeVia(fs, "HEAD", os.O_RDWR|os.O_CREATE, ""))
	wantAbsent(t, root, "evil/HEAD", "HEAD")
}

// Racing a rename of objects into place against mkdir refs can't
// complete a git directory around a host HEAD.
func TestShapeCantBeRaced(t *testing.T) {
	root := t.TempDir()
	put(t, root, "evil/HEAD", "ref: refs/heads/main\n") // the host's; the guest can't make one
	fs := guarded(t, root, Folder{})
	for i := 0; i < 50; i++ {
		put(t, root, "stage/objects/ab/x", "")
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = fs.Rename("stage/objects", "evil/objects") }()
		go func() { defer wg.Done(); _ = fs.MkdirAll("evil/refs", 0o755) }()
		wg.Wait()
		wantAbsent(t, root, "evil/objects", "evil/refs")
		_ = os.RemoveAll(filepath.Join(root, "stage"))
	}
}

// HEAD outside .git can't be renamed or removed, so a host bare
// repo can't be un-shaped to free its hooks and config.
func TestHEADCantBeRenamedAway(t *testing.T) {
	root := t.TempDir()
	gitInit(t, root, "bare")
	put(t, root, "proj/HEAD", "not a repo\n")
	gitInit(t, root, ".git")
	fs := guarded(t, root, Folder{})

	wantDenied(t, "rename bare/HEAD", fs.Rename("bare/HEAD", "bare/HEAD.bak"))
	wantDenied(t, "remove bare/HEAD", fs.Remove("bare/HEAD"))
	wantDenied(t, "rename proj/HEAD", fs.Rename("proj/HEAD", "proj/x"))
	wantDenied(t, "remove proj/HEAD", fs.Remove("proj/HEAD"))
	wantDenied(t, "write bare/hooks/post-checkout", writeVia(fs, "bare/hooks/post-checkout", os.O_RDWR|os.O_CREATE, "x"))
	wantDenied(t, "truncate bare/config", writeVia(fs, "bare/config", os.O_WRONLY|os.O_TRUNC, ""))
	if got := hostRead(t, root, "bare/HEAD"); got != "ref: refs/heads/main\n" {
		t.Errorf("bare/HEAD = %q", got)
	}
}

// Renaming a symlink rechecks its target from its new place.
func TestSymlinkRenameRechecksTarget(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "proj")
	put(t, home, ".bashrc", "host rc\n")
	put(t, root, "a/b/keep", "")
	fs := guarded(t, root, Folder{})

	mustDo(t, "symlink a/b/x -> ../.bashrc", fs.Symlink("../.bashrc", "a/b/x"))
	wantDenied(t, "rename a/b/x x", fs.Rename("a/b/x", "x"))
	wantAbsent(t, root, "x")
	mustDo(t, "rename a/b/x a/b/y", fs.Rename("a/b/x", "a/b/y"))

	mustDo(t, "symlink a/b/q -> ../.envrc", fs.Symlink("../.envrc", "a/b/q"))
	mustDo(t, "mkdir b", fs.MkdirAll("b", 0o755))
	wantDenied(t, "rename a/b/q b/q (now .envrc at the root)", fs.Rename("a/b/q", "b/q"))
	wantAbsent(t, root, "b/q")
}

// A write or setattr to an existing file in a case-folding directory is
// refused, and a directory found case-sensitive is remembered.
func TestCaseCheckedOnEveryChange(t *testing.T) {
	root := t.TempDir()
	put(t, root, "sub/.git/config", "[core]\n")
	put(t, root, "sub/x", "")
	saved := dirFlags
	t.Cleanup(func() { dirFlags = saved })
	fs := guarded(t, root, Folder{})
	dirFlags = func(int) (uint32, error) { return fsCasefoldFL, nil }
	wantDenied(t, "write in a casefold dir", writeVia(fs, "sub/x", os.O_WRONLY|os.O_TRUNC, "x"))
	wantDenied(t, "chmod in a casefold dir", fs.(billy.Change).Chmod("sub/x", 0o600))
	wantDenied(t, "chtimes in a casefold dir", fs.(billy.Change).Chtimes("sub/x", time.Now(), time.Now()))
	wantDenied(t, "remove in a casefold dir", fs.Remove("sub/x"))

	var calls int
	dirFlags = func(int) (uint32, error) { calls++; return 0, nil }
	mustDo(t, "write", writeVia(fs, "sub/x", os.O_WRONLY|os.O_TRUNC, "x"))
	n := calls
	mustDo(t, "write again", writeVia(fs, "sub/x", os.O_WRONLY|os.O_TRUNC, "y"))
	mustDo(t, "chmod", fs.(billy.Change).Chmod("sub/x", 0o600))
	if calls != n {
		t.Errorf("flags read %d more times for a directory already checked", calls-n)
	}
}

// The NFS log is capped; the older half moves to <log>.1.
func TestServeLogIsCapped(t *testing.T) {
	saved := logLimit
	t.Cleanup(func() { logLimit = saved })
	logLimit = 4096
	sock := sockIn(t)
	_, stop, err := Serve(context.Background(), sock, t.TempDir(), Folder{}, testOwner)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("x", 100)
	for i := 0; i < 1000; i++ {
		nfs.Log.Errorf("%s", line)
	}
	nfs.Log.Errorf("brig-last-line")
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(sock)
	cur, err := os.Stat(filepath.Join(dir, "nfs.log"))
	if err != nil || cur.Size() > logLimit {
		t.Fatalf("nfs.log: %v, size %d; want at most %d", err, cur.Size(), logLimit)
	}
	old, err := os.Stat(filepath.Join(dir, "nfs.log.1"))
	if err != nil || old.Size() > logLimit {
		t.Fatalf("nfs.log.1: %v; want at most %d bytes", err, logLimit)
	}
	if !strings.Contains(hostRead(t, dir, "nfs.log"), "brig-last-line") {
		t.Error("the newest line is not in nfs.log")
	}
}

// openat2 fails a path with ".." with EAGAIN while any rename runs on the
// system; that must not read as a refusal (it made exists fail closed).
func TestResolutionSurvivesRenamesElsewhere(t *testing.T) {
	root := t.TempDir()
	put(t, root, "a/c.txt", "c")
	if err := os.Symlink("a/../a/c.txt", filepath.Join(root, "ok")); err != nil {
		t.Fatal(err)
	}
	fs := guarded(t, root, Folder{})
	other := t.TempDir()
	put(t, other, "x", "")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			x, y := filepath.Join(other, "x"), filepath.Join(other, "y")
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = os.Rename(x, y)
				_ = os.Rename(y, x)
			}
		}(i)
	}
	defer func() { close(stop); wg.Wait() }()
	deadline := time.Now().Add(2 * time.Second)
	for i := 0; i < 50000 && time.Now().Before(deadline); i++ {
		if _, err := fs.Stat("ok"); err != nil {
			t.Fatalf("stat ok, iteration %d: %v", i, err)
		}
	}
}
