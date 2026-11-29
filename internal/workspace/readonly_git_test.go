//go:build linux

package workspace

// .git is read-only to the guest. Every path at or under a .git
// directory, and every path in a directory holding HEAD (a git directory by
// shape), is refused for every change. Nothing named .git can be made.

import (
	"os"
	"testing"
	"time"

	"github.com/go-git/go-billy/v5"
)

// protectedGitDirs are the git directories TestDotGitIsReadOnly lays out: the repo's,
// a submodule's, a linked worktree's, a nested repo's, and a bare repo found
// by shape.
var protectedGitDirs = []string{".git", ".git/modules/m", ".git/worktrees/w", "sub/.git", "bare"}

// protectedGitFiles are what git writes in a session, and every file the reviews
// found host git trusting: commondir, the index, objects, the rebase,
// am and sequencer state, rerere, replace refs and shallow (and the
// smaller ones: BISECT_START, gc.log, a submodule's refs/shallow).
var protectedGitFiles = []string{
	"index.lock", "index", "objects/ab/0123", "objects/ab/tmp_obj_x", "objects/pack/pack-1.pack",
	"objects/info/commit-graph", "objects/info/alternates", "refs/heads/main", "refs/heads/new", "HEAD.lock",
	"packed-refs", "COMMIT_EDITMSG", "MERGE_HEAD", "BISECT_START", "gc.log", "shallow", "refs/shallow",
	"logs/shallow", "commondir", "gitdir", "config", "hooks/pre-commit", "info/attributes",
	"rebase-merge/git-rebase-todo", "rebase-apply/gpg_sign_opt", "sequencer/opts", "rr-cache/ab/postimage",
	"refs/replace/0123",
}

func TestDotGitIsReadOnly(t *testing.T) {
	root := t.TempDir()
	for _, g := range protectedGitDirs {
		gitInit(t, root, g)
		put(t, root, g+"/index", "orig")
		put(t, root, g+"/objects/ab/0123", "orig")
		put(t, root, g+"/refs/heads/main", "orig")
	}
	put(t, root, "x", "x\n")
	put(t, root, "stage/hooks/pre-commit", "#!/bin/sh\n")
	fs := guarded(t, root, Folder{})
	ch := fs.(billy.Change)
	ln := fs.(linker)
	for _, g := range protectedGitDirs {
		for _, rel := range protectedGitFiles {
			p := g + "/" + rel
			wantDenied(t, "write "+p, writeVia(fs, p, os.O_RDWR|os.O_CREATE, "x"))
		}
		for _, d := range []string{"objects/cd", "refs/tmp", "rebase-merge", "modules/n"} {
			wantDenied(t, "mkdir "+g+"/"+d, fs.MkdirAll(g+"/"+d, 0o755))
		}
		wantDenied(t, "truncate "+g+"/index", writeVia(fs, g+"/index", os.O_WRONLY|os.O_TRUNC, ""))
		wantDenied(t, "rename within "+g, fs.Rename(g+"/refs/heads/main", g+"/refs/heads/other"))
		wantDenied(t, "rename into "+g, fs.Rename("x", g+"/index"))
		wantDenied(t, "rename out of "+g, fs.Rename(g+"/index", "y"))
		wantDenied(t, "rename a directory into "+g, fs.Rename("stage", g+"/modules/evil"))
		wantDenied(t, "remove "+g+"/index", fs.Remove(g+"/index"))
		wantDenied(t, "remove an object in "+g, fs.Remove(g+"/objects/ab/0123"))
		wantDenied(t, "chmod "+g+"/index", ch.Chmod(g+"/index", 0o600))
		wantDenied(t, "chtimes "+g+"/HEAD", ch.Chtimes(g+"/HEAD", time.Unix(0, 0), time.Unix(0, 0)))
		wantDenied(t, "link into "+g, ln.Link("x", g+"/l"))
		wantDenied(t, "link out of "+g, ln.Link(g+"/index", "y"))
		wantDenied(t, "symlink in "+g, fs.Symlink("HEAD", g+"/l"))
		wantDenied(t, "rename "+g, fs.Rename(g, "moved"))
		for _, rel := range []string{"index", "objects/ab/0123", "refs/heads/main"} {
			if got := hostRead(t, root, g+"/"+rel); got != "orig" {
				t.Errorf("host %s/%s = %q", g, rel, got)
			}
		}
		wantAbsent(t, root, g+"/index.lock", g+"/objects/cd", g+"/refs/heads/new", g+"/l", g+"/refs/heads/other")
	}
	wantAbsent(t, root, "y", "moved")
	if _, err := os.Stat(root + "/stage/hooks/pre-commit"); err != nil {
		t.Errorf("stage moved: %v", err)
	}
	if got := hostRead(t, root, "x"); got != "x\n" {
		t.Errorf("host x = %q", got)
	}
}

// Nothing named .git can be made anywhere, as a file, directory,
// symlink or link, nor renamed to; one made on the host can't be changed.
func TestNothingNamedDotGit(t *testing.T) {
	root := t.TempDir()
	put(t, root, "host/.git", "gitdir: /somewhere\n") // made on the host
	put(t, root, "gitdirfile", "gitdir: ../evil\n")
	put(t, root, "evil/hooks/pre-commit", "#!/bin/sh\n")
	put(t, root, "sub/README", "")
	fs := guarded(t, root, Folder{})
	ln := fs.(linker)

	wantDenied(t, "create sub/.git", writeVia(fs, "sub/.git", os.O_RDWR|os.O_CREATE|os.O_EXCL, "gitdir: ../evil\n"))
	wantDenied(t, "mkdir sub/.git", fs.MkdirAll("sub/.git", 0o755))
	wantDenied(t, "mkdir -p new/.git/objects", fs.MkdirAll("new/.git/objects", 0o755))
	wantDenied(t, "mkdir .git at the root", fs.MkdirAll(".git", 0o755))
	wantDenied(t, "symlink sub/.git -> ../evil", fs.Symlink("../evil", "sub/.git"))
	wantDenied(t, "link gitdirfile sub/.git", ln.Link("gitdirfile", "sub/.git"))
	wantDenied(t, "rename gitdirfile onto sub/.git", fs.Rename("gitdirfile", "sub/.git"))
	wantDenied(t, "rename a directory to sub/.git", fs.Rename("evil", "sub/.git"))
	wantDenied(t, "write host/.git", writeVia(fs, "host/.git", os.O_WRONLY|os.O_TRUNC, "gitdir: ../evil\n"))
	wantDenied(t, "remove host/.git", fs.Remove("host/.git"))
	wantDenied(t, "rename host/.git", fs.Rename("host/.git", "host/x"))
	if got := hostRead(t, root, "host/.git"); got != "gitdir: /somewhere\n" {
		t.Errorf("host/.git = %q", got)
	}
	wantAbsent(t, root, "sub/.git", "new", ".git", "host/x")
}

// ACCESS reports nothing in a git directory as writable, so the 10.9
// client's open() fails up front instead of a buffered write being lost at
// close. The folders around it stay writable.
func TestAccessShowsGitReadOnly(t *testing.T) {
	root := t.TempDir()
	gitInit(t, root, ".git")
	gitInit(t, root, "sub/.git")
	gitInit(t, root, "bare")
	put(t, root, ".git/index", "")
	put(t, root, "sub/x", "")
	fs := guarded(t, root, Folder{}).(*guardedFS)
	const all, change = 0x3f, 0x4 | 0x8 | 0x10
	for _, p := range []string{".git", ".git/index", ".git/objects", ".git/refs/heads", ".git/HEAD", "sub/.git",
		"sub/.git/refs", "bare", "bare/refs", "bare/HEAD", ".envrc", ".vscode"} {
		if got := fs.FilterAccess(p, all); got&change != 0 {
			t.Errorf("ACCESS %s = %#x, want no MODIFY, EXTEND or DELETE", p, got)
		}
	}
	for _, p := range []string{"", "sub", "sub/x"} {
		if got := fs.FilterAccess(p, all); got != all {
			t.Errorf("ACCESS %q = %#x, want %#x", p, got, all)
		}
	}
}

// A directory is a git directory by shape only with HEAD, objects/ and
// refs/, as git requires. A lone HEAD leaves its folder writable, but the
// guest can't complete the shape around it: no objects or refs may be
// made or renamed in beside a HEAD, nor a host one removed or renamed away.
func TestLoneHEADIsNotARepo(t *testing.T) {
	root := t.TempDir()
	put(t, root, "HEAD", "a plain file\n") // the host's
	put(t, root, "stage/objects/ab/x", "")
	put(t, root, "stage/refs/heads/main", "")
	put(t, root, "half/HEAD", "ref: refs/heads/main\n")
	put(t, root, "half/objects/info/x", "")
	fs := guarded(t, root, Folder{})

	mustDo(t, "write a.txt", writeVia(fs, "a.txt", os.O_RDWR|os.O_CREATE, "a"))
	mustDo(t, "mkdir src", fs.MkdirAll("src", 0o755))
	mustDo(t, "write src/x", writeVia(fs, "src/x", os.O_RDWR|os.O_CREATE, "x"))
	mustDo(t, "rename src/x src/y", fs.Rename("src/x", "src/y"))
	mustDo(t, "write in half/objects", writeVia(fs, "half/objects/info/x", os.O_WRONLY|os.O_TRUNC, "y"))

	wantDenied(t, "mkdir objects beside HEAD", fs.MkdirAll("objects", 0o755))
	wantDenied(t, "mkdir -p refs/heads beside HEAD", fs.MkdirAll("refs/heads", 0o755))
	wantDenied(t, "create a file named refs beside HEAD", writeVia(fs, "refs", os.O_RDWR|os.O_CREATE, ""))
	wantDenied(t, "symlink objects beside HEAD", fs.Symlink("stage/objects", "objects"))
	wantDenied(t, "rename a directory named objects in beside HEAD", fs.Rename("stage/objects", "objects"))
	wantDenied(t, "rename stage/refs to refs beside HEAD", fs.Rename("stage/refs", "refs"))
	wantDenied(t, "mkdir half/refs", fs.MkdirAll("half/refs", 0o755))
	wantDenied(t, "rename half/objects away", fs.Rename("half/objects", "half/o"))
	wantDenied(t, "remove host objects beside HEAD", fs.Remove("half/objects"))
	wantAbsent(t, root, "objects", "refs", "half/refs", "half/o")

	// With all three present it is a repo, read-only throughout.
	put(t, root, "bare/HEAD", "ref: refs/heads/main\n")
	put(t, root, "bare/objects/ab/x", "orig")
	put(t, root, "bare/refs/heads/main", "orig")
	wantDenied(t, "write in a bare repo", writeVia(fs, "bare/refs/heads/main", os.O_WRONLY|os.O_TRUNC, "x"))
	wantDenied(t, "mkdir in a bare repo", fs.MkdirAll("bare/hooks", 0o755))
	wantDenied(t, "write an object in a bare repo", writeVia(fs, "bare/objects/ab/x", os.O_WRONLY|os.O_TRUNC, "x"))
	if got := hostRead(t, root, "bare/refs/heads/main"); got != "orig" {
		t.Errorf("host bare/refs/heads/main = %q", got)
	}
}

// Git takes a directory with HEAD and commondir as a git
// directory, with objects, refs, config and hooks from where commondir
// points. So commondir is refused beside a HEAD, and HEAD with commondir is
// a git directory by shape.
func TestNoCommondirBesideHEAD(t *testing.T) {
	root := t.TempDir()
	put(t, root, "d/HEAD", "ref: refs/heads/main\n") // the host's, without objects or refs
	put(t, root, "cd", "../stage\n")
	fs := guarded(t, root, Folder{})
	ln := fs.(linker)

	mustDo(t, "mkdir stage/objects", fs.MkdirAll("stage/objects", 0o755))
	mustDo(t, "mkdir stage/refs/heads", fs.MkdirAll("stage/refs/heads", 0o755))
	mustDo(t, "write stage/config", writeVia(fs, "stage/config", os.O_RDWR|os.O_CREATE, "[core]\n\tfsmonitor = \"touch pwned; false\"\n"))
	wantDenied(t, "write d/commondir", writeVia(fs, "d/commondir", os.O_RDWR|os.O_CREATE, "../stage\n"))
	wantDenied(t, "rename onto d/commondir", fs.Rename("cd", "d/commondir"))
	wantDenied(t, "link d/commondir", ln.Link("cd", "d/commondir"))
	wantDenied(t, "symlink d/commondir", fs.Symlink("../cd", "d/commondir"))
	wantDenied(t, "mkdir d/commondir", fs.MkdirAll("d/commondir", 0o755))
	wantAbsent(t, root, "d/commondir")

	// One the host made: the pair is a git directory, read-only throughout.
	put(t, root, "h/HEAD", "ref: refs/heads/main\n")
	put(t, root, "h/commondir", "../stage\n")
	wantDenied(t, "write h/config", writeVia(fs, "h/config", os.O_RDWR|os.O_CREATE, "x"))
	wantDenied(t, "remove h/commondir", fs.Remove("h/commondir"))
	wantDenied(t, "rename h/commondir", fs.Rename("h/commondir", "h/x"))
	wantAbsent(t, root, "h/config", "h/x")
}

// A guest chmod can't lock the export, or a directory in
// it, against the server's own checks. The root's mode can't change, and
// no directory may lose its owner's read or search bit.
func TestNoChmodLockout(t *testing.T) {
	root := t.TempDir()
	put(t, root, "d/x", "")
	put(t, root, "f", "")
	if err := os.Symlink(".", root+"/self"); err != nil {
		t.Fatal(err)
	}
	ch := guarded(t, root, Folder{}).(billy.Change)
	for _, name := range []string{"", ".", "/", "self"} {
		wantDenied(t, "chmod the root as "+name, ch.Chmod(name, 0o000))
	}
	for _, mode := range []os.FileMode{0o000, 0o300, 0o600, 0o055} {
		wantDenied(t, "chmod d "+mode.String(), ch.Chmod("d", mode))
	}
	mustDo(t, "chmod d 0700", ch.Chmod("d", 0o700))
	mustDo(t, "chmod d 0555", ch.Chmod("d", 0o555))
	mustDo(t, "chmod d 0755", ch.Chmod("d", 0o755))
	mustDo(t, "chmod a file 0000", ch.Chmod("f", 0o000))
	mustDo(t, "write in d", writeVia(guarded(t, root, Folder{}), "d/x", os.O_WRONLY|os.O_TRUNC, "x"))
}
