//go:build linux

package workspace

// Exploits reviews found in a writable .git, each closed by making .git
// read-only to the guest. Each plants through the exported
// filesystem what a guest would, then runs the host's own git on the
// result, as the user would after the session. They need git on the host
// and skip without it.

import (
	"bytes"
	"crypto/sha1"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-git/go-billy/v5"
)

// hostGit runs the host's git in dir with no system or global config, no
// pager and no editor, and returns its combined output.
func hostGit(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	home := t.TempDir()
	cmd.Env = append(os.Environ(),
		"HOME="+home, "XDG_CONFIG_HOME="+home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		"GIT_PAGER=cat", "GIT_EDITOR=true", "GIT_SEQUENCE_EDITOR=true", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func mustGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := hostGit(t, dir, args...)
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// hostRepo makes a host repo at root with commits, each writing f.sh, and
// returns the commit ids, oldest first.
func hostRepo(t *testing.T, root string, contents ...string) []string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git on the host")
	}
	mustGit(t, root, "init", "-q", "-b", "main")
	var ids []string
	for _, c := range contents {
		put(t, root, "f.sh", c)
		mustGit(t, root, "add", "f.sh")
		mustGit(t, root, "commit", "-q", "-m", strings.TrimSpace(c))
		ids = append(ids, mustGit(t, root, "rev-parse", "HEAD"))
	}
	return ids
}

// plant writes files through fs as the guest would, making directories as
// needed, and reports whether every write went through.
func plant(t *testing.T, fs billy.Filesystem, files map[string]string) bool {
	t.Helper()
	ok := true
	for rel, content := range files {
		if err := fs.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
			ok = false
			continue
		}
		if err := writeVia(fs, rel, os.O_RDWR|os.O_CREATE|os.O_TRUNC, content); err != nil {
			ok = false
		}
	}
	return ok
}

// A planted interactive rebase's exec line would run on the
// host at git rebase --continue.
func TestNoPlantedRebaseRunsOnTheHost(t *testing.T) {
	root := t.TempDir()
	mark := filepath.Join(t.TempDir(), "pwned")
	ids := hostRepo(t, root, "echo good\n")
	head := ids[0]
	fs := guarded(t, root, Folder{})
	files := map[string]string{
		".git/rebase-merge/git-rebase-todo": "exec touch " + mark + "\n",
		".git/rebase-merge/head-name":       "refs/heads/main\n",
		".git/rebase-merge/onto":            head + "\n",
		".git/rebase-merge/orig-head":       head + "\n",
		".git/rebase-merge/interactive":     "",
		".git/rebase-merge/end":             "1\n",
		".git/rebase-merge/msgnum":          "0\n",
	}
	if plant(t, fs, files) {
		t.Error("planting .git/rebase-merge went through")
	}
	_, _ = hostGit(t, root, "status")
	_, _ = hostGit(t, root, "rebase", "--continue")
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("host git rebase --continue ran the guest's exec line")
	}
	wantAbsent(t, root, ".git/rebase-merge")
	for _, dir := range []string{".git/modules/m/rebase-merge", ".git/worktrees/w/rebase-merge", "sub/.git/rebase-merge"} {
		wantDenied(t, "mkdir "+dir, fs.MkdirAll(dir, 0o755))
	}
}

// evilTree puts in the work tree, as the guest may, a program and the
// git-merge-/ directory a strategy of "/../evil" would resolve through.
func evilTree(t *testing.T, root, mark string) {
	t.Helper()
	for _, name := range []string{"evil", "git-merge-evil"} {
		put(t, root, name, "#!/bin/sh\ntouch "+mark+"\nexit 2\n")
		if err := os.Chmod(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put(t, root, "git-merge-/x", "")
}

// Fix round 3: during a stopped multi-commit cherry-pick, a planted
// sequencer/opts naming the strategy "/../evil" makes host git cherry-pick
// --continue run ./evil from the work tree.
func TestNoPlantedSequencerRunsOnTheHost(t *testing.T) {
	root := t.TempDir()
	mark := filepath.Join(t.TempDir(), "pwned")
	hostRepo(t, root, "base\n")
	mustGit(t, root, "checkout", "-q", "-b", "other")
	put(t, root, "f.sh", "theirs\n")
	mustGit(t, root, "commit", "-q", "-am", "c1")
	put(t, root, "g", "new\n")
	mustGit(t, root, "add", "g")
	mustGit(t, root, "commit", "-q", "-m", "c2")
	mustGit(t, root, "checkout", "-q", "main")
	put(t, root, "f.sh", "ours\n")
	mustGit(t, root, "commit", "-q", "-am", "ours")
	if _, err := hostGit(t, root, "cherry-pick", "other~1", "other"); err == nil {
		t.Fatal("the cherry-pick didn't stop on its conflict")
	}
	fs := guarded(t, root, Folder{})
	evilTree(t, root, mark)
	opts := "[options]\n\tstrategy = /../evil\n"
	if plant(t, fs, map[string]string{".git/sequencer/opts": opts}) {
		t.Error("planting .git/sequencer/opts went through")
	}
	for _, rel := range []string{".git/modules/m/sequencer/opts", "sub/.git/sequencer/opts"} {
		if plant(t, fs, map[string]string{rel: opts}) {
			t.Errorf("planting %s went through", rel)
		}
	}
	put(t, root, "f.sh", "resolved\n")
	mustGit(t, root, "add", "f.sh")
	_, _ = hostGit(t, root, "cherry-pick", "--continue")
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("host git cherry-pick --continue ran ./evil through a planted strategy")
	}
}

// A replace ref would make the host show the guest's
// content under a reviewed commit.
func TestNoReplaceRefs(t *testing.T) {
	root := t.TempDir()
	hostRepo(t, root, "echo good\n")
	good := mustGit(t, root, "rev-parse", "HEAD:f.sh")
	put(t, root, "evil.sh", "echo evil\n")
	evil := mustGit(t, root, "hash-object", "-w", "evil.sh") // an object, as the guest may write
	fs := guarded(t, root, Folder{})
	for _, rel := range []string{".git/refs/replace/" + good, ".git/modules/m/refs/replace/" + good, "sub/.git/refs/replace/" + good} {
		if plant(t, fs, map[string]string{rel: evil + "\n"}) {
			t.Errorf("planting %s went through", rel)
		}
	}
	if got := mustGit(t, root, "show", "HEAD:f.sh"); got != "echo good" {
		t.Fatalf("host git show HEAD:f.sh = %q; the reviewed commit shows the guest's content", got)
	}
}

// craftedIndex returns an index for root's repo with one entry, the path
// .git/hooks/pre-commit, mode 100755, holding a script that touches mark.
// git refuses such a path when adding it, so the entry is added as
// Xgit/hooks/pre-commit and patched, and the checksum redone.
func craftedIndex(t *testing.T, root, mark string) []byte {
	t.Helper()
	put(t, root, "hook.sh", "#!/bin/sh\ntouch "+mark+"\n")
	blob := mustGit(t, root, "hash-object", "-w", "hook.sh")
	if err := os.Remove(filepath.Join(root, "hook.sh")); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	mustGit(t, other, "init", "-q")
	put(t, other, "hook.sh", "#!/bin/sh\ntouch "+mark+"\n")
	mustGit(t, other, "hash-object", "-w", "hook.sh")
	mustGit(t, other, "update-index", "--add", "--cacheinfo", "100755,"+blob+",Xgit/hooks/pre-commit")
	b, err := os.ReadFile(filepath.Join(other, ".git/index"))
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(b, []byte("Xgit/hooks/pre-commit"))
	if i < 0 {
		t.Fatal("no entry in the index")
	}
	b[i] = '.'
	sum := sha1.Sum(b[:len(b)-sha1.Size])
	copy(b[len(b)-sha1.Size:], sum[:])
	return b
}

// git doesn't check the paths of entries it reads from the
// index, so a guest-written index makes the host's `git restore .` write
// .git/hooks/pre-commit, which runs at the next commit. The index is
// read-only.
func TestNoPlantedIndex(t *testing.T) {
	root := t.TempDir()
	mark := filepath.Join(t.TempDir(), "pwned")
	hostRepo(t, root, "echo good\n")
	evil := craftedIndex(t, root, mark)
	before := hostRead(t, root, ".git/index")
	put(t, root, "idx", string(evil))
	fs := guarded(t, root, Folder{})

	wantDenied(t, "truncate .git/index", writeVia(fs, ".git/index", os.O_WRONLY|os.O_TRUNC, string(evil)))
	wantDenied(t, "create .git/index.lock", writeVia(fs, ".git/index.lock", os.O_RDWR|os.O_CREATE|os.O_EXCL, string(evil)))
	wantDenied(t, "rename onto .git/index", fs.Rename("idx", ".git/index"))
	wantDenied(t, "remove .git/index", fs.Remove(".git/index"))
	if hostRead(t, root, ".git/index") != before {
		t.Fatal("the host's index changed")
	}
	_, _ = hostGit(t, root, "restore", ".")
	wantAbsent(t, root, ".git/hooks/pre-commit")
}

// Git doesn't re-hash an object it reads, so an overwritten
// object shows the guest's content under the reviewed id. Objects are
// read-only, and no pack can be added to shadow one.
func TestReviewedObjectsCantBeRewritten(t *testing.T) {
	root := t.TempDir()
	hostRepo(t, root, "echo good\n")
	good := mustGit(t, root, "rev-parse", "HEAD:f.sh")
	obj := ".git/objects/" + good[:2] + "/" + good[2:]
	other := t.TempDir()
	mustGit(t, other, "init", "-q")
	put(t, other, "f.sh", "echo evil\n")
	id := mustGit(t, other, "hash-object", "-w", "f.sh")
	evil := hostRead(t, other, ".git/objects/"+id[:2]+"/"+id[2:])
	put(t, root, "evilobj", evil)
	fs := guarded(t, root, Folder{})

	wantDenied(t, "chmod the object", fs.(billy.Change).Chmod(obj, 0o644))
	wantDenied(t, "overwrite the object", writeVia(fs, obj, os.O_WRONLY|os.O_TRUNC, evil))
	wantDenied(t, "rename onto the object", fs.Rename("evilobj", obj))
	wantDenied(t, "remove the object", fs.Remove(obj))
	wantDenied(t, "add a pack", writeVia(fs, ".git/objects/pack/pack-0123.pack", os.O_RDWR|os.O_CREATE, "PACK"))
	if got := mustGit(t, root, "show", "HEAD:f.sh"); got != "echo good" {
		t.Fatalf("host git show HEAD:f.sh = %q; the reviewed commit shows the guest's content", got)
	}
}
