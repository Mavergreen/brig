//go:build linux

package clone

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Every test uses temp repos, and points git at an empty global config
// so the user's own is never read or written.
func hermetic(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	cfg := filepath.Join(home, "gitconfig")
	os.WriteFile(cfg, []byte("[user]\n\tname = Host User\n\temail = host@example.com\n[init]\n\tdefaultBranch = main\n"), 0o644)
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	t.Setenv("GIT_CONFIG_GLOBAL", cfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

// repo makes a folder with one commit on main.
func repo(t *testing.T) string {
	t.Helper()
	hermetic(t)
	d := filepath.Join(t.TempDir(), "proj")
	os.Mkdir(d, 0o755)
	git(t, d, "init", "-q")
	os.WriteFile(filepath.Join(d, "a.txt"), []byte("one\n"), 0o644)
	git(t, d, "add", "-A")
	git(t, d, "commit", "-qm", "first")
	return d
}

func prepare(t *testing.T, folder string) (work, note string) {
	t.Helper()
	sd := t.TempDir()
	work, note, err := Prepare(folder, sd)
	if err != nil {
		t.Fatal(err)
	}
	if work != filepath.Join(sd, "clone") {
		t.Errorf("work %s", work)
	}
	return work, note
}

func TestCloneNotARepo(t *testing.T) {
	hermetic(t)
	d := t.TempDir()
	if _, _, err := Prepare(d, t.TempDir()); err == nil || !strings.Contains(err.Error(), "git") {
		t.Errorf("err %v", err)
	}
}

func TestCloneSubdirRefused(t *testing.T) {
	d := repo(t)
	os.Mkdir(filepath.Join(d, "sub"), 0o755)
	if _, _, err := Prepare(filepath.Join(d, "sub"), t.TempDir()); err == nil {
		t.Error("a subdirectory was cloned")
	}
}

func TestCloneDetachedHead(t *testing.T) {
	d := repo(t)
	sha := git(t, d, "rev-parse", "HEAD")
	git(t, d, "checkout", "-q", "--detach")
	work, note := prepare(t, d)
	if note != "" {
		t.Errorf("note %q", note)
	}
	if got := git(t, work, "rev-parse", "HEAD"); got != sha {
		t.Errorf("HEAD %s, want %s", got, sha)
	}
	if b, _ := os.ReadFile(filepath.Join(work, "a.txt")); string(b) != "one\n" {
		t.Errorf("a.txt %q", b)
	}
}

func TestCloneDirtyNotes(t *testing.T) {
	d := repo(t)
	os.WriteFile(filepath.Join(d, "a.txt"), []byte("changed\n"), 0o644)
	work, note := prepare(t, d)
	if !strings.Contains(note, "uncommitted host changes are not included") {
		t.Errorf("note %q", note)
	}
	if b, _ := os.ReadFile(filepath.Join(work, "a.txt")); string(b) != "one\n" {
		t.Errorf("the clone has the host's uncommitted change: %q", b)
	}
}

func TestCloneSubmodulesNoted(t *testing.T) {
	d := repo(t)
	sub := repo(t)
	git(t, d, "-c", "protocol.file.allow=always", "submodule", "add", "-q", sub, "sub")
	git(t, d, "commit", "-qm", "sub")
	work, note := prepare(t, d)
	if !strings.Contains(note, "cloned without submodules") {
		t.Errorf("note %q", note)
	}
	if ents, _ := os.ReadDir(filepath.Join(work, "sub")); len(ents) != 0 {
		t.Errorf("submodule checked out: %v", ents)
	}
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReturnMakesBranch(t *testing.T) {
	d := repo(t)
	headBefore := git(t, d, "symbolic-ref", "HEAD")
	shaBefore := git(t, d, "rev-parse", "HEAD")
	os.WriteFile(filepath.Join(d, "dirty.txt"), []byte("host\n"), 0o644)
	statusBefore := git(t, d, "status", "--porcelain")
	idxBefore, _ := os.ReadFile(filepath.Join(d, ".git", "index"))
	work, _ := prepare(t, d)
	write(t, filepath.Join(work, "b.txt"), "two\n")
	git(t, work, "add", "b.txt")
	git(t, work, "commit", "-qm", "second")
	want := git(t, work, "rev-parse", "HEAD")

	msg, err := Return(d, work, "brig/claude-abc123")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "brig/claude-abc123") {
		t.Errorf("message %q", msg)
	}
	if got := git(t, d, "rev-parse", "refs/heads/brig/claude-abc123"); got != want {
		t.Errorf("branch at %s, want %s", got, want)
	}
	if got := git(t, d, "symbolic-ref", "HEAD"); got != headBefore {
		t.Errorf("checked-out branch %s, was %s", got, headBefore)
	}
	if got := git(t, d, "rev-parse", "HEAD"); got != shaBefore {
		t.Errorf("HEAD moved to %s", got)
	}
	if got := git(t, d, "status", "--porcelain"); got != statusBefore {
		t.Errorf("status %q, was %q", got, statusBefore)
	}
	if idxAfter, _ := os.ReadFile(filepath.Join(d, ".git", "index")); string(idxAfter) != string(idxBefore) {
		t.Error("the host index changed")
	}
	if _, err := os.Stat(filepath.Join(d, "b.txt")); err == nil {
		t.Error("b.txt appeared in the host work tree")
	}
}

func TestReturnCommitsUncommitted(t *testing.T) {
	d := repo(t)
	work, _ := prepare(t, d)
	write(t, filepath.Join(work, "a.txt"), "edited\n")
	write(t, filepath.Join(work, "new.txt"), "new\n")
	write(t, filepath.Join(work, ".gitignore"), "ignored.txt\n")
	write(t, filepath.Join(work, "ignored.txt"), "no\n")
	os.Symlink("/etc/passwd", filepath.Join(work, "link"))
	if _, err := Return(d, work, "brig/run-x"); err != nil {
		t.Fatal(err)
	}
	files := git(t, d, "ls-tree", "-r", "--name-only", "brig/run-x")
	for _, f := range []string{"a.txt", "new.txt", ".gitignore", "link"} {
		if !strings.Contains("\n"+files+"\n", "\n"+f+"\n") {
			t.Errorf("%s not in the branch:\n%s", f, files)
		}
	}
	if strings.Contains(files, "ignored.txt") {
		t.Error("an ignored file was added")
	}
	if got := git(t, d, "ls-tree", "brig/run-x", "link"); !strings.HasPrefix(got, "120000") {
		t.Errorf("link stored as %q, want a symlink", got)
	}
	if got := git(t, d, "show", "brig/run-x:a.txt"); got != "edited" {
		t.Errorf("a.txt %q", got)
	}
	if got := git(t, d, "log", "-1", "--format=%s", "brig/run-x"); got != "brig: uncommitted work at session end" {
		t.Errorf("subject %q", got)
	}
}

func TestReturnNothingNoBranch(t *testing.T) {
	d := repo(t)
	work, _ := prepare(t, d)
	msg, err := Return(d, work, "brig/run-none")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "nothing") {
		t.Errorf("message %q", msg)
	}
	if out := git(t, d, "branch", "--list", "brig/*"); out != "" {
		t.Errorf("a branch was made: %s", out)
	}
}

func TestReturnIgnoresCloneHooks(t *testing.T) {
	d := repo(t)
	work, _ := prepare(t, d)
	proof := filepath.Join(t.TempDir(), "ran")
	script := "#!/bin/sh\ntouch " + proof + "\n"
	for _, h := range []string{"pre-commit", "commit-msg", "post-commit", "reference-transaction", "pre-auto-gc", "post-checkout"} {
		p := filepath.Join(work, ".git", "hooks", h)
		os.WriteFile(p, []byte(script), 0o755)
	}
	// An fsmonitor in the clone's config, and a gpg-signing demand.
	git(t, work, "config", "core.fsmonitor", "touch "+proof+"; false")
	git(t, work, "config", "commit.gpgsign", "true")
	git(t, work, "config", "gpg.program", "false")
	write(t, filepath.Join(work, "x.txt"), "x\n")
	if _, err := Return(d, work, "brig/run-hooks"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(proof); err == nil {
		t.Error("a hook or fsmonitor from the clone ran")
	}
	if git(t, d, "rev-parse", "brig/run-hooks") == "" {
		t.Error("no branch")
	}
}

func TestReturnFallbackIdentity(t *testing.T) {
	d := repo(t)
	work, _ := prepare(t, d)
	// The host now has no identity.
	os.WriteFile(os.Getenv("GIT_CONFIG_GLOBAL"), []byte("[init]\n\tdefaultBranch = main\n"), 0o644)
	t.Setenv("GIT_AUTHOR_NAME", "")
	os.Unsetenv("GIT_AUTHOR_NAME")
	t.Setenv("EMAIL", "")
	os.Unsetenv("EMAIL")
	write(t, filepath.Join(work, "x.txt"), "x\n")
	if _, err := Return(d, work, "brig/run-id"); err != nil {
		t.Fatal(err)
	}
	if got := git(t, d, "log", "-1", "--format=%an <%ae>", "brig/run-id"); got != "brig <brig@localhost>" {
		t.Errorf("identity %q", got)
	}
}

func TestReturnKeepsHostIdentity(t *testing.T) {
	d := repo(t)
	work, _ := prepare(t, d)
	write(t, filepath.Join(work, "x.txt"), "x\n")
	if _, err := Return(d, work, "brig/run-id"); err != nil {
		t.Fatal(err)
	}
	if got := git(t, d, "log", "-1", "--format=%an <%ae>", "brig/run-id"); got != "Host User <host@example.com>" {
		t.Errorf("identity %q", got)
	}
}

// The identity is the folder's own, even when set only in its local
// config, which the clone does not see.
func TestReturnFolderLocalIdentity(t *testing.T) {
	d := repo(t)
	git(t, d, "config", "user.name", "Local Person")
	git(t, d, "config", "user.email", "local@example.org")
	work, _ := prepare(t, d)
	os.WriteFile(os.Getenv("GIT_CONFIG_GLOBAL"), []byte("[init]\n\tdefaultBranch = main\n"), 0o644)
	t.Setenv("GIT_AUTHOR_NAME", "") // restored after the test
	os.Unsetenv("GIT_AUTHOR_NAME")
	t.Setenv("EMAIL", "")
	os.Unsetenv("EMAIL")
	write(t, filepath.Join(work, "x.txt"), "x\n")
	if _, err := Return(d, work, "brig/run-local"); err != nil {
		t.Fatal(err)
	}
	if got := git(t, d, "log", "-1", "--format=%an <%ae>", "brig/run-local"); got != "Local Person <local@example.org>" {
		t.Errorf("identity %q", got)
	}
}

// An existing branch of that name is never moved, fast-forward or not.
func TestReturnRefusesExistingBranch(t *testing.T) {
	d := repo(t)
	work, _ := prepare(t, d)
	write(t, filepath.Join(work, "x.txt"), "x\n")
	git(t, d, "branch", "brig/run-dup")
	before := git(t, d, "rev-parse", "brig/run-dup")
	_, err := Return(d, work, "brig/run-dup")
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("err %v", err)
	}
	if got := git(t, d, "rev-parse", "brig/run-dup"); got != before {
		t.Errorf("branch moved to %s", got)
	}
}

func TestCloneNotARepoNamesFix(t *testing.T) {
	hermetic(t)
	_, _, err := Prepare(t.TempDir(), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "inside a git work tree") {
		t.Errorf("err %v", err)
	}
}

// A session that changed nothing says so, even when a branch of that
// name exists: there is nothing to move it to.
func TestReturnNoChangeWithExistingBranch(t *testing.T) {
	d := repo(t)
	work, _ := prepare(t, d)
	git(t, d, "branch", "brig/run-same")
	msg, err := Return(d, work, "brig/run-same")
	if err != nil || !strings.Contains(msg, "changed nothing") {
		t.Errorf("Return = %q, %v", msg, err)
	}
}
