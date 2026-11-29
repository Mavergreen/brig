//go:build linux

// Package clone is --clone: the session works on a clone of the folder's
// HEAD, and what the guest did comes back to the folder as a branch. The
// guest has no git and its view of every .git is read-only, so it cannot
// commit; Return commits what it left, on the host.
//
// Return runs host git over a tree the guest wrote. Every git it runs
// refuses hooks, an fsmonitor and signing, whatever the tree's own
// config says.
package clone

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// safe is passed to every git invocation: no hooks, no fsmonitor, no
// signing, no auto gc, and objects fsck'd as they arrive. The clone and
// fetch of a local path need no protocol setting on this git (2.43; the
// file protocol is restricted only for submodules).
var safe = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=",
	"-c", "commit.gpgsign=false",
	"-c", "gc.auto=0",
	"-c", "transfer.fsckObjects=true",
}

// baseFile records, inside the clone's .git, the commit it was made at.
const baseFile = "brig-base"

// commitMessage is the subject of the commit of the guest's uncommitted work.
const commitMessage = "brig: uncommitted work at session end"

// env drops what would point git somewhere else than its directory.
func env() []string {
	var out []string
	for _, e := range os.Environ() {
		switch k, _, _ := strings.Cut(e, "="); k {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
			"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE":
			continue
		}
		out = append(out, e)
	}
	return out
}

// git runs git in dir with the safe settings, and extra -c options, first.
func runGit(dir string, extra []string, args ...string) (string, error) {
	argv := append(append(append([]string{}, safe...), extra...), args...)
	c := exec.Command("git", argv...)
	c.Dir = dir
	c.Env = env()
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		return "", fmt.Errorf("git %s: %v: %s", args[0], err, msg)
	}
	return strings.TrimSpace(out.String()), nil
}

// Prepare clones folder's HEAD into <sessionDir>/clone. note says what
// the clone leaves out.
func Prepare(folder, sessionDir string) (work, note string, err error) {
	top, err := runGit(folder, nil, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", "", fmt.Errorf("--clone needs a git work tree, and %s is not one; run brig from inside a git work tree", folder)
	}
	a, e1 := filepath.EvalSymlinks(top)
	b, e2 := filepath.EvalSymlinks(folder)
	if e1 != nil || e2 != nil || a != b {
		return "", "", fmt.Errorf("--clone needs the top of a git work tree; %s is inside %s: run brig from inside a git work tree, at its top", folder, top)
	}
	work = filepath.Join(sessionDir, "clone")
	if _, err := runGit(sessionDir, nil, "clone", "--quiet", "--no-local", "--no-hardlinks", "--template=", folder, work); err != nil {
		return "", "", err
	}
	head, err := runGit(work, nil, "rev-parse", "HEAD")
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(filepath.Join(work, ".git", baseFile), []byte(head+"\n"), 0o644); err != nil {
		return "", "", err
	}
	var notes []string
	if st, err := runGit(folder, nil, "status", "--porcelain"); err == nil && st != "" {
		notes = append(notes, "uncommitted host changes are not included")
	}
	if idx, err := runGit(folder, nil, "ls-files", "--stage"); err == nil {
		for _, l := range strings.Split(idx, "\n") {
			if strings.HasPrefix(l, "160000 ") {
				notes = append(notes, "cloned without submodules")
				break
			}
		}
	}
	return work, strings.Join(notes, "; "), nil
}

// identity is the -c options that give a commit its author: the folder's
// effective user.name and user.email (its own local config included,
// which the clone does not see), or brig's where unset.
func identity(folder string) []string {
	var extra []string
	for _, k := range [][2]string{{"user.name", "brig"}, {"user.email", "brig@localhost"}} {
		v, err := runGit(folder, nil, "config", "--get", k[0])
		if err != nil || v == "" {
			v = k[1]
		}
		extra = append(extra, "-c", k[0]+"="+v)
	}
	return extra
}

// Return commits whatever is uncommitted in work, then fetches work's
// HEAD into folder as the branch. Nothing of folder's checked-out branch,
// index or work tree is touched. With no new commit and nothing to
// commit, there is no branch.
func Return(folder, work, branch string) (string, error) {
	st, err := runGit(work, nil, "status", "--porcelain")
	if err != nil {
		return "", err
	}
	if st != "" {
		// Host-configured filter drivers named by a guest .gitattributes
		// run on guest content here (and in the status above): they are
		// the host's own configured binaries, as in any checkout.
		if _, err := runGit(work, nil, "add", "-A"); err != nil {
			return "", err
		}
		if _, err := runGit(work, identity(folder), "commit", "--quiet", "--no-verify", "-m", commitMessage); err != nil {
			return "", err
		}
	}
	head, err := runGit(work, nil, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	if b, err := os.ReadFile(filepath.Join(work, ".git", baseFile)); err == nil && strings.TrimSpace(string(b)) == head {
		return "the session changed nothing, so there is no branch", nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if _, err := runGit(folder, nil, "show-ref", "--verify", "--quiet", "refs/heads/"+branch); err == nil {
		return "", fmt.Errorf("branch %s already exists in %s; not moving it", branch, folder)
	}
	if _, err := runGit(folder, nil, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", work, "HEAD:refs/heads/"+branch); err != nil {
		return "", err
	}
	return fmt.Sprintf("the session's work is on branch %s in %s (git merge %s)", branch, folder, branch), nil
}
