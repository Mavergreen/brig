package workspace

import "testing"

var wantTopLevel = []string{
	".gitconfig", ".envrc",
	".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin",
	".vscode", ".idea",
}

func TestPolicyProtectedList(t *testing.T) {
	var protected []string
	for _, p := range wantTopLevel {
		protected = append(protected, p, p+"/inner")
	}
	// .git at any depth and everything in it, however it is spelled.
	for _, d := range []string{".git", "sub/.git", "a/b/.git", "/.git", "./.git", "x/../.git", ".git/modules/m"} {
		for _, rel := range []string{"", "/HEAD", "/index", "/index.lock", "/objects/ab/cd", "/refs/heads/main",
			"/config", "/hooks/pre-commit", "/worktrees/w/gitdir", "/BISECT_START", "/gc.log", "/refs/shallow"} {
			protected = append(protected, d+rel)
		}
	}
	// HEAD anywhere.
	protected = append(protected, "HEAD", "evil/HEAD", "a/b/HEAD")
	for _, p := range protected {
		if !Protected(p) {
			t.Errorf("Protected(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"", "src/x.go", ".github/workflows/ci.yml", "sub/.bashrc", "src/.vscode/x",
		".gitignore", ".gitmodules", ".gitattributes", "x.git", ".gitx/y", "HEADS", "head", "src/HEAD.go"} {
		if Protected(p) {
			t.Errorf("Protected(%q) = true, want false", p)
		}
	}
}

func TestPolicyDeniesAncestorRenameRemove(t *testing.T) {
	f := Folder{}
	for _, p := range []string{".git", ".git/info", ".vscode", "sub/.git", "HEAD", "x/HEAD", ""} {
		if !f.DeniesRemove(p) {
			t.Errorf("Folder.DeniesRemove(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"src", "sub", ".github", ".gitignore"} {
		if f.DeniesRemove(p) {
			t.Errorf("Folder.DeniesRemove(%q) = true, want false", p)
		}
	}
	if !f.Denies(".git/config") || !f.Denies(".git") || f.Denies("src") {
		t.Error("Folder.Denies must be Protected")
	}
}

func TestReadOnlyPolicy(t *testing.T) {
	r := ReadOnly([]string{".claude/settings.json", "/.codex/config.toml"})
	for _, p := range []string{".claude/settings.json", "./.claude/settings.json", ".codex/config.toml"} {
		if !r.Denies(p) || !r.DeniesRemove(p) {
			t.Errorf("ReadOnly must deny writing and removing %q", p)
		}
	}
	for _, p := range []string{".claude", ".codex", ""} {
		if r.Denies(p) {
			t.Errorf("ReadOnly.Denies(%q) = true; it denies exactly the listed files", p)
		}
		if !r.DeniesRemove(p) {
			t.Errorf("ReadOnly.DeniesRemove(%q) = false; an ancestor's rename would swap the file", p)
		}
	}
	for _, p := range []string{".claude/other.json", "x"} {
		if r.Denies(p) || r.DeniesRemove(p) {
			t.Errorf("ReadOnly denies %q, which it does not list", p)
		}
	}
}

// A listed directory is read-only with all it holds.
func TestReadOnlyPolicyCoversADirectorysTree(t *testing.T) {
	r := ReadOnly([]string{"hooks", "plugins/cache"})
	for _, p := range []string{"hooks", "hooks/x.sh", "hooks/a/b", "plugins/cache/m/x.js"} {
		if !r.Denies(p) || !r.DeniesRemove(p) {
			t.Errorf("ReadOnly must deny changing %q", p)
		}
	}
	for _, p := range []string{"hooksx", "plugins/other", "projects/p/s.jsonl"} {
		if r.Denies(p) {
			t.Errorf("ReadOnly denies %q, which is not in a listed path", p)
		}
	}
	if r.Denies("plugins") || !r.DeniesRemove("plugins") {
		t.Error("an ancestor of a listed path is writable but not removable")
	}
}
