package history

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Mavergreen/brig/internal/paths"
)

const (
	guest  = "/Users/tester/work/proj"
	claude = "0b9f2c1e-1111-4222-8333-444455556666"
	codex  = "0192e5aa-1111-7222-8333-444455556666"
	pi     = "0192e5bb-1111-7222-8333-444455556666"
)

// env points HOME and the XDG dirs at temp dirs, copies the fixture history
// into State, and returns the dirs, the fake host home and a host folder.
func env(t *testing.T) (d paths.Dirs, home, folder string) {
	t.Helper()
	guestUser = func() string { return "tester" }
	root := t.TempDir()
	home = filepath.Join(root, "home")
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
	d, err := paths.Resolve(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	// the guest work path is /Users/tester/work/<basename>: the fixtures say proj
	folder = filepath.Join(root, "src", "proj")
	for _, a := range Agents {
		dst := hd(t, d, a, folder)
		if err := os.MkdirAll(dst, 0o700); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("cp", "-a", filepath.Join("testdata", a)+"/.", dst).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	return
}

// must fails the test on a setup step's error, which would otherwise
// leave it testing something else (a long TMPDIR once did).
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// hd is agent's history dir for folder.
func hd(t *testing.T, d paths.Dirs, agent, folder string) string {
	t.Helper()
	dir, err := Dir(d.State, agent, folder)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestClaudeEncodePath(t *testing.T) {
	if got := ClaudeEncode("/home/u/src/my.proj"); got != "-home-u-src-my-proj" {
		t.Fatal(got)
	}
	if got := ClaudeEncode("/a/é/😀"); got != "-a---"+"--" {
		t.Fatal(got)
	}
}

func TestTeleportRewritesCwd(t *testing.T) {
	d, home, folder := env(t)
	var out bytes.Buffer
	if err := Teleport(d, "claude", claude, folder, &out); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(home, ".claude", "projects", ClaudeProject(folder), claude+".jsonl")
	got := read(t, dst)
	if !strings.Contains(got, `"cwd":"`+folder+`"`) || !strings.Contains(got, `"cwd":"`+folder+`/sub/dir"`) {
		t.Fatal(got)
	}
	if !strings.Contains(got, `"cwd":"/Users/tester/work/proj-other"`) {
		t.Fatal("a sibling folder's cwd must stay:", got)
	}
	if !strings.Contains(got, "fix the <build> & go") || !strings.Contains(got, "12345678901234567890") {
		t.Fatal("content changed:", got)
	}
	if !strings.Contains(got, "ok, "+guest+" is cwd") {
		t.Fatal("only cwd keys are rewritten:", got)
	}
	if !strings.Contains(out.String(), dst) || !strings.Contains(out.String(), "projects/-Users-tester-work-proj") {
		t.Fatal(out.String())
	}
	fi, _ := os.Stat(dst)
	if fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode())
	}
	di, _ := os.Stat(filepath.Dir(dst))
	if di.Mode().Perm() != 0o700 {
		t.Fatal(di.Mode())
	}
	ents, _ := os.ReadDir(filepath.Dir(dst))
	if len(ents) != 1 {
		t.Fatal("temp file left behind:", ents)
	}
}

func TestTeleportRefusesExisting(t *testing.T) {
	d, home, folder := env(t)
	dst := filepath.Join(home, ".claude", "projects", ClaudeProject(folder), claude+".jsonl")
	must(t, os.MkdirAll(filepath.Dir(dst), 0o700))
	must(t, os.WriteFile(dst, []byte("mine\n"), 0o600))
	err := Teleport(d, "claude", claude, folder, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal(err)
	}
	if read(t, dst) != "mine\n" {
		t.Fatal("overwritten")
	}
	// a dangling symlink in the way is "existing" too
	must(t, os.Remove(dst))
	must(t, os.Symlink("/nonexistent/x", dst))
	if err := Teleport(d, "claude", claude, folder, &bytes.Buffer{}); err == nil {
		t.Fatal("wrote through a dangling link")
	}
}

func TestTeleportUnknownSession(t *testing.T) {
	d, home, folder := env(t)
	err := Teleport(d, "claude", "deadbeef", folder, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "no claude session deadbeef") {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude")); err == nil {
		t.Fatal("created host dirs for nothing")
	}
}

func TestTeleportCodex(t *testing.T) {
	d, home, folder := env(t)
	if err := Teleport(d, "codex", codex, folder, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(home, ".codex", "sessions", "2026", "11", "28", "rollout-2026-11-28T10-00-00-"+codex+".jsonl")
	got := read(t, dst)
	if !strings.Contains(got, `"cwd":"`+folder+`"`) || !strings.Contains(got, `"cwd":"`+folder+`/sub"`) || strings.Contains(got, "/Users/tester") {
		t.Fatal(got)
	}
	if err := Teleport(d, "codex", codex, folder, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal(err)
	}
	if err := Teleport(d, "codex", "nope", folder, &bytes.Buffer{}); err == nil {
		t.Fatal("unknown codex session")
	}
}

func TestTeleportPi(t *testing.T) {
	d, home, folder := env(t)
	if err := Teleport(d, "pi", pi, folder, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(home, ".pi", "agent", "sessions", piEncode(folder), "2026-11-28T10-00-00-000Z_"+pi+".jsonl")
	got := read(t, dst)
	if !strings.Contains(got, `"cwd":"`+folder+`"`) || strings.Contains(got, "/Users/tester") {
		t.Fatal(got)
	}
	if err := Teleport(d, "pi", pi, folder, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal(err)
	}
	if got := piEncode("/home/u/src/my.proj"); got != "--home-u-src-my.proj--" {
		t.Fatal(got)
	}
	if got := piEncode("//a"); got != "---a--" { // one separator stripped, as pi does
		t.Fatal(got)
	}
}

func TestRefusesTraversalIDs(t *testing.T) {
	d, home, folder := env(t)
	for _, id := range []string{"../x", "a/b", "..", ".", "", "a b", "a\x00b", strings.Repeat("a", 200), "x.jsonl"} {
		if err := Teleport(d, "claude", id, folder, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "refusing session id") {
			t.Errorf("id %q: %v", id, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".claude")); err == nil {
		t.Fatal("host dirs created")
	}
}

func TestRefusesSymlinkedSource(t *testing.T) {
	d, home, folder := env(t)
	proj := filepath.Join(hd(t, d, "claude", folder), "projects", "-Users-tester-work-proj")
	secret := filepath.Join(t.TempDir(), "secret.jsonl")
	os.WriteFile(secret, []byte(`{"cwd":"/x"}`+"\n"), 0o600)
	os.Symlink(secret, filepath.Join(proj, "linked.jsonl"))
	err := Teleport(d, "claude", "linked", folder, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "no claude session") {
		t.Fatal(err) // a link is not even listed
	}
	// and openSource itself refuses one, and a link in a directory on the way
	if _, err := openSource(filepath.Dir(proj), "-Users-tester-work-proj/linked.jsonl"); err == nil {
		t.Fatal("followed a symlink")
	}
	os.Rename(proj, proj+".real")
	os.Symlink(proj+".real", proj)
	if err := Teleport(d, "claude", claude, folder, &bytes.Buffer{}); err == nil {
		t.Fatal("followed a symlinked project dir")
	}
	if _, err := os.Stat(filepath.Join(home, ".claude")); err == nil {
		t.Fatal("host dirs created")
	}
}

func TestRefusesNonRegular(t *testing.T) {
	d, _, folder := env(t)
	proj := filepath.Join(hd(t, d, "claude", folder), "projects", "-Users-tester-work-proj")
	if err := syscall.Mkfifo(filepath.Join(proj, "fifo.jsonl"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(filepath.Join(proj, "dir.jsonl"), 0o700)
	for _, id := range []string{"fifo", "dir"} {
		if err := Teleport(d, "claude", id, folder, &bytes.Buffer{}); err == nil {
			t.Errorf("%s accepted", id)
		}
	}
	if _, err := openSource(proj, "fifo.jsonl"); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatal(err)
	}
}

func TestRefusesOversize(t *testing.T) {
	d, _, folder := env(t)
	proj := filepath.Join(hd(t, d, "claude", folder), "projects", "-Users-tester-work-proj")
	p := filepath.Join(proj, "big.jsonl")
	f, _ := os.Create(p)
	f.Truncate(MaxSession + 1) // sparse
	f.Close()
	if err := Teleport(d, "claude", "big", folder, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatal(err)
	}
}

func TestRefusesOddContent(t *testing.T) {
	d, home, folder := env(t)
	proj := filepath.Join(hd(t, d, "claude", folder), "projects", "-Users-tester-work-proj")
	os.WriteFile(filepath.Join(proj, "bad.jsonl"), []byte(`{"a":1}`+"\nnot json\n"), 0o600)
	os.WriteFile(filepath.Join(proj, "up.jsonl"), []byte(`{"cwd":"`+guest+`/../../etc"}`+"\n"), 0o600)
	for _, id := range []string{"bad", "up"} {
		err := Teleport(d, "claude", id, folder, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%s: %v", id, err)
		}
		dir := filepath.Join(home, ".claude", "projects", ClaudeProject(folder))
		if es, _ := os.ReadDir(dir); len(es) != 0 {
			t.Errorf("%s left files: %v", id, es)
		}
	}
}

func TestList(t *testing.T) {
	d, _, folder := env(t)
	for agent, want := range map[string][]string{
		"claude": {claude, "fix the <build> & go"},
		"codex":  {codex, "list the files"},
		"pi":     {pi, "hello pi"},
	} {
		var out bytes.Buffer
		if err := List(d, agent, folder, &out); err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%s: %q not in %q", agent, w, out.String())
			}
		}
	}
	var out bytes.Buffer
	List(d, "claude", filepath.Join(t.TempDir(), "other"), &out)
	if !strings.Contains(out.String(), "no brig claude sessions") {
		t.Fatal(out.String())
	}
}

func codexFixture(t *testing.T, d paths.Dirs, folder, name, cwd string) {
	t.Helper()
	dir := filepath.Join(hd(t, d, "codex", folder), "sessions", "2026", "11", "29")
	os.MkdirAll(dir, 0o700)
	body := `{"type":"session_meta","payload":{"id":"x","cwd":"` + cwd + `"}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCodexScopedToFolder(t *testing.T) {
	d, home, folder := env(t)
	other := "0192e5cc-1111-7222-8333-444455556666"
	codexFixture(t, d, folder, "rollout-2026-11-29T10-00-00-"+other+".jsonl", "/Users/tester/work/other")
	var out bytes.Buffer
	if err := List(d, "codex", folder, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), other) || !strings.Contains(out.String(), codex) {
		t.Fatal(out.String())
	}
	err := Teleport(d, "codex", other, folder, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), `"/Users/tester/work/other"`) || !strings.Contains(err.Error(), "belongs to") {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".codex")); err == nil {
		t.Fatal("host dirs created")
	}
}

func TestGuestNamesWithEscapesAreNotListedOrCopied(t *testing.T) {
	d, _, folder := env(t)
	bad := "rollout-2026-11-29T10-00-00-\x1b[31mevil.jsonl"
	codexFixture(t, d, folder, bad, guest)
	pidir := filepath.Join(hd(t, d, "pi", folder), "sessions", "--Users-tester-work-proj--")
	os.WriteFile(filepath.Join(pidir, "t_\x1b]0;x\x07.jsonl"), []byte("{}\n"), 0o600)
	// an escape before a well-formed session id: the id alone would pass
	evil := "0192e5ee-1111-7222-8333-444455556666"
	os.WriteFile(filepath.Join(pidir, "\x1b]0;owned\x07_"+evil+".jsonl"), []byte(`{"cwd":"`+guest+`"}`+"\n"), 0o600)
	for _, a := range []string{"codex", "pi"} {
		var out bytes.Buffer
		List(d, a, folder, &out)
		if strings.ContainsRune(out.String(), 0x1b) || strings.ContainsRune(out.String(), 7) {
			t.Fatalf("%s: %q", a, out.String())
		}
		if a == "pi" && (strings.Contains(out.String(), evil) || !strings.Contains(out.String(), pi)) {
			t.Fatalf("pi lists %q", out.String())
		}
	}
	if err := Teleport(d, "pi", evil, folder, &bytes.Buffer{}); err == nil {
		t.Fatal("teleported a pi session whose file name carries an escape")
	}
}

func TestStaleTmpDoesNotBlock(t *testing.T) {
	d, home, folder := env(t)
	dir := filepath.Join(home, ".claude", "projects", ClaudeProject(folder))
	must(t, os.MkdirAll(dir, 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "."+claude+".jsonl.brig-tmp"), []byte("stale"), 0o600))
	if err := Teleport(d, "claude", claude, folder, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
}

func TestRefusalLeavesNoDirs(t *testing.T) {
	d, home, folder := env(t)
	proj := filepath.Join(hd(t, d, "claude", folder), "projects", "-Users-tester-work-proj")
	os.WriteFile(filepath.Join(proj, "bad.jsonl"), []byte("not json\n"), 0o600)
	if err := Teleport(d, "claude", "bad", folder, &bytes.Buffer{}); err == nil {
		t.Fatal("accepted")
	}
	if _, err := os.Stat(filepath.Join(home, ".claude")); err == nil {
		t.Fatal("left dirs")
	}
	// but dirs that were already there stay
	os.MkdirAll(filepath.Join(home, ".claude", "projects"), 0o700)
	Teleport(d, "claude", "bad", folder, &bytes.Buffer{})
	if _, err := os.Stat(filepath.Join(home, ".claude", "projects")); err != nil {
		t.Fatal("removed a dir it did not make")
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "projects", ClaudeProject(folder))); err == nil {
		t.Fatal("left the project dir")
	}
}

func TestRefusesLongLine(t *testing.T) {
	d, _, folder := env(t)
	proj := filepath.Join(hd(t, d, "claude", folder), "projects", "-Users-tester-work-proj")
	long := append([]byte(`{"a":"`), bytes.Repeat([]byte("x"), maxLine)...)
	os.WriteFile(filepath.Join(proj, "long.jsonl"), append(long, []byte("\"}\n")...), 0o600)
	err := Teleport(d, "claude", "long", folder, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatal(err)
	}
}

// Past 200 characters Claude Code names a project dir by its first 200,
// "-" and a hash of the path; the vectors are from Claude Code 2.1.332's
// own function, run under node.
func TestClaudeProjectLongPath(t *testing.T) {
	for p, want := range map[string]string{
		"/short":                              "-short",
		"/home/u/" + strings.Repeat("a", 220): "-home-u-" + strings.Repeat("a", 192) + "-2w3m11",
		"/Users/someone/work/" + strings.Repeat("b", 190) + "/é😀x": "-Users-someone-work-" + strings.Repeat("b", 180) + "-vdb980",
	} {
		if got := ClaudeProject(p); got != want {
			t.Errorf("ClaudeProject(%q) = %q, want %q", p, got, want)
		}
	}
}

// A folder whose project dir name is past 200 characters teleports to
// the dir Claude Code would name.
func TestTeleportLongClaudePath(t *testing.T) {
	d, home, _ := env(t)
	folder := filepath.Join(t.TempDir(), strings.Repeat("d", 220))
	src := filepath.Join(hd(t, d, "claude", folder), "projects", ClaudeProject("/Users/tester/work/"+strings.Repeat("d", 220)))
	must(t, os.MkdirAll(src, 0o700))
	must(t, os.WriteFile(filepath.Join(src, claude+".jsonl"), []byte(`{"cwd":"/Users/tester/work/`+strings.Repeat("d", 220)+`"}`+"\n"), 0o600))
	if err := Teleport(d, "claude", claude, folder, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(home, ".claude", "projects", ClaudeProject(folder), claude+".jsonl")
	if got := read(t, dst); !strings.Contains(got, folder) {
		t.Fatal(got)
	}
}

// Two folders with one basename have separate histories: neither lists,
// nor teleports, the other's sessions.
func TestSameBasenameFoldersSeparate(t *testing.T) {
	d, _, folder := env(t)
	other := filepath.Join(filepath.Dir(filepath.Dir(folder)), "elsewhere", "proj")
	if hd(t, d, "claude", other) == hd(t, d, "claude", folder) {
		t.Fatal("one history for two folders")
	}
	var out bytes.Buffer
	if err := List(d, "claude", other, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), claude) {
		t.Fatalf("the other folder lists this one's session: %s", out.String())
	}
	if err := Teleport(d, "claude", claude, other, &bytes.Buffer{}); err == nil {
		t.Fatal("teleported another folder's session")
	}
}

// A folder reached through a symlink has the history of the folder it
// names.
func TestHistoryKeyResolvesSymlinks(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	os.Mkdir(real, 0o700)
	os.Symlink(real, filepath.Join(root, "link"))
	a, _ := Dir("/s", "claude", real)
	b, _ := Dir("/s", "claude", filepath.Join(root, "link"))
	if a != b || filepath.Dir(a) != "/s/history/claude" {
		t.Fatalf("%s vs %s", a, b)
	}
}

// History in the older, shared layout is not migrated, and brig says so
// once.
func TestOlderLayoutNotedOnce(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "history", "claude")
	os.MkdirAll(filepath.Join(dir, Key("/x")), 0o700)
	var out bytes.Buffer
	NoteOlderLayout(state, "claude", &out)
	if out.Len() != 0 {
		t.Fatalf("noted with only per-folder history: %s", out.String())
	}
	os.MkdirAll(filepath.Join(dir, "projects"), 0o700)
	NoteOlderLayout(state, "claude", &out)
	NoteOlderLayout(state, "claude", &out)
	if n := strings.Count(out.String(), "not migrated"); n != 1 {
		t.Fatalf("noted %d times: %q", n, out.String())
	}
	// It names what to delete, and only that: never the per-folder dirs.
	if !strings.Contains(out.String(), filepath.Join(dir, "projects")) || strings.Contains(out.String(), Key("/x")) {
		t.Fatalf("note %q", out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "projects")); err != nil {
		t.Fatal("the older history was deleted")
	}
}

// An older-layout name the guest chose is quoted, never sent to the
// terminal as escapes.
func TestOlderLayoutNamesQuoted(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "history", "pi")
	os.MkdirAll(filepath.Join(dir, "x\x1b]0;owned\x07"), 0o700)
	var out bytes.Buffer
	NoteOlderLayout(state, "pi", &out)
	if strings.ContainsRune(out.String(), 0x1b) || !strings.Contains(out.String(), `\x1b`) {
		t.Fatalf("note %q", out.String())
	}
}

// A codex session whose meta line is past brig's 1 MiB line limit is
// refused saying so, not as having no cwd.
func TestCodexMetaLineTooLong(t *testing.T) {
	d, _, folder := env(t)
	id := "0192e5dd-1111-7222-8333-444455556666"
	dir := filepath.Join(hd(t, d, "codex", folder), "sessions", "2026", "11", "29")
	os.MkdirAll(dir, 0o700)
	body := `{"type":"session_meta","payload":{"cwd":"` + guest + `","x":"` + strings.Repeat("x", 1<<20) + `"}}` + "\n"
	os.WriteFile(filepath.Join(dir, "rollout-2026-11-29T10-00-00-"+id+".jsonl"), []byte(body), 0o600)
	err := Teleport(d, "codex", id, folder, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatal(err)
	}
}
