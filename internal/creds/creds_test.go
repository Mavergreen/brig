package creds

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/paths"
)

func testDirs(t *testing.T) paths.Dirs {
	t.Helper()
	root := t.TempDir()
	return paths.Dirs{Config: filepath.Join(root, "config"), State: filepath.Join(root, "state"), Data: filepath.Join(root, "data")}
}

func wantLoginHint(t *testing.T, err error, account string) {
	t.Helper()
	if err == nil {
		t.Fatal("Load succeeded, want a refusal")
	}
	if !strings.Contains(err.Error(), "brig login "+account) {
		t.Fatalf("error %q does not name brig login %s", err, account)
	}
}

func TestCredsLoadRefusesMissingAndLoosePerms(t *testing.T) {
	d := testDirs(t)
	_, err := Load(d, "anthropic")
	wantLoginHint(t, err, "anthropic")

	if err := Save(d, "anthropic", "sk-test-secret-0123456789\n"); err != nil {
		t.Fatal(err)
	}
	got, err := Load(d, "anthropic")
	if err != nil || got != "sk-test-secret-0123456789" {
		t.Fatalf("Load = %q, %v; want the saved secret", got, err)
	}
	fi, err := os.Stat(Path(d, "anthropic"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("saved file mode %v (%v), want 0600", fi.Mode(), err)
	}
	if fi, err := os.Stat(filepath.Dir(Path(d, "anthropic"))); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("creds dir mode %v (%v), want 0700", fi.Mode(), err)
	}

	for _, mode := range []os.FileMode{0o644, 0o640, 0o400, 0o700} {
		if err := os.Chmod(Path(d, "anthropic"), mode); err != nil {
			t.Fatal(err)
		}
		_, err := Load(d, "anthropic")
		wantLoginHint(t, err, "anthropic")
		if strings.Contains(err.Error(), "sk-test-secret-0123456789") {
			t.Fatalf("error %q carries the secret", err)
		}
	}

	if err := os.WriteFile(Path(d, "anthropic"), []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(Path(d, "anthropic"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(d, "anthropic")
	wantLoginHint(t, err, "anthropic")
}

func TestCredsLoadRefusesSymlink(t *testing.T) {
	d := testDirs(t)
	if err := Save(d, "codex", "x-0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(Path(d, "codex")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, Path(d, "codex")); err != nil {
		t.Fatal(err)
	}
	_, err := Load(d, "codex")
	wantLoginHint(t, err, "codex")
}

func TestCredsRefuseBadAgentName(t *testing.T) {
	d := testDirs(t)
	for _, a := range []string{"", "../x", "a/b", ".", "..", "A", "-x"} {
		if err := Save(d, a, "s-0123456789abcdef"); err == nil {
			t.Errorf("Save(%q) succeeded", a)
		}
		if _, err := Load(d, a); err == nil {
			t.Errorf("Load(%q) succeeded", a)
		}
	}
}

func TestCredsSaveRefusesEmpty(t *testing.T) {
	d := testDirs(t)
	if err := Save(d, "anthropic", " \n"); err == nil {
		t.Fatal("Save of an empty secret succeeded")
	}
}

func TestCredsSaveTightensLooseFile(t *testing.T) {
	d := testDirs(t)
	if err := Save(d, "anthropic", "one-0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(Path(d, "anthropic"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Save(d, "anthropic", "two-0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(d, "anthropic"); err != nil || got != "two-0123456789abcdef" {
		t.Fatalf("Load = %q, %v", got, err)
	}
}

func TestOAuthRoundTrip(t *testing.T) {
	d := testDirs(t)
	exp := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	in := OAuth{Access: "at-1-0123456789abcdef", Refresh: "rt-1-0123456789abcdef", IDToken: "id-1-0123456789abcdef", Expires: exp}
	if err := SaveOAuth(d, "codex", in); err != nil {
		t.Fatal(err)
	}
	out, err := LoadOAuth(d, "codex")
	if err != nil {
		t.Fatal(err)
	}
	if out.Access != in.Access || out.Refresh != in.Refresh || out.IDToken != in.IDToken || !out.Expires.Equal(exp) {
		t.Fatalf("LoadOAuth = %+v, want %+v", out, in)
	}
	fi, err := os.Stat(Path(d, "codex"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("oauth file mode %v (%v), want 0600", fi.Mode(), err)
	}
	// A static-secret Load of an OAuth file is refused: the JSON is not a token.
	if _, err := Load(d, "codex"); err == nil {
		t.Fatal("Load of an OAuth file succeeded")
	}
	// And the other way round.
	if err := Save(d, "anthropic", "sk-static-0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	_, err = LoadOAuth(d, "anthropic")
	wantLoginHint(t, err, "anthropic")
}

func TestOAuthRefusesIncomplete(t *testing.T) {
	d := testDirs(t)
	if err := SaveOAuth(d, "codex", OAuth{Access: "a-0123456789abcdef"}); err == nil {
		t.Fatal("SaveOAuth without a refresh token succeeded")
	}
	if err := SaveOAuth(d, "codex", OAuth{Refresh: "r-0123456789abcdef"}); err == nil {
		t.Fatal("SaveOAuth without an access token succeeded")
	}
	if err := os.MkdirAll(filepath.Dir(Path(d, "codex")), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(Path(d, "codex"), []byte(`{"type":"oauth","access":"a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadOAuth(d, "codex")
	wantLoginHint(t, err, "codex")
}

func TestOAuthZeroExpiryOmitted(t *testing.T) {
	d := testDirs(t)
	if err := SaveOAuth(d, "codex", OAuth{Access: "a-0123456789abcdef", Refresh: "r-0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(Path(d, "codex"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "expires") {
		t.Fatalf("zero expiry written: %s", b)
	}
	o, err := LoadOAuth(d, "codex")
	if err != nil || !o.Expires.IsZero() {
		t.Fatalf("LoadOAuth = %+v, %v; want zero expiry", o, err)
	}
}

func TestCredsRefuseShortAndSpaced(t *testing.T) {
	d := testDirs(t)
	if err := Save(d, "anthropic", "short"); err == nil {
		t.Error("Save of a 5-byte secret succeeded")
	}
	if err := Save(d, "anthropic", "abcdefgh ijklmnopqrs"); err == nil {
		t.Error("Save of a secret with a space succeeded")
	}
	if err := os.MkdirAll(filepath.Dir(Path(d, "anthropic")), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"short\n", "abcdefghij\nklmnopqrstu\n", "abcdefgh\tijklmnopqrs"} {
		if err := os.WriteFile(Path(d, "anthropic"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(d, "anthropic")
		wantLoginHint(t, err, "anthropic")
	}
	if err := SaveOAuth(d, "codex", OAuth{Access: "short", Refresh: "rt-0123456789abcdef"}); err == nil {
		t.Error("SaveOAuth of a short access token succeeded")
	}
}

func TestUpdateOAuthSerialized(t *testing.T) {
	d := testDirs(t)
	tok := func(n int) string { return fmt.Sprintf("access-%016d", n) }
	if err := SaveOAuth(d, "codex", OAuth{Access: tok(0), Refresh: "rt-0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
	var inside atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := UpdateOAuth(context.Background(), d, "codex", func(cur OAuth) (OAuth, bool, error) {
				if inside.Add(1) != 1 {
					t.Error("two updates inside the lock at once")
				}
				defer inside.Add(-1)
				var n int
				fmt.Sscanf(cur.Access, "access-%d", &n)
				time.Sleep(time.Millisecond)
				cur.Access = tok(n + 1)
				return cur, true, nil
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	got, err := LoadOAuth(d, "codex")
	if err != nil || got.Access != tok(20) {
		t.Fatalf("after 20 updates: %+v %v", got, err)
	}
	if fi, err := os.Stat(Path(d, "codex") + ".lock"); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("lock file %v %v", fi, err)
	}
	// An unchanged update leaves the file alone; an error is passed back.
	before, _ := os.Stat(Path(d, "codex"))
	if _, err := UpdateOAuth(context.Background(), d, "codex", func(cur OAuth) (OAuth, bool, error) { return cur, false, nil }); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(Path(d, "codex"))
	if !os.SameFile(before, after) {
		t.Error("an unchanged update rewrote the file")
	}
	boom := errors.New("boom")
	if _, err := UpdateOAuth(context.Background(), d, "codex", func(cur OAuth) (OAuth, bool, error) { return cur, false, boom }); !errors.Is(err, boom) {
		t.Fatalf("err %v, want boom", err)
	}
	if _, err := UpdateOAuth(context.Background(), d, "pi", func(cur OAuth) (OAuth, bool, error) { return cur, false, nil }); err == nil {
		t.Fatal("UpdateOAuth without a saved login succeeded")
	}
}

// holdLock takes account's flock as another process would.
func holdLock(t *testing.T, d paths.Dirs, account string) (release func()) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(Path(d, account)), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(Path(d, account)+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() { once.Do(func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }) }
	t.Cleanup(release)
	return release
}

func TestLockWaitBounded(t *testing.T) {
	d := testDirs(t)
	if err := SaveOAuth(d, "codex", OAuth{Access: "a-0123456789abcdef", Refresh: "r-0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
	holdLock(t, d, "codex")
	noop := func(cur OAuth) (OAuth, bool, error) { return cur, false, nil }

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := UpdateOAuth(ctx, d, "codex", noop)
	if !errors.Is(err, ErrLockTimeout) || time.Since(start) > time.Second {
		t.Fatalf("with a 100 ms deadline: %v after %v", err, time.Since(start))
	}
	if !strings.Contains(err.Error(), "codex") {
		t.Errorf("error %q does not name the account", err)
	}

	old := lockWait
	lockWait = 150 * time.Millisecond
	defer func() { lockWait = old }()
	start = time.Now()
	if _, err := UpdateOAuth(context.Background(), d, "codex", noop); !errors.Is(err, ErrLockTimeout) || time.Since(start) > time.Second {
		t.Fatalf("with no deadline: %v after %v; want the lock wait's own cap", err, time.Since(start))
	}
	if old < 30*time.Second || old > 40*time.Second {
		t.Errorf("lockWait %v, want about 35 s", old)
	}
}

func TestSaveOAuthTakesLock(t *testing.T) {
	d := testDirs(t)
	release := holdLock(t, d, "codex")
	done := make(chan error, 1)
	go func() {
		done <- SaveOAuth(d, "codex", OAuth{Access: "a-0123456789abcdef", Refresh: "r-0123456789abcdef"})
	}()
	select {
	case err := <-done:
		t.Fatalf("SaveOAuth finished (%v) while another process held the lock", err)
	case <-time.After(200 * time.Millisecond):
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SaveOAuth never finished")
	}
	if o, err := LoadOAuth(d, "codex"); err != nil || o.Access != "a-0123456789abcdef" {
		t.Fatalf("%+v %v", o, err)
	}
}

func TestKind(t *testing.T) {
	d := testDirs(t)
	for _, c := range []struct{ account, secret, want string }{
		{"a", "sk-ant-oat01-0123456789abcdef", KindToken},
		{"b", "sk-ant-api03-0123456789abcdef", KindAPIKey},
		{"c", "sk-proj-0123456789abcdef", KindAPIKey},
	} {
		if err := Save(d, c.account, c.secret); err != nil {
			t.Fatal(err)
		}
		if got, err := Kind(d, c.account); err != nil || got != c.want {
			t.Errorf("Kind(%s) = %q, %v; want %q", c.account, got, err, c.want)
		}
	}
	if err := SaveOAuth(d, "d", OAuth{Access: "0123456789abcdefg", Refresh: "0123456789abcdefh"}); err != nil {
		t.Fatal(err)
	}
	if got, err := Kind(d, "d"); err != nil || got != KindOAuth {
		t.Errorf("Kind(oauth) = %q, %v", got, err)
	}
	if _, err := Kind(d, "missing"); err == nil {
		t.Error("Kind of a missing login succeeded")
	}
}
