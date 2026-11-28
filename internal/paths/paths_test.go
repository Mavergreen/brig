package paths

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestResolveDefaults(t *testing.T) {
	d, err := Resolve(envOf(map[string]string{"HOME": "/h"}))
	if err != nil {
		t.Fatal(err)
	}
	want := Dirs{"/h/.config/brig", "/h/.local/state/brig", "/h/.local/share/brig"}
	if d != want {
		t.Fatalf("got %+v want %+v", d, want)
	}
}

func TestResolveXDG(t *testing.T) {
	d, err := Resolve(envOf(map[string]string{"HOME": "/h", "XDG_STATE_HOME": "/s"}))
	if err != nil {
		t.Fatal(err)
	}
	if d.State != "/s/brig" {
		t.Fatalf("State = %q", d.State)
	}
	if d.Config != "/h/.config/brig" {
		t.Fatalf("Config = %q", d.Config)
	}
}

func TestResolveNoHome(t *testing.T) {
	if _, err := Resolve(envOf(nil)); err == nil {
		t.Fatal("want error with no HOME and no XDG vars")
	}
}

func TestSession(t *testing.T) {
	if got := Session(Dirs{State: "/s/brig"}, "x"); got != "/s/brig/sessions/x" {
		t.Fatalf("got %q", got)
	}
}

func TestNewSessionIDUnique(t *testing.T) {
	re := regexp.MustCompile(`^\d{8}-\d{6}-[0-9a-f]{6}$`)
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := NewSessionID()
		if !re.MatchString(id) {
			t.Fatalf("bad id %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate %q", id)
		}
		seen[id] = true
	}
}

func TestResolveRelativeXDGIgnored(t *testing.T) {
	d, err := Resolve(envOf(map[string]string{"HOME": "/h", "XDG_STATE_HOME": "rel/x"}))
	if err != nil {
		t.Fatal(err)
	}
	if d.State != "/h/.local/state/brig" {
		t.Fatalf("State = %q", d.State)
	}
}

// Within one pinned second, 20000 draws from 24 bits collide with near
// certainty unless the generator remembers what it issued.
func TestSessionIDUniqueWithinOneSecond(t *testing.T) {
	fixed := time.Date(2026, 11, 28, 1, 2, 3, 0, time.UTC)
	now := func() time.Time { return fixed }
	var g idGen
	seen := map[string]bool{}
	for i := 0; i < 20000; i++ {
		id := g.next(now)
		if !strings.HasPrefix(id, "20261128-010203-") {
			t.Fatalf("bad prefix %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate %q", id)
		}
		seen[id] = true
	}
}
