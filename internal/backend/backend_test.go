package backend

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Mavergreen/brig/internal/pidfile"
)

func TestNewIdentityDistinct(t *testing.T) {
	uuids, macs := map[string]bool{}, map[string]bool{}
	for range 1000 {
		u, m := NewIdentity()
		if uuids[u] {
			t.Fatalf("UUID %s repeated", u)
		}
		if macs[m] {
			t.Fatalf("MAC %s repeated", m)
		}
		uuids[u], macs[m] = true, true
	}
}

var (
	uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	macRE  = regexp.MustCompile(`^52:54:00:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$`)
)

func TestNewIdentityShape(t *testing.T) {
	u, m := NewIdentity()
	if !uuidRE.MatchString(u) {
		t.Errorf("UUID %q is not a lowercase v4 UUID", u)
	}
	if !macRE.MatchString(m) {
		t.Errorf("MAC %q is not 52:54:00:xx:xx:xx", m)
	}
	// As hfs-vm.sh derives it: printf %s "$uuid" | sha256sum, first 3 bytes.
	h := sha256.Sum256([]byte(u))
	if want := fmt.Sprintf("52:54:00:%02x:%02x:%02x", h[0], h[1], h[2]); m != want {
		t.Errorf("MAC %s, want %s from sha256(%s)", m, want, u)
	}
}

func TestMACFor(t *testing.T) {
	// echo -n 00000000-0000-4000-8000-000000000000 | sha256sum
	u := "00000000-0000-4000-8000-000000000000"
	h := sha256.Sum256([]byte(u))
	want := fmt.Sprintf("52:54:00:%02x:%02x:%02x", h[0], h[1], h[2])
	if got := MACFor(u); got != want {
		t.Errorf("MACFor = %s, want %s", got, want)
	}
}

// Across brig processes, a VM never gets the MAC of another live
// session's or setup's VM, nor the image's own (the fast-start identity):
// each records its MAC, and DrawIdentity draws again past them.
func TestDrawIdentityAvoidsLiveMACs(t *testing.T) {
	state := t.TempDir()
	live := filepath.Join(state, "sessions", "a")
	dead := filepath.Join(state, "setup-b")
	mine := filepath.Join(state, "sessions", "c")
	for _, d := range []string{live, dead, mine} {
		os.MkdirAll(d, 0o700)
	}
	pidfile.Record(filepath.Join(live, "brig.pid"))
	os.WriteFile(filepath.Join(live, MACFile), []byte("52:54:00:00:00:01\n"), 0o600)
	os.WriteFile(filepath.Join(dead, "brig.pid"), []byte("999999999\n"), 0o600)
	os.WriteFile(filepath.Join(dead, MACFile), []byte("52:54:00:00:00:03\n"), 0o600)
	draws := []string{"52:54:00:00:00:01", "52:54:00:00:00:02", "52:54:00:00:00:03"}
	saved := newIdentity
	defer func() { newIdentity = saved }()
	newIdentity = func() (string, string) {
		m := draws[0]
		draws = draws[1:]
		return "uuid-" + m, m
	}
	_, mac, err := DrawIdentity(state, mine, "52:54:00:00:00:02")
	if err != nil {
		t.Fatal(err)
	}
	if mac != "52:54:00:00:00:03" {
		t.Errorf("drew %s; want the dead one's MAC, past a live session's and the image's", mac)
	}
	if b, _ := os.ReadFile(filepath.Join(mine, MACFile)); strings.TrimSpace(string(b)) != mac {
		t.Errorf("the session's MAC record is %q", b)
	}
}

// DrawIdentity makes <state> when no brig dir exists yet.
func TestDrawIdentityOnAFreshHost(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state", "brig")
	dir := filepath.Join(t.TempDir(), "vm")
	os.MkdirAll(dir, 0o700)
	if _, mac, err := DrawIdentity(state, dir); err != nil || mac == "" {
		t.Fatalf("DrawIdentity on a fresh host: %q, %v", mac, err)
	}
}
