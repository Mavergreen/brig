package backend

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"testing"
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
