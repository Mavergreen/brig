package image

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/testtmp"
)

// testDirs are brig's dirs, short enough for setup's sockets.
func testDirs(t *testing.T) paths.Dirs {
	r := testtmp.Short(t)
	return paths.Dirs{Config: filepath.Join(r, "config"), State: filepath.Join(r, "state"), Data: filepath.Join(r, "data")}
}

var (
	pinsA = []Pin{{Name: "rg", Repo: "Mavergreen/rg", Tag: "v1", Asset: "rg-1.pkg", SHA256: shaA}}
	pinsB = []Pin{{Name: "rg", Repo: "Mavergreen/rg", Tag: "v2", Asset: "rg-2.pkg", SHA256: shaB}}
)

// fakeImage makes what a finished build leaves for pins p.
const (
	testUser = "someone"
	testUID  = 502
)

func fakeImage(t *testing.T, d paths.Dirs, p []Pin) string {
	t.Helper()
	dir := Dir(d, p)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	img := filepath.Join(dir, PreparedName)
	for _, f := range []string{PreparedName, ovmfCode, ovmfVars, ocImage} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m := NewManifest(p, testUser, testUID)
	m.AdminKey = adminPub(d)
	if err := WriteManifest(dir, m); err != nil {
		t.Fatal(err)
	}
	return img
}

func TestCurrent(t *testing.T) {
	d := testDirs(t)
	want := fakeImage(t, d, pinsA)
	got, err := Current(d, pinsA, testUser)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("Current = %q, want %q", got, want)
	}
}

func stale(t *testing.T, err error) *Stale {
	t.Helper()
	var s *Stale
	if !errors.As(err, &s) {
		t.Fatalf("err = %v, want *Stale", err)
	}
	return s
}

func TestCurrentStaleWhenPinsChange(t *testing.T) {
	d := testDirs(t)
	fakeImage(t, d, pinsA)
	_, err := Current(d, pinsB, testUser)
	s := stale(t, err)
	if s.Want != PinsHash(pinsB) || s.Have != PinsHash(pinsA) {
		t.Fatalf("Stale = %+v, want Want %s Have %s", s, PinsHash(pinsB), PinsHash(pinsA))
	}
}

func TestCurrentMissingIsStale(t *testing.T) {
	d := testDirs(t)
	_, err := Current(d, pinsA, testUser)
	s := stale(t, err)
	if s.Want != PinsHash(pinsA) || s.Have != "" {
		t.Fatalf("Stale = %+v", s)
	}
}

func TestCurrentWithoutManifestIsStale(t *testing.T) {
	// An interrupted build: the image is there, the manifest never written.
	d := testDirs(t)
	fakeImage(t, d, pinsA)
	if err := os.Remove(filepath.Join(Dir(d, pinsA), ManifestName)); err != nil {
		t.Fatal(err)
	}
	stale(t, func() error { _, err := Current(d, pinsA, testUser); return err }())
}

func TestCurrentWithoutImageIsStale(t *testing.T) {
	d := testDirs(t)
	img := fakeImage(t, d, pinsA)
	if err := os.Remove(img); err != nil {
		t.Fatal(err)
	}
	stale(t, func() error { _, err := Current(d, pinsA, testUser); return err }())
}

func TestCurrentRefusesAManifestOfOtherPins(t *testing.T) {
	// A manifest copied into the wrong directory does not make it current.
	d := testDirs(t)
	fakeImage(t, d, pinsA)
	dirB := Dir(d, pinsB)
	if err := os.MkdirAll(dirB, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dirB, PreparedName), []byte("qcow"), 0o644)
	if err := WriteManifest(dirB, NewManifest(pinsA, testUser, testUID)); err != nil {
		t.Fatal(err)
	}
	stale(t, func() error { _, err := Current(d, pinsB, testUser); return err }())
}

func TestCurrentStaleWhenRecipeChanges(t *testing.T) {
	d := testDirs(t)
	fakeImage(t, d, pinsA)
	m := NewManifest(pinsA, testUser, testUID)
	m.Recipe = "older"
	if err := WriteManifest(Dir(d, pinsA), m); err != nil {
		t.Fatal(err)
	}
	stale(t, func() error { _, err := Current(d, pinsA, testUser); return err }())
}

func TestStaleSaysRunSetup(t *testing.T) {
	for _, s := range []*Stale{{Want: "b"}, {Want: "b", Have: "a"}} {
		if msg := s.Error(); !strings.Contains(msg, "brig setup") {
			t.Errorf("Stale%+v.Error() = %q, want it to name brig setup", *s, msg)
		}
	}
}

func TestCurrentStaleWhenTheAdminKeyChanges(t *testing.T) {
	// The image authorizes the key it was built with; a new key can't log in.
	d := testDirs(t)
	keys := filepath.Join(d.Data, "keys")
	os.MkdirAll(keys, 0o700)
	os.WriteFile(filepath.Join(keys, AdminUser+".pub"), []byte("ssh-ed25519 AAAA one\n"), 0o600)
	fakeImage(t, d, pinsA)
	if _, err := Current(d, pinsA, testUser); err != nil {
		t.Fatalf("same key: %v", err)
	}
	os.WriteFile(filepath.Join(keys, AdminUser+".pub"), []byte("ssh-ed25519 BBBB two\n"), 0o600)
	stale(t, func() error { _, err := Current(d, pinsA, testUser); return err }())
}

func TestCurrentStaleForAnotherUser(t *testing.T) {
	d := testDirs(t)
	fakeImage(t, d, pinsA)
	stale(t, func() error { _, err := Current(d, pinsA, "another"); return err }())
}

func TestCurrentWantsTheFirmware(t *testing.T) {
	for _, f := range []string{ovmfCode, ovmfVars, ocImage} {
		d := testDirs(t)
		fakeImage(t, d, pinsA)
		if err := os.Remove(filepath.Join(Dir(d, pinsA), f)); err != nil {
			t.Fatal(err)
		}
		if _, err := Current(d, pinsA, testUser); err == nil {
			t.Errorf("without %s: Current called it current", f)
		}
	}
}

// The manifest records the guest user's uid, which sessions present on
// the exports; a manifest without one (older brig) is stale.
func TestCurrentManifestCarriesTheUID(t *testing.T) {
	d := testDirs(t)
	want := fakeImage(t, d, pinsA)
	img, m, err := CurrentManifest(d, pinsA, testUser)
	if err != nil || img != want || m.UID != testUID || m.User != testUser {
		t.Fatalf("CurrentManifest = %q, %+v, %v", img, m, err)
	}
	old := NewManifest(pinsA, testUser, 0)
	old.AdminKey = adminPub(d)
	if err := WriteManifest(Dir(d, pinsA), old); err != nil {
		t.Fatal(err)
	}
	stale(t, func() error { _, err := Current(d, pinsA, testUser); return err }())
}
