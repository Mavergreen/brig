package image

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Mavergreen/brig/internal/paths"
)

// Files in an image's directory.
const (
	PreparedName = "prepared.qcow2"
	ManifestName = "manifest.json"
	// BootedDisk is prepared.qcow2 booted to the login window, frozen
	// (an overlay over it, never written again), and BootedState the
	// RAM saved there, which sessions resume.
	BootedDisk  = "booted.qcow2"
	BootedState = "booted.state"
)

// Recipe names how Build makes an image from its pins. Change it when
// Build changes what goes into the image, so older images become stale.
const Recipe = "brig-setup-2"

// Resolution is the guest's fixed screen size (measured: OpenCore's
// UEFI > Output > Resolution, measured at 1440x900@32).
const Resolution = "1440x900@32"

// Manifest records what an image was built from. Build writes it last,
// so an image without one was never finished.
type Manifest struct {
	Recipe     string    `json:"recipe"`
	PinsHash   string    `json:"pins_hash"`
	Pins       []Pin     `json:"pins"`
	Resolution string    `json:"resolution"`
	AdminKey   string    `json:"admin_key"`        // the public key the image authorizes for AdminUser
	User       string    `json:"user"`             // the guest user, named after the host user
	UID        int       `json:"uid"`              // the guest user's uid, which sessions present on the exports
	Booted     *Booted   `json:"booted,omitempty"` // nil: no saved state, every session cold boots
	Built      time.Time `json:"built"`
}

// Booted records the image's saved boot state: the identity the guest
// was booted with, which a resumed guest keeps, and BootedState's sha256.
type Booted struct {
	UUID        string `json:"uuid"`
	MAC         string `json:"mac"`
	StateSHA256 string `json:"state_sha256"`
}

// NewManifest is the manifest for an image of p, for guest user user
// with uid uid, built now.
func NewManifest(p []Pin, user string, uid int) Manifest {
	return Manifest{Recipe: Recipe, PinsHash: PinsHash(p), Pins: p, Resolution: Resolution, User: user, UID: uid, Built: time.Now().UTC()}
}

// adminPub is brig's admin public key, <Data>/keys/brigadmin.pub, or ""
// when there is none yet.
func adminPub(d paths.Dirs) string {
	b, err := os.ReadFile(filepath.Join(d.Data, "keys", AdminUser+".pub"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Dir is where the image for p lives.
func Dir(d paths.Dirs, p []Pin) string {
	return filepath.Join(d.Data, "images", PinsHash(p))
}

// WriteManifest writes m into dir atomically.
func WriteManifest(dir string, m Manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ManifestName+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, ManifestName))
}

func readManifest(dir string) (Manifest, error) {
	var m Manifest
	b, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("image: %s: %w", filepath.Join(dir, ManifestName), err)
	}
	return m, nil
}

// Stale is a missing or out-of-date prepared image. Want is the pins hash
// brig needs; Have is the newest finished image's, or "" with none.
type Stale struct {
	Want, Have string
}

func (s *Stale) Error() string {
	if s.Have == "" {
		return "no prepared image for brig's pins (" + short(s.Want) + "); run brig setup"
	}
	return "the prepared image is stale: built for pins " + short(s.Have) + ", brig wants " + short(s.Want) + "; run brig setup"
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// Current returns <Data>/images/<PinsHash>/prepared.qcow2 when that
// directory's manifest names these pins, this Recipe, brig's admin key
// (an image authorizes only the key it was built with), this guest user
// and the user's uid, and the image and the firmware it boots with are
// there; otherwise a *Stale.
func Current(d paths.Dirs, p []Pin, user string) (string, error) {
	img, _, err := CurrentManifest(d, p, user)
	return img, err
}

// CurrentManifest is Current with the image's manifest.
func CurrentManifest(d paths.Dirs, p []Pin, user string) (string, Manifest, error) {
	want := PinsHash(p)
	dir := Dir(d, p)
	img := filepath.Join(dir, PreparedName)
	if m, err := readManifest(dir); err == nil && m.PinsHash == want && m.Recipe == Recipe && m.AdminKey == adminPub(d) && m.User == user && m.UID > 0 {
		if allFiles(dir, PreparedName, ovmfCode, ovmfVars, ocImage) {
			return img, m, nil
		}
	}
	return "", Manifest{}, &Stale{Want: want, Have: newestOther(d, want)}
}

func allFiles(dir string, names ...string) bool {
	for _, n := range names {
		if fi, err := os.Stat(filepath.Join(dir, n)); err != nil || !fi.Mode().IsRegular() {
			return false
		}
	}
	return true
}

// newestOther is the pins hash of the newest finished image other than
// want's, or "".
func newestOther(d paths.Dirs, want string) string {
	ents, err := os.ReadDir(filepath.Join(d.Data, "images"))
	if err != nil {
		return ""
	}
	var have string
	var at time.Time
	for _, e := range ents {
		if !e.IsDir() || e.Name() == want {
			continue
		}
		dir := filepath.Join(d.Data, "images", e.Name())
		m, err := readManifest(dir)
		if err != nil || m.PinsHash != e.Name() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, PreparedName)); err != nil {
			continue
		}
		if have == "" || m.Built.After(at) {
			have, at = m.PinsHash, m.Built
		}
	}
	return have
}

// AdminKeyPath is brig's private key for the guest's admin user,
// <Data>/keys/brigadmin, which brig setup makes.
func AdminKeyPath(d paths.Dirs) string { return filepath.Join(d.Data, "keys", AdminUser) }
