// Package image builds and finds brig's prepared 10.9 image: the
// packer-plugin-macosx base box with its Aqua Transport layer, plus the
// family's pinned products, a non-admin guest user named after the host user and a fixed screen
// resolution, under <Data>/images/<PinsHash>/.
package image

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// Pin is one release asset brig builds the image from.
type Pin struct {
	Name   string // brig's name for it, e.g. "claude-code"
	Repo   string // owner/name on GitHub
	Tag    string // the release's tag
	Asset  string // the file in that release
	SHA256 string // from the release's SHA256SUMS
}

// URL is where the asset downloads from.
func (p Pin) URL() string {
	return "https://github.com/" + p.Repo + "/releases/download/" + p.Tag + "/" + p.Asset
}

var (
	nameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	repoRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	tagRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	assetRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	shaRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var header = []string{"name", "repo", "tag", "asset", "sha256"}

// LoadPins reads products.tsv: tab-separated name, repo, tag, asset and
// sha256, one pin per line, in install order. Blank lines, # comments and
// the header line are skipped. It refuses a malformed row, a sha256 that
// is not 64 lowercase hex digits, a repeated name, or no rows at all.
func LoadPins(r io.Reader) ([]Pin, error) {
	var pins []Pin
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if slices.Equal(f, header) {
			continue
		}
		if len(f) != 5 {
			return nil, fmt.Errorf("pins: line %d has %d columns, want 5 (name repo tag asset sha256)", n, len(f))
		}
		p := Pin{Name: f[0], Repo: f[1], Tag: f[2], Asset: f[3], SHA256: f[4]}
		switch {
		case !nameRe.MatchString(p.Name):
			return nil, fmt.Errorf("pins: line %d: name %q", n, p.Name)
		case !repoRe.MatchString(p.Repo):
			return nil, fmt.Errorf("pins: line %d: repo %q is not owner/name", n, p.Repo)
		case !tagRe.MatchString(p.Tag):
			return nil, fmt.Errorf("pins: line %d: tag %q", n, p.Tag)
		case !assetRe.MatchString(p.Asset):
			return nil, fmt.Errorf("pins: line %d: asset %q is not a plain file name", n, p.Asset)
		case !shaRe.MatchString(p.SHA256):
			return nil, fmt.Errorf("pins: line %d: sha256 %q is not 64 lowercase hex digits", n, p.SHA256)
		case seen[p.Name]:
			return nil, fmt.Errorf("pins: line %d: a second pin named %s", n, p.Name)
		}
		seen[p.Name] = true
		pins = append(pins, p)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("pins: %w", err)
	}
	if len(pins) == 0 {
		return nil, errors.New("pins: no pins")
	}
	return pins, nil
}

// PinsHash identifies a set of pins, whatever their order.
func PinsHash(p []Pin) string {
	lines := make([]string, len(p))
	for i, x := range p {
		lines[i] = strings.Join([]string{x.Name, x.Repo, x.Tag, x.Asset, x.SHA256}, "\t")
	}
	slices.Sort(lines)
	h := sha256.Sum256([]byte(strings.Join(lines, "\n") + "\n"))
	return hex.EncodeToString(h[:])
}

// Pin names with a role in the build; every other pin is a .pkg the
// image installs, in order.
const (
	PluginPin        = "packer-plugin-macosx"
	BaseTemplatePin  = "packer-plugin-macosx-mavericks-template"
	LayerTemplatePin = "packer-plugin-macosx-mavericks-aquatransport-template"
)

// Pieces are the pins sorted by role.
type Pieces struct {
	Plugin, BaseTemplate, LayerTemplate Pin
	Pkgs                                []Pin // install order
}

// Roles sorts p into the plugin, its two templates and the packages, and
// refuses pins that lack one of the three or have a role-less non-.pkg.
func Roles(p []Pin) (Pieces, error) {
	var r Pieces
	have := map[string]bool{}
	for _, x := range p {
		switch x.Name {
		case PluginPin:
			r.Plugin = x
		case BaseTemplatePin:
			r.BaseTemplate = x
		case LayerTemplatePin:
			r.LayerTemplate = x
		default:
			if !strings.HasSuffix(x.Asset, ".pkg") {
				return Pieces{}, fmt.Errorf("pins: %s's asset %s is not a .pkg", x.Name, x.Asset)
			}
			r.Pkgs = append(r.Pkgs, x)
			continue
		}
		if !strings.HasSuffix(x.Asset, ".zip") {
			return Pieces{}, fmt.Errorf("pins: %s's asset %s is not a .zip", x.Name, x.Asset)
		}
		have[x.Name] = true
	}
	for _, n := range []string{PluginPin, BaseTemplatePin, LayerTemplatePin} {
		if !have[n] {
			return Pieces{}, fmt.Errorf("pins: no %s pin", n)
		}
	}
	return r, nil
}
