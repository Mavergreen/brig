//go:build net

package pins_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/image"
	"github.com/Mavergreen/brig/pins"
)

// TestPinsMatchReleaseSums checks every row of products.tsv against the
// SHA256SUMS of the release it names: the asset must be listed there, with
// the row's sha256. Renovate moves a row's tag but can't compute its asset
// or sha256, so a bump stays red here until both are filled in.
func TestPinsMatchReleaseSums(t *testing.T) {
	ps, err := image.LoadPins(bytes.NewReader(pins.Products))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: time.Minute}
	sums := map[string]map[string]string{}
	for _, p := range ps {
		url := "https://github.com/" + p.Repo + "/releases/download/" + p.Tag + "/SHA256SUMS"
		listed, ok := sums[url]
		if !ok {
			listed, err = fetchSums(client, url)
			if err != nil {
				t.Errorf("%s: %v", p.Name, err)
				continue
			}
			sums[url] = listed
		}
		got, ok := listed[p.Asset]
		switch {
		case !ok:
			t.Errorf("%s: %s is not in %s; set the row's asset and sha256 from that file", p.Name, p.Asset, url)
		case got != p.SHA256:
			t.Errorf("%s: %s lists %s with sha256 %s, but products.tsv says %s; set the row's sha256 from that file", p.Name, url, p.Asset, got, p.SHA256)
		}
	}
}

// TestPinsRequiresPinnedEarlier reads each pinned .pkg's mavergreen.plist
// and checks products.tsv's order against its requires: each must be
// pinned above it, at a version meeting its floor. A pkg's preinstall
// refuses an absent or older require, which would otherwise surface only
// in brig setup, about an hour in.
func TestPinsRequiresPinnedEarlier(t *testing.T) {
	ps, err := image.LoadPins(bytes.NewReader(pins.Products))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Minute}
	requires := map[string][]string{}
	for _, p := range ps {
		if !strings.HasSuffix(p.Asset, ".pkg") {
			continue
		}
		product, req, err := pkgRequires(client, t.TempDir(), p)
		switch {
		case err != nil:
			t.Errorf("%s: %v", p.Name, err)
		case product != p.Name:
			t.Errorf("%s: %s installs the product %s; name the row %s", p.Name, p.Asset, product, product)
		default:
			requires[p.Name] = req
		}
	}
	for _, err := range image.CheckRequires(ps, requires) {
		t.Error(err)
	}
}

// pkgRequires downloads a pin's .pkg, checks its sha256, and reads the
// product and requires out of its mavergreen.plist.
func pkgRequires(c *http.Client, dir string, p image.Pin) (string, []string, error) {
	resp, err := c.Get(p.URL())
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, &httpError{p.URL(), resp.Status}
	}
	f, err := os.CreateTemp(dir, "pkg")
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), resp.Body)
	if err != nil {
		return "", nil, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != p.SHA256 {
		return "", nil, fmt.Errorf("%s has sha256 %s, but products.tsv says %s", p.URL(), got, p.SHA256)
	}
	return image.PkgRequires(f, n)
}

// fetchSums reads a SHA256SUMS file: "<sha256>  <name>" per line, the name
// optionally marked binary with a leading '*'.
func fetchSums(c *http.Client, url string) (map[string]string, error) {
	resp, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &httpError{url, resp.Status}
	}
	m := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 1<<20))
	for sc.Scan() {
		sha, name, ok := strings.Cut(sc.Text(), "  ")
		if !ok {
			if sha, name, ok = strings.Cut(sc.Text(), " *"); !ok {
				continue
			}
		}
		m[strings.TrimPrefix(name, "*")] = strings.ToLower(sha)
	}
	return m, sc.Err()
}

type httpError struct{ url, status string }

func (e *httpError) Error() string { return e.url + ": " + e.status }
