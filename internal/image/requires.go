package image

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// providedBy names the products no pin installs as a pkg, and the pin
// whose afterInstall provides each one.
var providedBy = map[string]string{
	"sdk10-9": "longboat",
}

var requireShortRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// CheckRequires checks products.tsv's order against what each pinned
// product requires, keyed by pin name: each require, SHORT or
// SHORT>=FLOOR from the product's mavergreen.plist, must name a pin
// listed before it (or one providedBy names) at a version meeting the
// floor. A preinstall refuses an absent or older require, so a pin out of
// order fails brig setup about an hour in.
func CheckRequires(pins []Pin, requires map[string][]string) []error {
	var errs []error
	at := map[string]int{}
	for i, p := range pins {
		at[p.Name] = i
	}
	for i, p := range pins {
		for _, r := range requires[p.Name] {
			short, floor, _ := strings.Cut(r, ">=")
			if !requireShortRe.MatchString(short) {
				errs = append(errs, fmt.Errorf("pins: %s requires %q, which names no product", p.Name, r))
				continue
			}
			if via, ok := providedBy[short]; ok {
				if j, ok := at[via]; !ok || j > i {
					errs = append(errs, fmt.Errorf("pins: %s requires %s, which %s provides, but products.tsv pins %s only after it; move %s's row above %s's", p.Name, short, via, via, via, p.Name))
				}
				continue
			}
			j, ok := at[short]
			switch {
			case !ok:
				errs = append(errs, fmt.Errorf("pins: %s requires %s, which products.tsv does not pin; add its row above %s's", p.Name, r, p.Name))
				continue
			case j > i:
				errs = append(errs, fmt.Errorf("pins: %s requires %s, which products.tsv pins only after it; move %s's row above %s's", p.Name, short, short, p.Name))
				continue
			case floor == "":
				continue
			}
			have := strings.TrimPrefix(pins[j].Tag, "v")
			switch c, ok := CompareVersions(have, floor); {
			case !ok:
				errs = append(errs, fmt.Errorf("pins: cannot compare %s's %s with %s, which %s requires", short, have, floor, p.Name))
			case c < 0:
				errs = append(errs, fmt.Errorf("pins: %s requires %s>=%s, but products.tsv pins %s at %s; move its row to a release at or above %s", p.Name, short, floor, short, have, floor))
			}
		}
	}
	return errs
}

var monotonicSuffixRe = regexp.MustCompile(`([0-9])p([0-9])`)

// CompareVersions orders two family versions as shipyard's
// mavergreen_vercmp does: a leading v dropped, -mavericks.N and
// -mavergreen.N and an in-version pN read as one more dotted component,
// then compared numerically, a missing component as 0. ok is false when
// either is not then purely dotted-numeric (an -rc1, say).
func CompareVersions(a, b string) (c int, ok bool) {
	x, okx := versionKey(a)
	y, oky := versionKey(b)
	if !okx || !oky {
		return 0, false
	}
	for i := 0; i < max(len(x), len(y)); i++ {
		var m, n int
		if i < len(x) {
			m = x[i]
		}
		if i < len(y) {
			n = y[i]
		}
		if m != n {
			if m > n {
				return 1, true
			}
			return -1, true
		}
	}
	return 0, true
}

func versionKey(v string) ([]int, bool) {
	v = strings.TrimPrefix(v, "v")
	v = strings.Replace(v, "-mavericks.", ".", 1)
	v = strings.Replace(v, "-mavergreen.", ".", 1)
	v = monotonicSuffixRe.ReplaceAllString(v, "$1.$2")
	var key []int
	for _, f := range strings.Split(v, ".") {
		n, err := strconv.Atoi(f)
		if err != nil || f == "" || strings.ContainsAny(f, "+-") {
			return nil, false
		}
		key = append(key, n)
	}
	return key, true
}
