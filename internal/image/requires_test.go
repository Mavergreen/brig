package image

import (
	"strings"
	"testing"
)

func pkgPin(name, tag string) Pin {
	return Pin{Name: name, Repo: "Mavergreen/" + name, Tag: tag, Asset: name + "-" + tag + ".pkg", SHA256: shaA}
}

func TestCheckRequires(t *testing.T) {
	cases := []struct {
		name     string
		pins     []Pin
		requires map[string][]string
		want     []string // substrings, one per expected error; none means it passes
	}{
		{
			name: "every require pinned earlier, floors met",
			pins: []Pin{pkgPin("computer-use-macosx", "20261214.2"), pkgPin("cmake", "4.5.2-mavericks.2"), pkgPin("claude-code", "20261212.11"), pkgPin("shipyard", "v1.0.1169")},
			requires: map[string][]string{
				"claude-code": {"computer-use-macosx>=20261202.1"},
				"shipyard":    {"cmake>=4.5.2-mavericks.2"},
			},
		},
		{
			name:     "claude-code before computer-use-macosx",
			pins:     []Pin{pkgPin("claude-code", "20261212.11"), pkgPin("computer-use-macosx", "20261214.2")},
			requires: map[string][]string{"claude-code": {"computer-use-macosx>=20261202.1"}},
			want:     []string{"claude-code requires computer-use-macosx, which products.tsv pins only after it"},
		},
		{
			name:     "a require nobody pins",
			pins:     []Pin{pkgPin("claude-code", "20261212.11")},
			requires: map[string][]string{"claude-code": {"computer-use-macosx>=20261202.1"}},
			want:     []string{"claude-code requires computer-use-macosx>=20261202.1, which products.tsv does not pin"},
		},
		{
			name:     "cmake too old for shipyard",
			pins:     []Pin{pkgPin("cmake", "4.5.1-mavericks.10"), pkgPin("shipyard", "v1.0.1169")},
			requires: map[string][]string{"shipyard": {"cmake>=4.5.2-mavericks.2"}},
			want:     []string{"shipyard requires cmake>=4.5.2-mavericks.2, but products.tsv pins cmake at 4.5.1-mavericks.10"},
		},
		{
			name:     "sdk10-9 comes from longboat, pinned earlier",
			pins:     []Pin{pkgPin("longboat", "20261202.21"), pkgPin("clang22", "22.1.8-mavericks.46")},
			requires: map[string][]string{"clang22": {"sdk10-9"}},
		},
		{
			name:     "sdk10-9 before longboat",
			pins:     []Pin{pkgPin("clang22", "22.1.8-mavericks.46"), pkgPin("longboat", "20261202.21")},
			requires: map[string][]string{"clang22": {"sdk10-9"}},
			want:     []string{"clang22 requires sdk10-9, which longboat provides, but products.tsv pins longboat only after it"},
		},
		{
			name:     "an unorderable floor",
			pins:     []Pin{pkgPin("cmake", "4.5.2-rc1"), pkgPin("shipyard", "v1.0.1169")},
			requires: map[string][]string{"shipyard": {"cmake>=4.5.2-mavericks.2"}},
			want:     []string{"cannot compare cmake's 4.5.2-rc1 with 4.5.2-mavericks.2"},
		},
		{
			name:     "a require that names no product",
			pins:     []Pin{pkgPin("shipyard", "v1.0.1169")},
			requires: map[string][]string{"shipyard": {">=1"}},
			want:     []string{"shipyard requires \">=1\", which names no product"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			errs := CheckRequires(c.pins, c.requires)
			if len(errs) != len(c.want) {
				t.Fatalf("got %d errors %v, want %d %q", len(errs), errs, len(c.want), c.want)
			}
			for i, w := range c.want {
				if !strings.Contains(errs[i].Error(), w) {
					t.Errorf("error %d is %q, want it to say %q", i, errs[i], w)
				}
			}
		})
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"4.5.2-mavericks.2", "4.5.1-mavericks.10", 1},
		{"4.5.1-mavericks.10", "4.5.1-mavericks.9", 1},
		{"v1.0.1169", "1.0.1169", 0},
		{"20261212.11", "20261208.1", 1},
		{"22.1.8-mavericks.46", "22.1.8-mavericks.5", 1},
		{"9.9p1", "9.9p2", -1},
		{"1.2", "1.2.0", 0},
	}
	for _, c := range cases {
		got, ok := CompareVersions(c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, %v; want %d, true", c.a, c.b, got, ok, c.want)
		}
	}
	for _, bad := range [][2]string{{"1.2-rc1", "1.2"}, {"", "1"}, {"1..2", "1"}} {
		if _, ok := CompareVersions(bad[0], bad[1]); ok {
			t.Errorf("CompareVersions(%q, %q) ordered them; want unorderable", bad[0], bad[1])
		}
	}
}
