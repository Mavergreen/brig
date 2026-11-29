package image

import (
	"os"
	"strings"
	"testing"
)

const (
	shaA = "7bdcbd336447c325edf364daab7ed553d57a0bbe4c47310be2d905d827827a02"
	shaB = "22fda2cd9e9d7764f8843e8b1e0ac2573ef4333a53e016e4cbef5eef99db62be"
)

func pinsText(rows ...string) string {
	return "# comment\nname\trepo\ttag\tasset\tsha256\n" + strings.Join(rows, "\n") + "\n"
}

func row(name, sha string) string {
	return name + "\tMavergreen/" + name + "\tv1\t" + name + "-1.pkg\t" + sha
}

func TestLoadPins(t *testing.T) {
	p, err := LoadPins(strings.NewReader(pinsText(row("claude-code", shaA), row("rg", shaB))))
	if err != nil {
		t.Fatal(err)
	}
	want := []Pin{
		{Name: "claude-code", Repo: "Mavergreen/claude-code", Tag: "v1", Asset: "claude-code-1.pkg", SHA256: shaA},
		{Name: "rg", Repo: "Mavergreen/rg", Tag: "v1", Asset: "rg-1.pkg", SHA256: shaB},
	}
	if len(p) != len(want) {
		t.Fatalf("got %d pins, want %d", len(p), len(want))
	}
	for i := range want {
		if p[i] != want[i] {
			t.Errorf("pin %d = %+v, want %+v", i, p[i], want[i])
		}
	}
}

func TestLoadPinsRefusesBadSHA(t *testing.T) {
	for _, sha := range []string{
		"",
		"xyz",
		strings.ToUpper(shaA),
		shaA[:63],
		shaA + "0",
		shaA[:63] + "g",
	} {
		if _, err := LoadPins(strings.NewReader(pinsText(row("rg", sha)))); err == nil {
			t.Errorf("sha %q: LoadPins accepted it", sha)
		}
	}
}

func TestLoadPinsRefusesMalformedRows(t *testing.T) {
	for _, r := range []string{
		"rg\tMavergreen/rg\tv1\trg-1.pkg",                      // four columns
		"rg\tMavergreen/rg\tv1\trg-1.pkg\t" + shaA + "\textra", // six
		"rg\trg\tv1\trg-1.pkg\t" + shaA,                        // repo without owner
		"rg\tMavergreen/rg\tv1\t../rg-1.pkg\t" + shaA,          // asset with a path
		"rg\tMavergreen/rg\tv1\t.\t" + shaA,
		"r g\tMavergreen/rg\tv1\trg-1.pkg\t" + shaA,
		"rg\tMavergreen/rg\tv/1\trg-1.pkg\t" + shaA,
	} {
		if _, err := LoadPins(strings.NewReader(pinsText(r))); err == nil {
			t.Errorf("row %q: LoadPins accepted it", r)
		}
	}
	if _, err := LoadPins(strings.NewReader(pinsText(row("rg", shaA), row("rg", shaB)))); err == nil {
		t.Error("two rows named rg: LoadPins accepted them")
	}
	if _, err := LoadPins(strings.NewReader("# nothing\n")); err == nil {
		t.Error("no rows: LoadPins accepted it")
	}
}

func TestPinsHashStable(t *testing.T) {
	a := Pin{Name: "claude-code", Repo: "Mavergreen/claude-code", Tag: "v1", Asset: "claude-code-1.pkg", SHA256: shaA}
	b := Pin{Name: "rg", Repo: "Mavergreen/rg", Tag: "v1", Asset: "rg-1.pkg", SHA256: shaB}
	h := PinsHash([]Pin{a, b})
	if h != PinsHash([]Pin{b, a}) {
		t.Error("PinsHash depends on the order")
	}
	if h != PinsHash([]Pin{a, b}) {
		t.Error("PinsHash is not stable")
	}
	if len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
		t.Errorf("PinsHash = %q, want 64 lowercase hex", h)
	}
	b2 := b
	b2.SHA256 = shaA
	if h == PinsHash([]Pin{a, b2}) {
		t.Error("PinsHash ignores a changed sha256")
	}
	b3 := b
	b3.Tag = "v2"
	if h == PinsHash([]Pin{a, b3}) {
		t.Error("PinsHash ignores a changed tag")
	}
	if h == PinsHash([]Pin{a}) {
		t.Error("PinsHash ignores a removed pin")
	}
}

func TestRepoPinsLoad(t *testing.T) {
	f, err := os.Open("../../pins/products.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := LoadPins(f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Roles(p); err != nil {
		t.Fatal(err)
	}
}
