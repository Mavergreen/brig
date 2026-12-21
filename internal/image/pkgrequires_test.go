package image

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// odc builds an odc cpio archive of name/content pairs.
func odc(files ...string) []byte {
	var b bytes.Buffer
	add := func(name, data string) {
		fmt.Fprintf(&b, "070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o%s\x00%s",
			0, 1, 0o100644, 0, 0, 1, 0, 0, len(name)+1, len(data), name, data)
	}
	for i := 0; i+1 < len(files); i += 2 {
		add(files[i], files[i+1])
	}
	add("TRAILER!!!", "")
	return b.Bytes()
}

func gz(b []byte) []byte {
	var o bytes.Buffer
	w := gzip.NewWriter(&o)
	w.Write(b)
	w.Close()
	return o.Bytes()
}

// xarPkg builds a flat pkg: a xar whose components each hold a Payload,
// stored raw as a family pkg stores it, and a zlib-encoded PackageInfo.
func xarPkg(components map[string][]byte) []byte {
	var heap bytes.Buffer
	var toc strings.Builder
	toc.WriteString(`<?xml version="1.0" encoding="UTF-8"?><xar><toc><checksum style="sha1"><size>20</size><offset>0</offset></checksum>`)
	heap.Write(make([]byte, 20))
	entry := func(name, style string, data []byte) {
		stored := data
		if style == "application/x-gzip" {
			var z bytes.Buffer
			w := zlib.NewWriter(&z)
			w.Write(data)
			w.Close()
			stored = z.Bytes()
		}
		fmt.Fprintf(&toc, `<file><name>%s</name><type>file</type><data><offset>%d</offset><length>%d</length><size>%d</size><encoding style="%s"/></data></file>`,
			name, heap.Len(), len(stored), len(data), style)
		heap.Write(stored)
	}
	names := make([]string, 0, len(components))
	for n := range components {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		fmt.Fprintf(&toc, `<file><name>%s</name><type>directory</type>`, n)
		entry("PackageInfo", "application/x-gzip", []byte("<pkg-info/>"))
		entry("Payload", "application/octet-stream", components[n])
		toc.WriteString(`</file>`)
	}
	toc.WriteString(`</toc></xar>`)
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write([]byte(toc.String()))
	w.Close()
	var out bytes.Buffer
	binary.Write(&out, binary.BigEndian, struct {
		Magic            [4]byte
		HeaderSize, Ver  uint16
		TOCLen, TOCUnLen uint64
		Cksum            uint32
	}{[4]byte{'x', 'a', 'r', '!'}, 28, 1, uint64(z.Len()), uint64(len(toc.String())), 1})
	out.Write(z.Bytes())
	out.Write(heap.Bytes())
	return out.Bytes()
}

func manifestPlist(product string, requires ...string) string {
	s := `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>`
	s += `<key>exports-exclude</key><array><string>bin/x</string></array>`
	s += `<key>product</key><string>` + product + `</string>`
	if requires != nil {
		s += `<key>requires</key><array>`
		for _, r := range requires {
			s += `<string>` + r + `</string>`
		}
		s += `</array>`
	}
	return s + `<key>version</key><string>1</string></dict></plist>`
}

var basePayload = gz(odc("./usr/local/mavergreen/.base/1.0/mavergreen", "#!/bin/sh\n"))

func TestPkgRequires(t *testing.T) {
	pkg := xarPkg(map[string][]byte{
		"mavergreen-base.pkg": basePayload,
		"component.pkg": gz(odc(
			"./usr/local/mavergreen/claude-code/bin/claude", "x",
			"./usr/local/mavergreen/claude-code/mavergreen.plist", manifestPlist("claude-code", "icu", "computer-use-macosx>=20261202.1"),
		)),
	})
	product, req, err := PkgRequires(bytes.NewReader(pkg), int64(len(pkg)))
	if err != nil {
		t.Fatal(err)
	}
	if product != "claude-code" || !slices.Equal(req, []string{"icu", "computer-use-macosx>=20261202.1"}) {
		t.Errorf("got %q %q, want claude-code [icu computer-use-macosx>=20261202.1]", product, req)
	}
}

func TestPkgRequiresNone(t *testing.T) {
	pkg := xarPkg(map[string][]byte{
		"mavergreen-base.pkg": basePayload,
		"component.pkg":       gz(odc("./usr/local/mavergreen/rg/mavergreen.plist", manifestPlist("rg"))),
	})
	product, req, err := PkgRequires(bytes.NewReader(pkg), int64(len(pkg)))
	if err != nil || product != "rg" || len(req) != 0 {
		t.Errorf("got %q %q %v, want rg, no requires, no error", product, req, err)
	}
}

func TestPkgRequiresNoManifest(t *testing.T) {
	pkg := xarPkg(map[string][]byte{"mavergreen-base.pkg": basePayload})
	if _, _, err := PkgRequires(bytes.NewReader(pkg), int64(len(pkg))); err == nil || !strings.Contains(err.Error(), "no mavergreen.plist") {
		t.Errorf("got %v, want an error saying the pkg has no mavergreen.plist", err)
	}
}

func TestPkgRequiresNotXar(t *testing.T) {
	b := []byte("PK\x03\x04 not a pkg at all, a zip")
	if _, _, err := PkgRequires(bytes.NewReader(b), int64(len(b))); err == nil {
		t.Error("read requires out of something that is not a xar")
	}
}
