package image

import (
	"bufio"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// PkgRequires reads a family .pkg (a xar flat package) and returns the
// product and requires of the mavergreen.plist its payload installs at
// usr/local/mavergreen/<product>/: what its preinstall refuses to run
// without. A product with no requires returns none.
func PkgRequires(r io.ReaderAt, size int64) (product string, requires []string, err error) {
	payloads, err := xarPayloads(r, size)
	if err != nil {
		return "", nil, err
	}
	for _, p := range payloads {
		plist, err := manifestInPayload(p)
		if err != nil {
			return "", nil, err
		}
		if plist != nil {
			return parseManifest(plist)
		}
	}
	return "", nil, errors.New("pkg: no mavergreen.plist under usr/local/mavergreen/<product>/ in any component's Payload")
}

type xarHeader struct {
	Magic            [4]byte
	HeaderSize, Ver  uint16
	TOCLen, TOCUnLen uint64
	Cksum            uint32
}

type xarFile struct {
	Name  string    `xml:"name"`
	Type  string    `xml:"type"`
	Data  *xarData  `xml:"data"`
	Files []xarFile `xml:"file"`
}

type xarData struct {
	Offset   int64 `xml:"offset"`
	Length   int64 `xml:"length"`
	Encoding struct {
		Style string `xml:"style,attr"`
	} `xml:"encoding"`
}

// xarPayloads returns a reader for each component's Payload, in TOC order.
func xarPayloads(r io.ReaderAt, size int64) ([]io.Reader, error) {
	var h xarHeader
	if err := binary.Read(io.NewSectionReader(r, 0, 28), binary.BigEndian, &h); err != nil {
		return nil, fmt.Errorf("pkg: reading the xar header: %w", err)
	}
	if string(h.Magic[:]) != "xar!" || h.HeaderSize < 28 {
		return nil, errors.New("pkg: not a xar flat package")
	}
	heap := int64(h.HeaderSize) + int64(h.TOCLen)
	if h.TOCLen > 1<<26 || heap > size {
		return nil, errors.New("pkg: the xar table of contents runs past the file")
	}
	z, err := zlib.NewReader(io.NewSectionReader(r, int64(h.HeaderSize), int64(h.TOCLen)))
	if err != nil {
		return nil, fmt.Errorf("pkg: the xar table of contents: %w", err)
	}
	var toc struct {
		Files []xarFile `xml:"toc>file"`
	}
	if err := xml.NewDecoder(io.LimitReader(z, 1<<26)).Decode(&toc); err != nil {
		return nil, fmt.Errorf("pkg: the xar table of contents: %w", err)
	}
	var out []io.Reader
	for _, c := range toc.Files {
		if c.Type != "directory" || !strings.HasSuffix(c.Name, ".pkg") {
			continue
		}
		for _, f := range c.Files {
			if f.Name != "Payload" || f.Type != "file" || f.Data == nil {
				continue
			}
			d := f.Data
			if d.Offset < 0 || d.Length < 0 || heap+d.Offset+d.Length > size {
				return nil, fmt.Errorf("pkg: %s's Payload runs past the file", c.Name)
			}
			var p io.Reader = io.NewSectionReader(r, heap+d.Offset, d.Length)
			switch d.Encoding.Style {
			case "application/octet-stream", "":
			case "application/x-gzip":
				if p, err = zlib.NewReader(p); err != nil {
					return nil, fmt.Errorf("pkg: %s's Payload: %w", c.Name, err)
				}
			default:
				return nil, fmt.Errorf("pkg: %s's Payload has encoding %q", c.Name, d.Encoding.Style)
			}
			out = append(out, p)
		}
	}
	return out, nil
}

var manifestPathRe = regexp.MustCompile(`^(\./)?usr/local/mavergreen/[a-z0-9][a-z0-9-]*/mavergreen\.plist$`)

// manifestInPayload reads a gzipped odc cpio Payload and returns the
// product manifest it holds, or nil when it holds none.
func manifestInPayload(p io.Reader) ([]byte, error) {
	g, err := gzip.NewReader(p)
	if err != nil {
		return nil, fmt.Errorf("pkg: a Payload is not gzip: %w", err)
	}
	br := bufio.NewReader(g)
	hdr := make([]byte, 76)
	for {
		if _, err := io.ReadFull(br, hdr); err != nil {
			return nil, fmt.Errorf("pkg: a Payload's cpio ends without its trailer: %w", err)
		}
		if string(hdr[:6]) != "070707" {
			return nil, errors.New("pkg: a Payload is not an odc cpio archive")
		}
		nameSize, err1 := strconv.ParseInt(string(hdr[59:65]), 8, 64)
		fileSize, err2 := strconv.ParseInt(string(hdr[65:76]), 8, 64)
		if err1 != nil || err2 != nil || nameSize < 1 || nameSize > 4096 || fileSize < 0 {
			return nil, errors.New("pkg: a Payload's cpio header is malformed")
		}
		name := make([]byte, nameSize)
		if _, err := io.ReadFull(br, name); err != nil {
			return nil, fmt.Errorf("pkg: a Payload's cpio: %w", err)
		}
		n := strings.TrimSuffix(string(name), "\x00")
		if n == "TRAILER!!!" {
			return nil, nil
		}
		if manifestPathRe.MatchString(n) {
			if fileSize > 1<<20 {
				return nil, fmt.Errorf("pkg: %s is %d bytes", n, fileSize)
			}
			b := make([]byte, fileSize)
			if _, err := io.ReadFull(br, b); err != nil {
				return nil, fmt.Errorf("pkg: %s: %w", n, err)
			}
			return b, nil
		}
		if _, err := br.Discard(int(fileSize)); err != nil {
			return nil, fmt.Errorf("pkg: a Payload's cpio: %w", err)
		}
	}
}

// parseManifest reads product and requires out of an XML plist whose top
// level is a dict.
func parseManifest(b []byte) (product string, requires []string, err error) {
	d := xml.NewDecoder(strings.NewReader(string(b)))
	depth, key := 0, ""
	inRequires := false
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, fmt.Errorf("pkg: mavergreen.plist: %w", err)
		}
		switch e := t.(type) {
		case xml.StartElement:
			depth++
			// plist > dict > key|value: the top dict's children sit at depth 3.
			switch {
			case depth == 3 && e.Name.Local == "key":
				var s string
				if err := d.DecodeElement(&s, &e); err != nil {
					return "", nil, fmt.Errorf("pkg: mavergreen.plist: %w", err)
				}
				depth--
				key = s
				continue
			case depth == 3 && key == "product" && e.Name.Local == "string":
				if err := d.DecodeElement(&product, &e); err != nil {
					return "", nil, fmt.Errorf("pkg: mavergreen.plist: %w", err)
				}
				depth--
			case depth == 3 && key == "requires":
				if e.Name.Local != "array" {
					return "", nil, errors.New("pkg: mavergreen.plist's requires is not an array")
				}
				inRequires = true
			case depth == 4 && inRequires:
				if e.Name.Local != "string" {
					return "", nil, errors.New("pkg: mavergreen.plist's requires holds something other than strings")
				}
				var s string
				if err := d.DecodeElement(&s, &e); err != nil {
					return "", nil, fmt.Errorf("pkg: mavergreen.plist: %w", err)
				}
				depth--
				requires = append(requires, s)
			}
			if depth == 3 {
				key = ""
			}
		case xml.EndElement:
			if depth == 3 && inRequires {
				inRequires = false
			}
			depth--
		}
	}
	if product == "" {
		return "", nil, errors.New("pkg: mavergreen.plist names no product")
	}
	return product, requires, nil
}
