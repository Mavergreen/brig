package proxy

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestRedactReader(t *testing.T) {
	secrets := []string{"SECRET", "SECRETLONGER", "abcab"}
	for _, c := range []struct{ in, want string }{
		{"no secret here", "no secret here"},
		{"a SECRET b", "a " + redacted + " b"},
		{"SECRETLONGER", redacted},
		{"SECRETSECRET", redacted + redacted},
		{"SECRE", "SECRE"},
		{"xSECRE", "xSECRE"},
		{"abcabcab", redacted + "cab"},
		{"ababcab", "ab" + redacted},
	} {
		for _, split := range []bool{false, true} {
			var r io.Reader = strings.NewReader(c.in)
			if split {
				r = iotest.OneByteReader(r)
			}
			got, err := io.ReadAll(newRedactReader(io.NopCloser(r), secrets, nil))
			if err != nil || string(got) != c.want {
				t.Errorf("%q (split %v) = %q, %v; want %q", c.in, split, got, err, c.want)
			}
		}
	}
}

func TestRedactReaderPassesDataPromptly(t *testing.T) {
	// A stream that pauses mid-way must hand on what it has, holding back
	// only a possible start of a secret.
	pr, pw := io.Pipe()
	rr := newRedactReader(pr, []string{"SECRET"}, nil)
	go func() { _, _ = io.WriteString(pw, "data: hello SEC") }()
	buf := make([]byte, 64)
	n, err := rr.Read(buf)
	if err != nil || string(buf[:n]) != "data: hello " {
		t.Fatalf("first read %q, %v", buf[:n], err)
	}
	go func() { _, _ = io.WriteString(pw, "RET!"); pw.Close() }()
	rest, _ := io.ReadAll(rr)
	if string(rest) != redacted+"!" {
		t.Fatalf("rest %q", rest)
	}
}

func TestRedactReaderLongerSecretStartedEarlier(t *testing.T) {
	secrets := []string{"xxSHORTyy", "SHORT"}
	for _, chunks := range [][]string{{"xxSHORT", "yy--"}, {"x", "xSHO", "RTy", "y--"}, {"xxSHORTyy--"}, {"axxSHORT", "zz"}} {
		pr, pw := io.Pipe()
		go func() {
			for _, c := range chunks {
				_, _ = io.WriteString(pw, c)
			}
			pw.Close()
		}()
		got, _ := io.ReadAll(newRedactReader(pr, secrets, nil))
		want := redacted + "--"
		if chunks[0] == "axxSHORT" {
			want = "axx" + redacted + "zz"
		}
		if string(got) != want {
			t.Errorf("%q: got %q, want %q", chunks, got, want)
		}
	}
}
