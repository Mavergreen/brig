package proxy

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"strings"
)

// redacted replaces a real secret wherever the guest or the log would
// otherwise see it.
const redacted = "brig-redacted"

// redactString replaces every secret in s.
func redactString(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, redacted)
		}
	}
	return s
}

// redactHeader replaces every secret in h's values, and drops any header
// whose name holds one (case-insensitively, as names are canonicalized),
// in place.
func redactHeader(h http.Header, secrets []string) {
	for k := range h {
		lk := strings.ToLower(k)
		for _, sec := range secrets {
			if sec != "" && strings.Contains(lk, strings.ToLower(sec)) {
				delete(h, k)
				break
			}
		}
	}
	for k, vv := range h {
		for i, v := range vv {
			vv[i] = redactString(v, secrets)
		}
		h[k] = vv
	}
}

// redactReader passes a stream on with every secret replaced, even one
// split across reads. It holds back only the tail that could be the start
// of a secret, so a server-sent event stream is not delayed. At EOF it
// redacts trailers too.
type redactReader struct {
	r       io.ReadCloser
	secrets [][]byte // longest first
	trailer *http.Header
	buf     []byte
	in      []byte // read, not yet redacted (a possible secret start)
	out     []byte // redacted, not yet returned
	err     error
}

func newRedactReader(r io.ReadCloser, secrets []string, trailer *http.Header) *redactReader {
	rr := &redactReader{r: r, trailer: trailer}
	for _, s := range secrets {
		if s != "" {
			rr.secrets = append(rr.secrets, []byte(s))
		}
	}
	slices.SortFunc(rr.secrets, func(a, b []byte) int { return len(b) - len(a) })
	return rr
}

func (rr *redactReader) Read(p []byte) (int, error) {
	for len(rr.out) == 0 && rr.err == nil {
		if rr.buf == nil {
			rr.buf = make([]byte, 32*1024)
		}
		n, err := rr.r.Read(rr.buf)
		rr.in = append(rr.in, rr.buf[:n]...)
		if err != nil {
			rr.err = err
			rr.flush(true)
			if rr.trailer != nil && *rr.trailer != nil {
				redactHeader(*rr.trailer, rr.strings())
			}
		} else if n > 0 {
			rr.flush(false)
		}
	}
	n := copy(p, rr.out)
	rr.out = rr.out[n:]
	if len(rr.out) == 0 && rr.err != nil {
		return n, rr.err
	}
	return n, nil
}

func (rr *redactReader) Close() error { return rr.r.Close() }

func (rr *redactReader) strings() []string {
	s := make([]string, len(rr.secrets))
	for i, b := range rr.secrets {
		s[i] = string(b)
	}
	return s
}

// flush moves rr.in to rr.out, replacing each whole secret. Unless final,
// it keeps back the longest tail of rr.in that begins some secret.
func (rr *redactReader) flush(final bool) {
	in := rr.in
	for len(in) > 0 {
		at, sec := -1, []byte(nil)
		for _, s := range rr.secrets {
			if i := bytes.Index(in, s); i >= 0 && (at < 0 || i < at) {
				at, sec = i, s // longest first, so a tie keeps the longer
			}
		}
		if at < 0 {
			break
		}
		if !final {
			if pos := rr.longerFrom(in, at); pos >= 0 {
				// A longer secret may begin at pos, holding this match;
				// wait for more.
				rr.out = append(rr.out, in[:pos]...)
				rr.in = append(rr.in[:0:0], in[pos:]...)
				return
			}
		}
		rr.out = append(rr.out, in[:at]...)
		rr.out = append(rr.out, redacted...)
		in = in[at+len(sec):]
	}
	keep := 0
	if !final {
		keep = rr.heldTail(in)
	}
	rr.out = append(rr.out, in[:len(in)-keep]...)
	rr.in = append(rr.in[:0:0], in[len(in)-keep:]...)
}

// longerFrom is the earliest position up to at from which the rest of b
// is a proper prefix of some secret, or -1.
func (rr *redactReader) longerFrom(b []byte, at int) int {
	for pos := max(0, len(b)-len(rr.secrets[0])+1); pos <= at; pos++ {
		for _, s := range rr.secrets {
			if len(b)-pos < len(s) && b[pos] == s[0] && bytes.HasPrefix(s, b[pos:]) {
				return pos
			}
		}
	}
	return -1
}

// heldTail is the length of the longest suffix of b that is a proper
// prefix of a secret.
func (rr *redactReader) heldTail(b []byte) int {
	best := 0
	for _, s := range rr.secrets {
		for j := max(0, len(b)-len(s)+1); j < len(b); j++ {
			if len(b)-j <= best {
				break
			}
			if b[j] == s[0] && bytes.HasPrefix(s, b[j:]) {
				best = len(b) - j
				break
			}
		}
	}
	return best
}
