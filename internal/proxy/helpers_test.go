package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/Mavergreen/brig/internal/testtmp"
)

// sockDir is a fresh directory of ours at mode 0700, as a session dir is,
// short enough for the sockets.
func sockDir(t *testing.T) string {
	t.Helper()
	dir := testtmp.Short(t)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// serve starts the proxy on a fresh dir and stops it at cleanup.
func serve(t *testing.T, c Config) (httpSock, connectSock string) {
	t.Helper()
	h, cs, stop, err := Serve(context.Background(), c, sockDir(t))
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Errorf("stop: %v", err)
		}
	})
	return h, cs
}

// guest is an HTTP client that reaches the proxy's unix socket, as the
// guest reaches it through a guestfwd.
func guest(sock string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		DisableCompression: true,
	}}
}

// seen records requests an upstream received.
type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
	body [][]byte
}

func (s *seen) add(r *http.Request) []byte {
	b, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs = append(s.reqs, r.Clone(context.Background()))
	s.body = append(s.body, b)
	return b
}

func (s *seen) n() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

func (s *seen) last() (*http.Request, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqs) == 0 {
		return nil, nil
	}
	return s.reqs[len(s.reqs)-1], s.body[len(s.body)-1]
}

// upstream is an httptest TLS server running h, recording what it saw.
func upstream(t *testing.T, h func(w http.ResponseWriter, r *http.Request, body []byte)) (*httptest.Server, *seen) {
	t.Helper()
	s := &seen{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := s.add(r)
		h(w, r, b)
	}))
	t.Cleanup(srv.Close)
	return srv, s
}

// dump is everything the guest receives: status line, headers, body and
// trailers.
func dump(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := httputil.DumpResponse(resp, true)
	if err != nil {
		t.Fatalf("reading response: %v", err)
	}
	var tr bytes.Buffer
	for k, vv := range resp.Trailer {
		tr.WriteString(k + ": " + strings.Join(vv, ",") + "\n")
	}
	return string(b) + tr.String()
}

func do(t *testing.T, c *http.Client, method, url string, body io.Reader, hdr ...string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Add(hdr[i], hdr[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp
}

func noSecrets(t *testing.T, what, s string, secrets ...string) {
	t.Helper()
	for _, sec := range secrets {
		if strings.Contains(s, sec) {
			t.Errorf("%s carries the real secret %q:\n%s", what, sec, s)
		}
	}
}

// allMethods allows GET, HEAD and POST on each path.
func allMethods(paths ...string) []Path {
	var out []Path
	for _, p := range paths {
		out = append(out, Path{Path: p, Methods: []string{"GET", "HEAD", "POST"}})
	}
	return out
}

// syncBuf is a log sink safe for the proxy's goroutines.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
