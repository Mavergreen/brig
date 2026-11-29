package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	ph      = "brig-placeholder-claude"
	realTok = "REAL-0123456789abcdef"
)

// testPaths is every upstream path the tests' routes allow.
var testPaths = allMethods("/v1/", "/api/hello")

func claudeRoute(srv string, tr http.RoundTripper) Config {
	return Config{
		Routes:    []Route{{Prefix: "/anthropic/", Upstream: srv, Header: "Authorization", Placeholder: ph, Real: realTok, Paths: testPaths}},
		Transport: tr,
	}
}

func TestRouteSwapsPlaceholder(t *testing.T) {
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		fmt.Fprint(w, "ok")
	})
	h, _ := serve(t, claudeRoute(srv.URL, srv.Client().Transport))
	resp := do(t, guest(h), "POST", "http://10.0.2.100/anthropic/v1/messages?beta=true", strings.NewReader(`{"x":1}`),
		"Authorization", "Bearer "+ph, "Anthropic-Beta", "oauth-2025-04-20")
	out := dump(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d:\n%s", resp.StatusCode, out)
	}
	r, body := s.last()
	if got := r.Header.Get("Authorization"); got != "Bearer "+realTok {
		t.Errorf("upstream saw Authorization %q, want the real token", got)
	}
	if r.URL.Path != "/v1/messages" || r.URL.RawQuery != "beta=true" {
		t.Errorf("upstream saw %s?%s, want /v1/messages?beta=true", r.URL.Path, r.URL.RawQuery)
	}
	if r.Header.Get("Anthropic-Beta") != "oauth-2025-04-20" || string(body) != `{"x":1}` {
		t.Errorf("upstream saw headers %v body %q", r.Header, body)
	}
	if r.Header.Get("X-Forwarded-For") != "" {
		t.Errorf("upstream saw X-Forwarded-For %q", r.Header.Get("X-Forwarded-For"))
	}
}

func TestRouteBareHeaderSwapped(t *testing.T) {
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {})
	c := claudeRoute(srv.URL, srv.Client().Transport)
	c.Routes[0].Header = "x-api-key"
	h, _ := serve(t, c)
	resp := do(t, guest(h), "GET", "http://10.0.2.100/anthropic/v1/models", nil, "X-Api-Key", ph)
	dump(t, resp)
	if r, _ := s.last(); resp.StatusCode != 200 || r.Header.Get("X-Api-Key") != realTok {
		t.Fatalf("status %d, upstream saw %v", resp.StatusCode, r)
	}
}

func TestRouteRefusesNonPlaceholder(t *testing.T) {
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {})
	h, _ := serve(t, claudeRoute(srv.URL, srv.Client().Transport))
	g := guest(h)
	for _, hdr := range [][]string{
		{"Authorization", "Bearer " + realTok},
		{},
		{"Authorization", ""},
		{"Authorization", "Bearer " + ph + "x"},
		{"Authorization", "Bearer x" + ph},
		{"Authorization", "Bearer  " + ph},
		{"Authorization", "Bearer Bearer " + ph},
		{"Authorization", "Bearer " + ph, "Authorization", "Bearer " + ph},
		{"X-Api-Key", ph},
	} {
		resp := do(t, g, "GET", "http://10.0.2.100/anthropic/v1/models", nil, hdr...)
		out := dump(t, resp)
		if resp.StatusCode != 403 {
			t.Errorf("%v: status %d, want 403", hdr, resp.StatusCode)
		}
		noSecrets(t, "refusal", out, realTok)
	}
	resp := do(t, g, "GET", "http://10.0.2.100/elsewhere/v1/models", nil, "Authorization", "Bearer "+ph)
	dump(t, resp)
	if resp.StatusCode != 404 {
		t.Errorf("unrouted path: status %d, want 404", resp.StatusCode)
	}
	if s.n() != 0 {
		t.Fatalf("upstream saw %d requests, want none", s.n())
	}
}

func TestRouteRefusesTraversal(t *testing.T) {
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {})
	h, _ := serve(t, claudeRoute(srv.URL, srv.Client().Transport))
	for _, p := range []string{"/anthropic/../forge/x", "/anthropic/a/%2e%2e/b", "/anthropic/a%2fb", "/anthropic//x",
		"/anthropic/v1/..;/x", "/anthropic/v1/x;y", "/anthropic/v1/x;y/z", "/anthropic/v1/;", "/anthropic/v1/.../x", "/anthropic/v1/....",
		"/anthropic/v1/.%2e/x", "/anthropic/v1/%252e%252e/x", "/anthropic/v1/a%25b"} {
		conn, err := net.Dial("unix", h)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: 10.0.2.100\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", p, ph)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		dump(t, resp)
		conn.Close()
		if resp.StatusCode != 400 {
			t.Errorf("%s: status %d, want 400", p, resp.StatusCode)
		}
	}
	if s.n() != 0 {
		t.Fatalf("upstream saw %d requests", s.n())
	}
}

func TestRouteNeverEchoesReal(t *testing.T) {
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		for k, vv := range r.Header {
			for _, v := range vv {
				w.Header().Add("Echo-"+k, v)
			}
		}
		w.Header().Set("Location", "https://x.example/?t="+realTok)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Trailer", "Echo-Trailer")
		f := w.(http.Flusher)
		// The secret split across two writes, so across reads at the proxy.
		fmt.Fprint(w, `{"auth":"Bearer `+realTok[:5])
		f.Flush()
		time.Sleep(10 * time.Millisecond)
		fmt.Fprint(w, realTok[5:]+`","again":"`+realTok+`"}`)
		w.Header().Set("Echo-Trailer", realTok)
	})
	h, _ := serve(t, claudeRoute(srv.URL, srv.Client().Transport))
	resp := do(t, guest(h), "GET", "http://10.0.2.100/anthropic/v1/models", nil, "Authorization", "Bearer "+ph)
	out := dump(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d:\n%s", resp.StatusCode, out)
	}
	noSecrets(t, "response", out, realTok)
	if !strings.Contains(out, "Echo-Authorization: Bearer "+redacted) || !strings.Contains(out, `"auth":"Bearer `+redacted) {
		t.Errorf("response does not show the redaction:\n%s", out)
	}
}

func TestUpgradeRefused(t *testing.T) {
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {})
	h, _ := serve(t, claudeRoute(srv.URL, srv.Client().Transport))
	resp := do(t, guest(h), "GET", "http://10.0.2.100/anthropic/v1/responses", nil,
		"Authorization", "Bearer "+ph, "Connection", "Upgrade", "Upgrade", "websocket")
	dump(t, resp)
	if resp.StatusCode != http.StatusNotImplemented || s.n() != 0 {
		t.Fatalf("status %d, upstream saw %d; want 501 and none", resp.StatusCode, s.n())
	}
}

func TestConnectAllowlist(t *testing.T) {
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) { fmt.Fprint(w, "tunnelled") })
	allowed := strings.TrimPrefix(srv.URL, "https://")
	_, cs := serve(t, Config{Allow: []string{allowed}, allowLocal: true, dialLocal: true})

	// Allowed: TLS through the tunnel to the upstream.
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = func(*http.Request) (*url.URL, error) { return url.Parse("http://10.0.2.100:3128") }
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", cs)
	}
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL + "/x")
	if err != nil {
		t.Fatalf("allowed CONNECT: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "tunnelled" {
		t.Fatalf("allowed CONNECT got %q", b)
	}

	for _, target := range []string{"example.com:443", "127.0.0.1:1", "EXAMPLE.com:443"} {
		conn, err := net.Dial("unix", cs)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 403 {
			t.Errorf("CONNECT %s: status %d, want 403", target, resp.StatusCode)
		}
	}

	// Plain proxying on the CONNECT socket is refused too.
	conn, err := net.Dial("unix", cs)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET http://%s/x HTTP/1.1\r\nHost: %s\r\n\r\n", allowed, allowed)
	resp, err = http.ReadResponse(bufio.NewReader(conn), nil)
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET on the CONNECT socket: status %d, want 405", resp.StatusCode)
	}
}

func TestConnectEmptyAllowlistRefusesAll(t *testing.T) {
	_, cs := serve(t, Config{})
	conn, err := net.Dial("unix", cs)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 403 {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
}

func TestServeRefusesLooseDir(t *testing.T) {
	loose := t.TempDir()
	if err := os.Chmod(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "l")
	if err := os.Symlink(sockDir(t), link); err != nil {
		t.Fatal(err)
	}
	taken := sockDir(t)
	if err := os.WriteFile(filepath.Join(taken, "proxy-http.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{loose, file, link, taken, "relative", filepath.Join(t.TempDir(), "missing"), sockDir(t) + "/"} {
		if _, _, stop, err := Serve(context.Background(), Config{}, dir); err == nil {
			_ = stop()
			t.Errorf("Serve(%q) succeeded", dir)
		}
	}
	if _, err := os.Stat(filepath.Join(loose, "proxy-http.sock")); err == nil {
		t.Error("a socket was made in the loose dir")
	}
}

func TestServeSocketsAndStop(t *testing.T) {
	dir := sockDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	h, cs, stop, err := Serve(ctx, Config{}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if h != filepath.Join(dir, "proxy-http.sock") || cs != filepath.Join(dir, "proxy-connect.sock") {
		t.Fatalf("sockets %s %s", h, cs)
	}
	for _, s := range []string{h, cs} {
		fi, err := os.Lstat(s)
		if err != nil || fi.Mode()&os.ModeSocket == 0 {
			t.Fatalf("%s: %v %v", s, fi, err)
		}
	}
	cancel()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, e1 := os.Lstat(h)
		_, e2 := os.Lstat(cs)
		if os.IsNotExist(e1) && os.IsNotExist(e2) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cancelling ctx left the sockets")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := stop(); err != nil {
		t.Fatalf("second stop: %v", err)
	}
}

func TestServeRefusesBadConfig(t *testing.T) {
	good := Route{Prefix: "/a/", Upstream: "https://a.example", Header: "Authorization", Placeholder: "p", Real: "r-real-0123456789abc", Paths: allMethods("/v1/")}
	mod := func(f func(*Route)) Route { r := good; f(&r); return r }
	for name, c := range map[string]Config{
		"http upstream":          {Routes: []Route{mod(func(r *Route) { r.Upstream = "http://a.example" })}},
		"upstream with userinfo": {Routes: []Route{mod(func(r *Route) { r.Upstream = "https://u:p@a.example" })}},
		"prefix without slash":   {Routes: []Route{mod(func(r *Route) { r.Prefix = "/a" })}},
		"root prefix":            {Routes: []Route{mod(func(r *Route) { r.Prefix = "/" })}},
		"forge prefix":           {Routes: []Route{mod(func(r *Route) { r.Prefix = "/forge/" })}},
		"duplicate prefix":       {Routes: []Route{good, good}},
		"no header":              {Routes: []Route{mod(func(r *Route) { r.Header = "" })}},
		"no placeholder":         {Routes: []Route{mod(func(r *Route) { r.Placeholder = "" })}},
		"placeholder is real":    {Routes: []Route{mod(func(r *Route) { r.Placeholder = "r-real-0123456789abc" })}},
		"no real":                {Routes: []Route{mod(func(r *Route) { r.Real = "" })}},
		"real and source":        {Routes: []Route{mod(func(r *Route) { r.Source = Static("s-real-0123456789abc") })}},
		"bad allow":              {Allow: []string{"example.com"}},
		"token route leaks":      {Routes: []Route{good}, Tokens: []TokenRoute{{Path: "/t", Placeholders: []string{"x"}, AccessToken: "a." + "r-real-0123456789abc" + ".b", RefreshToken: "x", IDToken: "i", ExpiresIn: time.Hour}}},
		"token route no path":    {Tokens: []TokenRoute{{Placeholders: []string{"x"}, AccessToken: "a", RefreshToken: "x", IDToken: "i"}}},
		"forge no token":         {Forge: &ForgeConfig{Upstream: "https://github.com/o/r.git", Branch: "brig/s1"}},
		"forge bad branch":       {Forge: &ForgeConfig{Upstream: "https://github.com/o/r.git", Token: "t-real-0123456789abc", Branch: "a..b"}},
		"forge http upstream":    {Forge: &ForgeConfig{Upstream: "http://github.com/o/r.git", Token: "t-real-0123456789abc", Branch: "b"}},
		"short real":             {Routes: []Route{mod(func(r *Route) { r.Real = "short" })}},
		"short static source":    {Routes: []Route{mod(func(r *Route) { r.Real = ""; r.Source = Static("short") })}},
		"forge short token":      {Forge: &ForgeConfig{Upstream: "https://github.com/o/r.git", Token: "short", Branch: "b"}},
		"no methods":             {Routes: []Route{mod(func(r *Route) { r.Paths = []Path{{Path: "/v1/"}} })}},
		"lower-case method":      {Routes: []Route{mod(func(r *Route) { r.Paths = []Path{{Path: "/v1/", Methods: []string{"get"}}} })}},
		"CONNECT method":         {Routes: []Route{mod(func(r *Route) { r.Paths = []Path{{Path: "/v1/", Methods: []string{"CONNECT"}}} })}},
		"path with a semicolon":  {Routes: []Route{mod(func(r *Route) { r.Paths = allMethods("/v1;x/") })}},
		"no paths":               {Routes: []Route{mod(func(r *Route) { r.Paths = nil })}},
		"root path":              {Routes: []Route{mod(func(r *Route) { r.Paths = allMethods("/") })}},
		"relative path":          {Routes: []Route{mod(func(r *Route) { r.Paths = allMethods("v1/") })}},
		"unclean path":           {Routes: []Route{mod(func(r *Route) { r.Paths = allMethods("/v1/../x") })}},
		"double slash path":      {Routes: []Route{mod(func(r *Route) { r.Paths = allMethods("/v1//x") })}},
		"loopback allow":         {Allow: []string{"127.0.0.1:8080"}},
		"localhost allow":        {Allow: []string{"localhost:631"}},
		"v6 loopback allow":      {Allow: []string{"[::1]:22"}},
		"link-local allow":       {Allow: []string{"169.254.169.254:80"}},
		"private allow":          {Allow: []string{"10.0.0.1:443"}},
		"unspecified allow":      {Allow: []string{"0.0.0.0:443"}},
		"forge no repo":          {Forge: &ForgeConfig{Upstream: "https://github.com", Token: "t-real-0123456789abc", Branch: "b"}},
	} {
		if _, _, stop, err := Serve(context.Background(), c, sockDir(t)); err == nil {
			_ = stop()
			t.Errorf("%s: Serve succeeded", name)
		}
	}
}

func TestLogRedacted(t *testing.T) {
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {})
	srv.Close() // unreachable: the proxy logs the failure
	var log syncBuf
	c := claudeRoute(srv.URL, nil)
	c.Routes[0].Upstream = srv.URL + "/" + realTok
	c.Log = &log
	h, _ := serve(t, c)
	resp := do(t, guest(h), "GET", "http://10.0.2.100/anthropic/v1/"+realTok, nil, "Authorization", "Bearer "+ph)
	out := dump(t, resp)
	if resp.StatusCode != 502 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	noSecrets(t, "error response", out, realTok)
	if log.String() == "" {
		t.Fatal("nothing logged")
	}
	noSecrets(t, "log", log.String(), realTok)
}

func TestPlaceholderJWTShape(t *testing.T) {
	exp := time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)
	tok := PlaceholderJWT(map[string]any{"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct-1"}}, exp)
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		t.Fatalf("not three non-empty parts: %q", tok)
	}
	claims, ok := jwtClaims(tok)
	if !ok {
		t.Fatal("claims do not parse")
	}
	if e, _ := claims["exp"].(json.Number).Int64(); e != exp.Unix() {
		t.Fatalf("exp %v, want %d", claims["exp"], exp.Unix())
	}
}

// TestEarlyHintsRedacted reads the raw bytes, since an http.Client drops
// 1xx responses: ReverseProxy forwards their headers before
// ModifyResponse runs.
func TestEarlyHintsRedacted(t *testing.T) {
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		w.Header().Set("Link", "<https://x.example/?t="+r.Header.Get("Authorization")+">")
		w.WriteHeader(http.StatusEarlyHints)
		fmt.Fprint(w, "ok")
	})
	h, _ := serve(t, claudeRoute(srv.URL, srv.Client().Transport))
	conn, err := net.Dial("unix", h)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET /anthropic/v1/x HTTP/1.1\r\nHost: 10.0.2.100\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", ph)
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "200 OK") {
		t.Fatalf("no final response:\n%s", raw)
	}
	noSecrets(t, "raw response", string(raw), realTok)
}

func TestContentEncodingRefusedUnlessIdentity(t *testing.T) {
	gz := func() []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		fmt.Fprint(z, `{"echo":"Bearer `+realTok+`"}`)
		z.Close()
		return b.Bytes()
	}()
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		switch r.URL.Path {
		case "/v1/dup":
			w.Header().Add("Content-Encoding", "identity")
			w.Header().Add("Content-Encoding", "gzip")
		case "/v1/list":
			w.Header().Set("Content-Encoding", "identity, gzip")
		case "/v1/gzip":
			w.Header().Set("Content-Encoding", "gzip")
		case "/v1/identity":
			w.Header().Set("Content-Encoding", "identity")
			fmt.Fprint(w, realTok)
			return
		}
		w.Write(gz)
	})
	h, _ := serve(t, claudeRoute(srv.URL, srv.Client().Transport))
	g := guest(h)
	for _, p := range []string{"dup", "list", "gzip"} {
		resp := do(t, g, "GET", "http://10.0.2.100/anthropic/v1/"+p, nil, "Authorization", "Bearer "+ph, "Accept-Encoding", "gzip, br")
		out := dump(t, resp)
		if resp.StatusCode != 502 {
			t.Errorf("%s: status %d, want 502:\n%q", p, resp.StatusCode, out)
		}
		if r, _ := s.last(); r.Header.Values("Accept-Encoding")[0] != "identity" || len(r.Header.Values("Accept-Encoding")) != 1 {
			t.Errorf("%s: upstream saw Accept-Encoding %q, want identity alone", p, r.Header.Values("Accept-Encoding"))
		}
	}
	resp := do(t, g, "GET", "http://10.0.2.100/anthropic/v1/identity", nil, "Authorization", "Bearer "+ph)
	out := dump(t, resp)
	if resp.StatusCode != 200 || !strings.Contains(out, redacted) {
		t.Errorf("identity: status %d:\n%s", resp.StatusCode, out)
	}
	noSecrets(t, "identity response", out, realTok)
}

func TestRangeStripped(t *testing.T) {
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		if r.URL.Path == "/v1/partial" {
			w.Header().Set("Content-Range", "bytes 0-13/40")
			w.WriteHeader(http.StatusPartialContent)
			fmt.Fprint(w, "auth=Bearer RE")
			return
		}
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader("auth="+r.Header.Get("Authorization")))
	})
	h, _ := serve(t, claudeRoute(srv.URL, srv.Client().Transport))
	g := guest(h)
	var joined string
	for _, rng := range []string{"bytes=0-13", "bytes=14-"} {
		resp := do(t, g, "GET", "http://10.0.2.100/anthropic/v1/echo", nil, "Authorization", "Bearer "+ph, "Range", rng, "If-Range", "x")
		_, body, _ := strings.Cut(dump(t, resp), "\r\n\r\n")
		joined += body
		if r, _ := s.last(); r.Header.Get("Range") != "" || r.Header.Get("If-Range") != "" {
			t.Errorf("upstream saw Range %q If-Range %q", r.Header.Get("Range"), r.Header.Get("If-Range"))
		}
		if resp.StatusCode != 200 {
			t.Errorf("range %s: status %d, want the whole 200", rng, resp.StatusCode)
		}
	}
	noSecrets(t, "joined range responses", joined, realTok)
	resp := do(t, g, "GET", "http://10.0.2.100/anthropic/v1/partial", nil, "Authorization", "Bearer "+ph)
	dump(t, resp)
	if resp.StatusCode != 502 {
		t.Errorf("an upstream 206: status %d, want 502", resp.StatusCode)
	}
}

func TestRoutePathAllowlist(t *testing.T) {
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) { fmt.Fprint(w, "ok") })
	c := claudeRoute(srv.URL, srv.Client().Transport)
	c.Routes[0].Paths = allMethods("/v1/messages", "/backend-api/codex/")
	h, _ := serve(t, c)
	g := guest(h)
	for p, want := range map[string]int{
		"/v1/messages":               200,
		"/backend-api/codex/models":  200,
		"/backend-api/codex/a/b":     200,
		"/v1/messages/count_tokens":  403,
		"/v1/messagesx":              403,
		"/backend-api/codex":         403,
		"/backend-api/codex/":        403,
		"/backend-api/conversations": 403,
		"/backend-api/codexx/models": 403,
		"/v1/models":                 403,
	} {
		before := s.n()
		resp := do(t, g, "GET", "http://10.0.2.100/anthropic"+p+"?q=1", nil, "Authorization", "Bearer "+ph)
		out := dump(t, resp)
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", p, resp.StatusCode, want)
		}
		if want == 403 && s.n() != before {
			t.Errorf("%s: refused, yet upstream saw it", p)
		}
		noSecrets(t, p, out, realTok)
	}
}

func TestHeaderNameRedacted(t *testing.T) {
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		w.Header().Set("X-"+realTok, "1")
		w.Header().Set("Trailer", "X-T-"+realTok)
		fmt.Fprint(w, "ok")
		w.Header().Set("X-T-"+realTok, "1")
	})
	h, _ := serve(t, claudeRoute(srv.URL, srv.Client().Transport))
	resp := do(t, guest(h), "GET", "http://10.0.2.100/anthropic/v1/x", nil, "Authorization", "Bearer "+ph)
	out := strings.ToLower(dump(t, resp))
	if resp.StatusCode != 200 || strings.Contains(out, strings.ToLower(realTok)) {
		t.Fatalf("status %d; a header name carries the secret:\n%s", resp.StatusCode, out)
	}
}

func TestRewriteEncodedPrefix(t *testing.T) {
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {})
	h, _ := serve(t, claudeRoute(srv.URL, srv.Client().Transport))
	for _, p := range []string{"/%61nthropic/v1/messages", "/anthropic/v1/a%20b"} {
		conn, err := net.Dial("unix", h)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: 10.0.2.100\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", p, ph)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		dump(t, resp)
		conn.Close()
		r, _ := s.last()
		want := strings.TrimPrefix(strings.TrimPrefix(p, "/%61nthropic"), "/anthropic")
		if resp.StatusCode != 200 || r.RequestURI != want {
			t.Errorf("%s: status %d, upstream request URI %q, want %q", p, resp.StatusCode, r.RequestURI, want)
		}
	}
}

func TestDialGuard(t *testing.T) {
	for addr, ok := range map[string]bool{
		"93.184.216.34:443":             true,
		"[2606:2800::1]:443":            true,
		"127.0.0.1:443":                 false,
		"127.8.9.1:443":                 false,
		"[::1]:443":                     false,
		"10.1.2.3:443":                  false,
		"172.16.0.1:443":                false,
		"192.168.1.1:443":               false,
		"169.254.169.254:80":            false,
		"[fe80::1]:443":                 false,
		"[fd00::1]:443":                 false,
		"0.0.0.0:443":                   false,
		"[::]:443":                      false,
		"224.0.0.1:443":                 false,
		"[::ffff:127.0.0.1]:443":        false,
		"[64:ff9b::7f00:1]:443":         false,
		"[64:ff9b::a00:1]:443":          false,
		"[64:ff9b::c612:1]:443":         false,
		"[64:ff9b::808:808]:443":        true,
		"[64:ff9b:1::1]:443":            false,
		"[64:ff9b:1::7f00:1]:443":       false,
		"[64:ff9b:1::808:808]:443":      true,
		"[64:ff9b:1:abcd::808:808]:443": false,
		"[fec0::1]:443":                 false,
		"198.18.0.1:443":                false,
		"198.19.255.254:443":            false,
		"240.0.0.1:443":                 false,
		"255.255.255.255:443":           false,
		"[::127.0.0.1]:443":             false,
		"198.20.0.1:443":                true,
	} {
		err := guardDial("tcp", addr, nil)
		if (err == nil) != ok {
			t.Errorf("guardDial(%s) = %v, want ok=%v", addr, err, ok)
		}
	}
}

func TestConnectDialGuardWired(t *testing.T) {
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {})
	allowed := strings.TrimPrefix(srv.URL, "https://")
	_, cs := serve(t, Config{Allow: []string{allowed}, allowLocal: true}) // the dial guard stays on
	conn, err := net.Dial("unix", cs)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", allowed, allowed)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == 200 || s.n() != 0 {
		t.Fatalf("a tunnel to a loopback address opened: status %d", resp.StatusCode)
	}
}

func TestAgentPathsMeasured(t *testing.T) {
	type mp struct{ method, path string }
	for name, c := range map[string]struct {
		paths    []Path
		measured []mp
		refused  []mp
	}{
		"anthropic": {AnthropicPaths(),
			[]mp{{"POST", "/v1/messages"}, {"HEAD", "/api/hello"}},
			[]mp{{"GET", "/v1/messages"}, {"POST", "/api/hello"}, {"GET", "/api/claude_cli/bootstrap"}, {"POST", "/api/event_logging/v2/batch"}, {"POST", "/v1/messages/batches"}}},
		"codex chatgpt": {CodexChatGPTPaths(),
			[]mp{{"GET", "/backend-api/codex/models"}, {"POST", "/backend-api/codex/responses"}, {"POST", "/backend-api/codex/analytics-events/events"},
				{"GET", "/backend-api/wham/accounts/check"}, {"GET", "/backend-api/wham/settings/user"}},
			[]mp{{"PATCH", "/backend-api/wham/settings/user"}, {"POST", "/backend-api/wham/settings/user"}, {"DELETE", "/backend-api/codex/models"},
				{"GET", "/backend-api/conversations"}, {"POST", "/backend-api/ps/mcp"}, {"GET", "/backend-api/plugins/featured"}, {"GET", "/backend-api/me"}}},
		"codex api key": {CodexAPIKeyPaths(), []mp{{"POST", "/v1/responses"}}, []mp{{"GET", "/v1/responses"}, {"GET", "/v1/files"}, {"POST", "/v1/organization/admin_api_keys"}}},
		"pi chatgpt":    {PiChatGPTPaths(), []mp{{"POST", "/backend-api/codex/responses"}}, []mp{{"GET", "/backend-api/codex/models"}, {"DELETE", "/backend-api/codex/responses"}, {"GET", "/backend-api/conversations"}}},
	} {
		if err := checkPaths(c.paths); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		rt := &route{Route: Route{Paths: c.paths}}
		for _, m := range c.measured {
			if !rt.allows(m.method, m.path) {
				t.Errorf("%s: measured %s %s refused", name, m.method, m.path)
			}
		}
		for _, m := range c.refused {
			if rt.allows(m.method, m.path) {
				t.Errorf("%s: %s %s allowed", name, m.method, m.path)
			}
		}
	}
	a := AnthropicPaths()
	a[0].Methods[0] = "DELETE"
	if AnthropicPaths()[0].Methods[0] != "POST" {
		t.Error("the defaults are shared, mutable state")
	}
}

func TestRoutePathMethods(t *testing.T) {
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) { fmt.Fprint(w, "ok") })
	c := claudeRoute(srv.URL, srv.Client().Transport)
	c.Routes[0].Paths = []Path{{Path: "/v1/messages", Methods: []string{"POST"}}, {Path: "/v1/settings/", Methods: []string{"GET", "HEAD"}}}
	h, _ := serve(t, c)
	g := guest(h)
	for _, m := range []struct {
		method, path string
		want         int
	}{
		{"POST", "/v1/messages", 200},
		{"GET", "/v1/messages", 403},
		{"PATCH", "/v1/messages", 403},
		{"GET", "/v1/settings/user", 200},
		{"HEAD", "/v1/settings/user", 200},
		{"PATCH", "/v1/settings/user", 403},
		{"DELETE", "/v1/settings/user", 403},
		{"POST", "/v1/settings/user", 403},
	} {
		before := s.n()
		resp := do(t, g, m.method, "http://10.0.2.100/anthropic"+m.path, strings.NewReader("{}"), "Authorization", "Bearer "+ph)
		out := dump(t, resp)
		if resp.StatusCode != m.want {
			t.Errorf("%s %s: status %d, want %d", m.method, m.path, resp.StatusCode, m.want)
		}
		if m.want == 403 && s.n() != before {
			t.Errorf("%s %s: refused, yet upstream saw it", m.method, m.path)
		}
		noSecrets(t, m.method+" "+m.path, out, realTok)
	}
}

// Each tunnel is logged, so brig setup can record the hosts its build
// guest actually reached.
func TestConnectLogsTunnels(t *testing.T) {
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) { fmt.Fprint(w, "tunnelled") })
	allowed := strings.TrimPrefix(srv.URL, "https://")
	var log syncBuf
	_, cs := serve(t, Config{Allow: []string{allowed}, Log: &log, allowLocal: true, dialLocal: true})
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = func(*http.Request) (*url.URL, error) { return url.Parse("http://10.0.2.100:3128") }
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", cs)
	}
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if want := "proxy: CONNECT " + allowed + ": tunnel opened"; !strings.Contains(log.String(), want) {
		t.Fatalf("log = %q, want it to contain %q", log.String(), want)
	}
}

// A session dir too deep for its sockets is refused naming what the user
// can change: XDG_STATE_HOME.
func TestLongSocketNamesXDGStateHome(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 120))
	os.Mkdir(dir, 0o700)
	_, _, _, err := Serve(context.Background(), Config{}, dir)
	if err == nil || !strings.Contains(err.Error(), "XDG_STATE_HOME") {
		t.Fatalf("err = %v", err)
	}
}
