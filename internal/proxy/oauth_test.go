package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/creds"
	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/testtmp"
)

const (
	codexPH  = "brig-placeholder-codex"
	oldAT    = "at-real-OLD-0123456789"
	oldRT    = "rt-real-OLD-0123456789"
	oldID    = "id-real-OLD-0123456789"
	newAT    = "at-real-NEW-9876543210"
	newRT    = "rt-real-NEW-9876543210"
	newID    = "id-real-NEW-9876543210"
	clientID = "app_test_client"
)

var allReal = []string{oldAT, oldRT, oldID, newAT, newRT, newID}

// tokenServer is an httptest TLS OAuth token endpoint that rotates
// oldRT to the new tokens.
func tokenServer(t *testing.T, expiresIn int) (url string, calls *atomic.Int32, srvT http.RoundTripper, s *seen) {
	t.Helper()
	calls = &atomic.Int32{}
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		calls.Add(1)
		var req map[string]string
		if json.Unmarshal(body, &req) != nil || req["grant_type"] != "refresh_token" || req["client_id"] != clientID || req["refresh_token"] != oldRT {
			w.WriteHeader(400)
			fmt.Fprintf(w, `{"error":"invalid_grant","echo":%q}`, body)
			return
		}
		resp := map[string]any{"access_token": newAT, "refresh_token": newRT, "id_token": newID}
		if expiresIn > 0 {
			resp["expires_in"] = expiresIn
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	return srv.URL + "/oauth/token", calls, srv.Client().Transport, s
}

func credsDirs(t *testing.T) paths.Dirs {
	root := testtmp.Short(t)
	return paths.Dirs{Config: filepath.Join(root, "c"), State: filepath.Join(root, "s"), Data: filepath.Join(root, "d")}
}

func newSource(t *testing.T, d paths.Dirs, tokenURL string, tr http.RoundTripper, exp time.Time, log io.Writer) *OAuthSource {
	t.Helper()
	cur := creds.OAuth{Access: oldAT, Refresh: oldRT, IDToken: oldID, Expires: exp}
	if err := creds.SaveOAuth(d, "chatgpt", cur); err != nil {
		t.Fatal(err)
	}
	src, err := NewOAuthSource(OAuthConfig{
		Name:     "chatgpt",
		TokenURL: tokenURL,
		ClientID: clientID,
		Client:   &http.Client{Transport: tr},
		Update: func(ctx context.Context, f func(creds.OAuth) (creds.OAuth, bool, error)) (creds.OAuth, error) {
			return creds.UpdateOAuth(ctx, d, "chatgpt", f)
		},
		Log:  log,
		Load: func() (creds.OAuth, error) { return creds.LoadOAuth(d, "chatgpt") },
	}, cur)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { settle(src) }) // before the creds dir goes
	return src
}

// settle waits until src has no refresh in progress.
func settle(src *OAuthSource) {
	for {
		src.mu.Lock()
		ch := src.inflight
		src.mu.Unlock()
		if ch == nil {
			return
		}
		<-ch
	}
}

func codexConfig(apiURL string, tr http.RoundTripper, src Source) Config {
	return Config{
		Routes:    []Route{{Prefix: "/codex/", Upstream: apiURL, Header: "Authorization", Placeholder: codexPH, Source: src, Paths: allMethods("/backend-api/codex/", "/x")}},
		Transport: tr,
	}
}

func TestRefreshOnExpiry(t *testing.T) {
	d := credsDirs(t)
	tokURL, calls, tokTr, tokSeen := tokenServer(t, 3600)
	api, apiSeen := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) { fmt.Fprint(w, "ok") })
	src := newSource(t, d, tokURL, tokTr, time.Now().Add(time.Minute), nil) // inside the skew
	h, _ := serve(t, codexConfig(api.URL, api.Client().Transport, src))

	// The first request is served with the still-valid token while the
	// refresh runs in the background.
	resp := do(t, guest(h), "GET", "http://10.0.2.100/codex/backend-api/codex/models", nil, "Authorization", "Bearer "+codexPH)
	out := dump(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d:\n%s", resp.StatusCode, out)
	}
	if r, _ := apiSeen.last(); r.Header.Get("Authorization") != "Bearer "+oldAT {
		t.Errorf("upstream saw %q, want the still-valid token", r.Header.Get("Authorization"))
	}
	settle(src)
	if calls.Load() != 1 {
		t.Errorf("%d refreshes, want 1", calls.Load())
	}
	if r, _ := tokSeen.last(); r.Header.Get("Content-Type") != "application/json" {
		t.Errorf("refresh Content-Type %q", r.Header.Get("Content-Type"))
	}
	saved, err := creds.LoadOAuth(d, "chatgpt")
	if err != nil {
		t.Fatal(err)
	}
	if saved.Access != newAT || saved.Refresh != newRT || saved.IDToken != newID {
		t.Errorf("creds file holds %+v, want the new tokens", saved)
	}
	if until := time.Until(saved.Expires); until < 50*time.Minute || until > 61*time.Minute {
		t.Errorf("saved expiry %v, want about an hour from now", saved.Expires)
	}
	noSecrets(t, "response", out, allReal...)

	// A second request uses the new token without refreshing again.
	resp = do(t, guest(h), "GET", "http://10.0.2.100/codex/backend-api/codex/models", nil, "Authorization", "Bearer "+codexPH)
	dump(t, resp)
	if r, _ := apiSeen.last(); r.Header.Get("Authorization") != "Bearer "+newAT {
		t.Errorf("upstream saw %q, want the refreshed token", r.Header.Get("Authorization"))
	}
	if calls.Load() != 1 {
		t.Errorf("%d refreshes after the second request, want 1", calls.Load())
	}
}

func TestRefreshExpiryFromJWT(t *testing.T) {
	d := credsDirs(t)
	exp := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	jwtAT := PlaceholderJWT(map[string]any{"sub": "x"}, exp) // shaped like a real access token
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": jwtAT})
	})
	src := newSource(t, d, srv.URL, srv.Client().Transport, time.Now(), nil)
	v, err := src.Value(t.Context())
	if err != nil || v != jwtAT {
		t.Fatalf("Value = %q, %v", v, err)
	}
	saved, err := creds.LoadOAuth(d, "chatgpt")
	if err != nil {
		t.Fatal(err)
	}
	if !saved.Expires.Equal(exp) || saved.Refresh != oldRT || saved.IDToken != oldID {
		t.Fatalf("saved %+v; want expiry %v from the JWT and the old refresh and id tokens kept", saved, exp)
	}
}

func TestRefreshAfter401(t *testing.T) {
	d := credsDirs(t)
	tokURL, calls, tokTr, _ := tokenServer(t, 0)
	api, apiSeen := upstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if r.Header.Get("Authorization") != "Bearer "+newAT {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"expired"}`)
			return
		}
		fmt.Fprintf(w, "got %s", body)
	})
	src := newSource(t, d, tokURL, tokTr, time.Time{}, nil) // expiry unknown
	h, _ := serve(t, codexConfig(api.URL, api.Client().Transport, src))

	resp := do(t, guest(h), "POST", "http://10.0.2.100/codex/backend-api/codex/responses", strings.NewReader(`{"input":"hi"}`),
		"Authorization", "Bearer "+codexPH)
	out := dump(t, resp)
	if resp.StatusCode != 200 || !strings.Contains(out, `got {"input":"hi"}`) {
		t.Fatalf("status %d, want the retried request's 200 with its body:\n%s", resp.StatusCode, out)
	}
	if apiSeen.n() != 2 || calls.Load() != 1 {
		t.Fatalf("upstream saw %d requests and %d refreshes, want 2 and 1", apiSeen.n(), calls.Load())
	}
	if saved, err := creds.LoadOAuth(d, "chatgpt"); err != nil || saved.Access != newAT || !saved.Expires.IsZero() {
		t.Fatalf("creds file %+v %v", saved, err)
	}
	noSecrets(t, "response", out, allReal...)

	// A 401 for the new token too: no second refresh straight away, and the
	// guest sees the 401 (no secret in it).
	api2, api2Seen := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		w.WriteHeader(401)
		fmt.Fprintf(w, `{"error":"no","auth":%q}`, r.Header.Get("Authorization"))
	})
	h2, _ := serve(t, codexConfig(api2.URL, api2.Client().Transport, src))
	resp = do(t, guest(h2), "GET", "http://10.0.2.100/codex/x", nil, "Authorization", "Bearer "+codexPH)
	out = dump(t, resp)
	if resp.StatusCode != 401 || api2Seen.n() != 1 || calls.Load() != 1 {
		t.Fatalf("status %d, upstream %d, refreshes %d; want 401, 1, 1", resp.StatusCode, api2Seen.n(), calls.Load())
	}
	noSecrets(t, "401 response", out, allReal...)
}

func TestRefreshFailureShowsNoSecret(t *testing.T) {
	d := credsDirs(t)
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.WriteHeader(400)
		fmt.Fprintf(w, `{"error":"invalid_grant","echo":%q}`, body)
	})
	var log syncBuf
	src := newSource(t, d, srv.URL, srv.Client().Transport, time.Now().Add(-time.Minute), &log)
	api, apiSeen := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {})
	c := codexConfig(api.URL, api.Client().Transport, src)
	c.Log = &log
	h, _ := serve(t, c)
	resp := do(t, guest(h), "GET", "http://10.0.2.100/codex/x", nil, "Authorization", "Bearer "+codexPH)
	out := dump(t, resp)
	if resp.StatusCode != 502 || !strings.Contains(out, "brig login chatgpt") {
		t.Fatalf("status %d, want 502 naming brig login chatgpt:\n%s", resp.StatusCode, out)
	}
	if apiSeen.n() != 0 {
		t.Fatal("an expired token went upstream")
	}
	noSecrets(t, "response", out, allReal...)
	noSecrets(t, "log", log.String(), allReal...)
	if saved, _ := creds.LoadOAuth(d, "chatgpt"); saved.Access != oldAT {
		t.Fatal("a failed refresh changed the creds file")
	}
}

func TestCodexTokenRouteReturnsOnlyPlaceholders(t *testing.T) {
	d := credsDirs(t)
	tokURL, calls, tokTr, _ := tokenServer(t, 3600)
	src := newSource(t, d, tokURL, tokTr, time.Now().Add(-time.Hour), nil) // expired on purpose
	far := time.Now().Add(10 * 365 * 24 * time.Hour)
	claims := map[string]any{"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct-1", "chatgpt_plan_type": "plus"}}
	tr := TokenRoute{
		Path:         "/codex-auth/oauth/token",
		Placeholders: []string{"rt-brig-placeholder"},
		IDToken:      PlaceholderJWT(claims, far),
		AccessToken:  codexPH,
		RefreshToken: "rt-brig-placeholder",
		ExpiresIn:    10 * 365 * 24 * time.Hour,
	}
	c := codexConfig("https://unused.example", nil, src)
	c.Tokens = []TokenRoute{tr}
	h, _ := serve(t, c)
	g := guest(h)

	resp := do(t, g, "POST", "http://10.0.2.100/codex-auth/oauth/token",
		strings.NewReader(`{"client_id":"app_EMoamEEZ73f0CkXaXp7hrann","grant_type":"refresh_token","refresh_reason":"unauthorized_recovery","refresh_token":"rt-brig-placeholder"}`),
		"Content-Type", "application/json")
	out := dump(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d:\n%s", resp.StatusCode, out)
	}
	noSecrets(t, "token response", out, allReal...)
	_, body, _ := strings.Cut(out, "\r\n\r\n")
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("body %q: %v", body, err)
	}
	if got["access_token"] != codexPH || got["refresh_token"] != "rt-brig-placeholder" || got["id_token"] != tr.IDToken {
		t.Fatalf("token response %v", got)
	}
	if n, _ := got["expires_in"].(float64); time.Duration(n)*time.Second < 9*365*24*time.Hour {
		t.Fatalf("expires_in %v is not far-future", got["expires_in"])
	}
	if calls.Load() != 0 {
		t.Fatal("the guest's refresh reached the real token endpoint")
	}

	for _, body := range []string{`{"refresh_token":"` + oldRT + `"}`, `{"refresh_token":"other"}`, `not json`, ``} {
		resp := do(t, g, "POST", "http://10.0.2.100/codex-auth/oauth/token", strings.NewReader(body), "Content-Type", "application/json")
		out := dump(t, resp)
		if resp.StatusCode != 403 {
			t.Errorf("refresh with %q: status %d, want 403", body, resp.StatusCode)
		}
		noSecrets(t, "token refusal", out, allReal...)
	}
	resp = do(t, g, "GET", "http://10.0.2.100/codex-auth/oauth/token", nil)
	dump(t, resp)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET token route: status %d", resp.StatusCode)
	}
}

func TestStaticSourceNoRetry(t *testing.T) {
	api, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) { w.WriteHeader(401) })
	h, _ := serve(t, claudeRoute(api.URL, api.Client().Transport))
	resp := do(t, guest(h), "POST", "http://10.0.2.100/anthropic/v1/messages", strings.NewReader("x"), "Authorization", "Bearer "+ph)
	dump(t, resp)
	if resp.StatusCode != 401 || s.n() != 1 {
		t.Fatalf("status %d, upstream %d; want 401 once", resp.StatusCode, s.n())
	}
}

// TestNoRealSecretReachesGuest drives every kind of route against an
// upstream that echoes the request's credentials everywhere it can: 1xx
// headers, response headers, body, trailers, error statuses.
func TestNoRealSecretReachesGuest(t *testing.T) {
	d := credsDirs(t)
	tokURL, _, tokTr, _ := tokenServer(t, 3600)
	echo := func(w http.ResponseWriter, r *http.Request, body []byte) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Link", "<https://x.example/?t="+auth+">")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("X-Echo", auth)
		w.Header().Set("Trailer", "X-Trailer")
		w.Header().Set("Content-Type", "application/json")
		status := 200
		if strings.Contains(r.URL.Path, "fail") {
			status = 500
		}
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"error":"bad","auth":%q,"body":%q}`, auth, body)
		w.Header().Set("X-Trailer", auth)
	}
	api, _ := upstream(t, echo)
	src := newSource(t, d, tokURL, tokTr, time.Now().Add(time.Minute), nil) // refreshes on first use
	far := time.Now().Add(10 * 365 * 24 * time.Hour)
	h, cs := serve(t, Config{
		Routes: []Route{
			{Prefix: "/anthropic/", Upstream: api.URL, Header: "Authorization", Placeholder: ph, Real: "sk-ant-oat01-REALSTATIC", Paths: allMethods("/ok", "/fail")},
			{Prefix: "/codex/", Upstream: api.URL, Header: "Authorization", Placeholder: codexPH, Source: src, Paths: allMethods("/ok", "/fail")},
		},
		Tokens: []TokenRoute{{Path: "/codex-auth/oauth/token", Placeholders: []string{"rt-ph"}, IDToken: PlaceholderJWT(nil, far),
			AccessToken: codexPH, RefreshToken: "rt-ph", ExpiresIn: time.Hour}},
		Forge:     &ForgeConfig{Upstream: api.URL + "/o/r.git", Token: forgeToken, Branch: "brig/s1"},
		Transport: api.Client().Transport,
	})
	secrets := append([]string{"sk-ant-oat01-REALSTATIC", forgeToken, forgeBasic}, allReal...)
	g := guest(h)
	for _, c := range []struct {
		method, path, body string
		hdr                []string
	}{
		{"GET", "/anthropic/ok", "", []string{"Authorization", "Bearer " + ph}},
		{"POST", "/anthropic/fail", "x", []string{"Authorization", "Bearer " + ph}},
		{"GET", "/codex/ok", "", []string{"Authorization", "Bearer " + codexPH}},
		{"POST", "/codex/fail", "{}", []string{"Authorization", "Bearer " + codexPH}},
		{"GET", "/anthropic/ok", "", []string{"Authorization", "Bearer wrong"}},
		{"GET", "/forge/o/r.git/info/refs?service=git-upload-pack", "", nil},
		{"POST", "/forge/o/r.git/git-upload-pack", "0000", nil},
		{"POST", "/forge/o/r.git/git-receive-pack", pushBody("refs/heads/main"), nil},
		{"POST", "/codex-auth/oauth/token", `{"refresh_token":"rt-ph"}`, nil},
		{"POST", "/codex-auth/oauth/token", `{"refresh_token":"` + oldRT + `"}`, nil},
		{"GET", "/nowhere", "", nil},
	} {
		resp := do(t, g, c.method, "http://10.0.2.100"+c.path, strings.NewReader(c.body), c.hdr...)
		noSecrets(t, c.method+" "+c.path, dump(t, resp), secrets...)
	}
	resp := do(t, guest(cs), "GET", "http://10.0.2.100/", nil)
	noSecrets(t, "CONNECT socket", dump(t, resp), secrets...)
}

// TestTwoProcessesShareOneLogin: two sources on one creds file, as two
// brig sessions of one agent are. The second must take up the first's
// rotation, not spend the rotated-away refresh token.
func TestTwoProcessesShareOneLogin(t *testing.T) {
	d := credsDirs(t)
	var calls atomic.Int32
	used := map[string]bool{}
	var mu sync.Mutex
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		calls.Add(1)
		var req map[string]string
		_ = json.Unmarshal(body, &req)
		mu.Lock()
		reused := used[req["refresh_token"]]
		used[req["refresh_token"]] = true
		mu.Unlock()
		if reused || req["refresh_token"] != oldRT {
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": newAT, "refresh_token": newRT, "expires_in": 3600})
	})
	near := time.Now().Add(time.Minute)
	a := newSource(t, d, srv.URL, srv.Client().Transport, near, nil)
	b := newSource(t, d, srv.URL, srv.Client().Transport, near, nil) // also starts from oldRT
	eventuallyValue(t, a, newAT)
	eventuallyValue(t, b, newAT) // the login a saved
	if calls.Load() != 1 {
		t.Fatalf("%d refreshes, want 1", calls.Load())
	}
	// After a 401 too: b's stale value is a's old one; it adopts the file.
	c := newSource(t, d, srv.URL, srv.Client().Transport, time.Time{}, nil)
	if err := creds.SaveOAuth(d, "chatgpt", creds.OAuth{Access: newAT, Refresh: newRT}); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := c.Refresh(t.Context(), oldAT); err != nil || !ok || v != newAT || calls.Load() != 1 {
		t.Fatalf("Refresh after another process rotated: %q %v %v, %d calls", v, ok, err, calls.Load())
	}
	for _, sec := range []string{oldAT, oldRT, newAT, newRT} {
		if !slices.Contains(c.Secrets(), sec) {
			t.Errorf("c no longer redacts %s", sec)
		}
	}
}

func TestRefreshDoesNotBlockOtherRoutes(t *testing.T) {
	d := credsDirs(t)
	arrived, release := make(chan struct{}), make(chan struct{})
	tok, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		close(arrived)
		<-release
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": newAT, "refresh_token": newRT})
	})
	defer close(release)
	api, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) { fmt.Fprint(w, "ok") })
	src := newSource(t, d, tok.URL, tok.Client().Transport, time.Now().Add(time.Minute), nil)
	c := codexConfig(api.URL, api.Client().Transport, src)
	c.Routes = append(c.Routes, Route{Prefix: "/anthropic/", Upstream: api.URL, Header: "Authorization", Placeholder: ph, Real: realTok, Paths: testPaths})
	h, _ := serve(t, c)
	go func() {
		resp, err := guest(h).Do(mustReq("GET", "http://10.0.2.100/codex/x", "Authorization", "Bearer "+codexPH))
		if err == nil {
			resp.Body.Close()
		}
	}()
	<-arrived
	g := guest(h)
	g.Timeout = 3 * time.Second
	for _, auth := range []string{"Bearer wrong", "Bearer " + ph} {
		start := time.Now()
		resp, err := g.Do(mustReq("GET", "http://10.0.2.100/anthropic/v1/x", "Authorization", auth))
		if err != nil {
			t.Fatalf("%s: blocked behind the refresh: %v", auth, err)
		}
		resp.Body.Close()
		if time.Since(start) > time.Second {
			t.Errorf("%s: took %v behind a refresh", auth, time.Since(start))
		}
	}
}

func mustReq(method, url string, hdr ...string) *http.Request {
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		panic(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Add(hdr[i], hdr[i+1])
	}
	return req
}

func TestShortTokensRefused(t *testing.T) {
	if _, err := NewOAuthSource(OAuthConfig{Name: "chatgpt", TokenURL: "https://a.example/t", ClientID: "c"}, creds.OAuth{Access: "short", Refresh: oldRT}); err == nil {
		t.Error("a short access token was accepted")
	}
	if _, err := NewOAuthSource(OAuthConfig{Name: "chatgpt", TokenURL: "https://a.example/t", ClientID: "c"}, creds.OAuth{Access: oldAT, Refresh: "short"}); err == nil {
		t.Error("a short refresh token was accepted")
	}
	d := credsDirs(t)
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "abc", "refresh_token": newRT})
	})
	src := newSource(t, d, srv.URL, srv.Client().Transport, time.Now().Add(-time.Minute), nil)
	if v, err := src.Value(t.Context()); err == nil {
		t.Fatalf("a refresh answering a 3-byte access token was used: %q", v)
	}
	if saved, _ := creds.LoadOAuth(d, "chatgpt"); saved.Access != oldAT {
		t.Fatal("the short token was saved")
	}
}

// TestRefreshLockWaitBounded: a peer session holding the login's lock
// (stopped, say) makes a refresh fail by the request's deadline, and a
// second request is not stuck behind the first.
func TestRefreshLockWaitBounded(t *testing.T) {
	d := credsDirs(t)
	tokURL, calls, tokTr, _ := tokenServer(t, 3600)
	src := newSource(t, d, tokURL, tokTr, time.Now().Add(-time.Minute), nil) // expired
	lf, err := os.OpenFile(creds.Path(d, "chatgpt")+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := src.Value(ctx)
		first <- err
	}()
	time.Sleep(100 * time.Millisecond) // the first is waiting on the flock
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = src.Value(ctx)
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("second request: %v after %v; want an error by its own deadline", err, time.Since(start))
	}
	select {
	case err := <-first:
		var re *RefreshError
		if !errors.As(err, &re) || !strings.Contains(err.Error(), "lock") || !strings.Contains(err.Error(), "brig") {
			t.Fatalf("first request: %v; want a RefreshError naming the lock", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first request waited on the flock past its deadline")
	}
	if calls.Load() != 0 {
		t.Fatal("refreshed without the lock")
	}
	// Once the peer lets go, a refresh goes through.
	// A lock wait is not an attempt: no refresh gap holds it back.
	_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	if v, err := src.Value(t.Context()); err != nil || v != newAT {
		t.Fatalf("after the lock is free: %q %v", v, err)
	}
}

// TestExpiredRereadsSavedLogin: inside the refresh gap, an expired token
// is refused only after the creds file has been read again, so a login
// another session saved meanwhile is used instead of "run brig login".
func TestExpiredRereadsSavedLogin(t *testing.T) {
	d := credsDirs(t)
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) { w.WriteHeader(400) })
	src := newSource(t, d, srv.URL, srv.Client().Transport, time.Now().Add(-time.Minute), nil)
	if _, err := src.Value(t.Context()); err == nil {
		t.Fatal("a failed refresh of an expired token succeeded")
	}
	if _, err := src.Value(t.Context()); err == nil || !strings.Contains(err.Error(), "brig login") {
		t.Fatalf("inside the gap with nothing new saved: %v", err)
	}
	if err := creds.SaveOAuth(d, "chatgpt", creds.OAuth{Access: newAT, Refresh: newRT, Expires: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	v, err := src.Value(t.Context())
	if err != nil || v != newAT {
		t.Fatalf("inside the gap after another session saved: %q %v; want the saved token", v, err)
	}
	if !slices.Contains(src.Secrets(), oldAT) || !slices.Contains(src.Secrets(), newRT) {
		t.Error("redaction lost a token")
	}
}

// eventuallyValue polls src until it serves want, as a background refresh
// finishes.
func eventuallyValue(t *testing.T, src *OAuthSource, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		v, err := src.Value(t.Context())
		if err == nil && v == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Value = %q, %v; want %q", v, err, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestNearExpiryNeverWaitsOnLock: a token inside the skew but still valid
// is served at once, even while a peer session holds the login's lock and
// a refresh is waiting on it; the refresh goes through once the lock is
// free.
func TestNearExpiryNeverWaitsOnLock(t *testing.T) {
	d := credsDirs(t)
	tokURL, calls, tokTr, _ := tokenServer(t, 3600)
	src := newSource(t, d, tokURL, tokTr, time.Now().Add(time.Minute), nil) // inside the skew, valid
	lf, err := os.OpenFile(creds.Path(d, "chatgpt")+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	for i, wait := range []time.Duration{2 * time.Second, 200 * time.Millisecond, 2 * time.Second} {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		start := time.Now()
		v, err := src.Value(ctx)
		cancel()
		if err != nil || v != oldAT || time.Since(start) > 100*time.Millisecond {
			t.Fatalf("request %d: %q %v after %v; want the valid token at once", i, v, err, time.Since(start))
		}
	}
	if calls.Load() != 0 {
		t.Fatal("refreshed without the lock")
	}
	_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	eventuallyValue(t, src, newAT)
	if calls.Load() != 1 {
		t.Fatalf("%d refreshes, want 1", calls.Load())
	}
	if saved, _ := creds.LoadOAuth(d, "chatgpt"); saved.Access != newAT {
		t.Fatal("the background refresh was not saved")
	}
}

// TestReloadIgnoresRotatedAwayLogin: a save that failed leaves the file on
// a login this source has rotated away from; when its new token expires
// and a refresh fails, re-reading the file must not take that login back.
func TestReloadIgnoresRotatedAwayLogin(t *testing.T) {
	d := credsDirs(t)
	tokURL, calls, tokTr, _ := tokenServer(t, 3600)   // accepts only oldRT
	cur := creds.OAuth{Access: oldAT, Refresh: oldRT} // expiry unknown
	if err := creds.SaveOAuth(d, "chatgpt", cur); err != nil {
		t.Fatal(err)
	}
	src, err := NewOAuthSource(OAuthConfig{
		Name: "chatgpt", TokenURL: tokURL, ClientID: clientID, Client: &http.Client{Transport: tokTr},
		// no Update: the rotation is never saved, as after a failed save
		Load: func() (creds.OAuth, error) { return creds.LoadOAuth(d, "chatgpt") },
	}, cur)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok, err := src.Refresh(t.Context(), oldAT); err != nil || !ok || v != newAT {
		t.Fatalf("Refresh: %q %v %v", v, ok, err)
	}
	later := time.Now().Add(2 * time.Hour) // the new token has expired
	src.mu.Lock()
	src.now = func() time.Time { return later }
	src.mu.Unlock()
	v, err := src.Value(t.Context())
	if err == nil || v == oldAT || !strings.Contains(err.Error(), "brig login") {
		t.Fatalf("Value = %q, %v; want a refusal naming brig login, not the rotated-away token", v, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("%d refreshes, want 2", calls.Load())
	}
}

// TestUpdateIgnoresRotatedAwayLogin: the same failed save, then a 401 for
// the new token. Under the lock the file still holds the old login; the
// source must spend its own newer refresh token, not take the old login
// back.
func TestUpdateIgnoresRotatedAwayLogin(t *testing.T) {
	d := credsDirs(t)
	tokURL, _, tokTr, tokSeen := tokenServer(t, 0) // accepts only oldRT
	cur := creds.OAuth{Access: oldAT, Refresh: oldRT}
	if err := creds.SaveOAuth(d, "chatgpt", cur); err != nil {
		t.Fatal(err)
	}
	src, err := NewOAuthSource(OAuthConfig{
		Name: "chatgpt", TokenURL: tokURL, ClientID: clientID, Client: &http.Client{Transport: tokTr},
		Update: func(ctx context.Context, f func(creds.OAuth) (creds.OAuth, bool, error)) (creds.OAuth, error) {
			saved, err := creds.LoadOAuth(d, "chatgpt")
			if err != nil {
				return creds.OAuth{}, err
			}
			next, changed, err := f(saved)
			if err != nil {
				return saved, err
			}
			if changed {
				return next, &creds.SaveError{Err: errors.New("disk full")}
			}
			return next, nil
		},
		Load: func() (creds.OAuth, error) { return creds.LoadOAuth(d, "chatgpt") },
	}, cur)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok, err := src.Refresh(t.Context(), oldAT); err != nil || !ok || v != newAT {
		t.Fatalf("first Refresh: %q %v %v", v, ok, err)
	}
	src.mu.Lock()
	src.lastAttempt = time.Time{} // past the refresh gap
	src.mu.Unlock()
	v, ok, err := src.Refresh(t.Context(), newAT)
	if v == oldAT || ok {
		t.Fatalf("second Refresh = %q %v %v; took back the rotated-away login", v, ok, err)
	}
	if _, body := tokSeen.last(); !strings.Contains(string(body), newRT) {
		t.Fatalf("the second refresh spent %s, want the newer refresh token", body)
	}
}

// TestRefreshExpiredForeground: an expired token is refreshed before the
// request goes upstream, and that same request carries the new token.
func TestRefreshExpiredForeground(t *testing.T) {
	d := credsDirs(t)
	tokURL, calls, tokTr, _ := tokenServer(t, 3600)
	api, apiSeen := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) { fmt.Fprint(w, "ok") })
	src := newSource(t, d, tokURL, tokTr, time.Now().Add(-time.Minute), nil) // expired
	h, _ := serve(t, codexConfig(api.URL, api.Client().Transport, src))
	resp := do(t, guest(h), "GET", "http://10.0.2.100/codex/backend-api/codex/models", nil, "Authorization", "Bearer "+codexPH)
	out := dump(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d:\n%s", resp.StatusCode, out)
	}
	if apiSeen.n() != 1 {
		t.Fatalf("upstream saw %d requests, want 1", apiSeen.n())
	}
	if r, _ := apiSeen.last(); r.Header.Get("Authorization") != "Bearer "+newAT {
		t.Errorf("upstream saw %q, want the refreshed token on the same request", r.Header.Get("Authorization"))
	}
	if calls.Load() != 1 {
		t.Errorf("%d refreshes, want 1", calls.Load())
	}
	if saved, err := creds.LoadOAuth(d, "chatgpt"); err != nil || saved.Access != newAT || saved.Refresh != newRT {
		t.Errorf("creds file %+v %v, want the new tokens", saved, err)
	}
	noSecrets(t, "response", out, allReal...)
}

// blockingTokenServer rotates oldRT once release is called; arrived
// closes when the exchange reaches it. release is safe to call again.
func blockingTokenServer(t *testing.T) (url string, tr http.RoundTripper, arrived chan struct{}, release func()) {
	t.Helper()
	arrived, held := make(chan struct{}), make(chan struct{})
	var once, rel sync.Once
	srv, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		once.Do(func() { close(arrived) })
		<-held
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": newAT, "refresh_token": newRT, "expires_in": 3600})
	})
	return srv.URL, srv.Client().Transport, arrived, func() { rel.Do(func() { close(held) }) }
}

// TestCloseDrainsBackgroundRefresh: Close waits for a background refresh
// until its ctx ends, and once closed the source starts no more.
func TestCloseDrainsBackgroundRefresh(t *testing.T) {
	d := credsDirs(t)
	tokURL, tokTr, arrived, release := blockingTokenServer(t)
	src := newSource(t, d, tokURL, tokTr, time.Now().Add(time.Minute), nil) // near expiry, valid
	t.Cleanup(release)                                                      // before newSource's drain, should the test fail early
	if v, err := src.Value(t.Context()); err != nil || v != oldAT {
		t.Fatalf("Value = %q %v", v, err)
	}
	<-arrived
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := src.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close during a refresh = %v; want the ctx's deadline", err)
	}
	release()
	if err := src.Close(t.Context()); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if saved, _ := creds.LoadOAuth(d, "chatgpt"); saved.Access != newAT {
		t.Fatal("Close returned before the refresh was saved")
	}
	// Closed: a near-expiry token is still served, with no new refresh.
	src.mu.Lock()
	src.now = func() time.Time { return time.Now().Add(59 * time.Minute) }
	src.lastAttempt = time.Time{}
	src.mu.Unlock()
	if v, err := src.Value(t.Context()); err != nil || v != newAT {
		t.Fatalf("Value after Close = %q %v", v, err)
	}
	src.mu.Lock()
	started := src.inflight != nil
	src.mu.Unlock()
	if started {
		t.Fatal("a closed source started a background refresh")
	}
}

// Close waits for a foreground refresh too (an expired token, a request
// waiting on it), so its rotation is saved before the process exits.
func TestCloseDrainsForegroundRefresh(t *testing.T) {
	d := credsDirs(t)
	tokURL, tokTr, arrived, release := blockingTokenServer(t)
	src := newSource(t, d, tokURL, tokTr, time.Now().Add(-time.Minute), nil) // expired
	t.Cleanup(release)
	got := make(chan string, 1)
	go func() {
		v, _ := src.Value(context.Background())
		got <- v
	}()
	<-arrived
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := src.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close during a foreground refresh = %v; want the ctx's deadline", err)
	}
	release()
	if err := src.Close(t.Context()); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if saved, _ := creds.LoadOAuth(d, "chatgpt"); saved.Access != newAT {
		t.Fatal("Close returned before the refresh was saved")
	}
	if v := <-got; v != newAT {
		t.Fatalf("Value = %q", v)
	}
}

// TestStopDrainsBackgroundRefresh: the proxy's stop does not return while
// a route's background refresh is mid-exchange, so its rotation is saved.
func TestStopDrainsBackgroundRefresh(t *testing.T) {
	d := credsDirs(t)
	tokURL, tokTr, arrived, release := blockingTokenServer(t)
	api, _ := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) { fmt.Fprint(w, "ok") })
	src := newSource(t, d, tokURL, tokTr, time.Now().Add(time.Minute), nil)
	t.Cleanup(release)
	h, _, stop, err := Serve(context.Background(), codexConfig(api.URL, api.Client().Transport, src), sockDir(t))
	if err != nil {
		t.Fatal(err)
	}
	resp := do(t, guest(h), "GET", "http://10.0.2.100/codex/backend-api/codex/models", nil, "Authorization", "Bearer "+codexPH)
	dump(t, resp)
	<-arrived
	stopped := make(chan error, 1)
	go func() { stopped <- stop() }()
	select {
	case err := <-stopped:
		release()
		t.Fatalf("stop returned (%v) during a background refresh", err)
	case <-time.After(200 * time.Millisecond):
	}
	release()
	if err := <-stopped; err != nil {
		t.Fatalf("stop: %v", err)
	}
	if saved, _ := creds.LoadOAuth(d, "chatgpt"); saved.Access != newAT {
		t.Fatal("stop returned before the refresh was saved")
	}
}
