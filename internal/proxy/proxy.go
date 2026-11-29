// Package proxy is the host side of a session's network: the only way the
// guest reaches anything. It is a security boundary.
//
//   - The guest holds only placeholder credentials. Each Route forwards one
//     path prefix to its provider over TLS, swapping the placeholder for
//     the real credential on the way out. A request without the exact
//     placeholder is refused and never forwarded.
//   - No real secret reaches the guest: every response's headers, body and
//     trailers are scanned and each real value replaced, and a body the
//     proxy cannot read (an encoding other than gzip, a WebSocket) is not
//     passed on.
//   - OAuth logins refresh on the host (OAuthSource). A guest's own
//     refresh is answered by a TokenRoute with placeholders.
//   - CONNECT tunnels only to an allowlist, empty unless the user adds to
//     it.
//   - The forge route fetches from one repository and pushes to one branch.
//
// It listens on two unix sockets in the session dir, which only the user
// can enter; the guest reaches them through guestfwds.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Mavergreen/brig/internal/creds"
)

// Route forwards requests under Prefix to Upstream, with the prefix
// removed: http://<proxy>/anthropic/v1/messages goes to
// https://api.anthropic.com/v1/messages.
type Route struct {
	Prefix   string // e.g. "/anthropic/"
	Upstream string // e.g. "https://api.anthropic.com"
	Header   string // e.g. "Authorization" or "x-api-key"
	// The guest sends Placeholder, optionally after a scheme such as
	// "Bearer "; the real value goes upstream after the same scheme.
	Placeholder string
	// Real is a fixed real value; Source is one that can change (an OAuth
	// login the proxy refreshes). Set exactly one.
	Real   string
	Source Source
	// Paths are the upstream paths (after Prefix is removed), each with
	// its methods, the guest may reach with the real credential. Any
	// other path or method is refused with 403 and never sent. Required;
	// see the *Paths functions for the measured ones.
	Paths []Path
}

// Path is one upstream path a route serves.
type Path struct {
	// Path is exact, or a prefix ending in "/" that matches only longer
	// paths.
	Path string
	// Methods are the methods allowed on it, e.g. "POST"; required.
	Methods []string
}

// TokenRoute answers a guest's OAuth refresh at Path with placeholder
// tokens and a far-future expiry, so the guest never needs, holds or
// writes back a real token. Measured: codex POSTs JSON with refresh_token to
// CODEX_REFRESH_TOKEN_URL_OVERRIDE and saves the id_token, access_token
// and refresh_token it gets back.
type TokenRoute struct {
	Path         string   // exact, e.g. "/codex-auth/oauth/token"
	Placeholders []string // refresh tokens the guest may present
	IDToken      string   // e.g. PlaceholderJWT(claims, far)
	AccessToken  string   // the Route's Placeholder
	RefreshToken string
	ExpiresIn    time.Duration
}

// Config is what a session's proxy serves.
type Config struct {
	Routes []Route
	Tokens []TokenRoute
	Allow  []string // CONNECT host:port allowlist
	Forge  *ForgeConfig
	// Transport carries upstream requests; nil means a clone of
	// http.DefaultTransport.
	Transport http.RoundTripper
	// Log receives refusals, upstream errors and refreshes, with every
	// real secret redacted; nil discards.
	Log io.Writer
	// MaxReplay is the largest request body kept so a request can be
	// retried once after a 401 and a refresh; zero means 32 MiB. A larger
	// body is streamed and not retried.
	MaxReplay int64

	// For tests only: allowLocal lets Allow name a loopback or private
	// address; dialLocal lets a tunnel dial one.
	allowLocal, dialLocal bool
}

// Socket names in the session dir.
const (
	HTTPSocket    = "proxy-http.sock"
	ConnectSocket = "proxy-connect.sock"
)

const sunPathMax = 108 // sockaddr_un's sun_path on Linux

var (
	prefixRe    = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+/$`)
	headerRe    = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	errEncoded  = errors.New("upstream sent a body in an encoding the proxy cannot check")
	errUpgrade  = errors.New("upstream switched protocols")
	errBodyRead = errors.New("request body unreadable")
	errPartial  = errors.New("upstream sent a partial response")
	errAdvert   = errors.New("upstream sent a ref advertisement the proxy cannot check")
	errLocal    = errors.New("a local or private address")
)

type route struct {
	Route
	up          *url.URL
	src         Source
	refreshable bool
}

type proxy struct {
	routes    []*route // longest prefix first
	tokens    map[string]*TokenRoute
	allow     map[string]bool
	forge     *forge
	rp        *httputil.ReverseProxy
	maxReplay int64

	logMu sync.Mutex
	log   io.Writer

	tunMu   sync.Mutex
	tunnels map[net.Conn]struct{}
	closed  bool
	tunWG   sync.WaitGroup

	dialLocal bool
}

// Serve starts the proxy in dir: HTTP routes on <dir>/proxy-http.sock and
// the CONNECT allowlist on <dir>/proxy-connect.sock. dir must be a
// directory of the user's at mode 0700, because the sockets have no
// authentication of their own. stop closes both listeners and every
// connection and tunnel, removes the sockets, then waits (up to
// closeWait) for any route source's background refresh, through its
// Close, so a rotated login is saved. It is safe to call more than once;
// cancelling ctx calls it too. The session calls stop before
// brig exits.
func Serve(ctx context.Context, c Config, dir string) (httpSock, connectSock string, stop func() error, err error) {
	if err := checkDir(dir); err != nil {
		return "", "", nil, err
	}
	p, err := newProxy(c)
	if err != nil {
		return "", "", nil, err
	}
	httpSock, connectSock = filepath.Join(dir, HTTPSocket), filepath.Join(dir, ConnectSocket)
	for _, s := range []string{httpSock, connectSock} {
		if len(s) >= sunPathMax {
			return "", "", nil, fmt.Errorf("proxy: socket %s is too long (%d bytes, max %d); brig keeps session dirs under XDG_STATE_HOME: set it to a shorter path", s, len(s), sunPathMax-1)
		}
		if _, err := os.Lstat(s); !errors.Is(err, os.ErrNotExist) {
			return "", "", nil, fmt.Errorf("proxy: %s already exists; use a fresh session dir", s)
		}
	}
	hl, err := net.Listen("unix", httpSock)
	if err != nil {
		return "", "", nil, fmt.Errorf("proxy: listen: %w", err)
	}
	cl, err := net.Listen("unix", connectSock)
	if err != nil {
		_ = hl.Close()
		_ = os.Remove(httpSock)
		return "", "", nil, fmt.Errorf("proxy: listen: %w", err)
	}
	errLog := log.New(writerFunc(func(b []byte) (int, error) { p.logf("%s", b); return len(b), nil }), "", 0)
	hs := &http.Server{Handler: http.HandlerFunc(p.serveHTTP), ReadHeaderTimeout: 30 * time.Second, ErrorLog: errLog}
	cs := &http.Server{Handler: http.HandlerFunc(p.serveConnect), ReadHeaderTimeout: 30 * time.Second, ErrorLog: errLog}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = hs.Serve(hl) }()
	go func() { defer wg.Done(); _ = cs.Serve(cl) }()
	done := make(chan struct{})

	var once sync.Once
	var stopErr error
	stop = func() error {
		once.Do(func() {
			close(done)
			stopErr = errors.Join(ignoreClosed(hs.Close()), ignoreClosed(cs.Close()))
			p.closeTunnels()
			wg.Wait()
			p.tunWG.Wait()
			for _, s := range []string{httpSock, connectSock} {
				if err := os.Remove(s); err != nil && !errors.Is(err, os.ErrNotExist) {
					stopErr = errors.Join(stopErr, err)
				}
			}
			stopErr = errors.Join(stopErr, p.closeSources())
		})
		return stopErr
	}
	go func() {
		select {
		case <-ctx.Done():
			_ = stop()
		case <-done:
		}
	}()
	return httpSock, connectSock, stop, nil
}

// closeWait bounds stop's wait for background refreshes: the longest
// one waits up to 35 s for the login's lock (creds' cap), then up to
// refreshTimeout for the token endpoint.
const closeWait = 35*time.Second + refreshTimeout + 5*time.Second

// closer is a Source with a refresh to drain (OAuthSource).
type closer interface{ Close(context.Context) error }

// closeSources closes every route's source under one deadline. A source
// on two routes is closed twice, which Close allows.
func (p *proxy) closeSources() error {
	ctx, cancel := context.WithTimeout(context.Background(), closeWait)
	defer cancel()
	var errs []error
	for _, r := range p.routes {
		if c, ok := r.src.(closer); ok {
			errs = append(errs, c.Close(ctx))
		}
	}
	return errors.Join(errs...)
}

func ignoreClosed(err error) error {
	if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// checkDir refuses a socket dir anyone else could reach.
func checkDir(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return fmt.Errorf("proxy: socket dir %q must be a clean absolute path", dir)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("proxy: socket dir: %w", err)
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 || st == nil || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("proxy: socket dir %s must be a directory of yours with mode 0700, so no one else can reach the proxy; chmod 700 it", dir)
	}
	return nil
}

// checkHTTPS accepts a plain https URL: no credentials, query or fragment.
func checkHTTPS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("%q is not a plain https URL", raw)
	}
	return nil
}

func newProxy(c Config) (*proxy, error) {
	p := &proxy{tokens: map[string]*TokenRoute{}, allow: map[string]bool{}, log: c.Log, maxReplay: c.MaxReplay, tunnels: map[net.Conn]struct{}{}, dialLocal: c.dialLocal}
	if p.maxReplay == 0 {
		p.maxReplay = 32 << 20
	}
	seen := map[string]bool{}
	for _, r := range c.Routes {
		if !prefixRe.MatchString(r.Prefix) || strings.HasPrefix(r.Prefix, forgePrefix) {
			return nil, fmt.Errorf("proxy: route prefix %q must be /name/ and not under %s", r.Prefix, forgePrefix)
		}
		if seen[r.Prefix] {
			return nil, fmt.Errorf("proxy: two routes for %s", r.Prefix)
		}
		seen[r.Prefix] = true
		if err := checkHTTPS(r.Upstream); err != nil {
			return nil, fmt.Errorf("proxy: route %s: %w", r.Prefix, err)
		}
		if !headerRe.MatchString(r.Header) {
			return nil, fmt.Errorf("proxy: route %s: header %q", r.Prefix, r.Header)
		}
		if r.Placeholder == "" || strings.ContainsAny(r.Placeholder, " \t\r\n") {
			return nil, fmt.Errorf("proxy: route %s needs a placeholder without spaces", r.Prefix)
		}
		if err := checkPaths(r.Paths); err != nil {
			return nil, fmt.Errorf("proxy: route %s: %w", r.Prefix, err)
		}
		rt := &route{Route: r}
		rt.Paths = make([]Path, len(r.Paths))
		for i, p := range r.Paths {
			rt.Paths[i] = Path{Path: p.Path, Methods: slices.Clone(p.Methods)}
		}
		rt.up, _ = url.Parse(r.Upstream)
		switch {
		case (r.Real == "") == (r.Source == nil):
			return nil, fmt.Errorf("proxy: route %s needs exactly one of Real and Source", r.Prefix)
		case r.Source != nil:
			rt.src = r.Source
			_, isStatic := r.Source.(static)
			rt.refreshable = !isStatic
		default:
			rt.src = static(r.Real)
		}
		if st, ok := rt.src.(static); ok {
			if err := creds.CheckSecret(string(st)); err != nil {
				return nil, fmt.Errorf("proxy: route %s's real value %v", r.Prefix, err)
			}
		}
		p.routes = append(p.routes, rt)
	}
	slices.SortFunc(p.routes, func(a, b *route) int { return len(b.Prefix) - len(a.Prefix) })
	if c.Forge != nil {
		f, err := newForge(c.Forge)
		if err != nil {
			return nil, err
		}
		p.forge = f
	}
	secrets := p.secrets()
	leaks := func(s string) bool {
		for _, sec := range secrets {
			if sec != "" && strings.Contains(s, sec) {
				return true
			}
		}
		return false
	}
	for _, r := range p.routes {
		if leaks(r.Placeholder) {
			return nil, fmt.Errorf("proxy: route %s's placeholder holds a real secret", r.Prefix)
		}
	}
	for i := range c.Tokens {
		t := c.Tokens[i]
		if !strings.HasPrefix(t.Path, "/") || strings.HasPrefix(t.Path, forgePrefix) || p.tokens[t.Path] != nil {
			return nil, fmt.Errorf("proxy: token route path %q", t.Path)
		}
		if t.IDToken == "" || t.AccessToken == "" || t.RefreshToken == "" || len(t.Placeholders) == 0 || t.ExpiresIn <= 0 {
			return nil, fmt.Errorf("proxy: token route %s needs placeholder tokens, accepted refresh placeholders and an expiry", t.Path)
		}
		for _, s := range append([]string{t.IDToken, t.AccessToken, t.RefreshToken}, t.Placeholders...) {
			if s == "" || leaks(s) {
				return nil, fmt.Errorf("proxy: token route %s would hand the guest a real secret", t.Path)
			}
		}
		p.tokens[t.Path] = &t
	}
	for _, a := range c.Allow {
		host, port, err := net.SplitHostPort(a)
		n, perr := strconv.Atoi(port)
		if err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("proxy: allow entry %q must be host:port", a)
		}
		if !c.allowLocal && localHost(host) {
			return nil, fmt.Errorf("proxy: allow entry %q is a local or private address; the guest reaches only services brig runs", a)
		}
		p.allow[strings.ToLower(a)] = true
	}
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport.(*http.Transport).Clone()
	}
	p.rp = &httputil.ReverseProxy{
		Rewrite:        p.rewrite,
		Transport:      &swapTransport{base: base, p: p},
		ModifyResponse: p.modifyResponse,
		ErrorHandler:   p.errorHandler,
		ErrorLog:       log.New(writerFunc(func(b []byte) (int, error) { p.logf("%s", b); return len(b), nil }), "", 0),
	}
	return p, nil
}

// methodRe is a method name; CONNECT is never a route's.
var methodRe = regexp.MustCompile(`^[A-Z]+$`)

// checkPaths wants at least one clean absolute path other than "/", each
// with methods.
func checkPaths(ps []Path) error {
	if len(ps) == 0 {
		return errors.New("no paths: a route must list the upstream paths it serves")
	}
	for _, p := range ps {
		e := p.Path
		clean := path.Clean(e)
		if strings.HasSuffix(e, "/") {
			clean += "/"
		}
		if !strings.HasPrefix(e, "/") || e == "/" || clean != e || strings.ContainsAny(e, "?#%;\\") {
			return fmt.Errorf("path %q must be a clean absolute path other than /", e)
		}
		if len(p.Methods) == 0 {
			return fmt.Errorf("path %q lists no methods", e)
		}
		for _, m := range p.Methods {
			if !methodRe.MatchString(m) || m == http.MethodConnect {
				return fmt.Errorf("path %q: method %q", e, m)
			}
		}
	}
	return nil
}

// allows reports whether method on upstream path up is in rt's Paths.
func (rt *route) allows(method, up string) bool {
	for _, p := range rt.Paths {
		e := p.Path
		match := up == e && !strings.HasSuffix(e, "/") ||
			strings.HasSuffix(e, "/") && len(up) > len(e) && strings.HasPrefix(up, e)
		if match && slices.Contains(p.Methods, method) {
			return true
		}
	}
	return false
}

// refusedNets are ranges localIP refuses beyond net.IP's own tests.
var refusedNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{
		"0.0.0.0/8",          // "this network"
		"100.64.0.0/10",      // RFC 6598 shared space: carrier NAT, tailnets
		"198.18.0.0/15",      // RFC 2544 benchmarking
		"240.0.0.0/4",        // reserved, and 255.255.255.255 broadcast
		"255.255.255.255/32", // limited broadcast, named for clarity
		"fec0::/10",          // deprecated site-local
		"::/96",              // deprecated IPv4-compatible (::127.0.0.1)
	} {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}()

// NAT64 prefixes (RFC 6052, RFC 8215): an IPv6-only host behind DNS64
// reaches IPv4 names through them, so the IPv4 address inside is what
// counts.
var (
	_, nat64WellKnown, _ = net.ParseCIDR("64:ff9b::/96")
	_, nat64LocalUse, _  = net.ParseCIDR("64:ff9b:1::/48")
)

// localIP is any address that is not a public unicast one.
func localIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	} else if ip16 := ip.To16(); ip16 != nil {
		switch {
		case nat64WellKnown.Contains(ip16):
			return localIP(net.IP(ip16[12:16]))
		case nat64LocalUse.Contains(ip16):
			// Only the /96 layout at 64:ff9b:1::/96 is read; any other
			// layout inside the /48 is ambiguous and refused.
			for _, b := range ip16[6:12] {
				if b != 0 {
					return true
				}
			}
			return localIP(net.IP(ip16[12:16]))
		}
	}
	for _, n := range refusedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// localHost is an address literal localIP refuses, or a localhost name.
func localHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && localIP(ip)
}

// guardDial is a net.Dialer Control: it refuses to connect to an address
// localIP refuses, whatever name resolved to it.
func guardDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || localIP(ip) {
		return errLocal
	}
	return nil
}

// secrets is every real value the proxy knows now.
func (p *proxy) secrets() []string {
	var out []string
	for _, r := range p.routes {
		out = append(out, r.src.Secrets()...)
	}
	if p.forge != nil {
		out = append(out, p.forge.secret...)
	}
	return out
}

func (p *proxy) logf(format string, args ...any) {
	if p.log == nil {
		return
	}
	line := redactString(fmt.Sprintf(format, args...), p.secrets())
	p.logMu.Lock()
	defer p.logMu.Unlock()
	_, _ = io.WriteString(p.log, strings.TrimRight(line, "\n")+"\n")
}

// refuse answers the guest with status and msg, never a secret.
func (p *proxy) refuse(w http.ResponseWriter, r *http.Request, status int, msg string) {
	msg = redactString(msg, p.secrets())
	p.logf("proxy: %s %s: %d %s", r.Method, r.URL.Path, status, msg)
	http.Error(w, msg, status)
}

// cleanPath refuses a path that could mean something else upstream, to
// any server or intermediary between here and the provider: empty
// segments, segments of dots alone (".", "..", "..." in any spelling, as
// the path is already decoded), path parameters (";", as in "..;"), a
// "%" left after decoding (a double encoding), encoded slashes or
// backslashes.
func cleanPath(u *url.URL) bool {
	p := u.Path
	if p == "" || p[0] != '/' || strings.Contains(p, "//") || strings.ContainsAny(p, "\\\x00;%") {
		return false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg != "" && strings.Trim(seg, ".") == "" {
			return false
		}
	}
	raw := strings.ToLower(u.RawPath)
	return !strings.Contains(raw, "%2f") && !strings.Contains(raw, "%5c")
}

type ctxKey struct{}

// target is where one guest request goes, carried to rewrite and the
// transport in the request's context.
type target struct {
	route  *route // nil for the forge
	scheme string // what preceded the placeholder, e.g. "Bearer "
	forge  string // the forge path suffix
}

func (p *proxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.refuse(w, r, http.StatusMethodNotAllowed, "brig proxy: CONNECT goes to the proxy's port 3128")
		return
	}
	if r.Header.Get("Upgrade") != "" {
		p.refuse(w, r, http.StatusNotImplemented, "brig proxy: protocol upgrades (WebSocket) are not carried; use plain HTTP")
		return
	}
	if !cleanPath(r.URL) {
		p.refuse(w, r, http.StatusBadRequest, "brig proxy: unclean path")
		return
	}
	if t := p.tokens[r.URL.Path]; t != nil {
		p.serveToken(w, r, t)
		return
	}
	if strings.HasPrefix(r.URL.Path, forgePrefix) {
		if p.forge == nil {
			p.refuse(w, r, http.StatusNotFound, "brig proxy: this session has no forge route (brig --forge)")
			return
		}
		p.serveForge(w, r)
		return
	}
	for _, rt := range p.routes {
		if strings.HasPrefix(r.URL.Path, rt.Prefix) {
			p.serveRoute(w, r, rt)
			return
		}
	}
	p.refuse(w, r, http.StatusNotFound, "brig proxy: no route for this path")
}

// placeholderScheme returns what precedes the placeholder in v: "" for the
// bare placeholder, "Bearer " for "Bearer <placeholder>", or false if v is
// anything else.
func placeholderScheme(v, placeholder string) (string, bool) {
	if v == placeholder {
		return "", true
	}
	scheme, ok := strings.CutSuffix(v, " "+placeholder)
	if !ok || !headerRe.MatchString(scheme) {
		return "", false
	}
	return scheme + " ", true
}

func (p *proxy) serveRoute(w http.ResponseWriter, r *http.Request, rt *route) {
	if up := "/" + strings.TrimPrefix(r.URL.Path, rt.Prefix); !rt.allows(r.Method, up) {
		p.refuse(w, r, http.StatusForbidden, "brig proxy: "+r.Method+" "+up+" is not a request this route serves")
		return
	}
	vals := r.Header.Values(rt.Header)
	scheme, ok := "", len(vals) == 1
	if ok {
		scheme, ok = placeholderScheme(vals[0], rt.Placeholder)
	}
	if !ok {
		p.refuse(w, r, http.StatusForbidden, "brig proxy: this route needs the session's placeholder credential in "+rt.Header)
		return
	}
	if rt.refreshable {
		if err := p.replayable(r); err != nil {
			p.refuse(w, r, http.StatusBadRequest, "brig proxy: reading the request body failed")
			return
		}
	}
	p.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, &target{route: rt, scheme: scheme})))
}

// replayable keeps r's body, if it is small enough, so the transport can
// send it again after a refresh.
func (p *proxy) replayable(r *http.Request) error {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength > p.maxReplay {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, p.maxReplay+1))
	if err != nil {
		return errBodyRead
	}
	if int64(len(b)) > p.maxReplay {
		rest := r.Body
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(b), rest), rest}
		return nil
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.ContentLength = int64(len(b))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	return nil
}

func (p *proxy) serveForge(w http.ResponseWriter, r *http.Request) {
	suffix, status, msg := p.forge.route(r)
	if status != 0 {
		p.refuse(w, r, status, msg)
		return
	}
	if suffix == "/git-receive-pack" {
		if status, msg := p.forge.checkPush(r); status != 0 {
			p.refuse(w, r, status, msg)
			return
		}
	}
	p.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, &target{forge: suffix})))
}

func (p *proxy) serveToken(w http.ResponseWriter, r *http.Request, t *TokenRoute) {
	if r.Method != http.MethodPost {
		p.refuse(w, r, http.StatusMethodNotAllowed, "brig proxy: the token route is POST")
		return
	}
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || !slices.Contains(t.Placeholders, req.RefreshToken) {
		p.refuse(w, r, http.StatusForbidden, "brig proxy: this session's login refreshes on the host; only its placeholder refresh token is accepted here")
		return
	}
	body, _ := json.Marshal(map[string]any{
		"id_token":      t.IDToken,
		"access_token":  t.AccessToken,
		"refresh_token": t.RefreshToken,
		"token_type":    "Bearer",
		"expires_in":    int64(t.ExpiresIn / time.Second),
	})
	// Built here from placeholders only; redacted anyway, as every
	// response is.
	body = []byte(redactString(string(body), p.secrets()))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

func (p *proxy) rewrite(pr *httputil.ProxyRequest) {
	t, _ := pr.In.Context().Value(ctxKey{}).(*target)
	out := pr.Out
	// Only identity bodies, so every body the guest gets is one the
	// proxy has read. No ranges: a secret split across responses would
	// pass a redactor that sees each response alone.
	out.Header.Set("Accept-Encoding", "identity")
	out.Header.Del("Range")
	out.Header.Del("If-Range")
	out.Header.Del("Cookie")
	if t.route != nil {
		out.URL.Path = "/" + strings.TrimPrefix(out.URL.Path, t.route.Prefix)
		out.URL.RawPath = "" // recomputed from Path; a trimmed RawPath could drift
		pr.SetURL(t.route.up)
		out.Header.Del(t.route.Header) // the transport sets the real value
		return
	}
	u := *p.forge.up
	u.Path = strings.TrimSuffix(u.Path, "/") + t.forge
	u.RawPath = ""
	u.RawQuery = pr.In.URL.RawQuery
	out.URL = &u
	out.Host = ""
	out.Header.Set("Authorization", "Basic "+p.forge.basic)
	if t.forge == "/git-receive-pack" || u.RawQuery == "service=git-receive-pack" {
		// Protocol v0, the one whose advertisement the proxy filters.
		out.Header.Del("Git-Protocol")
	}
}

func (p *proxy) modifyResponse(resp *http.Response) error {
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return errUpgrade
	}
	if resp.StatusCode == http.StatusPartialContent {
		return errPartial
	}
	// Every Content-Encoding line, not Get's first: a body is passed on
	// only when it is plainly identity.
	if ce := resp.Header.Values("Content-Encoding"); len(ce) > 1 ||
		len(ce) == 1 && strings.ToLower(strings.TrimSpace(ce[0])) != "identity" {
		return errEncoded
	}
	if t := responseTarget(resp); t != nil && t.route == nil &&
		t.forge == "/info/refs" && resp.Request.URL.RawQuery == "service=git-receive-pack" && resp.StatusCode == http.StatusOK {
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxAdvertBytes+1))
		_ = resp.Body.Close()
		if err != nil || len(b) > maxAdvertBytes {
			return errAdvert
		}
		if b, err = filterAdvertisement(b); err != nil {
			return errAdvert
		}
		resp.Body = io.NopCloser(bytes.NewReader(b))
	}
	secrets := p.secrets()
	redactHeader(resp.Header, secrets)
	redactHeader(resp.Trailer, secrets) // the announced names
	resp.Body = newRedactReader(resp.Body, secrets, &resp.Trailer)
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
	return nil
}

func responseTarget(resp *http.Response) *target {
	if resp.Request == nil {
		return nil
	}
	t, _ := resp.Request.Context().Value(ctxKey{}).(*target)
	return t
}

func (p *proxy) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	p.logf("proxy: %s %s: %v", r.Method, r.URL.Path, err)
	var re *RefreshError
	msg := "brig proxy: the upstream request failed"
	switch {
	case errors.Is(err, creds.ErrLockTimeout) && errors.As(err, &re):
		msg = "brig proxy: another brig session is holding the " + re.Name + " login's lock; retry once it finishes"
	case errors.As(err, &re):
		msg = "brig proxy: the " + re.Name + " login could not be refreshed; run brig login " + re.Name
	case errors.Is(err, errEncoded), errors.Is(err, errUpgrade), errors.Is(err, errPartial), errors.Is(err, errAdvert):
		msg = "brig proxy: " + err.Error()
	}
	http.Error(w, redactString(msg, p.secrets()), http.StatusBadGateway)
}

// swapTransport puts the real credential on each route request, and
// retries once with a refreshed one after a 401.
type swapTransport struct {
	base http.RoundTripper
	p    *proxy
}

func (t *swapTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Detach httptrace: ReverseProxy forwards 1xx responses' headers to
	// the guest through it, before ModifyResponse could redact them.
	ctx := noTrace{req.Context()}
	req = req.WithContext(ctx)
	tg, _ := req.Context().Value(ctxKey{}).(*target)
	if tg == nil || tg.route == nil {
		return t.base.RoundTrip(req)
	}
	rt := tg.route
	val, err := rt.src.Value(ctx)
	if err != nil {
		return nil, err
	}
	first := req.Clone(ctx)
	first.Header.Set(rt.Header, tg.scheme+val)
	resp, err := t.base.RoundTrip(first)
	if err != nil || resp.StatusCode != http.StatusUnauthorized || !rt.refreshable {
		return resp, err
	}
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		return resp, nil // too large to send again
	}
	next, ok, rerr := rt.src.Refresh(ctx, val)
	if rerr != nil || !ok {
		return resp, nil // the guest sees the 401
	}
	again := req.Clone(ctx)
	if req.GetBody != nil {
		b, err := req.GetBody()
		if err != nil {
			return resp, nil
		}
		again.Body = b
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	again.Header.Set(rt.Header, tg.scheme+next)
	return t.base.RoundTrip(again)
}

// noTrace hides any httptrace.ClientTrace in a context.
type noTrace struct{ context.Context }

func (c noTrace) Value(k any) any {
	v := c.Context.Value(k)
	if _, ok := v.(*httptrace.ClientTrace); ok {
		return nil
	}
	return v
}

func (p *proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		p.refuse(w, r, http.StatusMethodNotAllowed, "brig proxy: port 3128 only tunnels CONNECT to allowed hosts")
		return
	}
	dest := r.Host
	if !p.allow[strings.ToLower(dest)] || dest != strings.ToLower(dest) {
		p.refuse(w, r, http.StatusForbidden, "brig proxy: "+dest+" is not on this session's allowlist; brig --allow host:port adds it")
		return
	}
	dctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	d := net.Dialer{Control: guardDial}
	if p.dialLocal {
		d.Control = nil
	}
	up, err := d.DialContext(dctx, "tcp", dest)
	if errors.Is(err, errLocal) {
		p.refuse(w, r, http.StatusForbidden, "brig proxy: "+dest+" resolves to a local or private address")
		return
	}
	if err != nil {
		p.refuse(w, r, http.StatusBadGateway, "brig proxy: cannot reach "+dest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		p.refuse(w, r, http.StatusInternalServerError, "brig proxy: cannot tunnel")
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	if !p.track(conn, up) {
		_ = conn.Close()
		_ = up.Close()
		return
	}
	defer p.tunWG.Done()
	defer p.untrack(conn, up)
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	p.logf("proxy: CONNECT %s: tunnel opened", dest)
	if n := brw.Reader.Buffered(); n > 0 {
		b, _ := brw.Reader.Peek(n)
		if _, err := up.Write(b); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
	<-done
	_ = conn.Close()
	_ = up.Close()
	<-done
}

// track records a tunnel's two ends so stop can close them; false once
// the proxy is stopping.
func (p *proxy) track(a, b net.Conn) bool {
	p.tunMu.Lock()
	defer p.tunMu.Unlock()
	if p.closed {
		return false
	}
	p.tunWG.Add(1)
	p.tunnels[a], p.tunnels[b] = struct{}{}, struct{}{}
	return true
}

func (p *proxy) untrack(a, b net.Conn) {
	p.tunMu.Lock()
	defer p.tunMu.Unlock()
	delete(p.tunnels, a)
	delete(p.tunnels, b)
	_ = a.Close()
	_ = b.Close()
}

func (p *proxy) closeTunnels() {
	p.tunMu.Lock()
	p.closed = true
	conns := make([]net.Conn, 0, len(p.tunnels))
	for c := range p.tunnels {
		conns = append(conns, c)
	}
	p.tunMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}
