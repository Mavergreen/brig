package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mavergreen/brig/internal/creds"
)

// Values measured by watching the agents (PROVISIONAL until a real login):
// codex refreshes its ChatGPT login with a JSON POST of client_id,
// grant_type=refresh_token and refresh_token to this URL, with this client
// id. pi's ChatGPT login refreshes against the same URL (hard-coded); its
// client id was not recorded, so OAuthConfig.ClientID is the caller's.
const (
	OpenAITokenURL = "https://auth.openai.com/oauth/token"
	CodexClientID  = "app_EMoamEEZ73f0CkXaXp7hrann"
)

// Source supplies a route's real credential, which may change while the
// proxy runs.
type Source interface {
	// Value is the real value to send now. A refreshable source refreshes
	// a value near expiry: in the background while it is still valid,
	// first once it has expired.
	Value(ctx context.Context) (string, error)
	// Refresh is called once after upstream answered 401 to stale. It
	// returns the value to retry with, or false when there is nothing new
	// to try.
	Refresh(ctx context.Context, stale string) (string, bool, error)
	// Secrets is every real value the source holds or has held, so the
	// proxy can keep each out of what the guest and the log see.
	Secrets() []string
}

// Static is a Source that never changes: an API key or a setup token.
func Static(v string) Source { return static(v) }

type static string

func (s static) Value(context.Context) (string, error) { return string(s), nil }
func (s static) Refresh(context.Context, string) (string, bool, error) {
	return "", false, nil
}
func (s static) Secrets() []string { return []string{string(s)} }

// OAuthConfig says how to refresh an OAuth login on the host.
type OAuthConfig struct {
	Name     string // the agent, for messages: "run brig login <Name>"
	TokenURL string // e.g. OpenAITokenURL
	ClientID string // e.g. CodexClientID
	// Skew is how long before expiry the access token is refreshed;
	// zero means 5 minutes.
	Skew time.Duration
	// Client makes the refresh request; nil means one with a 30 s timeout.
	Client *http.Client
	// Update runs a refresh under a lock shared with every other brig
	// process using the same login, typically
	//
	//	func(ctx, f) { return creds.UpdateOAuth(ctx, d, agent, f) }
	//
	// It calls f with the login as saved now and saves what f returns
	// when f reports a change. The source re-reads the saved login under
	// the lock and takes up another process's rotation instead of
	// spending a refresh token that has already rotated away. A failed
	// save (*creds.SaveError) is logged and the new login still used.
	// ctx bounds only the wait for the lock (the request's deadline);
	// the exchange inside f runs detached, so a rotated token is never
	// lost to a guest hanging up. nil keeps the login in memory only.
	Update func(ctx context.Context, f func(creds.OAuth) (creds.OAuth, bool, error)) (creds.OAuth, error)
	// Log receives one line per refresh, with secrets redacted; nil
	// discards.
	Log io.Writer
	// Load reads the login as saved now, without the lock (writes are
	// atomic renames), typically
	//
	//	func() (creds.OAuth, error) { return creds.LoadOAuth(d, agent) }
	//
	// Before refusing an expired token, the source reads it once, and
	// takes up a login another session saved meanwhile. nil skips that.
	Load func() (creds.OAuth, error)
}

// minRefreshGap keeps a failing or 401-looping login from hammering the
// token endpoint.
const minRefreshGap = 30 * time.Second

// refreshTimeout bounds one refresh. The refresh runs detached from the
// guest's request, so a guest hanging up mid-refresh cannot lose a
// rotated refresh token.
const refreshTimeout = 30 * time.Second

// OAuthSource is a Source for an OAuth login. It refreshes on the host,
// never in the guest: when the access token is within Skew of expiry (in
// the background while it is still valid), and once after an upstream 401.
type OAuthSource struct {
	c   OAuthConfig
	now func() time.Time

	// mu guards the fields below. It is never held across the wait for
	// the cross-process lock or the token endpoint: a refresh runs
	// outside it, marked by inflight, which other callers wait on with
	// their own contexts.
	mu          sync.Mutex
	cur         creds.OAuth
	past        []string
	lastAttempt time.Time
	inflight    chan struct{}
	// rotated is every refresh token this source has replaced. A saved
	// login carrying one is stale (a save that failed left it there), and
	// is never taken back.
	rotated []string

	// bg counts background refreshes, started while the access token is
	// near expiry but still valid. closed stops new ones (Close).
	bg     sync.WaitGroup
	closed bool

	// secrets is cur's and past's values, replaced after each change, so
	// redaction never waits behind a refresh holding mu.
	secrets atomic.Pointer[[]string]
}

// NewOAuthSource starts from the saved login cur.
func NewOAuthSource(c OAuthConfig, cur creds.OAuth) (*OAuthSource, error) {
	if c.Name == "" || c.ClientID == "" {
		return nil, errors.New("proxy: an OAuth source needs a name and a client id")
	}
	for _, v := range []string{cur.Access, cur.Refresh} {
		if err := creds.CheckSecret(v); err != nil {
			return nil, fmt.Errorf("proxy: the %s login's token %v; run brig login %s", c.Name, err, c.Name)
		}
	}
	if err := checkHTTPS(c.TokenURL); err != nil {
		return nil, fmt.Errorf("proxy: token URL: %w", err)
	}
	if c.Skew == 0 {
		c.Skew = 5 * time.Minute
	}
	if c.Client == nil {
		c.Client = &http.Client{Timeout: refreshTimeout}
	}
	s := &OAuthSource{c: c, now: time.Now, cur: cur}
	s.publish()
	return s, nil
}

// publish snapshots the secrets; mu must be held.
func (s *OAuthSource) publish() {
	out := append([]string{s.cur.Access, s.cur.Refresh}, s.past...)
	if s.cur.IDToken != "" {
		out = append(out, s.cur.IDToken)
	}
	s.secrets.Store(&out)
}

// adopt makes next current, remembering what it replaces; mu must be held.
func (s *OAuthSource) adopt(next creds.OAuth) {
	if s.cur.Refresh != next.Refresh && !slices.Contains(s.rotated, s.cur.Refresh) {
		s.rotated = append(s.rotated, s.cur.Refresh)
	}
	for _, old := range []string{s.cur.Access, s.cur.Refresh, s.cur.IDToken} {
		if old != "" && old != next.Access && old != next.Refresh && old != next.IDToken && !slices.Contains(s.past, old) {
			s.past = append(s.past, old)
		}
	}
	s.cur = next
	s.publish()
}

func (s *OAuthSource) nearExpiry(o creds.OAuth) bool {
	return !o.Expires.IsZero() && !s.now().Add(s.c.Skew).Before(o.Expires)
}

// RefreshError is a failed host-side refresh; the user has to log in again.
type RefreshError struct {
	Name string
	Err  error
}

func (e *RefreshError) Error() string {
	if errors.Is(e.Err, creds.ErrLockTimeout) {
		return fmt.Sprintf("proxy: the %s login could not be refreshed: %v", e.Name, e.Err)
	}
	return fmt.Sprintf("proxy: refreshing the %s login failed (%v); run brig login %s", e.Name, e.Err, e.Name)
}

func (e *RefreshError) Unwrap() error { return e.Err }

// Value serves a token that is near expiry but still valid at once, and
// refreshes it in the background: a request never waits on the
// cross-process lock or the token endpoint while a valid token exists.
// Only an expired token waits for a refresh.
func (s *OAuthSource) Value(ctx context.Context) (string, error) {
	for {
		s.mu.Lock()
		cur := s.cur
		if !s.nearExpiry(cur) {
			s.mu.Unlock()
			return cur.Access, nil
		}
		if s.now().Before(cur.Expires) {
			if !s.closed && s.inflight == nil && s.now().Sub(s.lastAttempt) >= minRefreshGap {
				ch := s.begin()
				s.bg.Add(1)
				go s.background(context.WithoutCancel(ctx), ch, cur)
			}
			s.mu.Unlock()
			return cur.Access, nil // near expiry but still valid
		}
		if ch := s.inflight; ch != nil {
			s.mu.Unlock()
			if err := s.wait(ctx, ch); err != nil {
				return "", err
			}
			continue // look again at what the other refresh left
		}
		if s.now().Sub(s.lastAttempt) < minRefreshGap {
			s.mu.Unlock()
			if v, ok := s.reload(); ok {
				return v, nil
			}
			return "", &RefreshError{Name: s.c.Name, Err: errors.New("the access token has expired and the last refresh failed")}
		}
		ch := s.begin()
		s.mu.Unlock()
		got, err := s.run(ctx, cur, s.nearExpiry)
		s.finish(ch, got, err)
		if err == nil {
			return got.Access, nil
		}
		s.logf("%v", err)
		if v, ok := s.reload(); ok {
			return v, nil
		}
		return "", err
	}
}

// background refreshes a near-expiry token no request is waiting for.
// ctx carries no cancellation, so the lock wait is bounded by its cap.
func (s *OAuthSource) background(ctx context.Context, ch chan struct{}, cur creds.OAuth) {
	defer s.bg.Done()
	got, err := s.run(ctx, cur, s.nearExpiry)
	s.finish(ch, got, err)
	if err != nil {
		s.logf("%v", err)
	}
}

// Close waits for a background refresh in progress until ctx ends, so a
// refresh token the endpoint has rotated is saved before the process
// exits; afterwards the source starts no more background refreshes (an
// expired token is still refreshed in the foreground). The proxy's stop
// calls it for every route's source. It is safe to call more than once.
func (s *OAuthSource) Close(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.bg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("proxy: the %s login's background refresh is still running: %w", s.c.Name, ctx.Err())
	}
}

// stale reports a saved login that carries a refresh token this source
// has rotated away from; mu must be held.
func (s *OAuthSource) stale(saved creds.OAuth) bool {
	return slices.Contains(s.rotated, saved.Refresh)
}

// reload reads the saved login once and takes it up when it is another,
// unexpired one; it returns its access token.
func (s *OAuthSource) reload() (string, bool) {
	if s.c.Load == nil {
		return "", false
	}
	saved, err := s.c.Load()
	if err != nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if saved.Access == s.cur.Access || s.stale(saved) || s.inflight != nil || !saved.Expires.IsZero() && !s.now().Before(saved.Expires) {
		return "", false
	}
	s.adopt(saved)
	s.logRefreshed("took up another session's refresh of", saved)
	return saved.Access, true
}

// markAttempt starts the refresh gap: a token exchange is about to be
// tried. Waiting for the lock, or giving up before it, is not one.
func (s *OAuthSource) markAttempt() {
	s.mu.Lock()
	s.lastAttempt = s.now()
	s.mu.Unlock()
}

func (s *OAuthSource) Refresh(ctx context.Context, stale string) (string, bool, error) {
	for {
		s.mu.Lock()
		cur := s.cur
		if cur.Access != stale {
			s.mu.Unlock()
			return cur.Access, true, nil // refreshed meanwhile
		}
		if ch := s.inflight; ch != nil {
			s.mu.Unlock()
			if err := s.wait(ctx, ch); err != nil {
				return "", false, err
			}
			continue
		}
		if s.now().Sub(s.lastAttempt) < minRefreshGap {
			s.mu.Unlock()
			return "", false, nil
		}
		ch := s.begin()
		s.mu.Unlock()
		got, err := s.run(ctx, cur, func(saved creds.OAuth) bool { return saved.Access == stale })
		s.finish(ch, got, err)
		if err != nil {
			s.logf("%v", err)
			return "", false, err
		}
		if got.Access == stale {
			return "", false, nil
		}
		return got.Access, true, nil
	}
}

// begin marks a refresh in progress; mu must be held.
func (s *OAuthSource) begin() chan struct{} {
	s.inflight = make(chan struct{})
	return s.inflight
}

// finish takes up a successful refresh's login and wakes the waiters.
func (s *OAuthSource) finish(ch chan struct{}, got creds.OAuth, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.adopt(got)
	}
	s.inflight = nil
	close(ch)
}

// wait waits for another caller's refresh, or for ctx.
func (s *OAuthSource) wait(ctx context.Context, ch chan struct{}) error {
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return &RefreshError{Name: s.c.Name, Err: fmt.Errorf("waiting for a refresh in progress: %w", ctx.Err())}
	}
}

// Secrets never waits for a refresh in progress.
func (s *OAuthSource) Secrets() []string {
	return slices.Clone(*s.secrets.Load())
}

// tokenResponse is an OAuth token endpoint's answer. id_token and
// expires_in are optional; the measurements saw no real answer, so both are
// handled either way.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

// run refreshes the login if need says the login as saved now still
// needs it, and otherwise takes up the saved login. cur is the login as
// this process had it. It runs without mu. ctx bounds the wait for the
// cross-process lock; the exchange is detached from it.
func (s *OAuthSource) run(ctx context.Context, cur creds.OAuth, need func(creds.OAuth) bool) (creds.OAuth, error) {
	xctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshTimeout)
	defer cancel()
	if s.c.Update == nil {
		s.markAttempt()
		next, err := s.exchange(xctx, cur)
		if err == nil {
			s.logRefreshed("refreshed", next)
		}
		return next, err
	}
	exchanged := false
	got, err := s.c.Update(ctx, func(saved creds.OAuth) (creds.OAuth, bool, error) {
		s.mu.Lock()
		stale := s.stale(saved)
		s.mu.Unlock()
		from := saved
		if stale {
			from = cur // a save that failed left a login this source replaced
		} else if saved.Refresh != cur.Refresh && !need(saved) {
			return saved, false, nil // another brig session refreshed it
		}
		s.markAttempt()
		next, err := s.exchange(xctx, from)
		if err != nil {
			return saved, false, err
		}
		exchanged = true
		return next, true, nil
	})
	var se *creds.SaveError
	switch {
	case errors.As(err, &se):
		s.logf("proxy: the refreshed %s login could not be saved (%v); the next session will need brig login %s", s.c.Name, se.Err, s.c.Name)
	case err != nil:
		var re *RefreshError
		if errors.As(err, &re) {
			return creds.OAuth{}, err
		}
		return creds.OAuth{}, &RefreshError{Name: s.c.Name, Err: err}
	}
	if exchanged {
		s.logRefreshed("refreshed", got)
	} else {
		s.logRefreshed("took up another session's refresh of", got)
	}
	return got, nil
}

func (s *OAuthSource) logRefreshed(what string, o creds.OAuth) {
	when := "unknown"
	if !o.Expires.IsZero() {
		when = o.Expires.Format(time.RFC3339)
	}
	s.logf("proxy: %s the %s login; it expires %s", what, s.c.Name, when)
}

// exchange spends from's refresh token at the token endpoint.
func (s *OAuthSource) exchange(ctx context.Context, from creds.OAuth) (creds.OAuth, error) {
	body, _ := json.Marshal(map[string]string{
		"client_id":     s.c.ClientID,
		"grant_type":    "refresh_token",
		"refresh_token": from.Refresh,
	})
	fail := func(err error) (creds.OAuth, error) { return creds.OAuth{}, &RefreshError{Name: s.c.Name, Err: err} }
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.c.TokenURL, bytes.NewReader(body))
	if err != nil {
		return fail(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := s.c.Client.Do(req)
	if err != nil {
		return fail(errors.New("the token endpoint could not be reached"))
	}
	defer resp.Body.Close()
	// The body is never quoted in an error: it may carry tokens.
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fail(errors.New("reading the token endpoint's answer failed"))
	}
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("the token endpoint answered %d", resp.StatusCode))
	}
	var tr tokenResponse
	if json.Unmarshal(b, &tr) != nil || tr.AccessToken == "" {
		return fail(errors.New("the token endpoint's answer has no access token"))
	}
	next := from
	next.Access = tr.AccessToken
	if tr.RefreshToken != "" {
		next.Refresh = tr.RefreshToken
	}
	if tr.IDToken != "" {
		next.IDToken = tr.IDToken
	}
	for _, v := range []string{next.Access, next.Refresh, tr.IDToken} {
		if v == tr.IDToken && v == "" {
			continue
		}
		if err := creds.CheckSecret(v); err != nil {
			return fail(errors.New("the token endpoint's answer has a malformed token"))
		}
	}
	next.Expires = time.Time{}
	if tr.ExpiresIn > 0 {
		next.Expires = s.now().Add(time.Duration(tr.ExpiresIn) * time.Second).UTC().Truncate(time.Second)
	} else if claims, ok := jwtClaims(tr.AccessToken); ok {
		if n, ok := claims["exp"].(json.Number); ok {
			if e, err := n.Int64(); err == nil {
				next.Expires = time.Unix(e, 0).UTC()
			}
		}
	}
	return next, nil
}

func (s *OAuthSource) logf(format string, args ...any) {
	if s.c.Log == nil {
		return
	}
	line := redactString(fmt.Sprintf(format, args...), *s.secrets.Load())
	_, _ = io.WriteString(s.c.Log, strings.TrimRight(line, "\n")+"\n")
}

// jwtClaims decodes a JWT's payload without checking its signature;
// numbers stay json.Number.
func jwtClaims(tok string) (map[string]any, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil {
		return nil, false
	}
	return m, true
}

// PlaceholderJWT is an unsigned JWT carrying claims and exp, for a guest
// that reads its token's claims (codex reads chatgpt_account_id). Its
// signature part is a fixed non-empty marker, since parsers want three
// non-empty parts. It is never a credential.
func PlaceholderJWT(claims map[string]any, exp time.Time) string {
	c := map[string]any{}
	for k, v := range claims {
		c[k] = v
	}
	c["exp"] = exp.Unix()
	enc := base64.RawURLEncoding
	h, _ := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
	p, _ := json.Marshal(c)
	return enc.EncodeToString(h) + "." + enc.EncodeToString(p) + "." + enc.EncodeToString([]byte("brig-placeholder"))
}
