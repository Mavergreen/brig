//go:build linux

package session

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Mavergreen/brig/internal/creds"
	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/preset"
	"github.com/Mavergreen/brig/internal/proxy"
)

// login is the way of signing in a session uses, and the saved login.
type login struct {
	v      preset.AuthVariant
	secret string      // a token or an API key
	oauth  creds.OAuth // KindOAuth
}

// accountWords say what each login key holds, for a refusal.
var accountWords = map[string]string{
	preset.KeyAnthropic: "a Claude subscription token or an Anthropic API key",
	preset.KeyChatGPT:   "a ChatGPT login",
	preset.KeyOpenAI:    "an OpenAI API key",
}

// pickLogin takes the first of p's ways of signing in (subscription
// first) whose saved login is of its kind and of its account's shape. A
// saved login it passes over for its shape is said, with its fix; when
// none is left, that is the refusal. Without any it refuses, naming the
// brig login command to run for each account the preset takes.
func pickLogin(d paths.Dirs, p preset.Preset, say func(string, ...any)) (*login, error) {
	kinds := map[string]string{} // key: the saved login's kind, "" for none
	var keys []string
	var bad []error // saved logins passed over for their shape
	for _, a := range p.Auth {
		k, seen := kinds[a.Key]
		if !seen {
			keys = append(keys, a.Key)
			if _, err := os.Lstat(creds.Path(d, a.Key)); err == nil {
				if k, err = creds.Kind(d, a.Key); err != nil {
					return nil, err
				}
			}
			kinds[a.Key] = k
		}
		if k != a.Kind {
			continue
		}
		if err := checkSaved(d, a.Key, k); err != nil {
			bad = append(bad, err)
			kinds[a.Key] = "" // nor for another way of signing in
			continue
		}
		l := &login{v: a}
		var err error
		if a.Kind == creds.KindOAuth {
			l.oauth, err = creds.LoadOAuth(d, a.Key)
		} else {
			l.secret, err = creds.Load(d, a.Key)
		}
		if err != nil {
			return nil, err
		}
		for _, err := range bad {
			say("passing over a login: %v", err)
		}
		return l, nil
	}
	if len(bad) > 0 {
		return nil, bad[0]
	}
	for _, k := range keys {
		if kinds[k] != "" {
			return nil, fmt.Errorf("the saved %s login is a %s login, which %s can't use; run brig login %s with %s",
				k, kinds[k], p.Name, k, accountWords[k])
		}
	}
	if len(keys) == 1 {
		return nil, fmt.Errorf("%s has no login on this host; run brig login %s", p.Name, keys[0])
	}
	cmds := make([]string, len(keys))
	for i, k := range keys {
		cmds[i] = "brig login " + k + " (" + accountWords[k] + ")"
	}
	return nil, fmt.Errorf("%s has no login on this host; run one of: %s", p.Name, strings.Join(cmds, ", "))
}

// checkSaved refuses a saved token or key not of its account's shape, so
// a mangled paste is never sent as whatever kind its first
// bytes suggest. The fix is brig login for the account.
func checkSaved(d paths.Dirs, key, kind string) error {
	if kind == creds.KindOAuth {
		return nil
	}
	v, err := creds.Load(d, key)
	if err != nil {
		return err
	}
	if err := creds.CheckLogin(key, v); err != nil {
		return fmt.Errorf("the saved %s login %v; run brig login %s again", key, err, key)
	}
	return nil
}

// farFuture is a placeholder JWT's expiry: never, for the session.
var farFuture = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

// openAIAuth is the ChatGPT tokens' claim holding the account.
const openAIAuth = "https://api.openai.com/auth"

// wire is l's proxy route with the real credential (or the source that
// refreshes it), its token routes, the guest files' markers, and, for a
// shared OAuth source, how to let go of it. No real credential is in a
// marker: the guest gets placeholders and the account id, which is not
// a secret.
func (l *login) wire(d paths.Dirs, name string, log io.Writer) (proxy.Route, []proxy.TokenRoute, map[string]string, func(context.Context) error, error) {
	r := l.v.Route
	toks := slices.Clone(l.v.Tokens)
	if l.v.Kind != creds.KindOAuth {
		r.Real = l.secret
		return r, toks, map[string]string{preset.AccessToken: r.Placeholder}, nil, nil
	}
	acct, plan := chatgptAccount(l.oauth)
	if acct == "" {
		return proxy.Route{}, nil, nil, nil, fmt.Errorf("the saved %s login names no ChatGPT account (%s chatgpt_account_id); run brig login %s again with codex's auth.json",
			l.v.Key, openAIAuth, l.v.Key)
	}
	auth := map[string]any{"chatgpt_account_id": acct}
	if plan != "" {
		auth["chatgpt_plan_type"] = plan
	}
	access := proxy.PlaceholderJWT(map[string]any{"brig_placeholder": "brig-placeholder-" + name, openAIAuth: auth}, farFuture)
	id := proxy.PlaceholderJWT(map[string]any{"brig_placeholder": "brig-placeholder-" + name + "-id", openAIAuth: auth}, farFuture)
	src, release, err := acquireSource(d, l.v.Key, l.oauth, log)
	if err != nil {
		return proxy.Route{}, nil, nil, nil, err
	}
	r.Placeholder, r.Source = access, sharedSource{src}
	for i := range toks {
		toks[i].AccessToken, toks[i].IDToken = access, id
	}
	return r, toks, map[string]string{preset.AccessToken: access, preset.IDToken: id, preset.AccountID: acct}, release, nil
}

// chatgptAccount reads the account id and plan from the login's id
// token, else its access token.
func chatgptAccount(o creds.OAuth) (acct, plan string) {
	for _, t := range []string{o.IDToken, o.Access} {
		a, _ := jwtClaims(t)[openAIAuth].(map[string]any)
		if id, _ := a["chatgpt_account_id"].(string); id != "" {
			plan, _ = a["chatgpt_plan_type"].(string)
			return id, plan
		}
	}
	return "", ""
}

// jwtClaims is a JWT's payload, unverified, or nil.
func jwtClaims(tok string) map[string]any {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	if dec.Decode(&m) != nil {
		return nil
	}
	return m
}

// sources are this process's OAuth sources, one per saved login, so
// sessions sharing an account share one refresher. Across processes the
// login's flock (creds.UpdateOAuth) and re-read (creds.LoadOAuth) do it.
var sources = struct {
	sync.Mutex
	m map[string]*sharedEntry
}{m: map[string]*sharedEntry{}}

type sharedEntry struct {
	src  *proxy.OAuthSource
	refs int
	log  io.Writer
}

// closeWait bounds the wait for a background refresh at the end: the
// login's lock (35 s) plus the token endpoint (30 s), and some.
const closeWait = 70 * time.Second

// acquireSource returns the source for key's login, made from cur if
// none is live, and its release, which closes it (waiting for a
// background refresh to be saved) when the last session lets go.
func acquireSource(d paths.Dirs, key string, cur creds.OAuth, log io.Writer) (*proxy.OAuthSource, func(context.Context) error, error) {
	path := creds.Path(d, key)
	sources.Lock()
	defer sources.Unlock()
	e, ok := sources.m[path]
	if !ok {
		fan := &fanout{}
		src, err := proxy.NewOAuthSource(proxy.OAuthConfig{
			Name:     key,
			TokenURL: proxy.OpenAITokenURL,
			ClientID: proxy.CodexClientID, // the login is codex's, whichever agent uses it
			Log:      fan,
			Update: func(ctx context.Context, f func(creds.OAuth) (creds.OAuth, bool, error)) (creds.OAuth, error) {
				return creds.UpdateOAuth(ctx, d, key, f)
			},
			Load: func() (creds.OAuth, error) { return creds.LoadOAuth(d, key) },
		}, cur)
		if err != nil {
			return nil, nil, err
		}
		e = &sharedEntry{src: src, log: fan}
		sources.m[path] = e
	}
	e.refs++
	fan := e.log.(*fanout)
	fan.add(log)
	var once sync.Once
	release := func(ctx context.Context) error {
		var err error
		once.Do(func() {
			fan.remove(log)
			sources.Lock()
			e.refs--
			last := e.refs == 0
			if last {
				delete(sources.m, path)
			}
			sources.Unlock()
			if last {
				cctx, cancel := context.WithTimeout(ctx, closeWait)
				defer cancel()
				err = e.src.Close(cctx)
			}
		})
		return err
	}
	return e.src, release, nil
}

// fanout is a shared source's log: each line goes to the log of every
// session holding the source, so it outlives the session that made it.
type fanout struct {
	mu sync.Mutex
	ws []io.Writer
}

func (f *fanout) add(w io.Writer) {
	f.mu.Lock()
	f.ws = append(f.ws, w)
	f.mu.Unlock()
}

func (f *fanout) remove(w io.Writer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := slices.Index(f.ws, w); i >= 0 {
		f.ws = slices.Delete(f.ws, i, i+1)
	}
}

// Write writes b to every log, so one failing doesn't keep it from the
// others, and returns what failed.
func (f *fanout) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var errs []error
	for _, w := range f.ws {
		if _, err := w.Write(b); err != nil {
			errs = append(errs, err)
		}
	}
	return len(b), errors.Join(errs...)
}

// sharedSource is a shared OAuthSource without its Close, so one
// session's proxy stop never closes another's source; the last release
// does.
type sharedSource struct{ s *proxy.OAuthSource }

func (x sharedSource) Value(ctx context.Context) (string, error) { return x.s.Value(ctx) }
func (x sharedSource) Refresh(ctx context.Context, stale string) (string, bool, error) {
	return x.s.Refresh(ctx, stale)
}
func (x sharedSource) Secrets() []string { return x.s.Secrets() }
