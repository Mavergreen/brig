// Package creds keeps the user's logins on the host, one file per
// account (anthropic, chatgpt, openai) under <Config>/creds/, readable by
// the user alone. A login never goes into an image or a guest: the proxy
// reads it here and swaps it in.
//
// A file holds one of two things:
//
//   - a static secret (an API key, a `claude setup-token` token, a forge
//     token): the secret itself, one line, written by Save and read by Load;
//
//   - an OAuth login whose access token expires: a JSON object written by
//     SaveOAuth and read by LoadOAuth,
//
//     {"type":"oauth","access":"…","refresh":"…","id_token":"…","expires":"2026-11-28T12:00:00Z"}
//
//     id_token and expires are optional; a missing expires means unknown,
//     and the proxy then refreshes only after an upstream 401.
//
// A secret or token is at least MinSecretLen bytes with no white space:
// anything shorter is a mistake, and would make the proxy redact those
// bytes everywhere.
//
// Save, SaveOAuth and UpdateOAuth write under an exclusive flock on
// <file>.lock, so two brig sessions on one login never both spend a
// refresh token that rotates, and a new login is never overwritten by a
// refresh of the old one. The wait for the lock is bounded.
//
// Every file is mode 0600 in a 0700 directory. Load and LoadOAuth refuse
// one that is missing, empty, a symlink, someone else's or any other mode,
// and the error names `brig login <login>`.
package creds

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/Mavergreen/brig/internal/paths"
)

// OAuth is a refreshable login.
type OAuth struct {
	Access  string
	Refresh string
	IDToken string    // optional; some providers return one with each refresh
	Expires time.Time // zero: unknown
}

// oauthFile is OAuth on disk.
type oauthFile struct {
	Type    string    `json:"type"`
	Access  string    `json:"access"`
	Refresh string    `json:"refresh"`
	IDToken string    `json:"id_token,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
}

const oauthType = "oauth"

// MinSecretLen is the shortest secret or token accepted.
const MinSecretLen = 16

// CheckSecret refuses a value too short or with white space in it.
func CheckSecret(v string) error {
	if len(v) < MinSecretLen {
		return fmt.Errorf("is %d bytes, shorter than %d", len(v), MinSecretLen)
	}
	if strings.ContainsFunc(v, unicode.IsSpace) {
		return errors.New("has white space in it")
	}
	return nil
}

// maxFile bounds what Load reads; a login is a few KB at most.
const maxFile = 1 << 20

var accountName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// Path is where account's login lives.
func Path(d paths.Dirs, account string) string {
	return filepath.Join(d.Config, "creds", account)
}

func checkAccount(account string) error {
	if !accountName.MatchString(account) {
		return fmt.Errorf("creds: %q is not a login name", account)
	}
	return nil
}

// Load returns account's static secret.
func Load(d paths.Dirs, account string) (string, error) {
	b, err := read(d, account)
	if err != nil {
		return "", err
	}
	if isOAuth(b) {
		return "", fmt.Errorf("creds: %s holds an OAuth login, not a single secret; run brig login %s again", Path(d, account), account)
	}
	if err := CheckSecret(string(b)); err != nil {
		return "", fmt.Errorf("creds: the secret in %s %v; run brig login %s", Path(d, account), err, account)
	}
	return string(b), nil
}

// LoadOAuth returns account's OAuth login.
func LoadOAuth(d paths.Dirs, account string) (OAuth, error) {
	b, err := read(d, account)
	if err != nil {
		return OAuth{}, err
	}
	var f oauthFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if !isOAuth(b) || dec.Decode(&f) != nil || f.Type != oauthType {
		return OAuth{}, fmt.Errorf("creds: %s does not hold an OAuth login; run brig login %s", Path(d, account), account)
	}
	o := OAuth{Access: f.Access, Refresh: f.Refresh, IDToken: f.IDToken, Expires: f.Expires}
	if err := checkOAuth(o); err != nil {
		return OAuth{}, fmt.Errorf("creds: the OAuth login in %s: %v; run brig login %s", Path(d, account), err, account)
	}
	return o, nil
}

// Save stores secret as account's static secret, trimmed of surrounding
// white space.
func Save(d paths.Dirs, account, secret string) error {
	if err := checkAccount(account); err != nil {
		return err
	}
	secret = strings.TrimSpace(secret)
	if err := CheckSecret(secret); err != nil {
		return fmt.Errorf("creds: refusing to save a secret that %v", err)
	}
	if isOAuth([]byte(secret)) {
		return errors.New("creds: that is an OAuth login; save it with SaveOAuth")
	}
	unlock, err := lock(context.Background(), d, account)
	if err != nil {
		return err
	}
	defer unlock()
	return write(d, account, []byte(secret+"\n"))
}

// SaveOAuth stores o as account's OAuth login, under the login's lock.
func SaveOAuth(d paths.Dirs, account string, o OAuth) error {
	if err := checkAccount(account); err != nil {
		return err
	}
	unlock, err := lock(context.Background(), d, account)
	if err != nil {
		return err
	}
	defer unlock()
	return saveOAuth(d, account, o)
}

// saveOAuth is SaveOAuth for a caller holding the lock.
func saveOAuth(d paths.Dirs, account string, o OAuth) error {
	if err := checkOAuth(o); err != nil {
		return fmt.Errorf("creds: refusing to save an OAuth login: %v", err)
	}
	b, err := json.Marshal(oauthFile{Type: oauthType, Access: o.Access, Refresh: o.Refresh, IDToken: o.IDToken, Expires: o.Expires.UTC()})
	if err != nil {
		return fmt.Errorf("creds: %w", err)
	}
	return write(d, account, append(b, '\n'))
}

// checkOAuth wants a sound access and refresh token, and an id token
// that is sound if present.
func checkOAuth(o OAuth) error {
	for _, f := range []struct{ name, v string }{{"access token", o.Access}, {"refresh token", o.Refresh}, {"id token", o.IDToken}} {
		if f.v == "" && f.name == "id token" {
			continue
		}
		if err := CheckSecret(f.v); err != nil {
			return fmt.Errorf("the %s %v", f.name, err)
		}
	}
	return nil
}

// UpdateOAuth holds an exclusive lock on account's login across processes,
// waiting for it no longer than ctx allows and at most about 35 s
// (ErrLockTimeout), reads the login as saved now, and calls f with it. When f reports a
// change, the result is saved (atomically, 0600) before the lock is
// released. It returns f's login. An error from f is returned as is; a
// failed save returns f's login and a *SaveError.
func UpdateOAuth(ctx context.Context, d paths.Dirs, account string, f func(OAuth) (OAuth, bool, error)) (OAuth, error) {
	if err := checkAccount(account); err != nil {
		return OAuth{}, err
	}
	unlock, err := lock(ctx, d, account)
	if err != nil {
		return OAuth{}, err
	}
	defer unlock()
	cur, err := LoadOAuth(d, account)
	if err != nil {
		return OAuth{}, err
	}
	next, changed, err := f(cur)
	if err != nil {
		return OAuth{}, err
	}
	if changed {
		if err := saveOAuth(d, account, next); err != nil {
			return next, &SaveError{Err: err}
		}
	}
	return next, nil
}

// SaveError is a login UpdateOAuth got but could not save.
type SaveError struct{ Err error }

func (e *SaveError) Error() string { return e.Err.Error() }
func (e *SaveError) Unwrap() error { return e.Err }

// ErrLockTimeout is a login's lock held by another process for longer
// than the wait allows.
var ErrLockTimeout = errors.New("another brig process is holding the login's lock")

// lockWait caps the wait for a login's lock: a refresh holds it for at
// most its 30 s timeout, plus I/O.
var lockWait = 35 * time.Second

// lockPoll is how often a waiter retries the lock.
const lockPoll = 25 * time.Millisecond

// lock takes an exclusive flock on <file>.lock, retrying until ctx ends
// or lockWait passes.
func lock(ctx context.Context, d paths.Dirs, account string) (unlock func(), err error) {
	p := Path(d, account) + ".lock"
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, fmt.Errorf("creds: %w", err)
	}
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("creds: lock: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, lockWait)
	defer cancel()
	tick := time.NewTicker(lockPoll)
	defer tick.Stop()
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			_ = f.Close()
			return nil, fmt.Errorf("creds: lock %s: %w", p, err)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("creds: %w for %s (%s); if no other brig session is running, retry", ErrLockTimeout, account, p)
		case <-tick.C:
		}
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func isOAuth(b []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(b), []byte("{"))
}

// read returns account's file, trimmed, after checking it is a non-empty
// regular file of the user's at mode 0600. It opens without following a
// symlink and checks the open file, so the file checked is the file read.
func read(d paths.Dirs, account string) ([]byte, error) {
	if err := checkAccount(account); err != nil {
		return nil, err
	}
	p := Path(d, account)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("creds: no saved login for %s; run brig login %s", account, account)
	}
	if err != nil {
		return nil, fmt.Errorf("creds: cannot open %s (%v); run brig login %s", p, unwrapPath(err), account)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("creds: %w", err)
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || st == nil || int(st.Uid) != os.Getuid() {
		return nil, fmt.Errorf("creds: %s is not a plain file of yours; remove it and run brig login %s", p, account)
	}
	if fi.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("creds: %s has mode %04o, not 0600, so others may have read it; revoke that login, remove the file and run brig login %s", p, fi.Mode().Perm(), account)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, fmt.Errorf("creds: reading %s: %w", p, err)
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("creds: %s is too large to be a login; run brig login %s", p, account)
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil, fmt.Errorf("creds: %s is empty; run brig login %s", p, account)
	}
	return b, nil
}

// unwrapPath drops the path from a *PathError; the caller names it.
func unwrapPath(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// write replaces account's file atomically: a 0600 temp file beside it,
// synced, then renamed over.
func write(d paths.Dirs, account string, b []byte) error {
	p := Path(d, account)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creds: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("creds: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+account+".*")
	if err != nil {
		return fmt.Errorf("creds: %w", err)
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("creds: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fmt.Errorf("creds: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("creds: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("creds: %w", err)
	}
	if err := os.Rename(name, p); err != nil {
		return fmt.Errorf("creds: %w", err)
	}
	ok = true
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

// The kinds of login a file can hold. OAuth files carry "type": "oauth";
// a static secret is plain text, so its kind is read from its shape.
const (
	KindOAuth  = "oauth"  // an OAuth login with a refresh token
	KindToken  = "token"  // a subscription token from claude setup-token (sk-ant-oat...)
	KindAPIKey = "apikey" // a provider API key (anything else)
)

// Kind says which kind of login account holds, so a run can pick the
// matching preset variant.
func Kind(d paths.Dirs, account string) (string, error) {
	b, err := read(d, account)
	if err != nil {
		return "", err
	}
	switch {
	case isOAuth(b):
		return KindOAuth, nil
	case bytes.HasPrefix(b, []byte("sk-ant-oat")):
		return KindToken, nil
	}
	return KindAPIKey, nil
}
