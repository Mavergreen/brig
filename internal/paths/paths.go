// Package paths resolves brig's host directories and session names.
package paths

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sync"
	"time"
)

// Dirs are brig's three host directories.
type Dirs struct {
	Config, State, Data string
}

// Resolve follows XDG, defaulting to ~/.config, ~/.local/state and
// ~/.local/share, each with a brig subdirectory.
func Resolve(env func(string) string) (Dirs, error) {
	pick := func(xdg, rel string) (string, error) {
		if v := env(xdg); filepath.IsAbs(v) { // the XDG spec: relative is invalid, ignored
			return filepath.Join(v, "brig"), nil
		}
		home := env("HOME")
		if home == "" {
			return "", errors.New("paths: neither " + xdg + " nor HOME is set")
		}
		return filepath.Join(home, rel, "brig"), nil
	}
	var d Dirs
	var err error
	if d.Config, err = pick("XDG_CONFIG_HOME", ".config"); err != nil {
		return Dirs{}, err
	}
	if d.State, err = pick("XDG_STATE_HOME", ".local/state"); err != nil {
		return Dirs{}, err
	}
	if d.Data, err = pick("XDG_DATA_HOME", ".local/share"); err != nil {
		return Dirs{}, err
	}
	return d, nil
}

// Session returns the directory for session id.
func Session(d Dirs, id string) string {
	return filepath.Join(d.State, "sessions", id)
}

// idGen issues session IDs and remembers the suffixes it has issued in the
// current second. The zero value is ready to use.
type idGen struct {
	mu     sync.Mutex
	second string
	issued map[string]bool
}

var defaultIDs idGen

// NewSessionID returns <UTC yyyymmdd-hhmmss>-<6 hex>. It never repeats
// within a process.
func NewSessionID() string { return defaultIDs.next(time.Now) }

func (g *idGen) next(now func() time.Time) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	sec := now().UTC().Format("20060102-150405")
	if sec != g.second || g.issued == nil {
		g.second, g.issued = sec, map[string]bool{}
	}
	for {
		var b [3]byte
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		suffix := hex.EncodeToString(b[:])
		if !g.issued[suffix] {
			g.issued[suffix] = true
			return sec + "-" + suffix
		}
	}
}
