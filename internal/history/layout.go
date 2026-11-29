package history

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// The history of one agent is per host folder: <State>/history/<agent>/<key>/,
// key a hash of the folder's absolute path with symlinks resolved. A
// session in one folder never sees, or plants anything in, another
// folder's history.

// keyLen is the length of a folder's key, in hex digits.
const keyLen = 32

var keyRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Resolve is folder as brig keys it: absolute and clean, with symlinks
// resolved when it exists.
func Resolve(folder string) (string, error) {
	abs, err := filepath.Abs(folder)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real, nil
	}
	return filepath.Clean(abs), nil
}

// Key names the history of the folder at the resolved path real.
func Key(real string) string {
	h := sha256.Sum256([]byte(real))
	return hex.EncodeToString(h[:])[:keyLen]
}

// Dir is agent's history for folder: <State>/history/<agent>/<key>.
func Dir(state, agent, folder string) (string, error) {
	real, err := Resolve(folder)
	if err != nil {
		return "", err
	}
	return filepath.Join(state, "history", agent, Key(real)), nil
}

// noted marks an agent's history dir whose older, shared layout brig has
// already told the user about.
const noted = ".older-history-noted"

// NoteOlderLayout says once that agent's history from an older brig,
// kept in one directory for every folder, is not carried over into the
// per-folder layout, and names each of its paths for the user to delete
// (brig deletes none). Anything in <State>/history/<agent>/ but a folder
// key is that older history.
func NoteOlderLayout(state, agent string, w io.Writer) {
	dir := filepath.Join(state, "history", agent)
	if _, err := os.Lstat(filepath.Join(dir, noted)); err == nil {
		return
	}
	es, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var old []string
	for _, e := range es {
		if !keyRE.MatchString(e.Name()) {
			old = append(old, filepath.Join(dir, e.Name()))
		}
	}
	if len(old) == 0 {
		return
	}
	fmt.Fprintf(w, "brig: %s history from an older brig is not migrated: history is now kept per folder. Delete it when you no longer want it:\n", agent)
	for _, p := range old {
		if strings.IndexFunc(p, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			p = strconv.Quote(p) // guest-chosen names: never escapes on the terminal
		}
		fmt.Fprintf(w, "  %s\n", p)
	}
	os.WriteFile(filepath.Join(dir, noted), nil, 0o600)
}
