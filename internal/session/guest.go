//go:build linux

package session

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/Mavergreen/brig/internal/preset"
)

// escapers make a marker's value safe in a file format, by extension.
var escapers = map[string]func(string) string{
	".json": func(v string) string {
		b, _ := json.Marshal(v)
		return string(b[1 : len(b)-1])
	},
}

// markerNames are every marker a preset file may carry.
var markerNames = []string{preset.AccessToken, preset.IDToken, preset.AccountID, preset.LastRefresh, preset.Workspace}

// replacer replaces every marker in one pass, so a value that itself
// reads like a marker (a folder named @ACCESS_TOKEN@) stays as it is.
// Each value goes through esc, if any.
func replacer(markers map[string]string, esc func(string) string) *strings.Replacer {
	var kv []string
	for m, v := range markers {
		if esc != nil {
			v = esc(v)
		}
		kv = append(kv, m, v)
	}
	return strings.NewReplacer(kv...)
}

// substitute replaces the preset's markers in each file's contents,
// escaped for the file's format. A marker in a file of a format brig has
// no escaper for is refused rather than written raw.
func substitute(files []preset.File, markers map[string]string) ([]preset.File, error) {
	out := make([]preset.File, len(files))
	for i, f := range files {
		esc, ok := escapers[path.Ext(f.Path)]
		if !ok {
			for _, m := range markerNames {
				if strings.Contains(f.Contents, m) {
					return nil, fmt.Errorf("session: %s has the marker %s, and brig can't escape a value for that kind of file", f.Path, m)
				}
			}
		}
		f.Contents = replacer(markers, esc).Replace(f.Contents)
		out[i] = f
	}
	return out, nil
}

// quote makes s one word for a POSIX shell.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// filesScript is what the guest user's sh runs before the command: it
// refuses unless the user has uid (the exports show files as that
// uid's), then writes each file, with its parent directories, at its
// mode. Files under the history mount land in the host's history dir.
func filesScript(files []preset.File, uid int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "set -e\nif [ \"$(id -u)\" != %d ]; then echo \"brig: the guest user has uid $(id -u), not %d; run brig setup\" >&2; exit 97; fi\numask 077\n", uid, uid)
	for _, f := range files {
		fmt.Fprintf(&b, "mkdir -p %s\nprintf '%%s' %s > %s\nchmod %o %s\n",
			quote(path.Dir(f.Path)), quote(f.Contents), quote(f.Path), f.Mode.Perm(), quote(f.Path))
	}
	return b.String()
}
