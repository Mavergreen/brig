package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Mavergreen/brig/internal/creds"
)

// ForgeConfig lets the guest fetch from one repository and push to one
// branch of it, with the host's token. The guest's remote is
// http://<proxy>/forge/<the repository's path on Upstream>.
type ForgeConfig struct {
	Upstream string // the origin, e.g. https://github.com/owner/repo.git
	Token    string // sent upstream as Basic x-access-token:<Token>
	Branch   string // the one branch a push may update: refs/heads/<Branch>
}

const forgePrefix = "/forge/"

// forgeUser is the user name GitHub expects with a token over HTTPS.
const forgeUser = "x-access-token"

// maxAdvertBytes bounds the receive-pack ref advertisement the proxy
// reads to filter its capabilities.
const maxAdvertBytes = 64 << 20

// serverCaps are the receive-pack capabilities passed on to the guest in
// the advertisement; clientCaps those a push may ask for. Anything else,
// push-options, push-cert and session-id among them, is dropped from the
// advertisement and refused in a push. Names ending in "=" take a value.
var (
	serverCaps = []string{"report-status", "report-status-v2", "delete-refs", "side-band-64k", "side-band", "quiet", "atomic", "ofs-delta", "no-thin", "agent=", "object-format="}
	clientCaps = []string{"report-status", "report-status-v2", "side-band-64k", "side-band", "quiet", "atomic", "ofs-delta", "agent=", "object-format="}
)

func knownCap(c string, known []string) bool {
	name, _, hasValue := strings.Cut(c, "=")
	if hasValue {
		name += "="
	}
	return slices.Contains(known, name)
}

// maxCommandBytes bounds the receive-pack command list the proxy reads
// before the pack; a session pushes one branch.
const maxCommandBytes = 1 << 20

type forge struct {
	up     *url.URL
	repo   string // Upstream's path without a trailing .git or /
	ref    string // refs/heads/<Branch>
	basic  string // base64 of user:token
	secret []string
}

func newForge(c *ForgeConfig) (*forge, error) {
	if err := creds.CheckSecret(c.Token); err != nil {
		return nil, fmt.Errorf("proxy: forge: the token %v", err)
	}
	if !validBranch(c.Branch) {
		return nil, fmt.Errorf("proxy: forge: %q is not a branch name", c.Branch)
	}
	if err := checkHTTPS(c.Upstream); err != nil {
		return nil, fmt.Errorf("proxy: forge: %w", err)
	}
	up, _ := url.Parse(c.Upstream)
	repo := strings.TrimSuffix(strings.TrimSuffix(up.Path, "/"), ".git")
	if repo == "" || repo == "/" || strings.Contains(repo, "//") || strings.Contains(repo, "/.") {
		return nil, fmt.Errorf("proxy: forge: %s names no repository", c.Upstream)
	}
	basic := base64.StdEncoding.EncodeToString([]byte(forgeUser + ":" + c.Token))
	return &forge{up: up, repo: repo, ref: "refs/heads/" + c.Branch, basic: basic, secret: []string{c.Token, basic}}, nil
}

// validBranch follows git check-ref-format's rules, strictly.
func validBranch(b string) bool {
	if b == "" || b == "@" || strings.HasPrefix(b, "-") || strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") ||
		strings.HasSuffix(b, ".") || strings.HasSuffix(b, ".lock") ||
		strings.Contains(b, "..") || strings.Contains(b, "//") || strings.Contains(b, "@{") || strings.Contains(b, "/.") ||
		strings.HasPrefix(b, ".") {
		return false
	}
	for _, r := range b {
		if r <= ' ' || r == 0x7f || strings.ContainsRune(`~^:?*[\`, r) {
			return false
		}
	}
	return true
}

// route matches a /forge/ request to a forge operation, returning the
// upstream path suffix, or an HTTP status and message refusing it.
func (f *forge) route(r *http.Request) (suffix string, status int, msg string) {
	rest := strings.TrimPrefix(r.URL.Path, "/forge")
	var op string
	for _, s := range []string{"/info/refs", "/git-upload-pack", "/git-receive-pack"} {
		if strings.HasSuffix(rest, s) {
			op, rest = s, strings.TrimSuffix(rest, s)
			break
		}
	}
	if op == "" || strings.TrimSuffix(rest, ".git") != f.repo {
		return "", http.StatusNotFound, "brig proxy: the forge route serves only " + f.repo + "'s smart HTTP fetch and push"
	}
	switch op {
	case "/info/refs":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return "", http.StatusMethodNotAllowed, "brig proxy: info/refs is GET"
		}
		q := r.URL.RawQuery
		if q != "service=git-upload-pack" && q != "service=git-receive-pack" {
			return "", http.StatusForbidden, "brig proxy: the forge route serves only the smart protocol's git-upload-pack and git-receive-pack"
		}
	default:
		if r.Method != http.MethodPost {
			return "", http.StatusMethodNotAllowed, "brig proxy: " + op[1:] + " is POST"
		}
		if r.URL.RawQuery != "" {
			return "", http.StatusForbidden, "brig proxy: unexpected query"
		}
	}
	return op, 0, ""
}

// checkPush reads a receive-pack request's command list and refuses it
// unless every ref it updates is the session's branch. On success the
// request's body is the same bytes again (decompressed if it was gzip).
func (f *forge) checkPush(r *http.Request) (status int, msg string) {
	var body io.Reader = r.Body
	switch ce := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))); ce {
	case "", "identity":
	case "gzip", "x-gzip":
		z, err := gzip.NewReader(r.Body)
		if err != nil {
			return http.StatusBadRequest, "brig proxy: the push body is not valid gzip"
		}
		body = z
		r.Header.Del("Content-Encoding")
		r.ContentLength = -1
	default:
		return http.StatusForbidden, "brig proxy: the proxy cannot read a push body encoded " + ce
	}
	raw, refs, err := readCommands(body)
	if err != nil {
		return http.StatusForbidden, "brig proxy: refused a push the proxy cannot check (" + err.Error() + "); this session may push only to " + f.ref
	}
	for _, ref := range refs {
		if ref != f.ref {
			return http.StatusForbidden, "brig proxy: this session may push only to " + f.ref + "; refused " + ref
		}
	}
	rc := r.Body
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), body), rc}
	return 0, ""
}

// readCommands reads receive-pack's update request from r, as git's
// pack-protocol documents it,
//
//	update-request = *shallow command-list [pack-file]
//	command-list   = PKT-LINE(command NUL capability-list) *PKT-LINE(command) flush-pkt
//	command        = old-id SP new-id SP name
//
// and the first four bytes after the flush, which must be "PACK" when any
// command creates or updates a ref, and nothing when every command
// deletes. It returns the bytes read and the refs named. A pkt-line may
// arrive split across any number of reads. Anything else is refused:
// signed pushes, push options, capabilities outside clientCaps, a second
// capability list, a malformed line.
func readCommands(r io.Reader) (raw []byte, refs []string, err error) {
	var buf bytes.Buffer
	commands, deletes, oidLen := 0, 0, 40
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, nil, errors.New("the command list ends early")
		}
		buf.Write(hdr[:])
		n, err := strconv.ParseUint(string(hdr[:]), 16, 16)
		if err != nil {
			return nil, nil, errors.New("bad pkt-line length")
		}
		if n == 0 {
			break
		}
		if n < 4 {
			return nil, nil, errors.New("unexpected special pkt-line")
		}
		if buf.Len()+int(n)-4 > maxCommandBytes {
			return nil, nil, errors.New("the command list is too long")
		}
		payload := make([]byte, n-4)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, nil, errors.New("the command list ends early")
		}
		buf.Write(payload)
		line := string(bytes.TrimSuffix(payload, []byte("\n")))
		if rest, ok := strings.CutPrefix(line, "shallow "); ok {
			if commands > 0 || !isOID(rest) {
				return nil, nil, errors.New("bad shallow line")
			}
			continue
		}
		if strings.HasPrefix(line, "push-cert") {
			return nil, nil, errors.New("signed pushes are not supported")
		}
		if commands == 0 {
			cmd, caps, ok := strings.Cut(line, "\x00")
			if !ok {
				return nil, nil, errors.New("the first command carries no capability list")
			}
			if oidLen, err = checkClientCaps(caps); err != nil {
				return nil, nil, err
			}
			line = cmd
		} else if strings.Contains(line, "\x00") {
			return nil, nil, errors.New("capabilities after the first command")
		}
		f := strings.Split(line, " ")
		if len(f) != 3 || !isOID(f[0]) || !isOID(f[1]) || len(f[0]) != oidLen || len(f[1]) != oidLen || f[2] == "" {
			return nil, nil, errors.New("bad command")
		}
		zero := strings.Repeat("0", oidLen)
		if f[0] == zero && f[1] == zero {
			return nil, nil, errors.New("a command with two zero ids")
		}
		if f[1] == zero {
			deletes++
		}
		refs = append(refs, f[2])
		commands++
	}
	var head [4]byte
	n, err := io.ReadFull(r, head[:])
	buf.Write(head[:n])
	switch {
	case n == 0 && err == io.EOF:
		if commands != deletes {
			return nil, nil, errors.New("an update without a pack")
		}
	case n == 4 && string(head[:]) == "PACK":
		if commands == deletes {
			return nil, nil, errors.New("a pack without an update")
		}
	default:
		return nil, nil, errors.New("unexpected data after the command list (push options are not supported)")
	}
	return buf.Bytes(), refs, nil
}

// checkClientCaps vets a push's capability list and returns the object id
// length its object-format implies.
func checkClientCaps(caps string) (oidLen int, err error) {
	oidLen = 40
	for _, c := range strings.Fields(caps) {
		switch {
		case c == "push-options":
			return 0, errors.New("push options are not supported")
		case !knownCap(c, clientCaps):
			return 0, fmt.Errorf("capability %q is not supported", c)
		case c == "object-format=sha1":
		case c == "object-format=sha256":
			oidLen = 64
		case strings.HasPrefix(c, "object-format="):
			return 0, fmt.Errorf("capability %q is not supported", c)
		}
	}
	return oidLen, nil
}

// filterAdvertisement rewrites a receive-pack ref advertisement (protocol
// v0) so its capability list holds only serverCaps:
//
//	PKT-LINE("# service=git-receive-pack" LF) flush-pkt
//	PKT-LINE(id SP name NUL capability-list LF) *PKT-LINE(id SP name LF) flush-pkt
//
// Anything else is refused.
func filterAdvertisement(b []byte) ([]byte, error) {
	r := bytes.NewReader(b)
	next := func() (string, bool, error) {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return "", false, errors.New("truncated")
		}
		n, err := strconv.ParseUint(string(hdr[:]), 16, 16)
		if err != nil || n != 0 && n < 4 {
			return "", false, errors.New("bad pkt-line")
		}
		if n == 0 {
			return "", true, nil
		}
		p := make([]byte, n-4)
		if _, err := io.ReadFull(r, p); err != nil {
			return "", false, errors.New("truncated")
		}
		return string(bytes.TrimSuffix(p, []byte("\n"))), false, nil
	}
	pktLine := func(s string) string { return fmt.Sprintf("%04x%s\n", len(s)+5, s) }
	var out strings.Builder
	if l, flush, err := next(); err != nil || flush || l != "# service=git-receive-pack" {
		return nil, errors.New("no service line")
	}
	if _, flush, err := next(); err != nil || !flush {
		return nil, errors.New("no flush after the service line")
	}
	out.WriteString(pktLine("# service=git-receive-pack") + "0000")
	for i := 0; ; i++ {
		l, flush, err := next()
		if err != nil {
			return nil, err
		}
		if flush {
			if i == 0 || r.Len() != 0 {
				return nil, errors.New("no refs, or data after the final flush")
			}
			break
		}
		ref, caps, hasCaps := strings.Cut(l, "\x00")
		if hasCaps != (i == 0) {
			return nil, errors.New("capabilities not on the first line alone")
		}
		f := strings.Split(ref, " ")
		if len(f) != 2 || !isOID(f[0]) || f[1] == "" {
			return nil, errors.New("bad ref line")
		}
		if hasCaps {
			var kept []string
			for _, c := range strings.Fields(caps) {
				if knownCap(c, serverCaps) {
					kept = append(kept, c)
				}
			}
			ref += "\x00" + strings.Join(kept, " ")
		}
		out.WriteString(pktLine(ref))
	}
	out.WriteString("0000")
	return []byte(out.String()), nil
}

// isOID is a SHA-1 or SHA-256 object id in lower-case hex.
func isOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}
