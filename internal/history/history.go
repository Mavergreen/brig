// Package history copies one session from brig's own history of an agent
// for a folder (<State>/history/<agent>/<folder key>/, which the guest
// writes) into the user's real host history, on request.
//
// The history is untrusted input: the session id is validated, the
// source is opened without following a symlink and must be a regular file
// of bounded size, and the target is written to a temp file and linked into
// place without overwriting. Anything odd is refused in one line.
package history

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Mavergreen/brig/internal/image"
	"github.com/Mavergreen/brig/internal/paths"
)

// MaxSession bounds a session file brig copies.
const MaxSession = 256 << 20

// guestUser is the guest user's name; tests replace it.
var guestUser = func() string { return image.HostGuestUser(user.Current, io.Discard) }

// nameRE bounds a whole pi or codex file name the guest chose: nothing in it
// can be a separator or a terminal escape.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,255}$`)

// maxEncoded is where Claude Code starts shortening project dir names:
// past it, a name is its first maxEncoded characters, "-" and a hash.
const maxEncoded = 200

// maxLine bounds one JSONL line.
const maxLine = 16 << 20

var idRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Agents are the agents with a history to teleport.
var Agents = []string{"claude", "codex", "pi"}

// ClaudeEncode names a folder as Claude Code names its project dir: every
// character that is not an ASCII letter or digit becomes "-" (one per
// UTF-16 unit, as in its JavaScript).
func ClaudeEncode(p string) string {
	var b strings.Builder
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r > 0xFFFF:
			b.WriteString("--")
		default:
			b.WriteByte('-')
		}
	}
	return b.String()
}

// ClaudeProject names a folder's project dir as Claude Code does: its
// ClaudeEncode, or past maxEncoded characters the first maxEncoded of them,
// "-" and claudeHash of the folder.
func ClaudeProject(p string) string {
	n := ClaudeEncode(p)
	if len(n) <= maxEncoded {
		return n
	}
	return n[:maxEncoded] + "-" + claudeHash(p)
}

// claudeHash is Claude Code's short string hash: Java's String.hashCode
// over the UTF-16 units, its absolute value in base 36.
func claudeHash(p string) string {
	var h int32
	for _, u := range utf16.Encode([]rune(p)) {
		h = h*31 + int32(u)
	}
	a := int64(h)
	if a < 0 {
		a = -a
	}
	return strconv.FormatInt(a, 36)
}

// piEncode names a folder as pi names its session dir: the path without
// its leading separator, separators and colons as "-", wrapped in "--".
func piEncode(p string) string {
	if len(p) > 0 && (p[0] == '/' || p[0] == '\\') { // one, as pi does
		p = p[1:]
	}
	p = strings.NewReplacer("/", "-", "\\", "-", ":", "-").Replace(p)
	return "--" + p + "--"
}

// location is one session file: where it is, relative to the history dir
// and to the host's agent home.
type location struct {
	histRoot string // <State>/history/<agent>/<folder key>
	rel      string // source path under histRoot
	hostRel  string // target path under hostRoot
	hostRoot string // ~/.claude, ~/.codex, ~/.pi/agent
}

func hostHome() (string, error) {
	h := os.Getenv("HOME")
	if h == "" || !filepath.IsAbs(h) {
		return "", errors.New("history: HOME is not set to an absolute path")
	}
	return h, nil
}

func guestWork(hostFolder string) (string, error) {
	hostFolder = filepath.Clean(hostFolder)
	base := filepath.Base(hostFolder)
	if !filepath.IsAbs(hostFolder) || base == "/" || base == "." {
		return "", fmt.Errorf("history: %q is not a folder brig mounts", hostFolder)
	}
	return image.GuestHome(guestUser()) + "/work/" + base, nil
}

func hostRoot(home, agent string) (string, error) {
	switch agent {
	case "claude":
		return filepath.Join(home, ".claude"), nil
	case "codex":
		return filepath.Join(home, ".codex"), nil
	case "pi":
		return filepath.Join(home, ".pi", "agent"), nil
	}
	return "", fmt.Errorf("history: no history for agent %q (claude, codex or pi)", agent)
}

// sessions finds the session files of agent for hostFolder; id "" means all.
func sessions(d paths.Dirs, agent, id, hostFolder string) ([]location, error) {
	home, err := hostHome()
	if err != nil {
		return nil, err
	}
	hr, err := hostRoot(home, agent)
	if err != nil {
		return nil, err
	}
	work, err := guestWork(hostFolder)
	if err != nil {
		return nil, err
	}
	root, err := Dir(d.State, agent, hostFolder)
	if err != nil {
		return nil, err
	}
	var out []location
	add := func(rel, hostRel string) {
		out = append(out, location{histRoot: root, rel: rel, hostRel: hostRel, hostRoot: hr})
	}
	switch agent {
	case "claude":
		src := filepath.Join("projects", ClaudeProject(work))
		dst := filepath.Join("projects", ClaudeProject(hostFolder))
		for _, n := range realNames(root, src, false) {
			if s, ok := strings.CutSuffix(n, ".jsonl"); ok && idRE.MatchString(s) && (id == "" || s == id) {
				add(filepath.Join(src, n), filepath.Join(dst, n))
			}
		}
	case "pi":
		src := filepath.Join("sessions", piEncode(work))
		dst := filepath.Join("sessions", piEncode(hostFolder))
		for _, n := range realNames(root, src, false) {
			if !strings.HasSuffix(n, ".jsonl") || !nameRE.MatchString(n) {
				continue
			}
			s := strings.TrimSuffix(n, ".jsonl")
			if i := strings.LastIndex(s, "_"); i >= 0 && idRE.MatchString(s[i+1:]) && (id == "" || s[i+1:] == id) {
				add(filepath.Join(src, n), filepath.Join(dst, n))
			}
		}
	case "codex":
		walkDated(root, func(rel string) {
			n := filepath.Base(rel)
			s, ok := strings.CutSuffix(n, ".jsonl")
			if !ok || !strings.HasPrefix(s, "rollout-") || !nameRE.MatchString(n) {
				return
			}
			if id != "" && !strings.HasSuffix(s, "-"+id) {
				return
			}
			add(rel, rel)
		})
	}
	return out, nil
}

// realNames lists the regular files (dirs, if dirs) named in root/rel,
// not following symlinks; none if rel is not a real directory path.
func realNames(root, rel string, dirs bool) []string {
	p := root
	for _, c := range strings.Split(rel, string(filepath.Separator)) {
		p = filepath.Join(p, c)
		if fi, err := os.Lstat(p); err != nil || !fi.IsDir() {
			return nil
		}
	}
	es, err := os.ReadDir(p)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range es {
		if e.Type().IsDir() == dirs && (dirs || e.Type().IsRegular()) {
			out = append(out, e.Name())
		}
	}
	return out
}

var numRE = regexp.MustCompile(`^[0-9]{2,4}$`)

// walkDated calls f with each file under root/sessions/YYYY/MM/DD.
func walkDated(root string, f func(rel string)) {
	var rec func(rel string, depth int)
	rec = func(rel string, depth int) {
		if depth == 3 {
			for _, n := range realNames(root, rel, false) {
				f(filepath.Join(rel, n))
			}
			return
		}
		for _, n := range realNames(root, rel, true) {
			if numRE.MatchString(n) {
				rec(filepath.Join(rel, n), depth+1)
			}
		}
	}
	rec("sessions", 0)
}

// openSource opens rel under root without following any symlink, and
// checks it is a regular file within the cap.
func openSource(root, rel string) (*os.File, error) {
	f, err := openBeneath(root, rel)
	if err != nil {
		return nil, fmt.Errorf("history: refusing %s: cannot open it without following a link (%v)", filepath.Join(root, rel), err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("history: refusing %s: not a regular file", f.Name())
	}
	if fi.Size() > MaxSession {
		f.Close()
		return nil, fmt.Errorf("history: refusing %s: larger than %d bytes", f.Name(), MaxSession)
	}
	return f, nil
}

// mkdirAll is os.MkdirAll with 0700, returning the dirs it made, deepest
// first, so a refusal can take them away again.
func mkdirAll(dir string) (created []string, err error) {
	for p := dir; ; p = filepath.Dir(p) {
		if _, err := os.Stat(p); err == nil || p == filepath.Dir(p) {
			break
		}
		created = append(created, p)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return created, err
	}
	return created, nil
}

// Teleport copies one session of agent from the folder's history into
// the user's real history, as the session of hostFolder, rewriting each
// "cwd" at or under the guest work path to hostFolder. It never overwrites.
func Teleport(d paths.Dirs, agent, sessionID, hostFolder string, out io.Writer) error {
	if !idRE.MatchString(sessionID) {
		return fmt.Errorf("history: refusing session id %q: only letters, digits, _ and - are allowed", sessionID)
	}
	locs, err := sessions(d, agent, sessionID, hostFolder)
	if err != nil {
		return err
	}
	if len(locs) == 0 {
		return fmt.Errorf("history: no %s session %s for %s (try brig teleport --list)", agent, sessionID, hostFolder)
	}
	if len(locs) > 1 {
		return fmt.Errorf("history: %d %s sessions match %s; refusing to guess", len(locs), agent, sessionID)
	}
	work, _ := guestWork(hostFolder)
	l := locs[0]
	src := filepath.Join(l.histRoot, l.rel)
	dst := filepath.Join(l.hostRoot, l.hostRel)
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("history: %s already exists; not overwriting it (from %s)", dst, src)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("history: %s: %w", dst, err)
	}
	if agent == "codex" {
		cwd, err := codexCwd(l)
		if err != nil {
			return fmt.Errorf("history: refusing %q: %v", src, err)
		}
		if _, ok := underWork(cwd, work); !ok {
			return fmt.Errorf("history: refusing codex session %s: it belongs to the guest folder %q, not %s (run brig teleport there)", sessionID, cwd, hostFolder)
		}
	}
	f, err := openSource(l.histRoot, l.rel)
	if err != nil {
		return err
	}
	defer f.Close()
	created, err := mkdirAll(filepath.Dir(dst))
	if err != nil {
		return fmt.Errorf("history: %w", err)
	}
	ok := false
	defer func() { // a refusal leaves no dirs this run made
		if !ok {
			for _, c := range created {
				os.Remove(c)
			}
		}
	}()
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".brig-*")
	if err != nil { // 0600, O_EXCL
		return fmt.Errorf("history: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := rewrite(io.LimitReader(f, MaxSession+1), tmp, work, hostFolder, src); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), dst); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("history: %s already exists; not overwriting it (from %s)", dst, src)
		}
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.EMLINK) {
			return fmt.Errorf("history: %s is on a filesystem without hard links, which teleport needs to avoid overwriting (%v)", filepath.Dir(dst), err)
		}
		return fmt.Errorf("history: %w", err)
	}
	ok = true
	fmt.Fprintf(out, "teleported %s\n  from %s\n  to   %s\n", sessionID, src, dst)
	return nil
}

// rewrite copies the JSON lines of r to w with each "cwd" string at or
// under guest changed to host. A line that is not JSON, or a cwd that
// climbs out of guest with "..", is refused.
func rewrite(r io.Reader, w io.Writer, guest, host, name string) error {
	br := bufio.NewReaderSize(r, 1<<20)
	var n int64
	for ln := 1; ; ln++ {
		line, err := readLine(br)
		if errors.Is(err, errLongLine) {
			return fmt.Errorf("history: refusing %s: line %d is longer than %d bytes", name, ln, maxLine)
		}
		n += int64(len(line))
		if n > MaxSession {
			return fmt.Errorf("history: refusing %s: larger than %d bytes", name, MaxSession)
		}
		if len(line) > 0 {
			body, nl := bytes.TrimSuffix(line, []byte("\n")), len(line) > 0 && line[len(line)-1] == '\n'
			nb, err := rewriteLine(body, guest, host)
			if err != nil {
				return fmt.Errorf("history: refusing %s: line %d: %v", name, ln, err)
			}
			if nl {
				nb = append(nb, '\n')
			}
			if _, err := w.Write(nb); err != nil {
				return err
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

var errLongLine = errors.New("line too long")

// readLine is ReadBytes('\n') that gives up on a line over maxLine.
func readLine(br *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > maxLine {
			return nil, errLongLine
		}
		if err != bufio.ErrBufferFull {
			return line, err
		}
	}
}

// rewriteLine copies b, changing each "cwd". A changed line is re-encoded,
// not edited in place: its keys come out sorted and U+2028/9 and invalid
// UTF-8 are normalised, so the copy is not byte-exact for those lines.
// (Lines with no cwd to change are copied byte for byte.) Resume reads
// JSON, so it does not care.
func rewriteLine(b []byte, guest, host string) ([]byte, error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return b, nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errors.New("not JSON")
	}
	if dec.More() {
		return nil, errors.New("not one JSON value")
	}
	changed, err := rewriteCwd(v, guest, host)
	if err != nil {
		return nil, err
	}
	if !changed {
		return b, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// underWork says whether s is the guest work path or below it, and the
// remainder ("" or "/sub/dir").
func underWork(s, work string) (string, bool) {
	rest, ok := strings.CutPrefix(s, work)
	if ok && rest != "" && rest[0] != '/' {
		return "", false // /Users/u/work/proj-other
	}
	return rest, ok
}

// codexCwd is the cwd in the session_meta of the codex session at l.
func codexCwd(l location) (string, error) {
	f, err := openSource(l.histRoot, l.rel)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 4<<20))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for i := 0; i < 50 && sc.Scan(); i++ {
		var m struct {
			Type    string `json:"type"`
			Payload struct {
				Cwd string `json:"cwd"`
			} `json:"payload"`
		}
		if json.Unmarshal(sc.Bytes(), &m) == nil && m.Type == "session_meta" {
			return m.Payload.Cwd, nil
		}
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		return "", errors.New("a line before its session_meta cwd is longer than the 1 MiB brig reads")
	}
	return "", errors.New("no session_meta cwd in its first 50 lines")
}

func rewriteCwd(v any, guest, host string) (bool, error) {
	changed := false
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if s, ok := x.(string); ok && k == "cwd" {
				rest, under := underWork(s, guest)
				if !under {
					continue
				}
				for _, c := range strings.Split(rest, "/") {
					if c == ".." {
						return false, fmt.Errorf("cwd %q climbs out of the work folder", s)
					}
				}
				t[k] = host + rest
				changed = true
				continue
			}
			c, err := rewriteCwd(x, guest, host)
			if err != nil {
				return false, err
			}
			changed = changed || c
		}
	case []any:
		for _, x := range t {
			c, err := rewriteCwd(x, guest, host)
			if err != nil {
				return false, err
			}
			changed = changed || c
		}
	}
	return changed, nil
}

// List says, one per line, the brig sessions of agent for hostFolder:
// id, time and first prompt, newest first.
func List(d paths.Dirs, agent, hostFolder string, out io.Writer) error {
	locs, err := sessions(d, agent, "", hostFolder)
	if err != nil {
		return err
	}
	type row struct {
		id     string
		t      time.Time
		prompt string
	}
	var rows []row
	work, _ := guestWork(hostFolder)
	for _, l := range locs {
		if agent == "codex" {
			if cwd, err := codexCwd(l); err != nil {
				continue
			} else if _, ok := underWork(cwd, work); !ok {
				continue
			}
		}
		f, err := openSource(l.histRoot, l.rel)
		if err != nil {
			fmt.Fprintln(out, err)
			continue
		}
		fi, _ := f.Stat()
		rows = append(rows, row{sessionIDOf(agent, filepath.Base(l.rel)), fi.ModTime(), firstPrompt(f)})
		f.Close()
	}
	if len(rows) == 0 {
		fmt.Fprintf(out, "no brig %s sessions for %s\n", agent, hostFolder)
		return nil
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].t.After(rows[j].t) })
	for _, r := range rows {
		fmt.Fprintf(out, "%s  %s  %s\n", r.id, r.t.Local().Format("2006-01-02 15:04"), r.prompt)
	}
	return nil
}

func sessionIDOf(agent, name string) string {
	s := strings.TrimSuffix(name, ".jsonl")
	switch agent {
	case "pi":
		return s[strings.LastIndex(s, "_")+1:]
	case "codex":
		// rollout-<yyyy-mm-ddThh-mm-ss>-<uuid>: the uuid is the last five groups.
		parts := strings.Split(s, "-")
		if len(parts) >= 5 {
			return strings.Join(parts[len(parts)-5:], "-")
		}
	}
	return s
}

// firstPrompt is the first user text in the file's first lines, made safe
// to print (the guest wrote it), or "".
func firstPrompt(f *os.File) string {
	sc := bufio.NewScanner(io.LimitReader(f, 4<<20))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for i := 0; i < 200 && sc.Scan(); i++ {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		if s := userText(m); s != "" {
			return printable(s, 70)
		}
	}
	return ""
}

func userText(m map[string]any) string {
	if p, ok := m["payload"].(map[string]any); ok { // codex
		if p["role"] == "user" {
			return textOf(p["content"])
		}
		return ""
	}
	msg, ok := m["message"].(map[string]any)
	if !ok || msg["role"] != "user" {
		return ""
	}
	return textOf(msg["content"])
}

func textOf(c any) string {
	switch t := c.(type) {
	case string:
		return t
	case []any:
		for _, x := range t {
			if m, ok := x.(map[string]any); ok {
				if s, ok := m["text"].(string); ok && s != "" {
					return s
				}
			}
		}
	}
	return ""
}

func printable(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			r = ' '
		}
		if n++; n > max {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
