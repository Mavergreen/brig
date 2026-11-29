package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
)

const (
	forgeToken = "ghp_realforgetoken0123456789"
	zero40     = "0000000000000000000000000000000000000000"
	oidA       = "1111111111111111111111111111111111111111"
	oidB       = "2222222222222222222222222222222222222222"
)

var forgeBasic = base64.StdEncoding.EncodeToString([]byte("x-access-token:" + forgeToken))

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// pushBody is a receive-pack request: commands, flush, then pack bytes.
func pushBody(refs ...string) string {
	var b strings.Builder
	for i, ref := range refs {
		line := oidA + " " + oidB + " " + ref
		if i == 0 {
			line += "\x00report-status side-band-64k agent=git/2.43.0"
		}
		b.WriteString(pkt(line + "\n"))
	}
	b.WriteString("0000PACK\x00\x00\x00\x02fake-pack")
	return b.String()
}

func forgeSetup(t *testing.T) (string, *seen) {
	t.Helper()
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if r.URL.Query().Get("service") == "git-receive-pack" {
			w.Header().Set("Content-Type", "application/x-git-receive-pack-advertisement")
			fmt.Fprint(w, pkt("# service=git-receive-pack\n")+"0000"+pkt(oidA+" refs/heads/main\x00report-status push-options\n")+"0000")
			return
		}
		fmt.Fprintf(w, "ok %s", r.URL.Path)
	})
	h, _ := serve(t, Config{
		Forge:     &ForgeConfig{Upstream: srv.URL + "/owner/repo.git", Token: forgeToken, Branch: "brig/s1"},
		Transport: srv.Client().Transport,
	})
	return h, s
}

func TestForgeFetchPasses(t *testing.T) {
	h, s := forgeSetup(t)
	g := guest(h)
	resp := do(t, g, "GET", "http://10.0.2.100/forge/owner/repo.git/info/refs?service=git-upload-pack", nil, "Git-Protocol", "version=2")
	out := dump(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("info/refs: %d\n%s", resp.StatusCode, out)
	}
	r, _ := s.last()
	if r.URL.Path != "/owner/repo.git/info/refs" || r.URL.RawQuery != "service=git-upload-pack" {
		t.Errorf("upstream saw %s?%s", r.URL.Path, r.URL.RawQuery)
	}
	if r.Header.Get("Authorization") != "Basic "+forgeBasic || r.Header.Get("Git-Protocol") != "version=2" {
		t.Errorf("upstream headers %v", r.Header)
	}
	resp = do(t, g, "POST", "http://10.0.2.100/forge/owner/repo.git/git-upload-pack", strings.NewReader(pkt("command=ls-refs\n")+"0000"),
		"Content-Type", "application/x-git-upload-pack-request", "Authorization", "Basic Z3Vlc3Q6Z3Vlc3Q=")
	out = dump(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("upload-pack: %d\n%s", resp.StatusCode, out)
	}
	if r, _ := s.last(); r.Header.Get("Authorization") != "Basic "+forgeBasic {
		t.Errorf("the guest's Authorization reached upstream: %q", r.Header.Get("Authorization"))
	}
	noSecrets(t, "forge response", out, forgeToken, forgeBasic)
}

func TestForgePushOnlySessionBranch(t *testing.T) {
	h, s := forgeSetup(t)
	g := guest(h)
	url := "http://10.0.2.100/forge/owner/repo.git/git-receive-pack"

	resp := do(t, g, "GET", "http://10.0.2.100/forge/owner/repo.git/info/refs?service=git-receive-pack", nil)
	dump(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("receive-pack advertisement: %d", resp.StatusCode)
	}

	before := s.n()
	resp = do(t, g, "POST", url, strings.NewReader(pushBody("refs/heads/brig/s1")), "Content-Type", "application/x-git-receive-pack-request")
	dump(t, resp)
	if resp.StatusCode != 200 || s.n() != before+1 {
		t.Fatalf("push to the session branch: %d", resp.StatusCode)
	}
	if _, body := s.last(); string(body) != pushBody("refs/heads/brig/s1") {
		t.Fatalf("upstream got a changed body %q", body)
	}

	before = s.n()
	for _, refs := range [][]string{
		{"refs/heads/main"},
		{"refs/heads/brig/s1", "refs/heads/main"},
		{"refs/heads/main", "refs/heads/brig/s1"},
		{"refs/tags/v1"},
		{"refs/heads/brig/s1x"},
		{"refs/heads/brig/s1/x"},
	} {
		resp := do(t, g, "POST", url, strings.NewReader(pushBody(refs...)))
		out := dump(t, resp)
		if resp.StatusCode != 403 || !strings.Contains(out, "refs/heads/brig/s1") {
			t.Errorf("push to %v: status %d, want 403 naming the branch:\n%s", refs, resp.StatusCode, out)
		}
	}
	if s.n() != before {
		t.Fatalf("refused pushes reached upstream")
	}
}

func TestForgeGzipPushChecked(t *testing.T) {
	h, s := forgeSetup(t)
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	io.WriteString(zw, pushBody("refs/heads/main"))
	zw.Close()
	resp := do(t, guest(h), "POST", "http://10.0.2.100/forge/owner/repo.git/git-receive-pack", bytes.NewReader(z.Bytes()), "Content-Encoding", "gzip")
	dump(t, resp)
	if resp.StatusCode != 403 || s.n() != 0 {
		t.Fatalf("gzip push to main: status %d, upstream %d", resp.StatusCode, s.n())
	}
	z.Reset()
	zw = gzip.NewWriter(&z)
	io.WriteString(zw, pushBody("refs/heads/brig/s1"))
	zw.Close()
	resp = do(t, guest(h), "POST", "http://10.0.2.100/forge/owner/repo.git/git-receive-pack", bytes.NewReader(z.Bytes()), "Content-Encoding", "gzip")
	dump(t, resp)
	if _, body := s.last(); resp.StatusCode != 200 || string(body) != pushBody("refs/heads/brig/s1") {
		t.Fatalf("gzip push to the branch: status %d, upstream body %q", resp.StatusCode, body)
	}
	resp = do(t, guest(h), "POST", "http://10.0.2.100/forge/owner/repo.git/git-receive-pack", strings.NewReader("x"), "Content-Encoding", "br")
	dump(t, resp)
	if resp.StatusCode != 403 {
		t.Fatalf("br push: status %d", resp.StatusCode)
	}
}

func TestForgeRefusesOtherPaths(t *testing.T) {
	h, s := forgeSetup(t)
	g := guest(h)
	for _, c := range []struct{ method, path string }{
		{"GET", "/forge/owner/other.git/info/refs?service=git-upload-pack"},
		{"GET", "/forge/owner/repo.git/info/refs"},
		{"GET", "/forge/owner/repo.git/info/refs?service=git-upload-archive"},
		{"GET", "/forge/owner/repo.git/info/refs?service=git-upload-pack&x=1"},
		{"GET", "/forge/owner/repo.git/HEAD"},
		{"GET", "/forge/owner/repo.git/git-receive-pack"},
		{"POST", "/forge/owner/repo.git/info/refs?service=git-upload-pack"},
		{"POST", "/forge/owner/repo.git/objects/info/packs"},
		{"POST", "/forge/owner/repo.git/git-upload-archive"},
	} {
		resp := do(t, g, c.method, "http://10.0.2.100"+c.path, strings.NewReader(""))
		dump(t, resp)
		if resp.StatusCode < 400 {
			t.Errorf("%s %s: status %d, want a refusal", c.method, c.path, resp.StatusCode)
		}
	}
	// Without .git, as an origin may be written.
	resp := do(t, g, "GET", "http://10.0.2.100/forge/owner/repo/info/refs?service=git-upload-pack", nil)
	dump(t, resp)
	if resp.StatusCode != 200 {
		t.Errorf("repo path without .git: status %d", resp.StatusCode)
	}
	if s.n() != 1 {
		t.Fatalf("upstream saw %d requests, want 1", s.n())
	}
}

func TestReadCommands(t *testing.T) {
	sha256A := strings.Repeat("a", 64)
	sha256Z := strings.Repeat("0", 64)
	caps := "\x00report-status side-band-64k quiet agent=git/2.43.0\n"
	upd := zero40 + " " + oidA + " refs/heads/x"
	for _, c := range []struct {
		name string
		in   string
		refs []string
		bad  bool
	}{
		{name: "one", in: pushBody("refs/heads/x"), refs: []string{"refs/heads/x"}},
		{name: "caps after NUL", in: pkt(upd+"\x00report-status-v2 atomic ofs-delta side-band object-format=sha1\n") + "0000PACK", refs: []string{"refs/heads/x"}},
		{name: "empty caps", in: pkt(upd+"\x00\n") + "0000PACK", refs: []string{"refs/heads/x"}},
		{name: "no LF", in: pkt(upd+"\x00agent=git/2.43.0") + "0000PACK", refs: []string{"refs/heads/x"}},
		{name: "two", in: pushBody("refs/heads/x", "refs/heads/y"), refs: []string{"refs/heads/x", "refs/heads/y"}},
		{name: "delete, no pack", in: pkt(oidA+" "+zero40+" refs/heads/x"+caps) + "0000", refs: []string{"refs/heads/x"}},
		{name: "sha256", in: pkt(sha256Z+" "+sha256A+" refs/heads/x\x00object-format=sha256\n") + "0000PACK", refs: []string{"refs/heads/x"}},
		{name: "shallow first", in: pkt("shallow "+oidA) + pkt(upd+caps) + "0000PACK", refs: []string{"refs/heads/x"}},
		{name: "probe: flush only", in: "0000", refs: nil},
		{name: "empty", in: "", bad: true},
		{name: "truncated header", in: "00", bad: true},
		{name: "truncated payload", in: "0040abc", bad: true},
		{name: "no flush", in: pkt(upd + caps), bad: true},
		{name: "bad hex", in: "zzzz", bad: true},
		{name: "short length", in: "0003", bad: true},
		{name: "delim", in: "0001", bad: true},
		{name: "push-cert", in: pkt("push-cert\x00caps\n") + pkt("certificate version 0.1\n") + "0000", bad: true},
		{name: "push-options capability", in: pkt(upd+"\x00report-status push-options\n") + "0000" + pkt("merge_request.create") + "0000PACK", bad: true},
		{name: "push-option lines without the capability", in: pkt(upd+caps) + "0000" + pkt("merge_request.target=main") + "0000PACK", bad: true},
		{name: "unknown capability", in: pkt(upd+"\x00report-status frobnicate\n") + "0000PACK", bad: true},
		{name: "session-id not advertised", in: pkt(upd+"\x00session-id=x\n") + "0000PACK", bad: true},
		{name: "unknown object format", in: pkt(upd+"\x00object-format=md5\n") + "0000PACK", bad: true},
		{name: "sha256 ids, sha1 format", in: pkt(sha256Z+" "+sha256A+" refs/heads/x"+caps) + "0000PACK", bad: true},
		{name: "sha1 ids, sha256 format", in: pkt(upd+"\x00object-format=sha256\n") + "0000PACK", bad: true},
		{name: "first command without NUL", in: pkt(upd+"\n") + "0000PACK", bad: true},
		{name: "update without a pack", in: pkt(upd+caps) + "0000", bad: true},
		{name: "pack without commands", in: "0000PACK", bad: true},
		{name: "garbage after flush", in: pkt(upd+caps) + "0000JUNK", bad: true},
		{name: "short garbage after flush", in: pkt(upd+caps) + "0000PA", bad: true},
		{name: "old and new both zero", in: pkt(zero40+" "+zero40+" refs/heads/x"+caps) + "0000", bad: true},
		{name: "bad oid", in: pkt("abc "+oidA+" refs/heads/x"+caps) + "0000PACK", bad: true},
		{name: "upper-case oid", in: pkt(zero40+" "+strings.ToUpper("abcdef")+oidA[6:]+" refs/heads/x"+caps) + "0000PACK", bad: true},
		{name: "mixed oid lengths", in: pkt(oidA+" "+sha256A+" refs/heads/x"+caps) + "0000PACK", bad: true},
		{name: "two fields", in: pkt(oidA+" refs/heads/x"+caps) + "0000PACK", bad: true},
		{name: "four fields", in: pkt(oidA+" "+oidB+" refs/heads/x extra"+caps) + "0000PACK", bad: true},
		{name: "NUL in a later command", in: pkt(upd+caps) + pkt(zero40+" "+oidA+" refs/heads/main\x00refs/heads/x\n") + "0000PACK", bad: true},
		{name: "shallow after a command", in: pkt(upd+caps) + pkt("shallow "+oidA) + "0000PACK", bad: true},
	} {
		for _, split := range []bool{false, true} {
			var r io.Reader = strings.NewReader(c.in)
			if split {
				r = iotest.OneByteReader(r) // every pkt-line split across reads
			}
			raw, refs, err := readCommands(r)
			if c.bad {
				if err == nil {
					t.Errorf("%s (split %v): accepted, refs %v", c.name, split, refs)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s (split %v): %v", c.name, split, err)
				continue
			}
			if fmt.Sprint(refs) != fmt.Sprint(c.refs) {
				t.Errorf("%s (split %v): refs %v, want %v", c.name, split, refs, c.refs)
			}
			if !strings.HasPrefix(c.in, string(raw)) {
				t.Errorf("%s (split %v): raw %q is not the start of the request", c.name, split, raw)
			}
		}
	}
}

func TestForgePushOptionsRefused(t *testing.T) {
	h, s := forgeSetup(t)
	upd := oidA + " " + oidB + " refs/heads/brig/s1"
	for _, body := range []string{
		pkt(upd+"\x00report-status push-options\n") + "0000" + pkt("merge_request.create") + pkt("merge_request.target=main") + "0000PACK",
		pkt(upd+"\x00report-status\n") + "0000" + pkt("merge_request.target=main") + "0000PACK",
	} {
		resp := do(t, guest(h), "POST", "http://10.0.2.100/forge/owner/repo.git/git-receive-pack", strings.NewReader(body))
		dump(t, resp)
		if resp.StatusCode != 403 {
			t.Errorf("push with options: status %d, want 403", resp.StatusCode)
		}
	}
	if s.n() != 0 {
		t.Fatal("a push with options reached upstream")
	}
}

func TestForgeAdvertisementFiltered(t *testing.T) {
	adv := func(first string) string {
		return pkt("# service=git-receive-pack\n") + "0000" + pkt(first) + pkt(oidB+" refs/heads/other\n") + "0000"
	}
	full := "report-status report-status-v2 delete-refs side-band-64k quiet atomic ofs-delta push-options push-cert=1700000000-abc session-id=x object-format=sha1 agent=git/github-g123 frobnicate"
	kept := "report-status report-status-v2 delete-refs side-band-64k quiet atomic ofs-delta object-format=sha1 agent=git/github-g123"
	var body string
	srv, s := upstream(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "application/x-git-receive-pack-advertisement")
		fmt.Fprint(w, body)
	})
	h, _ := serve(t, Config{
		Forge:     &ForgeConfig{Upstream: srv.URL + "/owner/repo.git", Token: forgeToken, Branch: "brig/s1"},
		Transport: srv.Client().Transport,
	})
	url := "http://10.0.2.100/forge/owner/repo.git/info/refs?service=git-receive-pack"
	for _, c := range []struct{ name, first, want string }{
		{"refs", oidA + " refs/heads/main\x00" + full + "\n", adv(oidA + " refs/heads/main\x00" + kept + "\n")},
		{"empty repo", zero40 + " capabilities^{}\x00" + full + "\n", adv(zero40 + " capabilities^{}\x00" + kept + "\n")},
	} {
		body = adv(c.first)
		resp := do(t, guest(h), "GET", url, nil, "Git-Protocol", "version=1")
		out, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(out) != c.want {
			t.Errorf("%s: status %d, advertisement\n%q\nwant\n%q", c.name, resp.StatusCode, out, c.want)
		}
		if r, _ := s.last(); r.Header.Get("Git-Protocol") != "" {
			t.Errorf("%s: Git-Protocol %q reached upstream for receive-pack", c.name, r.Header.Get("Git-Protocol"))
		}
	}
	for _, bad := range []string{
		"garbage",
		pkt("# service=git-upload-pack\n") + "0000" + pkt(oidA+" refs/heads/main\x00push-options\n") + "0000",
		pkt("# service=git-receive-pack\n") + "0000" + pkt("version 1\n") + pkt(oidA+" refs/heads/main\x00push-options\n") + "0000",
		pkt("# service=git-receive-pack\n") + "0000" + pkt(oidA+" refs/heads/main\x00push-options\n"),
		pkt("# service=git-receive-pack\n") + "0000" + pkt(oidA+" refs/heads/main\n") + "0000",
		pkt("# service=git-receive-pack\n") + "0000" + pkt(oidA+" refs/heads/main\x00quiet\n") + pkt(oidB+" refs/heads/x\x00push-options\n") + "0000",
	} {
		body = bad
		resp := do(t, guest(h), "GET", url, nil)
		out := dump(t, resp)
		if resp.StatusCode != 502 || strings.Contains(out, "push-options") {
			t.Errorf("advertisement %q: status %d, want 502:\n%s", bad, resp.StatusCode, out)
		}
	}
}

func TestReadCommandsBounded(t *testing.T) {
	line := pkt(zero40 + " " + oidA + " refs/heads/" + strings.Repeat("x", 900) + "\n")
	r := io.MultiReader(strings.NewReader(strings.Repeat(line, maxCommandBytes/len(line)+2)), strings.NewReader("0000"))
	if _, _, err := readCommands(r); err == nil {
		t.Fatal("an unbounded command list was accepted")
	}
}
