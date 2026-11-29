package preset

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/Mavergreen/brig/internal/creds"
	"github.com/Mavergreen/brig/internal/proxy"
)

// testHome is a guest user's home; the user takes the host's name.
const testHome = "/Users/someone"

func mustGet(t *testing.T, name string) Preset {
	t.Helper()
	p, ok := Get(name, testHome)
	if !ok {
		t.Fatalf("no preset %q", name)
	}
	return p
}

var names = []string{"claude", "codex", "pi"}

func TestPresetsHavePromptsOff(t *testing.T) {
	if a := mustGet(t, "claude").Argv; !slices.Contains(a, "--dangerously-skip-permissions") {
		t.Errorf("claude argv %v", a)
	}
	if a := mustGet(t, "codex").Argv; !slices.Contains(a, "--dangerously-bypass-approvals-and-sandbox") {
		t.Errorf("codex argv %v", a)
	}
	if a := mustGet(t, "pi").Argv; !slices.Equal(a, []string{"pi"}) {
		t.Errorf("pi argv %v", a)
	}
	for _, n := range names {
		p := mustGet(t, n)
		for _, f := range p.PromptsFlags {
			if !slices.Contains(p.Argv, f) {
				t.Errorf("%s: prompts flag %s not in argv", n, f)
			}
		}
	}
}

// jwtHas reports whether tok is JWT-shaped and its payload contains s.
func jwtHas(tok, s string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	return err == nil && strings.Contains(string(b), s)
}

// A placeholder has the shape of the real credential, so the agent
// takes the measured auth path, and names itself as a placeholder.
func TestSwapPresetsUsePlaceholder(t *testing.T) {
	prefixes := map[string]string{
		ProviderAnthropic + "/" + creds.KindToken:  "sk-ant-oat01-",
		ProviderAnthropic + "/" + creds.KindAPIKey: "sk-ant-api03-",
		ProviderOpenAI + "/" + creds.KindAPIKey:    "sk-",
	}
	for _, n := range names {
		p := mustGet(t, n)
		if p.Mode != Swap || len(p.Auth) == 0 {
			t.Fatalf("%s: mode %v, %d variants", n, p.Mode, len(p.Auth))
		}
		for _, a := range p.Auth {
			r, id := a.Route, n+" "+a.Provider+"/"+a.Kind
			want := "brig-placeholder-" + n
			if r.Real != "" || r.Source != nil || len(r.Paths) == 0 {
				t.Errorf("%s: real value preset or no paths", id)
			}
			if a.Kind == creds.KindOAuth {
				// A JWT, rebuilt at run time with the account's claims; the
				// route placeholder and the file marker stand for the same value.
				if !jwtHas(r.Placeholder, want) {
					t.Errorf("%s: placeholder %q is not a JWT naming %s", id, r.Placeholder, want)
				}
				if !slices.ContainsFunc(a.Files, func(f File) bool { return strings.Contains(f.Contents, AccessToken) }) {
					t.Errorf("%s: no file carries the %s marker", id, AccessToken)
				}
				continue
			}
			if !strings.Contains(r.Placeholder, want) || !strings.HasPrefix(r.Placeholder, prefixes[a.Provider+"/"+a.Kind]) {
				t.Errorf("%s: placeholder %q", id, r.Placeholder)
			}
			if !slices.Contains(mapValues(a.Env), r.Placeholder) {
				t.Errorf("%s: placeholder not in Env", id)
			}
		}
	}
}

func mapValues(m map[string]string) []string {
	var v []string
	for _, x := range m {
		v = append(v, x)
	}
	return v
}

func TestVariantsSubscriptionFirstThenAPIKey(t *testing.T) {
	want := map[string][]string{
		"claude": {"anthropic/token", "anthropic/apikey"},
		"codex":  {"chatgpt/oauth", "openai/apikey"},
		"pi":     {"anthropic/token", "anthropic/apikey", "chatgpt/oauth", "openai/apikey"},
	}
	for n, w := range want {
		var got []string
		for _, a := range mustGet(t, n).Auth {
			got = append(got, a.Provider+"/"+a.Kind)
		}
		if !slices.Equal(got, w) {
			t.Errorf("%s variants %v, want %v", n, got, w)
		}
	}
	a, ok := mustGet(t, "claude").Variant(ProviderAnthropic, creds.KindAPIKey)
	if !ok || a.Route.Header != "x-api-key" || a.Env["ANTHROPIC_API_KEY"] == "" {
		t.Errorf("claude api key variant %+v", a)
	}
	if _, ok := mustGet(t, "claude").Variant(ProviderOpenAI, creds.KindAPIKey); ok {
		t.Error("claude has an OpenAI variant")
	}
}

func TestEnvAndBaseURLs(t *testing.T) {
	c := mustGet(t, "claude")
	if c.Env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] != "1" {
		t.Errorf("claude env %v", c.Env)
	}
	for _, a := range c.Auth {
		if a.Env["ANTHROPIC_BASE_URL"] != "http://10.0.2.100:80/anthropic" {
			t.Errorf("claude %s env %v", a.Kind, a.Env)
		}
	}
	x := mustGet(t, "codex")
	sub := x.Auth[0]
	if sub.Env["CODEX_REFRESH_TOKEN_URL_OVERRIDE"] != "http://10.0.2.100:80"+sub.Tokens[0].Path {
		t.Errorf("codex env %v tokens %v", sub.Env, sub.Tokens)
	}
	if k := x.Auth[1]; k.Env["OPENAI_API_KEY"] != k.Route.Placeholder || k.Route.Prefix != "/openai/" ||
		!strings.Contains(k.Files[0].Contents, "http://10.0.2.100:80/openai/v1") {
		t.Errorf("codex api key variant %+v", k)
	}
	pi := mustGet(t, "pi")
	if pi.Env["PI_OFFLINE"] != "1" || pi.Env["PI_TELEMETRY"] != "0" {
		t.Errorf("pi env %v", pi.Env)
	}
	for _, p := range []Preset{c, x, pi} {
		if len(p.Allow) != 0 {
			t.Errorf("%s allows %v", p.Name, p.Allow)
		}
		files := slices.Clone(p.Files)
		for _, a := range p.Auth {
			files = append(files, a.Files...)
		}
		for _, f := range files {
			if !strings.HasPrefix(f.Path, testHome+"/") || f.Mode == 0 || f.Mode&0o077 != 0 {
				t.Errorf("%s file %s mode %o", p.Name, f.Path, f.Mode)
			}
		}
	}
	// Seeded so no first-run dialog waits for a keypress (PROVISIONAL).
	for _, a := range c.Auth {
		s := a.Files[0].Contents
		for _, w := range []string{"hasCompletedOnboarding", "bypassPermissionsModeAccepted", "hasTrustDialogAccepted", Workspace} {
			if !strings.Contains(s, w) {
				t.Errorf("claude %s .claude.json lacks %s", a.Kind, w)
			}
		}
	}
}

func TestSharedCredentialKeys(t *testing.T) {
	key := func(n, provider, kind string) string {
		a, _ := mustGet(t, n).Variant(provider, kind)
		return a.Key
	}
	if key("claude", ProviderAnthropic, creds.KindToken) != "anthropic" || key("pi", ProviderAnthropic, creds.KindToken) != "anthropic" ||
		key("claude", ProviderAnthropic, creds.KindAPIKey) != "anthropic" || key("pi", ProviderAnthropic, creds.KindAPIKey) != "anthropic" {
		t.Error("claude and pi must share the anthropic key")
	}
	if key("codex", ProviderChatGPT, creds.KindOAuth) != "chatgpt" || key("pi", ProviderChatGPT, creds.KindOAuth) != "chatgpt" {
		t.Error("codex and pi must share the chatgpt key")
	}
	if key("codex", ProviderOpenAI, creds.KindAPIKey) != "openai" || key("pi", ProviderOpenAI, creds.KindAPIKey) != "openai" {
		t.Error("codex and pi must share the openai key")
	}
}

func TestRoutesUseMeasuredPaths(t *testing.T) {
	eq := func(a, b proxy.Path) bool { return a.Path == b.Path && slices.Equal(a.Methods, b.Methods) }
	a, _ := mustGet(t, "claude").Variant(ProviderAnthropic, creds.KindToken)
	if !slices.EqualFunc(a.Route.Paths, proxy.AnthropicPaths(), eq) {
		t.Errorf("claude paths %v", a.Route.Paths)
	}
	c, _ := mustGet(t, "codex").Variant(ProviderOpenAI, creds.KindAPIKey)
	if !slices.EqualFunc(c.Route.Paths, proxy.CodexAPIKeyPaths(), eq) {
		t.Errorf("codex api key paths %v", c.Route.Paths)
	}
}

func TestGetReturnsIndependentCopies(t *testing.T) {
	a := mustGet(t, "claude")
	a.Env["X"] = "y"
	a.Argv[0] = "evil"
	a.Auth[0].Env["X"] = "y"
	a.Auth[0].Route.Paths[0].Path = "/evil"
	a.Auth[0].Files[0].Contents = "evil"
	b := mustGet(t, "claude")
	if _, ok := b.Env["X"]; ok || b.Argv[0] == "evil" || b.Auth[0].Env["X"] != "" ||
		b.Auth[0].Route.Paths[0].Path == "/evil" || b.Auth[0].Files[0].Contents == "evil" {
		t.Error("presets share state")
	}
}

func TestRunHasNoNetwork(t *testing.T) {
	p := Run([]string{"make", "test"})
	if len(p.Auth) != 0 || len(p.Allow) != 0 || p.GuestHome != "" || !slices.Equal(p.Argv, []string{"make", "test"}) {
		t.Errorf("%+v", p)
	}
}

func TestUnknownPreset(t *testing.T) {
	if _, ok := Get("x", testHome); ok {
		t.Error("Get(x) found")
	}
}

// Every guest path is under the home Get is given: none is fixed.
func TestPresetPathsFollowTheHome(t *testing.T) {
	for _, n := range []string{"claude", "codex", "pi"} {
		p, _ := Get(n, "/Users/another")
		if !strings.HasPrefix(p.GuestHome, "/Users/another/") {
			t.Errorf("%s GuestHome %s", n, p.GuestHome)
		}
		files := slices.Clone(p.Files)
		for _, a := range p.Auth {
			files = append(files, a.Files...)
		}
		for _, f := range files {
			if !strings.HasPrefix(f.Path, "/Users/another/") || strings.Contains(f.Path, testHome) {
				t.Errorf("%s file %s", n, f.Path)
			}
		}
	}
}
