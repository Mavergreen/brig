package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mavergreen/brig/internal/creds"
	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/preset"
)

func tempDirs(t *testing.T) paths.Dirs {
	r := t.TempDir()
	return paths.Dirs{Config: filepath.Join(r, "config"), State: filepath.Join(r, "state"), Data: filepath.Join(r, "data")}
}

func doLogin(t *testing.T, d paths.Dirs, in string, args ...string) (int, string) {
	t.Helper()
	var errb bytes.Buffer
	code := login(d, args, strings.NewReader(in), false, &errb)
	return code, errb.String()
}

func TestLoginSavesTheSecretFromStdin(t *testing.T) {
	d := tempDirs(t)
	const tok = "sk-ant-oat01-FAKE-not-a-real-token"
	code, msg := doLogin(t, d, tok+"\n", "anthropic")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, msg)
	}
	if strings.Contains(msg, tok) {
		t.Fatalf("output shows the secret: %q", msg)
	}
	got, err := creds.Load(d, "anthropic")
	if err != nil || got != tok {
		t.Fatalf("Load = %q, %v", got, err)
	}
	if k, _ := creds.Kind(d, "anthropic"); k != creds.KindToken {
		t.Fatalf("Kind = %q", k)
	}
}

func TestLoginOpenAIKey(t *testing.T) {
	d := tempDirs(t)
	if code, msg := doLogin(t, d, "sk-FAKE-openai-key-0123456789", "openai"); code != 0 {
		t.Fatalf("exit %d: %s", code, msg)
	}
	if k, _ := creds.Kind(d, "openai"); k != creds.KindAPIKey {
		t.Fatalf("Kind = %q", k)
	}
}

func TestLoginRefusesWhatCredsRefuses(t *testing.T) {
	d := tempDirs(t)
	for _, in := range []string{"", "short", "has white space in the middle"} {
		if code, _ := doLogin(t, d, in, "anthropic"); code == 0 {
			t.Errorf("login saved %q", in)
		}
	}
}

func TestLoginChatGPTTakesAnOAuthLogin(t *testing.T) {
	for name, in := range map[string]string{
		"brig's own": `{"type":"oauth","access":"FAKE-access-0123456789","refresh":"FAKE-refresh-0123456789"}`,
		"codex's auth.json": `{"auth_mode":"chatgpt","tokens":{"id_token":"FAKE-id-0123456789","access_token":"FAKE-access-0123456789",` +
			`"refresh_token":"FAKE-refresh-0123456789","account_id":"acct"},"last_refresh":"2026-11-28T00:00:00Z"}`,
	} {
		d := tempDirs(t)
		code, msg := doLogin(t, d, in, "chatgpt")
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", name, code, msg)
		}
		o, err := creds.LoadOAuth(d, "chatgpt")
		if err != nil || o.Access != "FAKE-access-0123456789" || o.Refresh != "FAKE-refresh-0123456789" {
			t.Fatalf("%s: LoadOAuth = %+v, %v", name, o, err)
		}
	}
}

func TestLoginChatGPTRefusesAPlainSecret(t *testing.T) {
	d := tempDirs(t)
	if code, _ := doLogin(t, d, "sk-FAKE-openai-key-0123456789", "chatgpt"); code == 0 {
		t.Fatal("chatgpt took a plain secret")
	}
}

func TestLoginKeyRefusesJSON(t *testing.T) {
	d := tempDirs(t)
	if code, _ := doLogin(t, d, `{"type":"oauth","access":"FAKE-access-0123456789","refresh":"FAKE-refresh-0123456789"}`, "anthropic"); code == 0 {
		t.Fatal("anthropic took an OAuth login")
	}
}

func TestLoginChatGPTAtATerminalSaysToPipe(t *testing.T) {
	d := tempDirs(t)
	var errb bytes.Buffer
	if code := login(d, []string{"chatgpt"}, strings.NewReader(""), true, &errb); code == 0 || !strings.Contains(errb.String(), "brig login chatgpt <") {
		t.Fatalf("exit %d: %q", code, errb.String())
	}
}

func TestLoginUsage(t *testing.T) {
	d := tempDirs(t)
	for _, args := range [][]string{nil, {"nobody"}, {"anthropic", "extra"}} {
		if code, _ := doLogin(t, d, "sk-ant-oat01-FAKE-not-a-real-token", args...); code != 2 {
			t.Errorf("args %q: exit %d, want 2", args, code)
		}
	}
}

// Ruling R30: a preset with one login stores under it.
func TestLoginClaudeStoresUnderAnthropic(t *testing.T) {
	d := tempDirs(t)
	code, msg := doLogin(t, d, "sk-ant-oat01-FAKE-not-a-real-token", "claude")
	if code != 0 || !strings.Contains(msg, "anthropic") {
		t.Fatalf("exit %d: %q", code, msg)
	}
	if got, err := creds.Load(d, preset.KeyAnthropic); err != nil || got != "sk-ant-oat01-FAKE-not-a-real-token" {
		t.Fatalf("anthropic login = %q, %v", got, err)
	}
	if _, err := creds.Kind(d, "claude"); err == nil {
		t.Fatal("a login was saved under the preset's name")
	}
}

// Ruling R30: a preset with more than one login refuses, in one line
// naming each.
func TestLoginAmbiguousPresetNamesItsLogins(t *testing.T) {
	for _, c := range []struct {
		name string
		keys []string
	}{
		{"codex", []string{"chatgpt", "openai"}},
		{"pi", []string{"anthropic", "chatgpt", "openai"}},
	} {
		d := tempDirs(t)
		code, msg := doLogin(t, d, "sk-ant-oat01-FAKE-not-a-real-token", c.name)
		if code != 2 || strings.Count(msg, "\n") != 1 {
			t.Fatalf("%s: exit %d: %q", c.name, code, msg)
		}
		for _, k := range c.keys {
			if !strings.Contains(msg, "brig login "+k) {
				t.Errorf("%s: %q doesn't name %s", c.name, msg, k)
			}
			if _, err := creds.Kind(d, k); err == nil {
				t.Errorf("%s: a %s login was saved", c.name, k)
			}
		}
		if _, err := creds.Kind(d, c.name); err == nil {
			t.Fatalf("%s: a login was saved under the preset's name", c.name)
		}
	}
}

func TestLoginFallbackExplains(t *testing.T) {
	p, _ := preset.Get("claude", "/Users/someone")
	p.Mode = preset.Fallback
	if k, msg := presetKey(p); k != "" || !strings.Contains(msg, "inside each session") {
		t.Fatalf("key %q, advice %q", k, msg)
	}
}
