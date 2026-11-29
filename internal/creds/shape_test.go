package creds

import (
	"strings"
	"testing"
)

// fakeLogin is a fake secret of a real one's shape: prefix, then
// base64url filler to n characters in all.
func fakeLogin(prefix string, n int) string {
	return prefix + strings.Repeat("Fq9_x-", n)[:n-len(prefix)]
}

func TestCheckLoginAccepts(t *testing.T) {
	for _, c := range []struct{ account, v string }{
		{"anthropic", fakeLogin("sk-ant-oat01-", 108)},
		{"anthropic", fakeLogin("sk-ant-api03-", 108)},
		{"anthropic", fakeLogin("sk-ant-oat01-", 140)}, // room to grow
		{"openai", fakeLogin("sk-proj-", 164)},
		{"openai", fakeLogin("sk-", 51)},
		{"github", "ghp_0123456789abcdefghij"}, // no shape rule: CheckSecret only
	} {
		if err := CheckLogin(c.account, c.v); err != nil {
			t.Errorf("%s %d chars: %v", c.account, len(c.v), err)
		}
	}
}

func TestCheckLoginRefuses(t *testing.T) {
	tok := fakeLogin("sk-ant-oat01-", 108)
	for _, c := range []struct {
		account, v, want string
	}{
		{"anthropic", tok[:93], "looks truncated: 93 characters"},
		{"anthropic", tok + strings.Repeat("A", 300), "too long"},
		{"anthropic", "\x1b[200~" + tok + "\x1b[201~", "control character"},
		{"anthropic", tok[:50] + " " + tok[50:], "white space"},
		{"anthropic", fakeLogin("sk-proj-", 108), "sk-ant-oat01-"},
		{"anthropic", fakeLogin("sk-ant-oat02-", 108), "sk-ant-api03-"},
		{"anthropic", tok[:60] + "!" + tok[61:], "character"},
		{"openai", fakeLogin("ak-", 60), "sk-"},
		{"openai", fakeLogin("sk-", 20), "looks truncated"},
	} {
		err := CheckLogin(c.account, c.v)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %q: %v, want it to say %q", c.account, c.want, err, c.want)
			continue
		}
		// Never echo the secret, nor a piece of it.
		if strings.Contains(err.Error(), c.v[4:20]) || strings.Contains(err.Error(), "Fq9_x") {
			t.Errorf("the refusal echoes the secret: %v", err)
		}
	}
}
