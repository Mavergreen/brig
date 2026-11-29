package creds

import (
	"fmt"
	"strings"
	"unicode"
)

// loginShape is what a login for one account looks like: one of its
// prefixes, then base64url characters, at a plausible length.
type loginShape struct {
	prefixes []string
	forms    string // the accepted forms, for a refusal
	min, max int
	expect   string // the usual length, for a refusal
}

// loginShapes are the accounts brig knows the shape of (R36). A real
// `claude setup-token` token and an Anthropic API key are both 108
// characters (sk-ant-oat01- or sk-ant-api03-, then 95); the range leaves
// room for either to grow. OpenAI keys are sk-, sk-proj- or sk-svcacct-
// and run from 51 to about 170 characters.
var loginShapes = map[string]loginShape{
	"anthropic": {
		prefixes: []string{"sk-ant-oat01-", "sk-ant-api03-"},
		forms:    "a claude setup-token token (sk-ant-oat01-…) or an Anthropic API key (sk-ant-api03-…)",
		min:      100, max: 256, expect: "about 108",
	},
	"openai": {
		prefixes: []string{"sk-"},
		forms:    "an OpenAI API key (sk-…)",
		min:      40, max: 256, expect: "at least 40",
	},
}

// CheckLogin says what is wrong with v as account's login, never quoting
// any of it: a control character (a terminal's paste markers included),
// white space inside it, a prefix the account doesn't use, a character
// no key has, or a length that looks truncated or too long. Surrounding
// white space is ignored, as Save trims it. An account without a known
// shape gets CheckSecret only.
func CheckLogin(account, v string) error {
	v = strings.TrimSpace(v)
	if strings.ContainsFunc(v, unicode.IsControl) {
		return fmt.Errorf("has a control character in it (pasted with the terminal's escape codes?)")
	}
	if strings.ContainsFunc(v, unicode.IsSpace) {
		return fmt.Errorf("has white space inside it")
	}
	sh, ok := loginShapes[account]
	if !ok {
		return CheckSecret(v)
	}
	found := false
	for _, p := range sh.prefixes {
		found = found || strings.HasPrefix(v, p)
	}
	if !found {
		return fmt.Errorf("is not %s", sh.forms)
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return fmt.Errorf("has a character no key has (keys are letters, digits, - and _)")
		}
	}
	switch n := len(v); {
	case n < sh.min:
		return fmt.Errorf("looks truncated: %d characters, expected %s", n, sh.expect)
	case n > sh.max:
		return fmt.Errorf("is too long: %d characters, expected %s", n, sh.expect)
	}
	return nil
}
