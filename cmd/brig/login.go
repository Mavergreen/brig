package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Mavergreen/brig/internal/creds"
	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/preset"
)

// The logins brig login stores: one per account (preset's Key*).
var loginKeys = []string{preset.KeyAnthropic, preset.KeyChatGPT, preset.KeyOpenAI}

const loginUsage = `usage: brig login <anthropic|chatgpt|openai|claude>

  anthropic  a claude setup-token token (sk-ant-oat...) or an Anthropic API key
  chatgpt    a ChatGPT login as JSON, on stdin: brig login chatgpt < auth.json
  openai     an OpenAI API key
  claude     the same as anthropic, the one login claude uses

codex and pi take more than one login: store each you have by its account.

The secret is read from stdin (not echoed at a terminal) and kept in
~/.config/brig/creds/, readable only by you. It never enters a VM.
`

// runLogin is `brig login` on the process's own stdin.
func runLogin(args []string, stderr io.Writer) int {
	d, err := paths.Resolve(os.Getenv)
	if err != nil {
		fmt.Fprintln(stderr, "brig login:", err)
		return 1
	}
	return login(d, args, os.Stdin, isTerminal(os.Stdin), stderr)
}

// login stores the secret in on as the named login. At a terminal it
// reads one line with echo off; otherwise all of in.
func login(d paths.Dirs, args []string, in io.Reader, tty bool, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprint(stderr, loginUsage)
		return 2
	}
	key := args[0]
	if !slices.Contains(loginKeys, key) {
		// Only the preset's logins matter here, not its guest paths.
		p, ok := preset.Get(key, "")
		if !ok {
			fmt.Fprint(stderr, loginUsage)
			return 2
		}
		k, advice := presetKey(p)
		if k == "" {
			fmt.Fprint(stderr, advice)
			return 2
		}
		key = k
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "brig login:", err)
		return 1
	}
	if key == preset.KeyChatGPT {
		if tty {
			fmt.Fprintln(stderr, "brig login: a ChatGPT login is JSON; give it on stdin: brig login chatgpt < auth.json")
			return 1
		}
		b, err := io.ReadAll(io.LimitReader(in, 1<<20))
		if err != nil {
			return fail(err)
		}
		o, err := parseOAuth(b)
		if err != nil {
			return fail(err)
		}
		if err := creds.SaveOAuth(d, key, o); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stderr, "brig login: saved the %s login (%s)\n", key, creds.KindOAuth)
		return 0
	}
	secret, err := readSecret(in, tty, stderr)
	if err != nil {
		return fail(err)
	}
	if strings.HasPrefix(strings.TrimSpace(secret), "{") {
		return fail(fmt.Errorf("the %s login is a token or an API key, not JSON", key))
	}
	// The account's shape, before anything is saved; never quoting it.
	if err := creds.CheckLogin(key, secret); err != nil {
		fmt.Fprintf(stderr, "brig login: the %s login %v; nothing was saved\n", key, err)
		return 1
	}
	if err := creds.Save(d, key, secret); err != nil {
		return fail(err)
	}
	kind, err := creds.Kind(d, key)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(stderr, "brig login: saved the %s login (%s)\n", key, kind)
	return 0
}

// presetKey is the one login a preset uses, which `brig login <preset>`
// stores; or, when there is not exactly one, "" and a line saying what
// to do instead.
func presetKey(p preset.Preset) (key, advice string) {
	if p.Mode == preset.Fallback {
		return "", "brig login: " + p.Name + " keeps no login on the host: you sign in inside each session.\n"
	}
	var keys []string
	for _, a := range p.Auth {
		if !slices.Contains(keys, a.Key) {
			keys = append(keys, a.Key)
		}
	}
	if len(keys) == 1 {
		return keys[0], ""
	}
	cmds := make([]string, len(keys))
	for i, k := range keys {
		cmds[i] = "brig login " + k
	}
	return "", fmt.Sprintf("brig login: %s takes more than one login; store the one you have: %s\n", p.Name, strings.Join(cmds, " or "))
}

// parseOAuth reads brig's own OAuth JSON (creds' format) or codex's
// ~/.codex/auth.json.
func parseOAuth(b []byte) (creds.OAuth, error) {
	var f struct {
		Type    string    `json:"type"`
		Access  string    `json:"access"`
		Refresh string    `json:"refresh"`
		IDToken string    `json:"id_token"`
		Expires time.Time `json:"expires"`
		Tokens  *struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
			IDToken string `json:"id_token"`
		} `json:"tokens"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&f); err != nil {
		return creds.OAuth{}, fmt.Errorf("a ChatGPT login is JSON: %v", err)
	}
	switch {
	case f.Tokens != nil:
		return creds.OAuth{Access: f.Tokens.Access, Refresh: f.Tokens.Refresh, IDToken: f.Tokens.IDToken}, nil
	case f.Type == "oauth":
		return creds.OAuth{Access: f.Access, Refresh: f.Refresh, IDToken: f.IDToken, Expires: f.Expires}, nil
	}
	return creds.OAuth{}, fmt.Errorf(`a ChatGPT login is codex's auth.json or {"type":"oauth","access":…,"refresh":…}`)
}

// readSecret reads one line at a terminal, echo off; otherwise all of in.
func readSecret(in io.Reader, tty bool, stderr io.Writer) (string, error) {
	if !tty {
		b, err := io.ReadAll(io.LimitReader(in, 1<<20))
		return string(b), err
	}
	fmt.Fprint(stderr, "secret (not shown): ")
	f, ok := in.(*os.File)
	if ok {
		if restore, err := echoOff(int(f.Fd())); err == nil {
			defer restore()
		} else {
			return "", fmt.Errorf("could not turn the terminal's echo off: %v", err)
		}
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return line, nil
}
