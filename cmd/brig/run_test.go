package main

import (
	"slices"
	"strings"
	"testing"
)

func TestParseRunArgs(t *testing.T) {
	for _, c := range []struct {
		args  []string
		name  string
		rest  []string
		check func(runFlags) bool
	}{
		{[]string{"claude", "--resume", "x"}, "claude", []string{"--resume", "x"}, func(f runFlags) bool { return !f.keep }},
		{[]string{"--keep", "--screen", "codex", "--keep"}, "codex", []string{"--keep"}, func(f runFlags) bool { return f.keep && f.screen }},
		{[]string{"--allow", "a.com:443,b.org:443", "run", "curl", "-sI", "https://a.com"}, "run", []string{"curl", "-sI", "https://a.com"},
			func(f runFlags) bool { return slices.Equal(f.allow, []string{"a.com:443", "b.org:443"}) }},
		{[]string{"--allow=a.com:443", "--prompts", "pi"}, "pi", nil, func(f runFlags) bool { return f.prompts && len(f.allow) == 1 }},
		{[]string{"--clone", "--forge", "--gui", "run", "true"}, "run", []string{"true"}, func(f runFlags) bool { return f.clone && f.forge && f.gui }},
		{[]string{"run", "--keep", "--allow", "x.com:443", "sh", "-c", "--keep"}, "run", []string{"sh", "-c", "--keep"},
			func(f runFlags) bool { return f.keep && len(f.allow) == 1 }},
		{[]string{"run"}, "run", nil, func(runFlags) bool { return true }},
	} {
		f, name, rest, err := parseRunArgs(c.args)
		if err != nil || name != c.name || !slices.Equal(rest, c.rest) || !c.check(f) {
			t.Errorf("%q: %+v %q %q %v", c.args, f, name, rest, err)
		}
	}
	for _, bad := range [][]string{{}, {"--keep"}, {"--bogus", "claude"}, {"--allow"}, {"--allow", "", "run", "x"}} {
		if _, _, _, err := parseRunArgs(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestSessionUsageNamesPresets(t *testing.T) {
	for _, w := range []string{"claude", "codex", "pi", "brig run", "--allow"} {
		if !strings.Contains(usage, w) {
			t.Errorf("usage lacks %q", w)
		}
	}
}
