package main

import (
	"errors"
	"fmt"
	"strings"
)

// runFlags are the flags before the preset name.
type runFlags struct {
	clone, keep, screen, gui, forge, prompts bool
	allow                                    []string
}

// parseRunArgs splits `[flags] <preset> [args...]` and
// `run [flags] CMD [args...]` (flags before "run" too). Everything after
// the preset, or after run's flags, goes to the command unchanged.
func parseRunArgs(args []string) (f runFlags, name string, rest []string, err error) {
	i, err := f.parse(args, 0)
	if err != nil {
		return f, "", nil, err
	}
	if i == len(args) {
		return f, "", nil, errors.New("no preset: claude, codex, pi or run")
	}
	name = args[i]
	if name == "run" {
		if i, err = f.parse(args, i+1); err != nil {
			return f, "", nil, err
		}
		i--
	}
	if i+1 < len(args) {
		rest = args[i+1:]
	}
	return f, name, rest, nil
}

// parse reads the flags from args[i:] and returns where they end.
func (f *runFlags) parse(args []string, i int) (int, error) {
	for ; i < len(args) && strings.HasPrefix(args[i], "--"); i++ {
		a := args[i]
		switch {
		case a == "--clone":
			f.clone = true
		case a == "--keep":
			f.keep = true
		case a == "--screen":
			f.screen = true
		case a == "--gui":
			f.gui = true
		case a == "--forge":
			f.forge = true
		case a == "--prompts":
			f.prompts = true
		case a == "--allow" || strings.HasPrefix(a, "--allow="):
			v, ok := strings.CutPrefix(a, "--allow=")
			if !ok {
				if i+1 == len(args) {
					return i, errors.New("--allow needs host:port[,host:port...]")
				}
				i++
				v = args[i]
			}
			for _, h := range strings.Split(v, ",") {
				if h == "" {
					return i, errors.New("--allow needs host:port[,host:port...]")
				}
				f.allow = append(f.allow, h)
			}
		default:
			return i, fmt.Errorf("unknown flag %s", a)
		}
	}
	return i, nil
}
