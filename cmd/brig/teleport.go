package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Mavergreen/brig/internal/history"
	"github.com/Mavergreen/brig/internal/paths"
)

const teleportUsage = `usage: brig teleport [--agent claude|codex|pi] <session-id>
       brig teleport [--agent claude|codex|pi] --list

Copies one session of brig's own history for this folder into your real
agent history (~/.claude, ~/.codex or ~/.pi), so the host agent can resume
it. It never overwrites.
`

// runTeleport is `brig teleport`.
func runTeleport(args []string, stdout, stderr io.Writer) int {
	agent, list, id := "claude", false, ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--list":
			list = true
		case a == "--agent" && i+1 < len(args):
			i++
			agent = args[i]
		case strings.HasPrefix(a, "--agent="):
			agent = strings.TrimPrefix(a, "--agent=")
		case strings.HasPrefix(a, "-") || id != "":
			fmt.Fprint(stderr, teleportUsage)
			return 2
		default:
			id = a
		}
	}
	if !slices.Contains(history.Agents, agent) || list == (id != "") {
		fmt.Fprint(stderr, teleportUsage)
		return 2
	}
	d, err := paths.Resolve(os.Getenv)
	if err != nil {
		fmt.Fprintln(stderr, "brig teleport:", err)
		return 1
	}
	folder, err := os.Getwd()
	if err == nil { // the folder as a session resolves it: Abs of the working dir
		folder, err = filepath.Abs(folder)
	}
	if err != nil {
		fmt.Fprintln(stderr, "brig teleport:", err)
		return 1
	}
	history.NoteOlderLayout(d.State, agent, stderr)
	if list {
		err = history.List(d, agent, folder, stdout)
	} else {
		err = history.Teleport(d, agent, id, folder, stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, "brig teleport:", err)
		return 1
	}
	return 0
}
