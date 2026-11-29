// Command brig runs a command or coding agent in a fresh Mac OS X 10.9 VM.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"
)

const usage = `usage: brig <command> [args]

  brig setup                 build the prepared 10.9 image (once, and after an upgrade)
  brig login <login>         store a login on the host: anthropic, chatgpt or openai
  brig teleport [--agent A] <id|--list>   copy a session into your real agent history
  brig [flags] claude [args...]   run Claude Code in a fresh VM on this folder
  brig [flags] codex [args...]    run Codex
  brig [flags] pi [args...]       run pi
  brig run [flags] CMD [args...]  run any command, with no network
  brig --version             print brig's version

Flags go before the agent; everything after it goes to the agent unchanged.

  --keep                keep the session dir (overlay and logs) and say where
  --screen              give the VM a screen, on VNC at the address printed
  --prompts             keep the agent's own permission prompts on
  --allow host:port,... let the VM open HTTPS tunnels to these hosts
  --clone               work on a clone of HEAD; the work comes back as brig/<preset>-<id>
  --gui                 log the guest user in on a desktop, for computer use (implies --screen)
  --forge               refused: needs git in the guest, which waits on a family git product
`

// version is brig's release, set by the release build with
// -ldflags "-X main.version=<release>". An unstamped build is "dev",
// followed by the commit it was built from when Go recorded one.
var version = "dev"

func versionLine() string {
	v := version
	if v == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			var rev, dirty string
			for _, s := range bi.Settings {
				switch s.Key {
				case "vcs.revision":
					rev = s.Value
				case "vcs.modified":
					if s.Value == "true" {
						dirty = "+dirty"
					}
				}
			}
			if len(rev) >= 12 {
				v += " (" + rev[:12] + dirty + ")"
			}
		}
	}
	return "brig " + v + "\n"
}

func main() {
	os.Exit(command(os.Args[1:], os.Stdout, os.Stderr))
}

// command runs brig with args (the command line after "brig") and is its
// exit status.
func command(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "setup":
		return setup(args[1:], stdout, stderr)
	case "login":
		return runLogin(args[1:], stderr)
	case "teleport":
		return runTeleport(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "--version", "version":
		fmt.Fprint(stdout, versionLine())
		return 0
	}
	return runSession(args, stdout, stderr)
}
