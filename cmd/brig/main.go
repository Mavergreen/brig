// Command brig runs a command or coding agent in a fresh Mac OS X 10.9 VM.
package main

import (
	"fmt"
	"os"
)

const usage = `usage: brig <command> [args]

  brig setup                 build the prepared 10.9 image (once, and after an upgrade)
  brig login <agent|login>   store a login on the host: claude, anthropic, chatgpt or openai
  brig teleport [--agent A] <id|--list>   copy a session into your real agent history
  brig [flags] claude [args...]   run Claude Code in a fresh VM on this folder
  brig [flags] codex [args...]    run Codex
  brig [flags] pi [args...]       run pi
  brig run [flags] CMD [args...]  run any command, with no network

Flags go before the agent; everything after it goes to the agent unchanged.

  --keep                keep the session dir (overlay and logs) and say where
  --screen              give the VM a screen, on VNC at the address printed
  --prompts             keep the agent's own permission prompts on
  --allow host:port,... let the VM open HTTPS tunnels to these hosts
  --clone               work on a clone of HEAD; the work comes back as brig/<preset>-<id>
  --gui                 log the guest user in on a desktop, for computer use (implies --screen)
  --forge               refused: needs git in the guest, which waits on a family git product
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "setup":
		os.Exit(setup(os.Args[2:], os.Stdout, os.Stderr))
	case "login":
		os.Exit(runLogin(os.Args[2:], os.Stderr))
	case "teleport":
		os.Exit(runTeleport(os.Args[2:], os.Stdout, os.Stderr))
	case "-h", "--help", "help":
		fmt.Fprint(os.Stdout, usage)
		os.Exit(0)
	}
	os.Exit(runSession(os.Args[1:], os.Stdout, os.Stderr))
}
