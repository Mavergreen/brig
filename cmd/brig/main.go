// Command brig runs a command or coding agent in a fresh Mac OS X 10.9 VM.
package main

import (
	"fmt"
	"os"
)

const usage = `usage: brig <command> [args]

  brig setup              build the prepared 10.9 image (once, and after an upgrade)
  brig login <login>      store a login on the host: anthropic, chatgpt or openai
  brig claude [--clone]   run Claude Code in a fresh VM, current folder mounted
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
	}
	fmt.Fprint(os.Stderr, usage)
	os.Exit(2)
}
