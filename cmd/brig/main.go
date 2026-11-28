// Command brig runs a command or coding agent in a fresh Mac OS X 10.9 VM.
package main

import (
	"fmt"
	"os"
)

const usage = `usage: brig <command> [args]

  brig claude [--clone]   run Claude Code in a fresh VM, current folder mounted
`

func main() {
	fmt.Fprint(os.Stderr, usage)
	os.Exit(2)
}
