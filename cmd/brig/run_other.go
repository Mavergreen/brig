//go:build !linux

package main

import (
	"fmt"
	"io"
)

// runSession refuses: brig's sessions need a Linux KVM host.
func runSession(args []string, stdout, stderr io.Writer) int {
	if _, _, _, err := parseRunArgs(args); err != nil {
		fmt.Fprintf(stderr, "brig: %v\n\n%s", err, usage)
		return 2
	}
	fmt.Fprintln(stderr, "brig: sessions run on a Linux KVM host only")
	return 1
}
