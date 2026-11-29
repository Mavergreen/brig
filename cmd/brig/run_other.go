//go:build !linux

package main

import (
	"fmt"
	"io"

	"github.com/Mavergreen/brig/internal/paths"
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

// sweepStale does nothing: only a Linux host runs brig's VMs.
func sweepStale(paths.Dirs, io.Writer) {}
