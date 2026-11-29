package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"syscall"

	"github.com/Mavergreen/brig/internal/image"
	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/pins"
)

// loadPins is brig's own pins, from the binary.
func loadPins() ([]image.Pin, error) {
	return image.LoadPins(bytes.NewReader(pins.Products))
}

// buildImage is image.Build; tests replace it.
var buildImage = image.Build

// setup is `brig setup`: build the prepared image for brig's pins, unless
// it is already current.
func setup(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: brig setup")
		return 2
	}
	d, err := paths.Resolve(os.Getenv)
	if err != nil {
		fmt.Fprintln(stderr, "brig setup:", err)
		return 1
	}
	p, err := loadPins()
	if err != nil {
		fmt.Fprintln(stderr, "brig setup:", err)
		return 1
	}
	// A hangup too: the build's QEMU and packer run in process groups
	// of their own, so only brig stopping them, by their own PIDs, ends
	// them when the terminal goes away.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	// What a setup or session that died left behind goes first.
	sweepStale(d, stderr)
	// The guest user takes your name, as Lima's does.
	u := image.HostGuestUser(user.Current, stderr)
	if err := buildImage(ctx, d, p, u, stdout); err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "brig setup: interrupted; run brig setup again to carry on")
		} else {
			fmt.Fprintln(stderr, "brig setup:", err)
		}
		return 1
	}
	return 0
}
