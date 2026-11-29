//go:build !linux

package main

import (
	"errors"
	"os"
)

// brig runs only on Linux (KVM). Elsewhere it can't tell a terminal from
// a pipe or turn echo off, so it never reads a secret from what may be a
// terminal: isTerminal says yes for any character device, and echoOff
// refuses, so readSecret refuses rather than echo the secret.
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err != nil || fi.Mode()&os.ModeCharDevice != 0
}

func echoOff(int) (func(), error) {
	return nil, errors.New("brig can't on this OS; give the secret on a pipe")
}
