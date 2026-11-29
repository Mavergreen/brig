//go:build !linux

package qemu

import "os"

// statKey is "": without Linux's stat fields every check hashes.
func statKey(os.FileInfo) string { return "" }

// isQEMU can't read another process's command line here, so a live PID
// counts as the holder: two sessions never share the identity.
func isQEMU(int, string, string) bool { return true }
