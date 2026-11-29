// Package testtmp gives tests a temp dir short enough for the unix
// sockets brig makes beneath it, whatever TMPDIR is (a CI runner's, or
// macOS's /var/folders, is long): a socket path is at most 107 bytes on
// Linux, 103 on macOS.
package testtmp

import (
	"os"
	"testing"
)

// Short is a fresh dir under /tmp, removed when t ends.
func Short(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "brig-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
