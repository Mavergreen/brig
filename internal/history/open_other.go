//go:build !linux

package history

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openBeneath opens rel under root: each directory on the way is checked
// with Lstat, and the file is opened with O_NOFOLLOW (no openat2 here).
func openBeneath(root, rel string) (*os.File, error) {
	p := root
	parts := strings.Split(rel, string(filepath.Separator))
	for _, c := range parts[:len(parts)-1] {
		p = filepath.Join(p, c)
		if fi, err := os.Lstat(p); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("%s is not a real directory", p)
		}
	}
	return os.OpenFile(filepath.Join(p, parts[len(parts)-1]), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
