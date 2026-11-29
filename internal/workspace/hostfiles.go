package workspace

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// hostFiles are the files in home, or under xdg (XDG_CONFIG_HOME, default
// home/.config), that host tools run or trust.
func hostFiles(home, xdg string) []string {
	if xdg == "" || !filepath.IsAbs(xdg) {
		xdg = filepath.Join(home, ".config")
	}
	files := []string{filepath.Join(xdg, "git/config")}
	for _, name := range []string{".gitconfig", ".envrc", ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
		".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout",
		// sshd trusts these keys, and runs rc and sets environment, at each login
		".ssh/config", ".ssh/authorized_keys", ".ssh/rc", ".ssh/environment"} {
		files = append(files, filepath.Join(home, name))
	}
	return files
}

// checkHostFiles refuses an export root (symlinks evaluated) that one of
// hostFiles resolves into, as when the folder is a dotfiles repo: the guest
// could rewrite what the host runs next. A missing file counts by
// where it would be made, so a ~/.ssh linked into the root is refused
// without a config in it. A dangling symlink fails closed.
func checkHostFiles(home, xdg, root string) error {
	for _, f := range hostFiles(home, xdg) {
		real, err := resolveLoose(f)
		if err != nil {
			return fmt.Errorf("workspace: can't tell where %s leads (%v); fix it or export another folder", f, err)
		}
		if real == root || strings.HasPrefix(real, root+"/") {
			return fmt.Errorf("workspace: %s resolves to %s, inside the folder to export, where the guest could change it", f, real)
		}
	}
	return nil
}

// resolveLoose is p with every symlink evaluated, as far as p exists: a
// missing tail is joined on as is. A dangling symlink is an error.
func resolveLoose(p string) (string, error) {
	real, err := filepath.EvalSymlinks(p)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return real, err
	}
	if _, lerr := os.Lstat(p); lerr == nil {
		return "", err // p is there, so a link in it dangles
	}
	dir := filepath.Dir(p)
	if dir == p {
		return "", err
	}
	real, err = resolveLoose(dir)
	if err != nil {
		return "", err
	}
	return filepath.Join(real, filepath.Base(p)), nil
}
