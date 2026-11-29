//go:build linux

package workspace

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// brig refuses to serve a folder that a host file host tools run or
// trust resolves into, as a dotfiles repo may: the guest could rewrite it.
func TestRefusesHostFilesResolvingInside(t *testing.T) {
	for _, rel := range []string{".gitconfig", ".envrc", ".bashrc", ".bash_profile", ".bash_login", ".profile",
		".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bash_logout", ".zlogout", ".config/git/config", ".ssh/config",
		".ssh/authorized_keys", ".ssh/rc", ".ssh/environment"} {
		home, root := t.TempDir(), t.TempDir()
		put(t, root, "dotfiles/rc", "")
		if err := os.MkdirAll(filepath.Dir(filepath.Join(home, rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "dotfiles/rc"), filepath.Join(home, rel)); err != nil {
			t.Fatal(err)
		}
		err := checkHostFiles(home, "", root)
		if err == nil || !strings.Contains(err.Error(), filepath.Join(home, rel)) {
			t.Errorf("%s -> inside the root: err = %v, want a refusal naming it", rel, err)
		}
	}
}

func TestHostFileEdgeCases(t *testing.T) {
	home, root, xdg := t.TempDir(), t.TempDir(), t.TempDir()
	put(t, home, ".bashrc", "")         // a plain file
	put(t, home, "elsewhere/zshrc", "") // a link outside the root
	if err := os.Symlink(filepath.Join(home, "elsewhere/zshrc"), filepath.Join(home, ".zshrc")); err != nil {
		t.Fatal(err)
	}
	if err := checkHostFiles(home, xdg, root); err != nil {
		t.Fatalf("nothing resolves inside: %v", err)
	}

	// XDG_CONFIG_HOME's git config.
	put(t, root, "gitcfg", "")
	if err := os.MkdirAll(filepath.Join(xdg, "git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "gitcfg"), filepath.Join(xdg, "git/config")); err != nil {
		t.Fatal(err)
	}
	if err := checkHostFiles(home, xdg, root); err == nil || !strings.Contains(err.Error(), "git/config") {
		t.Errorf("XDG git config inside: %v", err)
	}

	// A missing file under a directory that resolves inside: the guest could
	// make it.
	home2 := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "ssh"), filepath.Join(home2, ".ssh")); err != nil {
		t.Fatal(err)
	}
	if err := checkHostFiles(home2, "", root); err == nil || !strings.Contains(err.Error(), ".ssh/config") {
		t.Errorf("missing ~/.ssh/config under a dir inside: %v", err)
	}

	// A dangling link fails closed.
	home3 := t.TempDir()
	if err := os.Symlink(filepath.Join(root, "not-yet"), filepath.Join(home3, ".profile")); err != nil {
		t.Fatal(err)
	}
	if err := checkHostFiles(home3, "", root); err == nil || !strings.Contains(err.Error(), ".profile") {
		t.Errorf("dangling ~/.profile into the root: %v", err)
	}
}

// Serve runs the check before it listens, on $HOME.
func TestServeChecksHostFiles(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	put(t, root, "bashrc", "")
	if err := os.Symlink(filepath.Join(root, "bashrc"), filepath.Join(home, ".bashrc")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	sock := sockIn(t)
	_, stop, err := Serve(context.Background(), sock, root, Folder{}, testOwner)
	if err == nil {
		_ = stop()
		t.Fatal("Serve exported a folder ~/.bashrc resolves into")
	}
	if !strings.Contains(err.Error(), ".bashrc") {
		t.Errorf("err = %v, want it to name .bashrc", err)
	}
	if _, err := os.Lstat(sock); err == nil {
		t.Error("the socket exists after a refusal")
	}
}
