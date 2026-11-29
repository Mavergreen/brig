//go:build linux

package session

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Mavergreen/brig/internal/image"
	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/preset"
)

// maxSetting bounds a Settings file brig copies; they are notes, not data.
const maxSetting = 1 << 20

// prepareHistory readies <State>/history/<preset>/, the export mounted at
// the preset's GuestHome, and returns it with the paths in it the guest
// may not change:
//
//   - each of the preset's Settings, copied from the host home (an
//     earlier copy replaced, or removed with the host file); never one
//     that looks like a credential file, which is neither copied nor read;
//   - a link to each pre-warmed download the mount would hide (Task 7),
//     so codex and pi run offline, and to each family tool an agent
//     links there (image.ToolLinks), which the export would refuse the
//     guest (R10).
func prepareHistory(d paths.Dirs, p preset.Preset, home, user, id string, say func(string, ...any)) (dir string, readOnly []string, err error) {
	dir = filepath.Join(d.State, "history", p.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	// GuestHome relative to the guest user's home, as Settings are to
	// the host's: ".claude".
	under := strings.TrimPrefix(p.GuestHome, image.GuestHome(user)+"/") + "/"
	for _, s := range p.Settings {
		rel, ok := strings.CutPrefix(filepath.Clean(s), under)
		if !ok || !filepath.IsLocal(rel) {
			return "", nil, fmt.Errorf("session: the %s preset's setting %s is not under ~/%s", p.Name, s, under)
		}
		if credentialLike(s) {
			say("not copying ~/%s into the VM: it looks like a credential file", s)
			continue
		}
		readOnly = append(readOnly, rel)
		if err := copySetting(filepath.Join(home, s), dir, rel, id, say); err != nil {
			return "", nil, err
		}
	}
	links := map[string]string{}
	for _, w := range image.Prewarmed {
		links[w.Link] = image.PrewarmHome(user) + "/" + w.Dir
	}
	for _, w := range image.ToolLinks {
		links[w.Link] = w.Target
	}
	for link, target := range links {
		rel, ok := strings.CutPrefix(link, under)
		if !ok {
			continue
		}
		if err := linkAtomic(target, dir, rel, id); err != nil {
			return "", nil, err
		}
		readOnly = append(readOnly, rel)
	}
	return dir, readOnly, nil
}

// credentialNames are files brig never copies into a VM, by name: each
// agent's login and other common secret stores.
var credentialNames = map[string]bool{
	".credentials.json": true, "credentials.json": true, "credentials": true,
	"auth.json": true, ".netrc": true, "_netrc": true, ".git-credentials": true,
	"id_rsa": true, "id_ed25519": true, "id_ecdsa": true, "id_dsa": true,
}

// credentialLike says whether a file's name says it holds a secret.
func credentialLike(name string) bool {
	b := strings.ToLower(filepath.Base(name))
	if credentialNames[b] {
		return true
	}
	for _, w := range []string{"credential", "secret", "token", "password", "auth"} {
		if strings.Contains(b, w) {
			return true
		}
	}
	for _, x := range []string{".pem", ".key", ".p12", ".pfx"} {
		if strings.HasSuffix(b, x) {
			return true
		}
	}
	return false
}

// copySetting copies the host file src to rel under dir, replacing what
// is there; if src is gone, so is the copy. It follows a symlink only to
// a regular file whose own name is not a credential's. Any directory on
// the way to rel must be a real one (the guest can change this tree).
func copySetting(src, dir, rel, id string, say func(string, ...any)) error {
	dst := filepath.Join(dir, rel)
	if err := realParents(dir, rel); err != nil {
		return err
	}
	fi, err := os.Lstat(src)
	if errors.Is(err, os.ErrNotExist) {
		return removeIfThere(dst)
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		real, err := filepath.EvalSymlinks(src)
		if errors.Is(err, os.ErrNotExist) {
			return removeIfThere(dst)
		}
		if err != nil {
			return err
		}
		if credentialLike(real) {
			say("not copying %s into the VM: it is a link to %s, which looks like a credential file", src, real)
			return removeIfThere(dst)
		}
		if fi, err = os.Stat(real); err != nil {
			return err
		}
		src = real
	}
	if !fi.Mode().IsRegular() {
		say("not copying %s into the VM: it is not a plain file", src)
		return removeIfThere(dst)
	}
	if fi.Size() > maxSetting {
		say("not copying %s into the VM: it is larger than %d bytes", src, maxSetting)
		return removeIfThere(dst)
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSetting+1))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(dst), "."+filepath.Base(dst)+".brig-"+id)
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("session: replacing %s: %w", dst, err)
	}
	return nil
}

// linkAtomic makes rel under dir a symlink to target, replacing what is
// there (a directory a guest made in its place included).
func linkAtomic(target, dir, rel, id string) error {
	if err := realParents(dir, rel); err != nil {
		return err
	}
	dst := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if t, err := os.Readlink(dst); err == nil && t == target {
		return nil
	}
	tmp := filepath.Join(filepath.Dir(dst), "."+filepath.Base(dst)+".brig-"+id)
	os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if fi, err := os.Lstat(dst); err == nil && fi.IsDir() {
		if err := os.RemoveAll(dst); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// realParents refuses rel when a directory between dir and it is a
// symlink, so brig never writes through one a guest planted.
func realParents(dir, rel string) error {
	p := dir
	parts := strings.Split(filepath.Dir(rel), string(filepath.Separator))
	for _, c := range parts {
		if c == "." {
			break
		}
		p = filepath.Join(p, c)
		fi, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("session: %s is not a directory; remove it", p)
		}
	}
	return nil
}

func removeIfThere(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
