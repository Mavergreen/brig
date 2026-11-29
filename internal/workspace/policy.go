// Package workspace exports a host folder to the guest over NFSv3, and
// refuses on the server side any change to a path that would run code later
// on the host, or change what host git trusts: everything git keeps in
// .git, shell rc files, editor settings.
package workspace

import (
	"path"
	"slices"
	"strings"
)

// Policy decides which changes the guest may make. rel is slash-separated
// and relative to the exported root.
type Policy interface {
	// Denies reports whether rel may not be made, written, truncated,
	// chmodded, chowned, linked, symlinked, removed or renamed, whether as
	// the source or the target.
	Denies(rel string) bool
	// DeniesRemove reports whether rel may not be removed or renamed away,
	// or have a directory renamed onto it.
	DeniesRemove(rel string) bool
}

// topLevel are protected only directly under the root.
var topLevel = []string{
	".gitconfig", ".envrc",
	".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin",
	".vscode", ".idea",
}

// split cleans rel to a root-relative path and returns its components; the
// root is no components. A path can't climb above the root.
func split(rel string) []string {
	c := path.Clean("/" + rel)
	if c == "/" {
		return nil
	}
	return strings.Split(c[1:], "/")
}

// Protected reports whether rel may not be changed:
//
//   - a top-level protected path, or anything in it;
//   - a path named .git at any depth, or anything in one: .git is
//     read-only to the guest, and nothing named .git can be made;
//   - a path named HEAD, so no git directory can be assembled
//     outside .git.
//
// An accepted residual: a hard link the host already made between a
// file in .git and an ordinary path (cp -al of a repo, say) lets a write
// through the ordinary name change the .git file. The policy goes by name
// and can't see it. No guest route makes such a link: Link checks both
// names.
func Protected(rel string) bool {
	comps := split(rel)
	if len(comps) == 0 {
		return false
	}
	return slices.Contains(topLevel, comps[0]) || slices.Contains(comps, ".git") || comps[len(comps)-1] == "HEAD"
}

// ContainsProtected reports whether rel is a directory that is, or is an
// ancestor of, a protected path, by name alone: the root and every
// protected path. The exported filesystem adds what only the disk shows: a
// directory holding .git, and a git directory by shape.
func ContainsProtected(rel string) bool { return len(split(rel)) == 0 || Protected(rel) }

// Folder is the policy for the user's folder.
type Folder struct{}

// Denies is Protected.
func (Folder) Denies(rel string) bool { return Protected(rel) }

// DeniesRemove is ContainsProtected.
func (Folder) DeniesRemove(rel string) bool { return ContainsProtected(rel) }

// ReadOnly is the policy for a history export: it denies changes to each
// listed path and to anything in one (a listed directory's whole tree),
// and the removal or renaming of any directory above one, which would
// swap it out.
func ReadOnly(paths []string) Policy {
	r := readOnly{paths: map[string]bool{}, dirs: map[string]bool{"": true}}
	for _, p := range paths {
		comps := split(p)
		r.paths[strings.Join(comps, "/")] = true
		for i := 1; i < len(comps); i++ {
			r.dirs[strings.Join(comps[:i], "/")] = true
		}
	}
	return r
}

type readOnly struct {
	paths, dirs map[string]bool
}

// Denies reports whether rel is a listed path or in one.
func (r readOnly) Denies(rel string) bool {
	comps := split(rel)
	for i := 1; i <= len(comps); i++ {
		if r.paths[strings.Join(comps[:i], "/")] {
			return true
		}
	}
	return false
}

func (r readOnly) DeniesRemove(rel string) bool {
	return r.Denies(rel) || r.dirs[strings.Join(split(rel), "/")]
}
