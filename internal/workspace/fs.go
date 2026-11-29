//go:build linux

package workspace

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	securejoin "github.com/cyphar/filepath-securejoin"
	"github.com/go-git/go-billy/v5"
	"golang.org/x/sys/unix"

	nfs "github.com/Mavergreen/brig/internal/third_party/go-nfs"
	"github.com/Mavergreen/brig/internal/third_party/go-nfs/file"
)

// guardedFS is the billy filesystem the NFS server exports. Everything that
// touches the disk goes through openat2 from a root directory descriptor:
//
//   - Reads resolve with RESOLVE_IN_ROOT, so symlinks are followed but never
//     out of the root, by the kernel, at the moment of the read.
//   - Changes are checked against the policy on both the path as named and
//     the path with its symlinks resolved inside the root, then made with
//     *at syscalls on directories opened RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS
//     on that resolved path. A symlink swapped in between the check and the
//     change makes the change fail, rather than land somewhere unchecked.
//     Removing or renaming a symlink acts on the link.
//
// With the Folder policy, git rules that depend on the disk apply too: a
// directory holding HEAD with objects and refs, or HEAD with commondir, is
// a git directory by shape, read-only like .git; beside a
// HEAD, which only the host can make, no objects, refs or commondir
// may be made, removed or renamed, so the guest can't complete a shape;
// and a directory holding .git can't be renamed or removed. Those checks fail closed:
// if the disk can't be read, the change is refused.
type guardedFS struct {
	root     string // absolute, symlinks evaluated
	p        Policy
	gitRules bool // p is Folder
	owner    Owner

	mu     sync.RWMutex // held for reading by every disk access; Close takes it to retire rootFD
	rootFD int          // O_PATH; -1 once closed

	caseMu   sync.Mutex
	caseOK   map[uint64]bool // devices probed case-sensitive
	caseDirs map[dirID]bool  // directories found not to fold case
}

// dirID is a directory's device and inode.
type dirID struct{ dev, ino uint64 }

// maxCaseDirs bounds caseDirs; past it the cache starts over.
const maxCaseDirs = 4096

var _ billy.Filesystem = (*guardedFS)(nil)
var _ billy.Change = (*guardedFS)(nil)
var _ nfs.AccessFilter = (*guardedFS)(nil)

const (
	resolveExact  = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS
	resolveInRoot = unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS

	fsCasefoldFL = 0x40000000 // FS_CASEFOLD_FL, from linux/fs.h

	accessChange = 0x4 | 0x8 | 0x10 // ACCESS3 MODIFY, EXTEND, DELETE
	accessDelete = 0x10
)

func newFS(root string, p Policy, owner Owner) (*guardedFS, error) {
	if p == nil {
		return nil, errors.New("workspace: no policy")
	}
	if root == "" {
		return nil, errors.New("workspace: no folder to export")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	fi, err := os.Stat(real)
	if err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("workspace: %s is not a directory", real)
	}
	if ci, err := caseInsensitiveAt(real); err != nil {
		return nil, fmt.Errorf("workspace: can't check whether %s is case-sensitive (%v); export a folder brig can write to", real, err)
	} else if ci {
		return nil, fmt.Errorf("workspace: %s is on a case-insensitive filesystem, where protected paths can't be enforced; export a folder on a case-sensitive one", real)
	}
	fd, err := unix.Open(real, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("workspace: open %s: %w", real, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("workspace: stat %s: %w", real, err)
	}
	_, isFolder := p.(Folder)
	return &guardedFS{
		root: real, p: p, gitRules: isFolder, owner: owner, rootFD: fd,
		caseOK: map[uint64]bool{uint64(st.Dev): true}, caseDirs: map[dirID]bool{},
	}, nil
}

// Close retires the root directory descriptor once nothing is using it.
func (g *guardedFS) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rootFD < 0 {
		return nil
	}
	err := unix.Close(g.rootFD)
	g.rootFD = -1
	return err
}

// --- case sensitivity ---

// probeCase reports whether the directory open at dirfd folds case: it
// makes a uniquely named file, looks it up with its case flipped, and
// removes it.
var probeCase = func(dirfd int) (bool, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return false, err
	}
	name := ".brig-Case-Probe-" + hex.EncodeToString(b)
	flipped := strings.Map(func(r rune) rune {
		switch {
		case 'a' <= r && r <= 'z':
			return r - 'a' + 'A'
		case 'A' <= r && r <= 'Z':
			return r - 'A' + 'a'
		}
		return r
	}, name)
	fd, err := unix.Openat(dirfd, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return false, err
	}
	unix.Close(fd)
	defer unix.Unlinkat(dirfd, name, 0)
	var st unix.Stat_t
	err = unix.Fstatat(dirfd, flipped, &st, unix.AT_SYMLINK_NOFOLLOW)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, unix.ENOENT):
		return false, nil
	}
	return false, err
}

// dirFlags returns the inode flags of the directory open at fd.
var dirFlags = func(fd int) (uint32, error) { return unix.IoctlGetUint32(fd, unix.FS_IOC_GETFLAGS) }

func caseInsensitiveAt(dir string) (bool, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	if f, err := dirFlags(fd); err == nil && f&fsCasefoldFL != 0 {
		return true, nil
	}
	return probeCase(fd)
}

// checkCase refuses a change in the directory rel (resolved) if that
// directory folds case: it has the casefold flag, or it is on another
// filesystem than the root that a probe finds case-insensitive. Only the
// root is probed up front; a subdirectory or a mount inside the tree is
// checked here, on every change, and remembered per directory.
func (g *guardedFS) checkCase(rel string) error {
	fd, err := g.openAt(rel, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	id := dirID{uint64(st.Dev), st.Ino}
	g.caseMu.Lock()
	known := g.caseDirs[id]
	g.caseMu.Unlock()
	if known {
		return nil
	}
	f, err := dirFlags(fd)
	switch {
	case err == nil && f&fsCasefoldFL != 0:
		return fmt.Errorf("%q folds case: %w", rel, os.ErrPermission)
	case err == nil, errors.Is(err, unix.ENOTTY), errors.Is(err, unix.EINVAL),
		errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.ENOSYS):
	default:
		return fmt.Errorf("can't read the flags of %q (%v): %w", rel, err, os.ErrPermission)
	}
	dev := uint64(st.Dev)
	g.caseMu.Lock()
	defer g.caseMu.Unlock()
	if !g.caseOK[dev] {
		ci, err := probeCase(fd)
		if err != nil || ci {
			return fmt.Errorf("%q may fold case (%v): %w", rel, err, os.ErrPermission)
		}
		g.caseOK[dev] = true
	}
	if len(g.caseDirs) >= maxCaseDirs {
		clear(g.caseDirs)
	}
	g.caseDirs[id] = true
	return nil
}

// caseChecked runs checkCase on the directory holding rel (resolved) and
// refuses op on name if it folds case. A directory that doesn't exist yet
// passes: the change fails, or (MkdirAll) checks each one it makes.
func (g *guardedFS) caseChecked(op, name, rel string) error {
	dir, _ := dirBase(rel)
	err := g.checkCase(dir)
	switch {
	case err == nil, missing(err):
		return nil
	case errors.Is(err, os.ErrPermission):
		nfs.Log.Errorf("workspace: refused %s %s: %v", op, name, err)
		return denied(op, name)
	}
	return err
}

// --- paths ---

// clean is rel as the policy sees it: slash-separated, root-relative, no
// "." or "..", and "" for the root.
func clean(name string) string { return strings.Join(split(name), "/") }

func dirBase(rel string) (string, string) {
	dir, base := path.Split(rel)
	return strings.TrimSuffix(dir, "/"), base
}

// relOf turns a host path under the root back into a root-relative one.
func (g *guardedFS) relOf(abs string) (string, error) {
	if abs == g.root {
		return "", nil
	}
	if !strings.HasPrefix(abs, g.root+"/") {
		return "", fmt.Errorf("%s resolves outside the folder", abs)
	}
	return abs[len(g.root)+1:], nil
}

// resolve returns rel with its symlinks resolved inside the root: every
// component when follow, every component but the last otherwise.
func (g *guardedFS) resolve(rel string, follow bool) (string, error) {
	comps := split(rel)
	if len(comps) == 0 {
		return "", nil
	}
	if follow {
		abs, err := securejoin.SecureJoin(g.root, strings.Join(comps, "/"))
		if err != nil {
			return "", err
		}
		return g.relOf(abs)
	}
	dir := ""
	if len(comps) > 1 {
		abs, err := securejoin.SecureJoin(g.root, strings.Join(comps[:len(comps)-1], "/"))
		if err != nil {
			return "", err
		}
		if dir, err = g.relOf(abs); err != nil {
			return "", err
		}
	}
	return path.Join(dir, comps[len(comps)-1]), nil
}

func (g *guardedFS) openHow(rel string, flags int, mode uint32, resolve uint64) (int, error) {
	if rel == "" {
		rel = "."
	}
	how := unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC), Resolve: resolve}
	if flags&(unix.O_CREAT|unix.O_TMPFILE) != 0 {
		how.Mode = uint64(mode)
	}
	for i := 0; ; i++ {
		fd, err := unix.Openat2(g.rootFD, rel, &how)
		// openat2(2): with RESOLVE_IN_ROOT or RESOLVE_BENEATH, a path with
		// ".." fails with EAGAIN if a rename or mount happens anywhere on
		// the system meanwhile; the caller is to retry.
		if !errors.Is(err, unix.EAGAIN) || i == maxOpenRetries {
			return fd, err
		}
	}
}

// maxOpenRetries bounds openHow's retries on EAGAIN.
const maxOpenRetries = 128

// openAt opens rel, a path already resolved, refusing any symlink in it.
func (g *guardedFS) openAt(rel string, flags int, mode uint32) (int, error) {
	return g.openHow(rel, flags, mode, resolveExact)
}

// openIn opens rel following symlinks, never out of the root.
func (g *guardedFS) openIn(rel string, flags int) (int, error) {
	return g.openHow(rel, flags, 0, resolveInRoot)
}

// parentAt opens rel's parent directory (rel resolved) and returns it with
// rel's last component.
func (g *guardedFS) parentAt(rel string) (int, string, error) {
	if rel == "" {
		return -1, "", os.ErrPermission // the root itself
	}
	dir, base := dirBase(rel)
	fd, err := g.openAt(dir, unix.O_PATH|unix.O_DIRECTORY, 0)
	return fd, base, err
}

// lstatIn lstats rel, following symlinks before its last component, inside
// the root.
func (g *guardedFS) lstatIn(rel string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if rel == "" {
		return st, unix.Fstat(g.rootFD, &st)
	}
	dir, base := dirBase(rel)
	fd, err := g.openIn(dir, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return st, err
	}
	defer unix.Close(fd)
	return st, unix.Fstatat(fd, base, &st, unix.AT_SYMLINK_NOFOLLOW)
}

func missing(err error) bool { return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) }

// exists reports whether rel exists; an error other than "no such file"
// counts as existing, so callers fail closed.
func (g *guardedFS) exists(rel string) bool {
	_, err := g.lstatIn(rel)
	return err == nil || !missing(err)
}

func (g *guardedFS) isType(r string, t uint32) bool {
	st, err := g.lstatIn(r)
	return err == nil && st.Mode&unix.S_IFMT == t
}

// --- on-disk git rules ---

// holds reports whether the directory comps holds name. It fails closed.
func (g *guardedFS) holds(comps []string, name string) bool {
	_, err := g.lstatIn(path.Join(path.Join(comps...), name))
	return err == nil || !missing(err)
}

// isGitShape reports whether the directory comps is what git takes for a
// git directory: HEAD with objects and refs, or HEAD with commondir,
// which finds objects, refs, config and hooks where it points. The guest
// can't complete one (see besideHEAD). It fails closed.
func (g *guardedFS) isGitShape(comps []string) bool {
	return g.holds(comps, "HEAD") &&
		(g.holds(comps, "commondir") || g.holds(comps, "objects") && g.holds(comps, "refs"))
}

// shapeNames are the entries that, beside a HEAD, complete a git directory.
var shapeNames = []string{"objects", "refs", "commondir"}

// besideHEAD reports whether rel is one of shapeNames in a directory
// holding HEAD: the guest may not make, remove or rename it, which would
// make or unmake a git directory by shape around the host's HEAD.
func (g *guardedFS) besideHEAD(rel string) bool {
	comps := split(rel)
	n := len(comps)
	return n > 0 && slices.Contains(shapeNames, comps[n-1]) && g.holds(comps[:n-1], "HEAD")
}

// inGitShape reports whether rel is a git directory by shape or lies in
// one, at any depth.
func (g *guardedFS) inGitShape(rel string) bool {
	comps := split(rel)
	for k := 0; k <= len(comps); k++ {
		if g.isGitShape(comps[:k]) {
			return true
		}
	}
	return false
}

// denies reports whether rel may not be changed: the policy denies it or,
// with the git rules, it is or lies in a git directory by shape, or is
// objects or refs beside a HEAD.
func (g *guardedFS) denies(rel string) bool {
	return g.p.Denies(rel) || (g.gitRules && (g.inGitShape(rel) || g.besideHEAD(rel)))
}

// deniesRemove reports whether rel may not be removed or renamed away: it
// may not be changed, the policy denies removing it or, with the git rules,
// it holds .git.
func (g *guardedFS) deniesRemove(rel string) bool {
	return g.denies(rel) || g.p.DeniesRemove(rel) || (g.gitRules && g.exists(path.Join(rel, ".git")))
}

// --- checks ---

func denied(op, name string) error {
	return &os.PathError{Op: op, Path: name, Err: os.ErrPermission}
}

// target checks one path a change touches, as named and resolved, and
// returns both forms. Its directory must not fold case.
func (g *guardedFS) target(op, name string, follow, removing bool) (string, string, error) {
	l := clean(name)
	r, err := g.resolve(l, follow)
	if err != nil {
		return "", "", &os.PathError{Op: op, Path: name, Err: err}
	}
	check := g.denies
	if removing {
		check = g.deniesRemove
	}
	if check(l) || check(r) {
		return "", "", denied(op, name)
	}
	if err := g.caseChecked(op, name, r); err != nil {
		return "", "", err
	}
	return l, r, nil
}

// symlinkTarget resolves target, as the host kernel would, from the
// directory of a link at linkRel (resolved). It refuses an absolute target,
// one that climbs out of the root, and one through a host symlink that is
// absolute, and returns where the link would lead.
func (g *guardedFS) symlinkTarget(target, linkRel string) (string, bool) {
	if target == "" || path.IsAbs(target) {
		return "", false
	}
	dir, _ := dirBase(linkRel)
	stack := split(dir)
	pending := strings.Split(target, "/")
	for links := 0; len(pending) > 0; {
		c := pending[0]
		pending = pending[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				return "", false
			}
			stack = stack[:len(stack)-1]
			continue
		}
		stack = append(stack, c)
		fd, base, err := g.parentAt(strings.Join(stack, "/"))
		if err != nil {
			if missing(err) {
				continue // the rest doesn't exist yet: lexical
			}
			return "", false
		}
		var st unix.Stat_t
		err = unix.Fstatat(fd, base, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err != nil || st.Mode&unix.S_IFMT != unix.S_IFLNK {
			unix.Close(fd)
			if err != nil && !missing(err) {
				return "", false
			}
			continue
		}
		buf := make([]byte, unix.PathMax)
		n, err := unix.Readlinkat(fd, base, buf)
		unix.Close(fd)
		if links++; err != nil || links > 40 {
			return "", false
		}
		t := string(buf[:n])
		if path.IsAbs(t) {
			return "", false
		}
		stack = stack[:len(stack)-1]
		pending = append(strings.Split(t, "/"), pending...)
	}
	return strings.Join(stack, "/"), true
}

// --- reads ---

// read runs fn under the read lock, refusing once the filesystem is closed.
// Changes use it too: the lock guards rootFD, not the tree.
func (g *guardedFS) read(op, name string, fn func() error) error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.rootFD < 0 {
		return &os.PathError{Op: op, Path: name, Err: os.ErrClosed}
	}
	if err := fn(); err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return err
		}
		return &os.PathError{Op: op, Path: name, Err: err}
	}
	return nil
}

func writes(flag int) bool {
	return flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0
}

// Create creates or truncates name.
func (g *guardedFS) Create(name string) (billy.File, error) {
	return g.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o666)
}

// Open opens name for reading.
func (g *guardedFS) Open(name string) (billy.File, error) {
	return g.OpenFile(name, os.O_RDONLY, 0)
}

// OpenFile opens name. Reads follow symlinks inside the root; any flag that
// can change the file is checked.
func (g *guardedFS) OpenFile(name string, flag int, perm os.FileMode) (billy.File, error) {
	var f billy.File
	err := g.read("open", name, func() error {
		var fd int
		var err error
		if !writes(flag) {
			fd, err = g.openIn(clean(name), flag)
		} else {
			_, r, terr := g.target("open", name, true, false)
			if terr != nil {
				return terr
			}
			fd, err = g.openAt(r, flag, uint32(perm.Perm()))
		}
		if err != nil {
			return err
		}
		f = &hostFile{File: os.NewFile(uintptr(fd), clean(name)), name: clean(name)}
		return nil
	})
	return f, err
}

// statInfo is a FileInfo from a stat, presented as owned by the guest
// user. go-nfs reads uid and gid from a Sys() of *file.FileInfo.
type statInfo struct {
	name string
	st   unix.Stat_t
	sys  *file.FileInfo
}

func (g *guardedFS) info(name string, st unix.Stat_t) os.FileInfo {
	return &statInfo{name: name, st: st, sys: &file.FileInfo{
		Nlink: uint32(st.Nlink), UID: g.owner.UID, GID: g.owner.GID,
		Major: unix.Major(st.Rdev), Minor: unix.Minor(st.Rdev),
		Fileid: st.Ino, Dev: uint64(st.Dev),
	}}
}

func (s *statInfo) Name() string       { return s.name }
func (s *statInfo) Size() int64        { return s.st.Size }
func (s *statInfo) ModTime() time.Time { return time.Unix(s.st.Mtim.Unix()) }
func (s *statInfo) IsDir() bool        { return s.st.Mode&unix.S_IFMT == unix.S_IFDIR }
func (s *statInfo) Sys() any           { return s.sys }
func (s *statInfo) Mode() fs.FileMode {
	m := fs.FileMode(s.st.Mode & 0o777)
	switch s.st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		m |= fs.ModeDir
	case unix.S_IFLNK:
		m |= fs.ModeSymlink
	case unix.S_IFIFO:
		m |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		m |= fs.ModeSocket
	case unix.S_IFCHR:
		m |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		m |= fs.ModeDevice
	}
	if s.st.Mode&unix.S_ISUID != 0 {
		m |= fs.ModeSetuid
	}
	if s.st.Mode&unix.S_ISGID != 0 {
		m |= fs.ModeSetgid
	}
	if s.st.Mode&unix.S_ISVTX != 0 {
		m |= fs.ModeSticky
	}
	return m
}

func baseName(rel string) string {
	if rel == "" {
		return "/"
	}
	return path.Base(rel)
}

// Stat follows symlinks, inside the root only.
func (g *guardedFS) Stat(name string) (os.FileInfo, error) {
	var fi os.FileInfo
	err := g.read("stat", name, func() error {
		l := clean(name)
		fd, err := g.openIn(l, unix.O_PATH)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		fi = g.info(baseName(l), st)
		return nil
	})
	return fi, err
}

// Lstat does not follow a final symlink.
func (g *guardedFS) Lstat(name string) (os.FileInfo, error) {
	var fi os.FileInfo
	err := g.read("lstat", name, func() error {
		l := clean(name)
		st, err := g.lstatIn(l)
		if err != nil {
			return err
		}
		fi = g.info(baseName(l), st)
		return nil
	})
	return fi, err
}

// ReadDir lists a directory, statting each entry relative to the directory
// it read, so nothing is resolved twice.
func (g *guardedFS) ReadDir(name string) ([]os.FileInfo, error) {
	var infos []os.FileInfo
	err := g.read("readdir", name, func() error {
		fd, err := g.openIn(clean(name), unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		d := os.NewFile(uintptr(fd), clean(name))
		defer d.Close()
		ents, err := d.ReadDir(-1)
		if err != nil {
			return err
		}
		for _, e := range ents {
			var st unix.Stat_t
			if err := unix.Fstatat(fd, e.Name(), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				continue // removed since the listing
			}
			infos = append(infos, g.info(e.Name(), st))
		}
		slices.SortFunc(infos, func(a, b os.FileInfo) int { return strings.Compare(a.Name(), b.Name()) })
		return nil
	})
	return infos, err
}

// readlinkAt reads the symlink rel (resolved), opened with no symlinks.
func (g *guardedFS) readlinkAt(rel string) (string, error) {
	fd, base, err := g.parentAt(rel)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	buf := make([]byte, unix.PathMax)
	n, err := unix.Readlinkat(fd, base, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// Readlink reads a symlink.
func (g *guardedFS) Readlink(name string) (string, error) {
	var target string
	err := g.read("readlink", name, func() error {
		dir, base := dirBase(clean(name))
		fd, err := g.openIn(dir, unix.O_PATH|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		buf := make([]byte, unix.PathMax)
		n, err := unix.Readlinkat(fd, base, buf)
		if err != nil {
			return err
		}
		target = string(buf[:n])
		return nil
	})
	return target, err
}

// --- changes ---

// Rename moves from to to. Both names are checked, as is removing from and
// replacing to. A symlink may not be moved to where its target would leave
// the root or lead to a path that may not be changed.
//
// An accepted residual: renaming a directory doesn't look
// inside it, so a symlink carried along (or a directory swapped in along a
// symlink's target path) can come to point out of the root or at a
// protected path. The server never follows the guest's symlinks out of the
// root, so this matters only to host tools that later follow the link.
//
// Also within that accepted residual: the symlink recheck is
// check-then-act. A concurrent rename can put a symlink at from after it
// was found to be a regular file, and this rename then carries the link
// unchecked.
func (g *guardedFS) Rename(from, to string) error {
	return g.read("rename", from, func() error {
		_, rf, err := g.target("rename", from, false, true)
		if err != nil {
			return err
		}
		_, rt, err := g.target("rename", to, false, true)
		if err != nil {
			return err
		}
		if g.isType(rf, unix.S_IFLNK) {
			t, err := g.readlinkAt(rf)
			if err != nil {
				return err
			}
			if dest, ok := g.symlinkTarget(t, rt); !ok || g.denies(dest) {
				return denied("rename", to)
			}
		}
		ffd, fbase, err := g.parentAt(rf)
		if err != nil {
			return err
		}
		defer unix.Close(ffd)
		tfd, tbase, err := g.parentAt(rt)
		if err != nil {
			return err
		}
		defer unix.Close(tfd)
		return unix.Renameat(ffd, fbase, tfd, tbase)
	})
}

// Remove removes a file, a symlink (not its target) or an empty directory.
func (g *guardedFS) Remove(name string) error {
	return g.read("remove", name, func() error {
		_, r, err := g.target("remove", name, false, true)
		if err != nil {
			return err
		}
		fd, base, err := g.parentAt(r)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		err = unix.Unlinkat(fd, base, 0)
		if errors.Is(err, unix.EISDIR) {
			err = unix.Unlinkat(fd, base, unix.AT_REMOVEDIR)
		}
		return err
	})
}

// MkdirAll makes name and any missing parents.
func (g *guardedFS) MkdirAll(name string, perm os.FileMode) error {
	return g.read("mkdir", name, func() error {
		_, r, err := g.target("mkdir", name, true, false)
		if err != nil {
			return err
		}
		done := ""
		for _, c := range split(r) {
			next := path.Join(done, c)
			if !g.exists(next) {
				// Each directory made is checked too: HEAD/x names HEAD
				// only on the way.
				if g.denies(next) {
					return denied("mkdir", name)
				}
				if err := g.caseChecked("mkdir", name, next); err != nil {
					return err
				}
			}
			fd, err := g.openAt(done, unix.O_PATH|unix.O_DIRECTORY, 0)
			if err != nil {
				return err
			}
			err = unix.Mkdirat(fd, c, uint32(perm.Perm()|0o500)) // the owner keeps read and search, as Chmod requires
			unix.Close(fd)
			if err != nil && !errors.Is(err, unix.EEXIST) {
				return err
			}
			done = next
		}
		// Everything made, or found, must be a directory beneath the root.
		fd, err := g.openAt(done, unix.O_PATH|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		return unix.Close(fd)
	})
}

// Symlink makes link pointing at target. Refused, besides a link that may
// not be made: a target that is absolute, leaves the root, or leads to a
// path that may not be changed.
func (g *guardedFS) Symlink(target, link string) error {
	return g.read("symlink", link, func() error {
		_, r, err := g.target("symlink", link, false, false)
		if err != nil {
			return err
		}
		if to, ok := g.symlinkTarget(target, r); !ok || g.denies(to) {
			return denied("symlink", link)
		}
		fd, base, err := g.parentAt(r)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Symlinkat(target, fd, base)
	})
}

// Link makes newname a hard link to oldname. Both names are checked: a
// write through the new name would change the old one. A symlink is
// refused: its relative target, read from the new name's directory, could
// lead out of the root (git never hard-links one). The file is opened
// once, checked, and linked by that descriptor, so a symlink swapped in
// after the check is never what gets linked.
func (g *guardedFS) Link(oldname, newname string) error {
	return g.read("link", newname, func() error {
		_, ro, err := g.target("link", oldname, false, false)
		if err != nil {
			return err
		}
		_, rn, err := g.target("link", newname, false, false)
		if err != nil {
			return err
		}
		ofd, err := g.openAt(ro, unix.O_PATH|unix.O_NOFOLLOW, 0)
		if err != nil {
			if errors.Is(err, unix.ELOOP) {
				return denied("link", oldname)
			}
			return err
		}
		defer unix.Close(ofd)
		var st unix.Stat_t
		if err := unix.Fstat(ofd, &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return denied("link", oldname)
		}
		nfd, nbase, err := g.parentAt(rn)
		if err != nil {
			return err
		}
		defer unix.Close(nfd)
		return unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", ofd), nfd, nbase, unix.AT_SYMLINK_FOLLOW)
	})
}

// onPath runs fn on /proc/self/fd/N for name opened with no symlinks, so
// chmod and utimes act on exactly the checked file.
func (g *guardedFS) onPath(op, name string, fn func(r, p string) error) error {
	return g.read(op, name, func() error {
		_, r, err := g.target(op, name, true, false)
		if err != nil {
			return err
		}
		fd, err := g.openAt(r, unix.O_PATH, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return fn(r, fmt.Sprintf("/proc/self/fd/%d", fd))
	})
}

// Chmod sets name's permission bits.
//
// Refused, so the guest can't lock the server's own checks out of the tree
// (which fail closed on a directory they can't read): any change to the
// root's mode, and a directory mode without the owner's read and search
// bits.
func (g *guardedFS) Chmod(name string, mode os.FileMode) error {
	return g.onPath("chmod", name, func(r, p string) error {
		if r == "" || mode.Perm()&0o500 != 0o500 && g.isType(r, unix.S_IFDIR) {
			return denied("chmod", name)
		}
		return unix.Chmod(p, uint32(mode.Perm()))
	})
}

// Chtimes sets name's access and modification times.
func (g *guardedFS) Chtimes(name string, atime, mtime time.Time) error {
	return g.onPath("chtimes", name, func(_, p string) error {
		return unix.UtimesNano(p, []unix.Timespec{unix.NsecToTimespec(atime.UnixNano()), unix.NsecToTimespec(mtime.UnixNano())})
	})
}

// Lchown is refused: the guest sees every file as Owner's, and a chown to
// that owner never reaches here (go-nfs skips a chown to the current owner).
func (g *guardedFS) Lchown(name string, uid, gid int) error { return denied("lchown", name) }

// Chown is refused, as Lchown.
func (g *guardedFS) Chown(name string, uid, gid int) error { return denied("chown", name) }

// Mknod is refused: the workspace holds files, directories and symlinks.
func (g *guardedFS) Mknod(name string, mode, major, minor uint32) error {
	return denied("mknod", name)
}

// Mkfifo is refused, as Mknod.
func (g *guardedFS) Mkfifo(name string, mode uint32) error { return denied("mkfifo", name) }

// Socket is refused, as Mknod.
func (g *guardedFS) Socket(name string) error { return denied("socket", name) }

// TempFile is refused; go-nfs doesn't use it.
func (g *guardedFS) TempFile(dir, prefix string) (billy.File, error) {
	return nil, denied("tempfile", dir)
}

// FilterAccess withholds MODIFY, EXTEND and DELETE on a path that may not
// be changed, everything in .git among them, so the guest's open()
// for writing fails up front rather than a buffered write being lost at
// close. It withholds DELETE on a non-directory that may not be removed. On
// a directory DELETE governs its entries (RFC 1813 3.3.4), so a directory
// that only may not be removed, such as one holding .git, keeps it.
func (g *guardedFS) FilterAccess(name string, mask uint32) uint32 {
	out := mask &^ accessChange // fail closed if the lock or a lookup fails
	_ = g.read("access", name, func() error {
		l := clean(name)
		r, err := g.resolve(l, true)
		if err != nil {
			return err
		}
		switch {
		case g.denies(l) || g.denies(r):
		case !g.isType(r, unix.S_IFDIR) && (g.deniesRemove(l) || g.deniesRemove(r)):
			out = mask &^ accessDelete
		default:
			out = mask
		}
		return nil
	})
	return out
}

// Join joins path elements.
func (g *guardedFS) Join(elem ...string) string { return filepath.Join(elem...) }

// Chroot is not supported.
func (g *guardedFS) Chroot(string) (billy.Filesystem, error) {
	return nil, errors.New("workspace: chroot is not supported")
}

// Root is the exported folder.
func (g *guardedFS) Root() string { return g.root }

// hostFile is an *os.File as a billy.File.
type hostFile struct {
	*os.File
	name string
}

func (f *hostFile) Name() string { return f.name }
func (f *hostFile) Lock() error  { return unix.Flock(int(f.Fd()), unix.LOCK_EX) }
func (f *hostFile) Unlock() error {
	return unix.Flock(int(f.Fd()), unix.LOCK_UN)
}
