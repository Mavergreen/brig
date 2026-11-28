package helpers

import (
	"crypto/sha256"
	"encoding/binary"
	"io/fs"
	"os"
	pathpkg "path"
	"reflect"
	"strings"
	"sync"

	"github.com/Mavergreen/brig/internal/third_party/go-nfs"
	"github.com/Mavergreen/brig/internal/third_party/go-nfs/file"

	"github.com/go-git/go-billy/v5"
	lru "github.com/hashicorp/golang-lru/v2"
)

// NewCachingHandler wraps a handler to provide a basic to/from-file handle cache.
//
// brig: handles are keyed by (device, inode) and kept in an unbounded map,
// so they survive renames and big trees. limit now bounds only the cache of
// directory listings, and sets HandleLimit (which READDIR uses to size a
// reply).
func NewCachingHandler(h nfs.Handler, limit int) nfs.Handler {
	return NewCachingHandlerWithVerifierLimit(h, limit, limit)
}

// NewCachingHandlerWithVerifierLimit provides a basic to/from-file handle cache that can be tuned with a smaller cache of active directory listings.
func NewCachingHandlerWithVerifierLimit(h nfs.Handler, limit int, verifierLimit int) nfs.Handler {
	if limit < 2 || verifierLimit < 2 {
		nfs.Log.Warnf("Caching handler created with insufficient cache to support directory listing", "size", limit, "verifiers", verifierLimit)
	}
	verifiers, _ := lru.New[uint64, verifier](verifierLimit)
	return &CachingHandler{
		Handler:         h,
		nodes:           make(map[handleKey]*node),
		byPath:          make(map[string]handleKey),
		added:           make(map[string]uint64),
		sweepAt:         minSweep,
		activeVerifiers: verifiers,
		cacheLimit:      limit,
	}
}

// CachingHandler implements to/from handle over a map keyed by (device, inode).
type CachingHandler struct {
	nfs.Handler
	mu              sync.Mutex
	nodes           map[handleKey]*node
	byPath          map[string]handleKey // joined path -> key, every name of every node
	added           map[string]uint64    // joined path -> gen when last recorded
	gen             uint64               // counts names recorded
	nextSynthetic   uint64
	sweepAt         int          // sweep dead names once this many nodes exist
	renaming        sync.RWMutex // held shared across each RENAME, exclusively to forget names
	activeVerifiers *lru.Cache[uint64, verifier]
	cacheLimit      int
}

// handleKey is a file's identity: its device and inode. A filesystem whose
// FileInfo carries neither (an in-memory one) gets a synthetic key per path,
// with dev set to syntheticDev.
type handleKey struct {
	dev, ino uint64
}

const syntheticDev = ^uint64(0)

// minSweep is the node count at which the first sweep for dead names runs.
const minSweep = 1024

func (k handleKey) synthetic() bool { return k.dev == syntheticDev }

func (k handleKey) bytes() []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint64(b[0:8], k.dev)
	binary.BigEndian.PutUint64(b[8:16], k.ino)
	return b
}

func keyFromBytes(fh []byte) (handleKey, bool) {
	if len(fh) != 16 {
		return handleKey{}, false
	}
	return handleKey{binary.BigEndian.Uint64(fh[0:8]), binary.BigEndian.Uint64(fh[8:16])}, true
}

// node is one file and every name it is known by (more than one for a hard link).
type node struct {
	f     billy.Filesystem
	paths [][]string
}

func joinKey(path []string) string { return strings.Join(path, "/") }

// canonical is path with "", "." and ".." components resolved lexically and
// any "/" inside a component split out, as the exported filesystem reads
// it. brig: every spelling of a name (x, ./x, .//x) then maps to one entry,
// so aliases can't grow the map.
func canonical(path []string) []string {
	c := pathpkg.Clean("/" + strings.Join(path, "/"))
	if c == "/" {
		return []string{}
	}
	return strings.Split(c[1:], "/")
}

func statKey(f billy.Filesystem, path []string) (handleKey, bool) {
	info, err := f.Lstat(f.Join(path...))
	if err != nil || info == nil {
		return handleKey{}, false
	}
	return infoKey(info)
}

func infoKey(info os.FileInfo) (handleKey, bool) {
	fi := file.GetInfo(info)
	if fi == nil || (fi.Dev == 0 && fi.Fileid == 0) {
		return handleKey{}, false
	}
	return handleKey{fi.Dev, fi.Fileid}, true
}

// addPathLocked records path as a name of k, and forgets it as a name of any
// other node.
func (c *CachingHandler) addPathLocked(f billy.Filesystem, k handleKey, path []string) {
	jp := joinKey(path)
	if old, ok := c.byPath[jp]; ok && old != k {
		c.dropPathLocked(old, jp)
	}
	c.byPath[jp] = k
	c.gen++
	c.added[jp] = c.gen
	n, ok := c.nodes[k]
	if !ok {
		n = &node{f: f}
		c.nodes[k] = n
	}
	for _, p := range n.paths {
		if joinKey(p) == jp {
			return
		}
	}
	n.paths = append(n.paths, append([]string{}, path...))
}

// dropPathLocked forgets jp as a name of k, and k itself once it has no names.
func (c *CachingHandler) dropPathLocked(k handleKey, jp string) {
	if c.byPath[jp] == k {
		delete(c.byPath, jp)
		delete(c.added, jp)
	}
	n, ok := c.nodes[k]
	if !ok {
		return
	}
	kept := n.paths[:0]
	for _, p := range n.paths {
		if joinKey(p) != jp {
			kept = append(kept, p)
		}
	}
	n.paths = kept
	if len(n.paths) == 0 {
		delete(c.nodes, k)
	}
}

// ToHandle takes a file and represents it with an opaque handle to reference it.
// brig: the handle is the file's (device, inode), as for a stateless unix
// server; the map from it back to a path is unbounded, and swept of dead
// names as it grows. A name that doesn't exist gets a handle that is never
// recorded (RENAME and REMOVE ask for one before acting), so a stream of
// missing names can't grow the map. Names are recorded canonical.
func (c *CachingHandler) ToHandle(f billy.Filesystem, path []string) []byte {
	path = canonical(path)
	info, err := f.Lstat(f.Join(path...))
	if err != nil || info == nil {
		c.mu.Lock()
		c.nextSynthetic++
		k := handleKey{syntheticDev, c.nextSynthetic}
		c.mu.Unlock()
		return k.bytes()
	}
	k, ok := infoKey(info)
	c.mu.Lock()
	if !ok {
		if old, found := c.byPath[joinKey(path)]; found && old.synthetic() && reflect.DeepEqual(c.nodes[old].f, f) {
			k = old
		} else {
			c.nextSynthetic++
			k = handleKey{syntheticDev, c.nextSynthetic}
		}
	}
	c.addPathLocked(f, k, path)
	sweep := len(c.nodes) >= c.sweepAt
	c.mu.Unlock()
	if sweep {
		c.sweep()
	}
	return k.bytes()
}

// alive reports whether path still names k.
func alive(f billy.Filesystem, k handleKey, path []string) bool {
	if k.synthetic() {
		_, err := f.Lstat(f.Join(path...))
		return err == nil
	}
	got, ok := statKey(f, path)
	return ok && got == k
}

// sweep forgets every name that no longer names its file. It stats every
// name holding no lock, so handle lookups and renames go on meanwhile.
// Then, excluding renames (so a name moved on disk but not yet re-pointed
// isn't lost), it stats again only the names it found dead, and forgets
// those still dead and not recorded again since its snapshot.
func (c *CachingHandler) sweep() {
	type name struct {
		k  handleKey
		f  billy.Filesystem
		p  []string
		jp string
	}
	c.mu.Lock()
	var names []name
	for k, n := range c.nodes {
		for _, p := range n.paths {
			names = append(names, name{k, n.f, p, joinKey(p)})
		}
	}
	gen := c.gen
	c.mu.Unlock()

	var dead []name
	for _, n := range names {
		if !alive(n.f, n.k, n.p) {
			dead = append(dead, n)
		}
	}

	c.renaming.Lock()
	defer c.renaming.Unlock()
	stillDead := dead[:0]
	for _, n := range dead {
		if !alive(n.f, n.k, n.p) {
			stillDead = append(stillDead, n)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range stillDead {
		if c.byPath[n.jp] == n.k && c.added[n.jp] <= gen {
			c.dropPathLocked(n.k, n.jp)
		}
	}
	c.sweepAt = max(minSweep, 2*len(c.nodes))
}

// RenameLock is held by the server across a RENAME and its RenameHandle.
// brig: forgetting names (sweep, InvalidateHandle) waits for it, so a name
// already moved on disk but not yet re-pointed is never dropped.
func (c *CachingHandler) RenameLock() func() {
	c.renaming.RLock()
	return c.renaming.RUnlock
}

// FromHandle converts from an opaque handle to the file it represents.
// brig: a name is used only while it still names the same inode. It never
// forgets a name (that is the sweep's job), so a lookup racing a rename can
// fail but can't lose the handle.
func (c *CachingHandler) FromHandle(fh []byte) (billy.Filesystem, []string, error) {
	k, ok := keyFromBytes(fh)
	if !ok {
		return nil, []string{}, &nfs.NFSStatusError{NFSStatus: nfs.NFSStatusBadHandle}
	}
	c.mu.Lock()
	n, ok := c.nodes[k]
	var f billy.Filesystem
	var paths [][]string
	if ok {
		f = n.f
		for _, p := range n.paths {
			paths = append(paths, append([]string{}, p...))
		}
	}
	c.mu.Unlock()
	if !ok || len(paths) == 0 {
		return nil, []string{}, &nfs.NFSStatusError{NFSStatus: nfs.NFSStatusStale}
	}
	if k.synthetic() {
		return f, paths[0], nil
	}
	for _, p := range paths {
		if got, ok := statKey(f, p); ok && got == k {
			return f, p, nil
		}
	}
	return nil, []string{}, &nfs.NFSStatusError{NFSStatus: nfs.NFSStatusStale}
}

// InvalidateHandle is called after a REMOVE or RMDIR. brig: it forgets only
// the names that no longer resolve to the file, so another hard link to it
// keeps working.
func (c *CachingHandler) InvalidateHandle(fs billy.Filesystem, handle []byte) error {
	k, ok := keyFromBytes(handle)
	if !ok {
		return nil
	}
	c.renaming.Lock()
	defer c.renaming.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.nodes[k]
	if !ok {
		return nil
	}
	for _, p := range append([][]string{}, n.paths...) {
		if !alive(n.f, k, p) {
			c.dropPathLocked(k, joinKey(p))
		}
	}
	return nil
}

// RenameHandle is called after a successful RENAME of from to to. brig: it
// forgets the names of an overwritten target and re-points every name under
// from (the file, or a directory and its contents) to the same place under
// to, so the client's handles keep working.
func (c *CachingHandler) RenameHandle(f billy.Filesystem, from, to []string) {
	from, to = canonical(from), canonical(to)
	c.mu.Lock()
	defer c.mu.Unlock()
	type move struct {
		k        handleKey
		old, new string
		newPath  []string
	}
	var moves []move
	var dropped []struct {
		k  handleKey
		jp string
	}
	for jp, k := range c.byPath {
		n := c.nodes[k]
		if n == nil {
			continue
		}
		for _, p := range n.paths {
			if joinKey(p) != jp {
				continue
			}
			switch {
			case hasPrefix(p, from):
				np := append(append([]string{}, to...), p[len(from):]...)
				moves = append(moves, move{k, jp, joinKey(np), np})
			case hasPrefix(p, to):
				dropped = append(dropped, struct {
					k  handleKey
					jp string
				}{k, jp})
			}
		}
	}
	for _, d := range dropped {
		c.dropPathLocked(d.k, d.jp)
	}
	for _, m := range moves {
		c.dropPathLocked(m.k, m.old)
	}
	for _, m := range moves {
		c.addPathLocked(f, m.k, m.newPath)
	}
}

// HandleLimit exports how many file handles can be safely stored by this cache.
// brig: handles are unbounded; this is the READDIR sizing hint.
func (c *CachingHandler) HandleLimit() int {
	return c.cacheLimit
}

func hasPrefix(path, prefix []string) bool {
	if len(prefix) > len(path) {
		return false
	}
	for i, e := range prefix {
		if path[i] != e {
			return false
		}
	}
	return true
}

type verifier struct {
	path     string
	contents []fs.FileInfo
}

func hashPathAndContents(path string, contents []fs.FileInfo) uint64 {
	//calculate a cookie-verifier.
	vHash := sha256.New()

	// Add the path to avoid collisions of directories with the same content
	vHash.Write(binary.BigEndian.AppendUint64([]byte{}, uint64(len(path))))
	vHash.Write([]byte(path))

	for _, c := range contents {
		vHash.Write([]byte(c.Name())) // Never fails according to the docs
	}

	verify := vHash.Sum(nil)[0:8]
	return binary.BigEndian.Uint64(verify)
}

func (c *CachingHandler) VerifierFor(path string, contents []fs.FileInfo) uint64 {
	id := hashPathAndContents(path, contents)
	c.activeVerifiers.Add(id, verifier{path, contents})
	return id
}

func (c *CachingHandler) DataForVerifier(path string, id uint64) []fs.FileInfo {
	if cache, ok := c.activeVerifiers.Get(id); ok {
		return cache.contents
	}
	return nil
}
