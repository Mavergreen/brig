package nfs_test

// Tests for the local changes listed in ORIGIN.md: handles that survive a
// rename, handles with no fixed cap, and LINK. They serve a real directory,
// because handles are keyed by (device, inode).

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/go-git/go-billy/v5"
	"github.com/go-git/go-billy/v5/osfs"

	nfs "github.com/Mavergreen/brig/internal/third_party/go-nfs"
	"github.com/Mavergreen/brig/internal/third_party/go-nfs/helpers"

	nfsc "github.com/willscott/go-nfs-client/nfs"
	rpc "github.com/willscott/go-nfs-client/nfs/rpc"
	"github.com/willscott/go-nfs-client/nfs/xdr"
)

// linkFS adds billy.Change and nfs.UnixChange to a bound osfs, so LINK and
// SETATTR reach the host.
type linkFS struct {
	billy.Filesystem
	root string
}

func (l *linkFS) host(p string) string                   { return filepath.Join(l.root, p) }
func (l *linkFS) Chmod(p string, m os.FileMode) error    { return os.Chmod(l.host(p), m) }
func (l *linkFS) Lchown(p string, u, g int) error        { return os.Lchown(l.host(p), u, g) }
func (l *linkFS) Chown(p string, u, g int) error         { return os.Chown(l.host(p), u, g) }
func (l *linkFS) Chtimes(p string, a, m time.Time) error { return os.Chtimes(l.host(p), a, m) }
func (l *linkFS) Link(oldname, newname string) error {
	return os.Link(l.host(oldname), l.host(newname))
}
func (l *linkFS) Mknod(string, uint32, uint32, uint32) error { return os.ErrPermission }
func (l *linkFS) Mkfifo(string, uint32) error                { return os.ErrPermission }
func (l *linkFS) Socket(string) error                        { return os.ErrPermission }

// FilterAccess grants no change to a file named "ro".
func (l *linkFS) FilterAccess(p string, mask uint32) uint32 {
	if filepath.Base(p) == "ro" {
		return mask &^ (0x4 | 0x8 | 0x10)
	}
	return mask
}

type served struct {
	root   string
	target *nfsc.Target
}

// dialRPC dials the server with go-nfs-client, which binds a random local
// port in 49152-65535 for each connection and, unless privileged, gives up
// if that port is in use. It picks again on exactly that error.
func dialRPC(t *testing.T, addr string) *rpc.Client {
	t.Helper()
	for i := 0; ; i++ {
		c, err := rpc.DialTCP("tcp", addr, false)
		if err == nil {
			return c
		}
		if !errors.Is(err, syscall.EADDRINUSE) || i == 20 {
			t.Fatal(err)
		}
	}
}

func serveDir(t *testing.T) *served {
	t.Helper()
	root := t.TempDir()
	fs := &linkFS{Filesystem: osfs.New(root, osfs.WithBoundOS()), root: root}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	handler := helpers.NewCachingHandler(helpers.NewNullAuthHandler(fs), 1024)
	go func() { _ = nfs.Serve(listener, handler) }()

	c := dialRPC(t, listener.Addr().String())
	t.Cleanup(c.Close)
	var m nfsc.Mount
	m.Client = c
	target, err := m.Mount("/", rpc.AuthNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Unmount() })
	return &served{root: root, target: target}
}

func (s *served) write(t *testing.T, rel, content string) {
	t.Helper()
	p := filepath.Join(s.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readAll(t *testing.T, f io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(f)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	return string(b)
}

// git's lockfile dance: write index.lock, rename it over index, read index
// through the handle the client already holds.
func TestRenameOverThenRead(t *testing.T) {
	s := serveDir(t)
	s.write(t, "index", "old")
	s.write(t, "index.lock", "new")

	_, oldFH, err := s.target.Lookup("/index")
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.target.Open("/index.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if err := s.target.Rename("/index.lock", "/index"); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, f); got != "new" {
		t.Fatalf("read through the moved file's handle = %q, want %q", got, "new")
	}
	if _, err := s.target.GetAttr(oldFH); err == nil {
		t.Fatal("the overwritten file's handle still answers; want NFS3ERR_STALE")
	}

	// A second lock + rename over, as git does on the next index write.
	s.write(t, "index.lock", "newer")
	f2, err := s.target.Open("/index.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	if err := s.target.Rename("/index.lock", "/index"); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, f2); got != "newer" {
		t.Fatalf("second rename-over: read %q, want %q", got, "newer")
	}
}

func TestRenameDirKeepsChildHandles(t *testing.T) {
	s := serveDir(t)
	s.write(t, "d/sub/x", "child")
	f, err := s.target.Open("/d/sub/x")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := s.target.Rename("/d", "/e"); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, f); got != "child" {
		t.Fatalf("read through a child's handle after its directory moved = %q", got)
	}
}

// More entries than upstream's 1024-handle cache, walked twice: every handle
// from the first walk still answers, and the second walk hands out the same ones.
func TestHandlesSurviveABigTree(t *testing.T) {
	s := serveDir(t)
	const dirs, per = 50, 50 // 2500 files + 50 directories
	for d := 0; d < dirs; d++ {
		for f := 0; f < per; f++ {
			p := filepath.Join(s.root, fmt.Sprintf("d%02d", d), fmt.Sprintf("f%02d", f))
			if f == 0 {
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(p, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	walk := func() map[string][]byte {
		got := map[string][]byte{}
		top, err := s.target.ReadDirPlus("/")
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range top {
			if d.FileName == "." || d.FileName == ".." {
				continue
			}
			entries, err := s.target.ReadDirPlus("/" + d.FileName)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if e.FileName == "." || e.FileName == ".." {
					continue
				}
				got["/"+d.FileName+"/"+e.FileName] = e.Handle.FH
			}
		}
		return got
	}
	first := walk()
	if len(first) != dirs*per {
		t.Fatalf("first walk saw %d files, want %d", len(first), dirs*per)
	}
	second := walk()
	for p, fh := range first {
		if !bytes.Equal(second[p], fh) {
			t.Fatalf("%s: handle changed between walks", p)
		}
		if _, err := s.target.GetAttr(fh); err != nil {
			t.Fatalf("%s: first-walk handle no longer answers: %v", p, err)
		}
	}
}

const nfsProc3Link = 15 // the client has no constant for it

// LINK3args is a file handle and a diropargs3 (RFC 1813 3.3.15).
func link(t *testing.T, s *served, fh, dirFH []byte, name string) error {
	t.Helper()
	type linkArgs struct {
		rpc.Header
		File []byte
		Link nfsc.Diropargs3
	}
	res, err := s.target.Call(&linkArgs{
		Header: rpc.Header{Rpcvers: 2, Prog: nfsc.Nfs3Prog, Vers: nfsc.Nfs3Vers, Proc: nfsProc3Link, Cred: rpc.AuthNull, Verf: rpc.AuthNull},
		File:   fh,
		Link:   nfsc.Diropargs3{FH: dirFH, Filename: name},
	})
	if err != nil {
		return err
	}
	status, err := xdr.ReadUint32(res)
	if err != nil {
		return err
	}
	if err := nfsc.NFS3Error(status); err != nil {
		return err
	}
	// LINK3resok: post_op_attr file_attributes, then wcc_data linkdir_wcc.
	follows, err := xdr.ReadUint32(res)
	if err != nil || follows != 1 {
		t.Fatalf("LINK reply has no file attributes (follows=%d, err=%v)", follows, err)
	}
	var attr nfsc.Fattr
	if err := xdr.Read(res, &attr); err != nil {
		t.Fatalf("LINK reply attributes: %v", err)
	}
	if attr.Nlink != 2 {
		t.Fatalf("LINK reply nlink = %d, want 2", attr.Nlink)
	}
	return nil
}

func TestLink(t *testing.T) {
	s := serveDir(t)
	s.write(t, "a", "body")
	_, fh, err := s.target.Lookup("/a")
	if err != nil {
		t.Fatal(err)
	}
	_, rootFH, err := s.target.Lookup("/")
	if err != nil {
		t.Fatal(err)
	}
	if err := link(t, s, fh, rootFH, "b"); err != nil {
		t.Fatalf("LINK a b: %v", err)
	}
	ai, _ := os.Stat(filepath.Join(s.root, "a"))
	bi, err := os.Stat(filepath.Join(s.root, "b"))
	if err != nil || !os.SameFile(ai, bi) {
		t.Fatalf("b is not a hard link to a on the host (err=%v)", err)
	}
	_, bFH, err := s.target.Lookup("/b")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bFH, fh) {
		t.Fatal("two names of one inode got different handles")
	}

	// Removing one name leaves the other's handle working.
	if err := s.target.Remove("/a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.target.GetAttr(bFH); err != nil {
		t.Fatalf("handle of the remaining name went stale: %v", err)
	}

	s.write(t, "c", "")
	err = link(t, s, bFH, rootFH, "c")
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("LINK onto an existing name: err=%v, want NFS3ERR_EXIST", err)
	}
}

func TestAccessFilter(t *testing.T) {
	s := serveDir(t)
	s.write(t, "ro", "")
	s.write(t, "rw", "")
	const all = 0x3f
	if got, err := s.target.Access("/rw", all); err != nil || got != all {
		t.Fatalf("ACCESS rw = %#x, %v; want %#x", got, err, all)
	}
	if got, err := s.target.Access("/ro", all); err != nil || got != all&^(0x4|0x8|0x10) {
		t.Fatalf("ACCESS ro = %#x, %v; want MODIFY, EXTEND and DELETE withheld", got, err)
	}
}
