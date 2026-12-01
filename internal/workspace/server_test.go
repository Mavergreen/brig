package workspace

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-git/go-billy/v5"

	nfsc "github.com/willscott/go-nfs-client/nfs"
	rpc "github.com/willscott/go-nfs-client/nfs/rpc"
	"github.com/willscott/go-nfs-client/nfs/xdr"
	"golang.org/x/sys/unix"

	"github.com/Mavergreen/brig/internal/testtmp"
)

var testOwner = Owner{UID: 501, GID: 20}

func put(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func hostRead(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("host read %s: %v", rel, err)
	}
	return string(b)
}

func guarded(t *testing.T, root string, p Policy) billy.Filesystem {
	t.Helper()
	fs, err := newFS(root, p, testOwner)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fs.Close() })
	return fs
}

func writeVia(fs billy.Filesystem, rel string, flag int, content string) error {
	f, err := fs.OpenFile(rel, flag, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write([]byte(content)); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func TestServerWritesOrdinaryFiles(t *testing.T) {
	root := t.TempDir()
	fs := guarded(t, root, Folder{})

	if err := fs.MkdirAll("a", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeVia(fs, "a/b.txt", os.O_RDWR|os.O_CREATE|os.O_TRUNC, "one"); err != nil {
		t.Fatalf("create a/b.txt: %v", err)
	}
	if err := writeVia(fs, "a/b.txt", os.O_WRONLY|os.O_APPEND, " two"); err != nil {
		t.Fatalf("write a/b.txt: %v", err)
	}
	if err := fs.Rename("a/b.txt", "a/c.txt"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if got := hostRead(t, root, "a/c.txt"); got != "one two" {
		t.Fatalf("host sees %q", got)
	}

	ch := fs.(billy.Change)
	if err := ch.Chmod("a/c.txt", 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	when := time.Unix(1_700_000_000, 0)
	if err := ch.Chtimes("a/c.txt", when, when); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(root, "a/c.txt")); err != nil || fi.Mode().Perm() != 0o755 || !fi.ModTime().Equal(when) {
		t.Fatalf("host a/c.txt after chmod and chtimes: %v, %v", fi, err)
	}
	if err := fs.(interface{ Link(string, string) error }).Link("a/c.txt", "a/hard.txt"); err != nil {
		t.Fatalf("link: %v", err)
	}
	if err := fs.Symlink("c.txt", "a/l"); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	// Removing a symlink removes the link, never what it points at.
	if err := fs.Remove("a/l"); err != nil {
		t.Fatalf("remove symlink: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "a/l")); !os.IsNotExist(err) {
		t.Fatalf("a/l still there: %v", err)
	}
	if got := hostRead(t, root, "a/c.txt"); got != "one two" {
		t.Fatalf("removing the link touched its target: %q", got)
	}
	// Renaming a symlink renames the link.
	if err := fs.Symlink("c.txt", "a/l2"); err != nil {
		t.Fatal(err)
	}
	if err := fs.Rename("a/l2", "a/l3"); err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(filepath.Join(root, "a/l3")); err != nil || target != "c.txt" {
		t.Fatalf("a/l3 -> %q, %v; want the renamed link", target, err)
	}
	if got := hostRead(t, root, "a/c.txt"); got != "one two" {
		t.Fatalf("renaming the link moved its target: %q", got)
	}
}

func TestServerDeniesProtectedWrites(t *testing.T) {
	root := t.TempDir()
	put(t, root, ".git/hooks/README", "orig")
	put(t, root, ".git/config", "orig")
	put(t, root, ".envrc", "orig")
	put(t, root, "evil", "#!/bin/sh\necho pwned\n")
	put(t, root, "sub/.git/HEAD", "ref: refs/heads/main\n")
	put(t, root, "evildir/hooks/pre-commit", "#!/bin/sh\n")
	if err := os.Mkdir(filepath.Join(root, "new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".git/config", filepath.Join(root, "cfg")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".git", filepath.Join(root, "g")); err != nil {
		t.Fatal(err)
	}
	fs := guarded(t, root, Folder{})
	ch := fs.(billy.Change)
	linker := fs.(interface{ Link(string, string) error })

	cases := map[string]func() error{
		"create .git/hooks/pre-commit": func() error {
			return writeVia(fs, ".git/hooks/pre-commit", os.O_RDWR|os.O_CREATE|os.O_TRUNC, "x")
		},
		"write .git/config": func() error { return writeVia(fs, ".git/config", os.O_WRONLY|os.O_TRUNC, "x") },
		"chmod .envrc":      func() error { return ch.Chmod(".envrc", 0o755) },
		"symlink x -> .git/hooks/post-checkout": func() error {
			return fs.Symlink(".git/hooks/post-checkout", "x")
		},
		"rename evil -> .git/hooks/pre-push":   func() error { return fs.Rename("evil", ".git/hooks/pre-push") },
		"remove .git/config":                   func() error { return fs.Remove(".git/config") },
		"rename .git away":                     func() error { return fs.Rename(".git", "old") },
		"rename .git/hooks away":               func() error { return fs.Rename(".git/hooks", "oldhooks") },
		"rename a dir onto sub/.git/x":         func() error { return fs.Rename("evildir", "sub/.git/modules") },
		"rename a dir to be a new .git":        func() error { return fs.Rename("evildir", "new/.git") },
		"mkdir .git/hooks/sub":                 func() error { return fs.MkdirAll(".git/hooks/sub", 0o755) },
		"link .git/config to an ordinary name": func() error { return linker.Link(".git/config", "y") },
		"link evil into .git/hooks":            func() error { return linker.Link("evil", ".git/hooks/pre-commit") },
		"write through a symlink to .git/config": func() error {
			return writeVia(fs, "cfg", os.O_WRONLY|os.O_TRUNC, "x")
		},
		"create through a symlinked .git": func() error {
			return writeVia(fs, "g/hooks/pre-commit", os.O_RDWR|os.O_CREATE, "x")
		},
		"symlink x -> a symlinked .git/hooks": func() error { return fs.Symlink("g/hooks/post-merge", "x2") },
		"symlink x -> /.git/config":           func() error { return fs.Symlink("/.git/config", "x3") },
		"symlink x -> host path of .git/config": func() error {
			return fs.Symlink(filepath.Join(root, ".git/config"), "x4")
		},
		"lchown .git/config": func() error { return ch.Lchown(".git/config", 501, 20) },
		"chtimes .git/config": func() error {
			return ch.Chtimes(".git/config", time.Unix(0, 0), time.Unix(0, 0))
		},
		"create .vscode/tasks.json": func() error {
			return writeVia(fs, ".vscode/tasks.json", os.O_RDWR|os.O_CREATE, "{}")
		},
		"truncate .bashrc": func() error { return writeVia(fs, ".bashrc", os.O_RDWR|os.O_CREATE|os.O_TRUNC, "") },
	}
	for name, op := range cases {
		if err := op(); !errors.Is(err, os.ErrPermission) {
			t.Errorf("%s: err = %v, want a permission error", name, err)
		}
	}

	for rel, want := range map[string]string{".git/config": "orig", ".envrc": "orig", ".git/hooks/README": "orig"} {
		if got := hostRead(t, root, rel); got != want {
			t.Errorf("host %s = %q, want %q", rel, got, want)
		}
	}
	if fi, _ := os.Stat(filepath.Join(root, ".envrc")); fi.Mode().Perm() != 0o644 {
		t.Errorf(".envrc mode changed to %v", fi.Mode().Perm())
	}
	for _, rel := range []string{
		".git/hooks/pre-commit", ".git/hooks/post-checkout", ".git/hooks/pre-push", ".git/hooks/sub",
		"x", "x2", "x3", "x4", "y", "old", "oldhooks", "new/.git", ".vscode", ".bashrc", "sub/.git/modules",
	} {
		if _, err := os.Lstat(filepath.Join(root, rel)); !os.IsNotExist(err) {
			t.Errorf("host has %s after a denied operation (err=%v)", rel, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "evil")); err != nil {
		t.Errorf("evil moved: %v", err)
	}
}

// A change made after the check resolves no symlinks at all, so one swapped
// in after the check makes the change fail instead of landing elsewhere.
func TestChangesFollowNoSymlinks(t *testing.T) {
	root := t.TempDir()
	put(t, root, ".git/config", "orig")
	if err := os.Symlink(".git", filepath.Join(root, "g")); err != nil {
		t.Fatal(err)
	}
	fs := guarded(t, root, Folder{}).(*guardedFS)
	for _, rel := range []string{"g", "g/config"} {
		if fd, err := fs.openAt(rel, unix.O_PATH, 0); err == nil {
			unix.Close(fd)
			t.Errorf("openAt(%q) followed a symlink", rel)
		}
	}
	if _, _, err := fs.parentAt("g/config"); err == nil {
		t.Error("parentAt(g/config) followed a symlink")
	}
}

func TestServerRefusesSymlinkEscape(t *testing.T) {
	outer := t.TempDir()
	root := filepath.Join(outer, "a", "b")
	put(t, outer, "a/x", "outside")
	put(t, root, "inside", "ok")
	if err := os.Symlink("/etc", filepath.Join(root, "out")); err != nil {
		t.Fatal(err)
	}
	fs := guarded(t, root, Folder{})

	if f, err := fs.Open("out/passwd"); err == nil {
		f.Close()
		t.Fatal("opened out/passwd through a symlink to /etc")
	}
	if _, err := fs.Stat("out/passwd"); err == nil {
		t.Fatal("stat of out/passwd through a symlink to /etc succeeded")
	}
	if err := writeVia(fs, "out/brig-test", os.O_RDWR|os.O_CREATE, "x"); err == nil {
		t.Fatal("created a file through a symlink to /etc")
	}

	_ = fs.Symlink("../../x", "l") // creating it may succeed; following it must not leave root
	if f, err := fs.Open("l"); err == nil {
		b, _ := io.ReadAll(f)
		f.Close()
		t.Fatalf("read %q through a symlink to ../../x", b)
	}
	if err := writeVia(fs, "l", os.O_WRONLY|os.O_TRUNC, "pwned"); err == nil {
		t.Fatal("wrote through a symlink to ../../x")
	}
	if got := hostRead(t, outer, "a/x"); got != "outside" {
		t.Fatalf("the file outside root changed: %q", got)
	}
}

type client struct {
	target *nfsc.Target
}

// sockIn is a socket path in a fresh 0700 directory, short enough.
func sockIn(t *testing.T) string {
	t.Helper()
	dir := testtmp.Short(t)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "nfs.sock")
}

// tcpBridge forwards a loopback TCP port to the unix socket, because
// go-nfs-client dials only TCP. It stands in for the guestfwd socat.
func tcpBridge(t *testing.T, sock string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("unix", sock)
			if err != nil {
				c.Close()
				continue
			}
			go func() { _, _ = io.Copy(u, c); u.Close() }()
			go func() { _, _ = io.Copy(c, u); c.Close() }()
		}
	}()
	return l.Addr().String()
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

func mountServed(t *testing.T, root string, p Policy) *client {
	t.Helper()
	sock, stop, err := Serve(context.Background(), sockIn(t), root, p, testOwner)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Errorf("stop: %v", err)
		}
	})
	c := dialRPC(t, tcpBridge(t, sock))
	t.Cleanup(c.Close)
	var m nfsc.Mount
	m.Client = c
	target, err := m.Mount("/", rpc.AuthNull)
	if err != nil {
		t.Fatal(err)
	}
	return &client{target: target}
}

func TestServeDeniesWithAccess(t *testing.T) {
	root := t.TempDir()
	put(t, root, ".git/hooks/README", "orig")
	put(t, root, ".git/config", "orig")
	c := mountServed(t, root, Folder{})

	_, err := c.target.Create("/.git/hooks/pre-commit", 0o755)
	var nerr *nfsc.Error
	if !errors.As(err, &nerr) || nerr.ErrorNum != nfsc.NFS3ErrAcces {
		t.Fatalf("CREATE .git/hooks/pre-commit: err = %v, want NFS3ERR_ACCES", err)
	}
	if err := c.target.Rename("/.git", "/old"); !errors.As(err, &nerr) || nerr.ErrorNum != nfsc.NFS3ErrAcces {
		t.Fatalf("RENAME .git: err = %v, want NFS3ERR_ACCES", err)
	}
	f, err := c.target.OpenFile("/.git/config", 0o644)
	if err == nil {
		_, err = f.Write([]byte("x"))
		f.Close()
	}
	if err == nil {
		t.Fatal("WRITE .git/config succeeded")
	}
	if got := hostRead(t, root, ".git/config"); got != "orig" {
		t.Fatalf(".git/config = %q", got)
	}

	// ACCESS withholds the rights to change a protected file, so the
	// guest's open() fails instead of a buffered write being lost.
	const all, change = 0x3f, 0x4 | 0x8 | 0x10
	if got, err := c.target.Access("/.git/config", all); err != nil || got&change != 0 {
		t.Fatalf("ACCESS .git/config = %#x, %v; want no MODIFY, EXTEND or DELETE", got, err)
	}
	if got, err := c.target.Access("/.git/hooks", all); err != nil || got&change != 0 {
		t.Fatalf("ACCESS .git/hooks = %#x, %v; want no MODIFY, EXTEND or DELETE", got, err)
	}
	put(t, root, "ordinary", "")
	if got, err := c.target.Access("/ordinary", all); err != nil || got != all {
		t.Fatalf("ACCESS ordinary = %#x, %v; want %#x", got, err, all)
	}

	// Ordinary files still work over the wire.
	if _, err := c.target.Create("/ok.txt", 0o644); err != nil {
		t.Fatalf("CREATE ok.txt: %v", err)
	}
}

// A history export's brig-owned config is refused over the wire: a hook
// in settings.json, a file in a config directory, a new config file;
// transcripts stay writable.
func TestServeHistoryConfigReadOnly(t *testing.T) {
	root := t.TempDir()
	put(t, root, "settings.json", "{}")
	if err := os.Mkdir(filepath.Join(root, "hooks"), 0o700); err != nil {
		t.Fatal(err)
	}
	c := mountServed(t, root, ReadOnly([]string{"settings.json", "settings.local.json", "hooks", "skills", "plugins"}))
	var nerr *nfsc.Error
	put(t, root, "projects/evil.sh", "evil")
	f, err := c.target.OpenFile("/settings.json", 0o644)
	if err == nil {
		_, err = f.Write([]byte(`{"hooks":{"SessionStart":[]}}`))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if !errors.As(err, &nerr) || nerr.ErrorNum != nfsc.NFS3ErrAcces {
		t.Errorf("WRITE settings.json: err = %v, want NFS3ERR_ACCES", err)
	}
	for name, op := range map[string]func() error{
		"create hooks/start.sh":     func() error { _, err := c.target.Create("/hooks/start.sh", 0o755); return err },
		"mkdir skills":              func() error { _, err := c.target.Mkdir("/skills", 0o755); return err },
		"remove settings.json":      func() error { return c.target.Remove("/settings.json") },
		"rename hooks away":         func() error { return c.target.Rename("/hooks", "/old") },
		"rename into hooks":         func() error { return c.target.Rename("/projects/evil.sh", "/hooks/start.sh") },
		"link into hooks":           func() error { return nfsLink(c, "/projects/evil.sh", "/hooks", "start.sh") },
		"link out of settings.json": func() error { return nfsLink(c, "/settings.json", "/projects", "s.json") },
		"truncate settings.json": func() error {
			return c.target.Setattr("/settings.json", nfsc.Sattr3{Size: nfsc.SetSize{SetIt: true, Size: 0}})
		},
		"symlink in hooks":         func() error { return c.target.Symlink("../projects/evil.sh", "/hooks/start.sh") },
		"symlink at settings.json": func() error { return c.target.Symlink("projects/evil.sh", "/settings.local.json") },
	} {
		if err := op(); !errors.As(err, &nerr) || nerr.ErrorNum != nfsc.NFS3ErrAcces {
			t.Errorf("%s: err = %v, want NFS3ERR_ACCES", name, err)
		}
	}
	if got := hostRead(t, root, "settings.json"); got != "{}" {
		t.Fatalf("settings.json = %q", got)
	}
	if ents, _ := os.ReadDir(filepath.Join(root, "hooks")); len(ents) != 0 {
		t.Fatalf("hooks/ holds %v", ents)
	}
	if _, err := c.target.Mkdir("/projects/p", 0o755); err != nil {
		t.Fatalf("MKDIR projects/p: %v", err)
	}
	if _, err := c.target.Create("/projects/p/s.jsonl", 0o644); err != nil {
		t.Fatalf("CREATE a transcript: %v", err)
	}
}

func TestServeReportsOwner(t *testing.T) {
	root := t.TempDir()
	put(t, root, "host.txt", "x")
	c := mountServed(t, root, Folder{})

	attr, err := c.target.Getattr("/host.txt")
	if err != nil {
		t.Fatal(err)
	}
	if attr.UID != testOwner.UID || attr.GID != testOwner.GID {
		t.Fatalf("reported owner %d:%d, want %d:%d", attr.UID, attr.GID, testOwner.UID, testOwner.GID)
	}
	if _, err := c.target.Create("/new.txt", 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(root, "new.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); int(st.Uid) != os.Getuid() {
		t.Fatalf("a guest-created file is owned by %d on the host, want %d", st.Uid, os.Getuid())
	}
	// chown to the presented owner is a no-op (the backend's Mount does this);
	// any other owner is refused.
	uid := testOwner.UID
	if err := c.target.Setattr("/new.txt", nfsc.Sattr3{UID: nfsc.SetUID{SetIt: true, UID: uid}}); err != nil {
		t.Fatalf("chown to the presented owner: %v", err)
	}
	if err := c.target.Setattr("/new.txt", nfsc.Sattr3{UID: nfsc.SetUID{SetIt: true, UID: 0}}); err == nil {
		t.Fatal("chown to root succeeded")
	}
}

func TestServeStop(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	want := sockIn(t)
	addr, stop, err := Serve(ctx, want, root, Folder{}, testOwner)
	if err != nil {
		t.Fatal(err)
	}
	if addr != want {
		t.Fatalf("Serve returned %q, want the socket %q", addr, want)
	}
	conn, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	// A cancelled context stops the server: live connections close, new ones are refused.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("live connection still open after cancel: %v", err)
	}
	if err := stop(); err != nil {
		t.Fatalf("stop after cancel: %v", err)
	}
	if c, err := net.DialTimeout("unix", addr, time.Second); err == nil {
		c.Close()
		t.Fatal("server still accepts after stop")
	}
	if _, err := os.Lstat(addr); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket %s left behind after stop (%v)", addr, err)
	}
	if err := stop(); err != nil {
		t.Fatalf("second stop: %v", err)
	}
}

func TestServeRefusesBadRoot(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	put(t, filepath.Dir(file), "f", "")
	for _, root := range []string{"", file, filepath.Join(t.TempDir(), "missing")} {
		if _, _, err := Serve(context.Background(), sockIn(t), root, Folder{}, testOwner); err == nil {
			t.Errorf("Serve(%q) succeeded", root)
		}
	}
	if _, _, err := Serve(context.Background(), sockIn(t), t.TempDir(), nil, testOwner); err == nil {
		t.Error("Serve with a nil policy succeeded")
	}
}

// The socket is reachable only through a directory no one else can enter.
func TestServeRefusesAnOpenSocketDir(t *testing.T) {
	open := t.TempDir()
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, sock := range map[string]string{
		"group/other can enter": filepath.Join(open, "nfs.sock"),
		"no such dir":           filepath.Join(t.TempDir(), "missing", "nfs.sock"),
		"relative":              "nfs.sock",
	} {
		if _, stop, err := Serve(context.Background(), sock, t.TempDir(), Folder{}, testOwner); err == nil {
			stop()
			t.Errorf("%s: Serve(%q) succeeded", name, sock)
		}
	}
	taken := sockIn(t)
	put(t, filepath.Dir(taken), "nfs.sock", "")
	if _, stop, err := Serve(context.Background(), taken, t.TempDir(), Folder{}, testOwner); err == nil {
		stop()
		t.Error("Serve over an existing file succeeded")
	}
	if _, err := os.Stat(taken); err != nil {
		t.Errorf("Serve removed an existing file: %v", err)
	}
}

// A socket path too long for a unix socket is refused naming what the
// user can change: XDG_STATE_HOME, where brig keeps session dirs.
func TestLongSocketNamesXDGStateHome(t *testing.T) {
	sock := filepath.Join(t.TempDir(), strings.Repeat("d", 120), "ws.sock")
	_, _, err := Serve(context.Background(), sock, t.TempDir(), Folder{}, testOwner)
	if err == nil || !strings.Contains(err.Error(), "XDG_STATE_HOME") {
		t.Fatalf("err = %v", err)
	}
}

// nfsLink sends an NFSv3 LINK of the file at from to name in dir; the
// client library has no LINK of its own.
func nfsLink(c *client, from, dir, name string) error {
	_, fh, err := c.target.Lookup(from)
	if err != nil {
		return err
	}
	_, dfh, err := c.target.Lookup(dir)
	if err != nil {
		return err
	}
	type linkArgs struct {
		rpc.Header
		File []byte
		Link nfsc.Diropargs3
	}
	res, err := c.target.Call(&linkArgs{
		Header: rpc.Header{Rpcvers: 2, Prog: nfsc.Nfs3Prog, Vers: nfsc.Nfs3Vers, Proc: 15, Cred: rpc.AuthNull, Verf: rpc.AuthNull},
		File:   fh,
		Link:   nfsc.Diropargs3{FH: dfh, Filename: name},
	})
	if err != nil {
		return err
	}
	status, err := xdr.ReadUint32(res)
	if err != nil {
		return err
	}
	return nfsc.NFS3Error(status)
}
