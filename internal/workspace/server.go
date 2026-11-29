//go:build linux

package workspace

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	nfs "github.com/Mavergreen/brig/internal/third_party/go-nfs"
	"github.com/Mavergreen/brig/internal/third_party/go-nfs/helpers"
)

// Owner is the uid and gid the guest sees on every file: the guest's agent
// user. Writes from the guest still land on the host as the user running brig.
type Owner struct {
	UID, GID uint32
}

// listingCache bounds go-nfs's cache of directory listings (and sizes READDIR
// replies). File handles are not capped.
const listingCache = 1024

// sunPathMax is the size of sockaddr_un's sun_path on Linux.
const sunPathMax = 108

// Serve exports root over NFSv3 on the unix socket sock, refusing with
// NFS3ERR_ACCES any change p denies. Files appear owned by owner. It
// refuses to export a folder that a host file host tools run or trust,
// such as ~/.bashrc, resolves into.
//
// sock's directory must be a real directory only this user can enter (mode
// 0700, as a session dir is), because the server has no authentication:
// anyone who can connect can mount. The guest reaches it through a guestfwd
// to the socket. go-nfs's log goes to <name>.log beside the socket, capped
// at about 1 MB with one older file, <name>.log.1.
//
// stop closes the listener and every connection, waits for the server to
// finish, removes the socket, and is safe to call more than once;
// cancelling ctx calls it too.
func Serve(ctx context.Context, sock, root string, p Policy, owner Owner) (addr string, stop func() error, err error) {
	if err := checkSocketPath(sock); err != nil {
		return "", nil, err
	}
	fs, err := newFS(root, p, owner)
	if err != nil {
		return "", nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		err = fmt.Errorf("workspace: %w", err)
	} else {
		err = checkHostFiles(home, os.Getenv("XDG_CONFIG_HOME"), fs.root)
	}
	if err != nil {
		_ = fs.Close()
		return "", nil, err
	}
	logPath := strings.TrimSuffix(sock, filepath.Ext(sock)) + ".log"
	logFile, err := openCappedLog(logPath)
	if err != nil {
		_ = fs.Close()
		return "", nil, fmt.Errorf("workspace: %w", err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		_ = fs.Close()
		_ = logFile.Close()
		return "", nil, fmt.Errorf("workspace: listen: %w", err)
	}
	addLogSink(logFile)
	tl := &trackingListener{Listener: ln, conns: map[net.Conn]struct{}{}}
	handler := helpers.NewCachingHandler(helpers.NewNullAuthHandler(fs), listingCache)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = nfs.Serve(tl, handler)
	}()

	var once sync.Once
	var stopErr error
	stop = func() error {
		once.Do(func() {
			tl.closeAll()
			<-done
			removeLogSink(logFile)
			stopErr = errors.Join(fs.Close(), logFile.Close())
			if err := os.Remove(sock); err != nil && !errors.Is(err, os.ErrNotExist) {
				stopErr = errors.Join(stopErr, err)
			}
		})
		return stopErr
	}
	go func() {
		select {
		case <-ctx.Done():
			_ = stop()
		case <-done:
		}
	}()
	return sock, stop, nil
}

// checkSocketPath refuses a socket anyone else could reach, or one that
// would replace a file.
func checkSocketPath(sock string) error {
	if !filepath.IsAbs(sock) || filepath.Clean(sock) != sock {
		return fmt.Errorf("workspace: socket %q must be a clean absolute path", sock)
	}
	if len(sock) >= sunPathMax {
		return fmt.Errorf("workspace: socket %s is too long (%d bytes, max %d); brig keeps session dirs under XDG_STATE_HOME: set it to a shorter path", sock, len(sock), sunPathMax-1)
	}
	dir := filepath.Dir(sock)
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("workspace: socket dir: %w", err)
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 || st == nil || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("workspace: socket dir %s must be a directory of yours with mode 0700, so no one else can reach the export; chmod 700 it", dir)
	}
	if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("workspace: %s already exists; use a fresh session dir", sock)
	}
	return nil
}

// trackingListener records accepted connections so stop can close them;
// go-nfs's own Serve leaves them running.
type trackingListener struct {
	net.Listener
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		_ = c.Close()
		return nil, net.ErrClosed
	}
	tc := &trackedConn{Conn: c, l: l}
	l.conns[tc] = struct{}{}
	return tc, nil
}

func (l *trackingListener) Close() error {
	err := l.Listener.Close()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (l *trackingListener) closeAll() {
	_ = l.Close()
	l.mu.Lock()
	l.closed = true
	conns := make([]net.Conn, 0, len(l.conns))
	for c := range l.conns {
		conns = append(conns, c)
	}
	l.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

type trackedConn struct {
	net.Conn
	l *trackingListener
}

func (c *trackedConn) Close() error {
	c.l.mu.Lock()
	delete(c.l.conns, c)
	c.l.mu.Unlock()
	return c.Conn.Close()
}
