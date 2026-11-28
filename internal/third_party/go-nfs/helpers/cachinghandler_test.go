package helpers

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-git/go-billy/v5"
	"github.com/go-git/go-billy/v5/osfs"

	"github.com/Mavergreen/brig/internal/third_party/go-nfs/helpers/memfs"
)

// TestCachingHandlerConcurrentToHandle tests that concurrent calls to ToHandle
// are thread-safe. Run with -race flag to detect data races:
//
//	go test -race -run TestCachingHandlerConcurrentToHandle ./helpers/
func TestCachingHandlerConcurrentToHandle(t *testing.T) {
	mem := memfs.New()
	handler := NewNullAuthHandler(mem)
	cacheHandler := NewCachingHandler(handler, 1024).(*CachingHandler)

	const numGoroutines = 10
	const numOperations = 100

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				// Each goroutine creates handles for different paths
				// but also accesses some shared paths to maximize contention
				path := []string{fmt.Sprintf("file-%d-%d.txt", id, j)}
				_ = cacheHandler.ToHandle(mem, path)

				// Also access a shared path to increase contention
				sharedPath := []string{fmt.Sprintf("shared-%d.txt", j%10)}
				_ = cacheHandler.ToHandle(mem, sharedPath)
			}
		}(i)
	}

	wg.Wait()
}

// TestCachingHandlerConcurrentToHandleAndFromHandle tests concurrent access
// to both ToHandle and FromHandle methods.
func TestCachingHandlerConcurrentToHandleAndFromHandle(t *testing.T) {
	mem := memfs.New()
	handler := NewNullAuthHandler(mem)
	cacheHandler := NewCachingHandler(handler, 1024).(*CachingHandler)

	const numGoroutines = 10
	const numOperations = 100

	// Pre-create some handles
	handles := make([][]byte, 20)
	for i := 0; i < 20; i++ {
		path := []string{fmt.Sprintf("precreated-%d.txt", i)}
		handles[i] = cacheHandler.ToHandle(mem, path)
	}

	var wg sync.WaitGroup
	wg.Add(numGoroutines * 2)

	// Writers - create new handles
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				path := []string{fmt.Sprintf("new-file-%d-%d.txt", id, j)}
				_ = cacheHandler.ToHandle(mem, path)
			}
		}(i)
	}

	// Readers - read existing handles
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				handle := handles[j%len(handles)]
				_, _, _ = cacheHandler.FromHandle(handle)
			}
		}(i)
	}

	wg.Wait()
}

// TestCachingHandlerConcurrentInvalidateHandle tests concurrent access
// when handles are being invalidated.
func TestCachingHandlerConcurrentInvalidateHandle(t *testing.T) {
	mem := memfs.New()
	handler := NewNullAuthHandler(mem)
	cacheHandler := NewCachingHandler(handler, 1024).(*CachingHandler)

	const numGoroutines = 10
	const numOperations = 100

	var wg sync.WaitGroup
	wg.Add(numGoroutines * 2)

	// Create and invalidate handles concurrently
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				path := []string{fmt.Sprintf("invalidate-%d-%d.txt", id, j)}
				handle := cacheHandler.ToHandle(mem, path)
				// Immediately invalidate some handles
				if j%3 == 0 {
					_ = cacheHandler.InvalidateHandle(mem, handle)
				}
			}
		}(i)
	}

	// Concurrent ToHandle calls on shared paths
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				sharedPath := []string{fmt.Sprintf("shared-invalidate-%d.txt", j%20)}
				_ = cacheHandler.ToHandle(mem, sharedPath)
			}
		}(i)
	}

	wg.Wait()
}

// brig: tests for the (dev, inode) handle map's bookkeeping.

func osHandler(t *testing.T) (*CachingHandler, billy.Filesystem, string) {
	t.Helper()
	root := t.TempDir()
	fs := osfs.New(root, osfs.WithBoundOS())
	return NewCachingHandler(NewNullAuthHandler(fs), 1024).(*CachingHandler), fs, root
}

func (c *CachingHandler) nodeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.nodes)
}

// RENAME and REMOVE take a handle for their source before acting; a missing
// source must not leave an entry behind.
func TestToHandleOfMissingNameKeepsNothing(t *testing.T) {
	c, fs, _ := osHandler(t)
	for i := 0; i < 1000; i++ {
		_ = c.ToHandle(fs, []string{fmt.Sprintf("missing-%d", i)})
	}
	if n := c.nodeCount(); n != 0 {
		t.Fatalf("%d entries kept for names that don't exist", n)
	}
}

// Files deleted on the host side are swept from the map as it grows.
func TestHostDeletedNamesAreSwept(t *testing.T) {
	c, fs, root := osHandler(t)
	const live = 2000
	for round := 0; round < 5; round++ {
		for i := 0; i < live; i++ {
			name := fmt.Sprintf("r%d-%d", round, i)
			if err := os.WriteFile(filepath.Join(root, name), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			_ = c.ToHandle(fs, []string{name})
		}
		for i := 0; i < live; i++ {
			_ = os.Remove(filepath.Join(root, fmt.Sprintf("r%d-%d", round, i)))
		}
	}
	if n := c.nodeCount(); n > 2*live+1024 {
		t.Fatalf("%d entries after churn with at most %d live files", n, live)
	}
}

// A handle survives renames racing lookups: once the renames stop, it still
// resolves.
func TestHandleSurvivesRenamesRacingLookups(t *testing.T) {
	c, fs, root := osHandler(t)
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := c.ToHandle(fs, []string{"f"})
	done := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
					_, _, _ = c.FromHandle(h)
				}
			}
		}()
	}
	names := []string{"f", "g"}
	for i := 0; i < 3000; i++ {
		from, to := names[i%2], names[(i+1)%2]
		unlock := c.RenameLock()
		if err := fs.Rename(from, to); err != nil {
			t.Fatal(err)
		}
		c.RenameHandle(fs, []string{from}, []string{to})
		unlock()
	}
	close(done)
	wg.Wait()
	if _, p, err := c.FromHandle(h); err != nil {
		t.Fatalf("handle lost after racing renames: %v", err)
	} else if len(p) != 1 || p[0] != "f" {
		t.Fatalf("handle resolves to %v, want [f]", p)
	}
}

// Alias spellings of a live name share its one entry.
func TestAliasNamesShareOneEntry(t *testing.T) {
	c, fs, root := osHandler(t)
	if err := os.MkdirAll(filepath.Join(root, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "d/x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	want := c.ToHandle(fs, []string{"d", "x"})
	for _, p := range [][]string{{"d", "./x"}, {"d", ".", "x"}, {"d", ".//x"}, {".", "d", "x"}, {"d/x"}, {"d", "", "x"}, {"d", "x", "..", "x"}} {
		if got := c.ToHandle(fs, p); string(got) != string(want) {
			t.Errorf("ToHandle(%q) is another handle", p)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k, _ := keyFromBytes(want)
	if n := len(c.nodes[k].paths); n != 1 || len(c.byPath) != 1 {
		t.Fatalf("%d names for d/x and %d entries in all, want 1 and 1", n, len(c.byPath))
	}
}

// gatedFS holds the first Lstat of one name, after it has run, until
// released.
type gatedFS struct {
	billy.Filesystem
	name    string
	armed   chan struct{}
	entered chan struct{}
	release chan struct{}
	held    atomic.Bool
}

func (g *gatedFS) Lstat(name string) (os.FileInfo, error) {
	fi, err := g.Filesystem.Lstat(name)
	if name == g.name {
		select {
		case <-g.armed:
			if g.held.CompareAndSwap(false, true) {
				close(g.entered)
				<-g.release
			}
		default:
		}
	}
	return fi, err
}

// The sweep stats without the map lock, and keeps a name recorded again
// while it was statting.
func TestSweepStatsWithoutTheMapLock(t *testing.T) {
	root := t.TempDir()
	inner := osfs.New(root, osfs.WithBoundOS())
	fs := &gatedFS{Filesystem: inner, name: "a", armed: make(chan struct{}), entered: make(chan struct{}), release: make(chan struct{})}
	c := NewCachingHandler(NewNullAuthHandler(fs), 1024).(*CachingHandler)
	if err := os.WriteFile(filepath.Join(root, "a"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	h := c.ToHandle(fs, []string{"a"})
	if err := os.Rename(filepath.Join(root, "a"), filepath.Join(root, "b")); err != nil {
		t.Fatal(err)
	}
	close(fs.armed)
	done := make(chan struct{})
	go func() { defer close(done); c.sweep() }()
	<-fs.entered // the sweep has found a dead and is holding

	counted := make(chan int)
	go func() { counted <- c.nodeCount() }()
	select {
	case <-counted:
	case <-time.After(5 * time.Second):
		t.Fatal("the map lock is held while the sweep stats")
	}
	// The file comes back under its name, and is looked up again.
	if err := os.Rename(filepath.Join(root, "b"), filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	if got := c.ToHandle(fs, []string{"a"}); string(got) != string(h) {
		t.Fatal("a has a new handle")
	}
	close(fs.release)
	<-done
	if _, p, err := c.FromHandle(h); err != nil || len(p) != 1 || p[0] != "a" {
		t.Fatalf("FromHandle after the sweep: %v, %v; want [a]", p, err)
	}
}

// Renames aren't held up while the sweep stats (B3), and a name that comes
// back to life before the sweep drops it (a rename finishing) is kept.
func TestSweepDoesNotBlockRenames(t *testing.T) {
	root := t.TempDir()
	inner := osfs.New(root, osfs.WithBoundOS())
	fs := &gatedFS{Filesystem: inner, name: "a", armed: make(chan struct{}), entered: make(chan struct{}), release: make(chan struct{})}
	c := NewCachingHandler(NewNullAuthHandler(fs), 1024).(*CachingHandler)
	if err := os.WriteFile(filepath.Join(root, "a"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	h := c.ToHandle(fs, []string{"a"})
	if err := os.Rename(filepath.Join(root, "a"), filepath.Join(root, "b")); err != nil {
		t.Fatal(err)
	}
	close(fs.armed)
	done := make(chan struct{})
	go func() { defer close(done); c.sweep() }()
	<-fs.entered // the sweep has found a dead and is holding

	locked := make(chan func())
	go func() { locked <- c.RenameLock() }()
	select {
	case unlock := <-locked:
		unlock()
	case <-time.After(5 * time.Second):
		t.Fatal("a rename waits for the sweep's stats")
	}
	// The name comes back without being looked up again, as when a rename
	// in flight finishes.
	if err := os.Rename(filepath.Join(root, "b"), filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	close(fs.release)
	<-done
	if _, p, err := c.FromHandle(h); err != nil || len(p) != 1 || p[0] != "a" {
		t.Fatalf("FromHandle after the sweep: %v, %v; want [a]", p, err)
	}
}
