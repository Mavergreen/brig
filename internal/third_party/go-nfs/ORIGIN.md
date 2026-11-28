# Origin

This is a vendored copy of go-nfs, a userspace NFSv3 server.

- Upstream: https://github.com/willscott/go-nfs
- Version: v0.0.4 (tag `v0.0.4`, commit `209a01f82ba9283bb36ec312d3908210b0b1cc89`)
- License: Apache-2.0, in `LICENSE` beside this file.

Changes from upstream on import:

- Import paths now point at `github.com/Mavergreen/brig/internal/third_party/go-nfs`.
- Removed `example/` (it pulls in `memphis`), `go.mod`, `go.sum`, `.github/`,
  `CONTRIBUTING.md` and `SECURITY.md`.

Every later change is listed under "Local changes" below, with its reason.

## Local changes

Each change is marked `brig:` in the source. The tests are in
`local_changes_test.go`. Task 1 of brig measured why these are needed: a
10.9 guest running git's file operations against v0.0.4 as shipped.

1. **Handles survive a rename** (`nfs_onrename.go`, `CachingHandler.RenameHandle`).
   Upstream invalidated the moved file's handle. NFS clients keep a file's
   handle across a rename, so the next read after git's `index.lock` → `index`
   got ESTALE. Now RENAME re-points every name under the old path, the file
   or a whole directory's contents, and drops the names of an overwritten
   target.
2. **Handles keyed by (device, inode), with no cap** (`helpers/cachinghandler.go`,
   `file.FileInfo.Dev`). Upstream handed out a random UUID per path from a
   1024-entry LRU. Past 1024 live files, handles were evicted and went stale,
   which broke a tar of a ~9.7k-entry tree. Now the handle is the file's
   (device, inode), and an unbounded map leads back to its names. A name is
   used only while it still names that inode. A filesystem whose FileInfo has
   no inode, such as the in-memory one in `helpers/memfs`, gets a synthetic key
   per path instead. A name that doesn't exist gets a handle that is never
   recorded, because RENAME and REMOVE ask for one before acting. Dead names
   (files deleted on the host side) are swept once the map doubles. FromHandle
   never forgets a name. Forgetting (sweep, InvalidateHandle) excludes a
   RENAME in flight, through `RenameLock` held across the rename and its
   `RenameHandle`, so a lookup racing a rename can't lose a handle. The sweep
   stats holding no lock, so lookups and renames go on; then, excluding
   renames, it restats only the names it found dead and forgets those
   still dead and not recorded again since its snapshot. Names are recorded canonical (`x`, `./x` and `.//x`
   are one entry), so alias spellings can't grow the map.
   `NewCachingHandler`'s limit now bounds only the cache of
   directory listings and the READDIR sizing hint. `ToHandle` in MKNOD moved
   after the node is made, because it now stats the file.
3. **LINK** (`nfs_onlink.go`). Upstream decoded LINK3args as a SYMLINK request,
   so every hard link failed with "RPC struct is bad". This is git's way of
   finalizing an object. It is rewritten to RFC 1813 3.3.15. The new name maps
   to the same handle as the file, and removing one name leaves the other's
   handle working.
4. **CREATE reply attributes** (`nfs_oncreate.go`). The post-op attributes were
   taken from `file.Name()`, which under a bound osfs is a host path. Now they
   come from the created path.
5. **ACCESS can be narrowed per path** (`nfs_onaccess.go`, `AccessFilter`).
   Upstream granted every right asked for. A 10.9 guest then opened a file the
   server would refuse to write, buffered the write, and lost the refused
   WRITE at close(): `echo x >> .git/config` exited 0 while the host file
   stayed unchanged. A filesystem implementing `AccessFilter` now withholds
   rights per path, so the client refuses at open().

Tests only: upstream's `nfs_test.go` dials through `dialRPC` (in
`local_changes_test.go`). go-nfs-client binds a random local port per
connection and, unprivileged, gives up when it is in use, which failed
tests at random under load; `dialRPC` picks again on exactly that error.

Ownership presented to the guest (a configurable uid/gid in place of the
host's) is not a change here. brig's workspace filesystem supplies it through
upstream's own hook: a `FileInfo` whose `Sys()` is a `*file.FileInfo`.
