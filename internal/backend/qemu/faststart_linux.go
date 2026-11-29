package qemu

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"syscall"
)

// statKey is fi's device, inode, size, mtime and ctime, or "".
func statKey(fi os.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d:%d:%d:%d.%09d:%d.%09d", st.Dev, st.Ino, st.Size, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec)
}

// isQEMU says whether pid, read from pidfile, is still the QEMU that
// wrote it with this UUID: its command line names both. A PID reused by
// anything else fails this.
func isQEMU(pid int, pidfile, uuid string) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return false
	}
	return bytes.Contains(b, []byte("\x00-pidfile\x00"+pidfile+"\x00")) && bytes.Contains(b, []byte("\x00-uuid\x00"+uuid+"\x00"))
}
