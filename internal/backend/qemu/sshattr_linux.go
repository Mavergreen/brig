package qemu

import "syscall"

// sshAttr: SIGKILL when brig dies (the kernel sends it when the thread
// that started ssh exits; brig never locks a goroutine to a thread, so
// Go's threads live as long as brig), and, but for an ssh given the
// terminal, a process group of its own, so that the terminal's signals
// reach brig alone and brig ends ssh itself. The terminal's ssh stays in
// brig's group, which holds the terminal: in another, its raw mode and
// its reads would stop it (SIGTTOU, SIGTTIN).
func sshAttr(tty bool) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: !tty, Pdeathsig: syscall.SIGKILL}
}
