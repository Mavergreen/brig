//go:build !linux

package qemu

import "syscall"

// sshAttr: a process group of its own, but for an ssh given the terminal
// (see the Linux sshAttr).
func sshAttr(tty bool) *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: !tty} }
