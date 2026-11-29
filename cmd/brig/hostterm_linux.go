package main

import (
	"strings"

	"golang.org/x/sys/unix"
)

// termOps are what hostTerm does to the terminal, swapped by tests.
type termOps struct {
	set    func(t *unix.Termios, flush bool) error
	write  func(b []byte) error
	fgpgrp func() (int, error)
	pgrp   func() int
}

func fdOps(fd int) termOps {
	return termOps{
		set: func(t *unix.Termios, flush bool) error {
			for {
				if err := unix.IoctlSetTermios(fd, setRequest(flush), t); err != unix.EINTR {
					return err
				}
			}
		},
		write:  func(b []byte) error { _, err := unix.Write(fd, b); return err },
		fgpgrp: func() (int, error) { return unix.IoctlGetInt(fd, unix.TIOCGPGRP) },
		pgrp:   unix.Getpgrp,
	}
}

// setRequest sets the terminal's mode once its output is written, and
// with flush drops its unread input (TCSETSF), else keeps it (TCSETSW).
func setRequest(flush bool) uint {
	if flush {
		return unix.TCSETSF
	}
	return unix.TCSETSW
}

// hostTerm is session.Terminal on the host terminal, found in mode
// cooked. ssh holds it in raw mode while the command runs; hostTerm
// puts back what ssh, killed by a signal, can't.
type hostTerm struct {
	ops    termOps
	cooked *unix.Termios
}

func newHostTerm(fd int, cooked *unix.Termios) *hostTerm {
	return &hostTerm{ops: fdOps(fd), cooked: cooked}
}

// resetModes turns off what a TUI may have left on in the terminal
// emulator, so the shell gets a terminal it can use: the alternate
// screen, mouse reporting (every mode), focus events, bracketed paste,
// color scheme reports, the kitty keyboard protocol, a hidden cursor,
// autowrap off, colors and attributes, a scroll region, and application
// cursor keys and keypad.
const resetModes = "\x1b[?1049l\x1b[?1047l\x1b[?47l" +
	"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l" +
	"\x1b[?1004l\x1b[?2004l\x1b[?2031l\x1b[<u\x1b[=0;1u\x1b[?25h\x1b[?7h\x1b[0m" +
	"\x1b7\x1b[r\x1b8\x1b[?1l\x1b>\r\n"

// foreground says whether brig's process group holds the terminal; in
// the background the terminal is the shell's.
func (h *hostTerm) foreground() bool {
	pg, err := h.ops.fgpgrp()
	return err == nil && pg == h.ops.pgrp()
}

func (h *hostTerm) Restore(flush bool) error {
	if !h.foreground() {
		return nil
	}
	return h.ops.set(h.cooked, flush)
}

func (h *hostTerm) ResetModes() error {
	if !h.foreground() {
		return nil
	}
	return h.ops.write([]byte(resetModes))
}

func (h *hostTerm) Keys() string { return sttyKeys(h.cooked) }

// sttyKeys is the line-editing keys of t, as stty arguments: erase, kill
// and werase, each a control character in caret notation, or undef.
func sttyKeys(t *unix.Termios) string {
	var a []string
	for _, k := range []struct {
		name string
		i    int
	}{{"erase", unix.VERASE}, {"kill", unix.VKILL}, {"werase", unix.VWERASE}} {
		c := t.Cc[k.i]
		switch {
		case c == 0:
			a = append(a, k.name, "undef")
		case c == 0x7f:
			a = append(a, k.name, "^?")
		case c < 0x20:
			a = append(a, k.name, "^"+string(rune(c+'@')))
		}
		// anything else (a printable key) isn't stty-safe here: left alone
	}
	return strings.Join(a, " ")
}
