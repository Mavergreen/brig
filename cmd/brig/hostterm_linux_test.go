package main

import (
	"os/signal"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeTTY records what a hostTerm does to the terminal.
type fakeTTY struct {
	fg    int
	calls []string
}

func (f *fakeTTY) ops() termOps {
	return termOps{
		set: func(t *unix.Termios, flush bool) error {
			if flush {
				f.calls = append(f.calls, "set-flush")
			} else {
				f.calls = append(f.calls, "set")
			}
			return nil
		},
		write: func(b []byte) error {
			if string(b) == resetModes {
				f.calls = append(f.calls, "reset")
			}
			return nil
		},
		fgpgrp: func() (int, error) { return f.fg, nil },
		pgrp:   func() int { return 42 },
	}
}

// The reset and the restore touch the terminal in the foreground only:
// in the background it is the shell's.
func TestHostTermForegroundOnly(t *testing.T) {
	f := &fakeTTY{fg: 42}
	h := &hostTerm{ops: f.ops(), cooked: &unix.Termios{}}
	h.ResetModes()
	h.Restore(false)
	f.fg = 7
	h.ResetModes()
	h.Restore(true)
	if got := strings.Join(f.calls, ", "); got != "reset, set" {
		t.Errorf("calls %q", got)
	}
}

// A restore that flushes drops the unread input (TCSETSF); one that
// doesn't waits for output and keeps it (TCSETSW), as typed-ahead for
// the host's shell.
func TestHostTermFlush(t *testing.T) {
	f := &fakeTTY{fg: 42}
	h := &hostTerm{ops: f.ops(), cooked: &unix.Termios{}}
	h.Restore(true)
	h.Restore(false)
	if got := strings.Join(f.calls, ", "); got != "set-flush, set" {
		t.Errorf("calls %q", got)
	}
	for flush, want := range map[bool]uint{true: unix.TCSETSF, false: unix.TCSETSW} {
		if got := setRequest(flush); got != want {
			t.Errorf("flush %v: ioctl %#x, want %#x", flush, got, want)
		}
	}
}

// Ctrl-Z can't stop brig on a terminal: there's a VM to tend, and the
// guest's shell is where a command stops.
func TestIgnoreStop(t *testing.T) {
	defer signal.Reset(syscall.SIGTSTP)
	ignoreStop()
	if !signal.Ignored(syscall.SIGTSTP) {
		t.Error("SIGTSTP not ignored")
	}
}

// The reset covers the modes a TUI turns on: the alternate screen, the
// mouse, focus events, the kitty keyboard protocol, the cursor, colors
// and the scroll region.
func TestResetModes(t *testing.T) {
	for name, seq := range map[string]string{
		"alternate screen": "\x1b[?1049l", "mouse": "\x1b[?1000l", "mouse drag": "\x1b[?1002l", "mouse motion": "\x1b[?1003l",
		"SGR mouse": "\x1b[?1006l", "pixel mouse": "\x1b[?1016l", "focus events": "\x1b[?1004l", "bracketed paste": "\x1b[?2004l",
		"color scheme reports": "\x1b[?2031l", "autowrap": "\x1b[?7h",
		"kitty keyboard": "\x1b[=0;1u", "cursor": "\x1b[?25h", "attributes": "\x1b[0m", "scroll region": "\x1b[r",
	} {
		if !strings.Contains(resetModes, seq) {
			t.Errorf("no reset of the %s (%q)", name, seq)
		}
	}
}

func TestSTTYKeys(t *testing.T) {
	var tm unix.Termios
	tm.Cc[unix.VERASE], tm.Cc[unix.VKILL], tm.Cc[unix.VWERASE] = 0x7f, 21, 0
	if got := sttyKeys(&tm); got != "erase ^? kill ^U werase undef" {
		t.Errorf("keys %q", got)
	}
	tm.Cc[unix.VERASE], tm.Cc[unix.VWERASE] = 8, 'x'
	if got := sttyKeys(&tm); got != "erase ^H kill ^U" {
		t.Errorf("keys %q", got)
	}
}
