package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"syscall"

	"github.com/Mavergreen/brig/internal/backend/qemu"
	"github.com/Mavergreen/brig/internal/image"
	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/preset"
	"github.com/Mavergreen/brig/internal/session"
)

// runSession is `brig [flags] <claude|codex|pi|run> [args...]`.
func runSession(args []string, stdout, stderr io.Writer) int {
	// A closed stdout or stderr must not kill brig before it tears its
	// VM down: a write fails with EPIPE instead.
	signal.Ignore(syscall.SIGPIPE)
	f, name, rest, err := parseRunArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "brig: %v\n\n%s", err, usage)
		return 2
	}
	d, err := paths.Resolve(os.Getenv)
	if err != nil {
		fmt.Fprintln(stderr, "brig:", err)
		return 1
	}
	// The guest user takes your name, as Lima's does.
	u := image.HostGuestUser(user.Current, stderr)
	var p preset.Preset
	if name == "run" {
		if len(rest) == 0 {
			fmt.Fprint(stderr, "brig: brig run needs a command\n\n"+usage)
			return 2
		}
		p = preset.Run(nil)
	} else {
		var ok bool
		if p, ok = preset.Get(name, image.GuestHome(u)); !ok {
			fmt.Fprintf(stderr, "brig: unknown command or preset %q\n\n%s", name, usage)
			return 2
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(stderr, "brig:", err)
		return 1
	}
	o := session.Options{
		Preset: p, Args: rest,
		Clone: f.clone, Keep: f.keep, Screen: f.screen, GUI: f.gui, Forge: f.forge, Prompts: f.prompts,
		Allow: f.allow, User: u, Home: home,
	}
	// A terminal only when both ends are one: a piped stdout must not get
	// a pty's carriage returns and merged stderr.
	tty := isTerminal(os.Stdin) && isTerminal(os.Stdout)
	var term session.Terminal
	if tty {
		// ssh holds the terminal in its raw mode, every key the guest's;
		// brig puts it back after (and again here), since ssh killed by
		// a signal can't.
		if cooked, restore, err := saveTerminal(int(os.Stdin.Fd())); err == nil {
			defer restore()
			term = newHostTerm(int(os.Stdin.Fd()), cooked)
			ignoreStop()
		} else {
			tty = false // a terminal brig can't put back: run as if piped
		}
	}
	b := qemu.New(qemu.Config{AgentUser: u, State: d.State, Note: func(s string) { fmt.Fprintln(stderr, "brig:", s) }})
	code, err := session.Run(context.Background(), d, b, o, session.Stdio{In: os.Stdin, Out: stdout, Err: stderr, TTY: tty, Term: term})
	if err != nil {
		fmt.Fprintln(stderr, "brig:", err)
	}
	return code
}

// sweepStale reports and clears what a dead brig left in its own session
// and setup dirs.
func sweepStale(d paths.Dirs, w io.Writer) { session.Sweep(d, w) }

// ignoreStop keeps Ctrl-Z from stopping brig while it boots or tears
// down the VM (a stop that outlasted the boot timeout would fail the
// session): it is the guest's shell that stops a command. QEMU, ssh and
// scp inherit it, harmlessly: none is stopped from the terminal (ssh's
// raw mode turns the keys' signals off).
func ignoreStop() { signal.Ignore(syscall.SIGTSTP) }
