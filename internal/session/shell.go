//go:build linux

package session

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/Mavergreen/brig/internal/backend"
)

// Terminal is the host terminal of a session with one. ssh holds it in
// its own raw mode while the command runs, so every key (Ctrl-C and
// Ctrl-Z included) goes to the guest; brig only puts things back after.
type Terminal interface {
	// Keys are the terminal's line-editing keys, as stty arguments
	// ("erase ^? kill ^U werase ^W"), for the guest's terminal.
	Keys() string
	// ResetModes resets the terminal emulator's modes a TUI may have
	// left on (alternate screen, mouse, focus events, keyboard protocol,
	// cursor, colors, scroll region), unless brig is in the background.
	ResetModes() error
	// Restore puts back the mode brig found the terminal in (ssh, killed
	// by a signal, can't), unless brig is in the background. With flush
	// it drops unread input: keys typed for the guest in raw mode that
	// ssh never read must not reach the host shell.
	Restore(flush bool) error
}

// The guest user's login shell runs a session's command, on a terminal:
// brig writes the command to runFile, and the block in profileBlock,
// appended to ~/.bash_profile, has the first interactive login shell run
// it, once: only the shell brig starts carries runEnv, the session's ID,
// which names the session's runFile. So the command is a job of a shell
// with job control: Ctrl-Z stops it and leaves the user at that shell's
// prompt, fg resumes it, and when it ends the shell exits with its
// status. cmdFile runs it under wrapper, so that the job reads as
// "~/.brig-command claude ...".
const (
	runEnv  = "BRIG_RUN"
	runFile = ".brig-run-" // and the session's ID
	ranFile = ".brig-ran"
	cmdFile = ".brig-command"
	// profileMark starts profileBlock, so it is appended once.
	profileMark = "# brig: a session's command, once."
	// The ID must name a file in ~ (it is digits, letters and dashes).
	profileBlock = "\n" + profileMark + "\n" +
		`case $- in *i*) case $` + runEnv + ` in ''|*[!0-9a-z-]*) ;; *) if mv -f ~/` + runFile + `"$` + runEnv + `" ~/` + ranFile +
		` 2>/dev/null; then . ~/` + ranFile + `; fi ;; esac ;; esac` + "\n"
)

// sttyKey is one word of Terminal.Keys that stty may be given.
var sttyKey = regexp.MustCompile(`^(erase|kill|werase|undef|\^.)$`)

// shellScript, run as the guest user, writes cmdFile and runFile and
// appends profileBlock.
func shellScript(home, id, work, exitFile, keys string, argv []string) string {
	cmd := "#!/bin/sh\nexec " + quoteAll([]string{"/bin/sh", "-c", wrapper, "brig", work, exitFile}) + ` "$@"` + "\n"
	profile := quote(home + "/.bash_profile")
	return fmt.Sprintf("printf '%%s' %s > %s\nchmod 700 %s\nprintf '%%s' %s > %s\ngrep -qxF %s %s 2>/dev/null || printf '%%s' %s >> %s\n",
		quote(cmd), quote(home+"/"+cmdFile), quote(home+"/"+cmdFile),
		quote(runScript(work, exitFile, keys, argv)), quote(home+"/"+runFile+id),
		quote(profileMark), profile, quote(profileBlock), profile)
}

// runScript is runFile: in the work dir, with the host's editing keys,
// the command runs as the shell's first job (%1), before its first
// prompt (PROMPT_COMMAND: bash runs its startup files without job
// control, so a command run from one couldn't be stopped; and bash
// 3.2 to 5.2 doesn't say a job stopped there, so brig does).
//
// Whenever a child dies, and before each later prompt, __brig_done
// looks at it: once it has recorded a status, or has died without one
// (killed outright: the status is then the one wait gives, 137 for
// SIGKILL), the shell exits with that status. It hangs up the user's own stopped jobs first: bash
// 5 would on that exit, but 3.2 would refuse it ("There are stopped
// jobs"). If the user leaves the shell with the command still stopped
// (bash warns once, then hangs it up), the status is 128+SIGHUP.
func runScript(work, exitFile, keys string, argv []string) string {
	var b strings.Builder
	b.WriteString("rm -f ~/" + ranFile + "\nunset " + runEnv + "\n")
	b.WriteString("cd " + quote(work) + " 2>/dev/null\n")
	var k []string
	for _, w := range strings.Fields(keys) {
		if !sttyKey.MatchString(w) {
			k = nil
			break
		}
		k = append(k, word(w))
	}
	if len(k) > 0 {
		b.WriteString("[ -t 0 ] && stty " + strings.Join(k, " ") + " 2>/dev/null\n")
	}
	fmt.Fprintf(&b, "__brig_status=%s\n__brig_code=129\n", quote(exitFile))
	b.WriteString(`__brig_exit() { if [ -s "$__brig_status" ]; then exit "$(cat "$__brig_status")"; fi; exit "$__brig_code"; }` + "\n")
	b.WriteString("trap __brig_exit EXIT\n")
	// What jobs says goes through a file (__brig_jobs): in bash 3.2 a
	// $(...) subshell has no jobs. The command's state is read by its
	// process group (__brig_pid) among the running and the stopped jobs,
	// not from jobs' wording (Stopped; Suspended: 18 on macOS).
	//
	// __brig_alive says whether the command is still running or stopped.
	// bash's word for it can be stale: a job killed while stopped still
	// reads "Stopped" after its processes died, until bash next waits
	// for a child of its own (and kill %1 has it tell "Stopped" again,
	// clearing that it was told). So it waits for one first, $(:), which
	// collects every child that has died; a kill -0 of the job's group
	// would itself have bash tell the stop again.
	//
	// Once it has died without a record, __brig_code is what it died of:
	// the status wait gives, while bash still has it; bash 5.3 forgets it
	// once it has told the user the job died, which it may do before
	// PROMPT_COMMAND. Then it is the wrapper's: it records the signals
	// kill sends as the command's status, and SIGHUP beside it (so a
	// dropped ssh still leaves no record); one it can't record is taken
	// for SIGKILL: 137.
	b.WriteString(`__brig_jobs() { jobs "$@" >"$__brig_status.jobs" 2>&1; }
__brig_has() {
	local p
	while read -r p; do [ "$p" = "$__brig_pid" ] && return 0; done <"$__brig_status.jobs"
	return 1
}
__brig_alive() {
	local c
	[ -n "$__brig_pid" ] || return 1
	: "$(:)"
	__brig_jobs -rp
	__brig_has && return 0
	__brig_jobs -sp
	__brig_has && return 0
	wait %1 2>/dev/null
	c=$?
	if [ "$c" != 127 ]; then
		__brig_code=$c
	elif [ -s "$__brig_status.hup" ]; then
		__brig_code=129
	else
		__brig_code=137
	fi
	return 1
}
__brig_done() {
	local p
	[ -s "$__brig_status" ] || ! __brig_alive || return
	__brig_jobs -ps
	while read -r p; do kill -HUP -"$p"; kill -CONT -"$p"; done <"$__brig_status.jobs" 2>/dev/null
	disown -a
	exit
}
`)
	words := []string{"~/" + cmdFile}
	for _, a := range argv {
		words = append(words, word(a))
	}
	// The stop is told once: bash 5.3 says it itself, 3.2 to 5.2 don't,
	// so __brig_run tells it only if jobs -n (not yet told) has it. A
	// command that died outright in the foreground is no job: its status
	// is the one it gave.
	b.WriteString("__brig_run() {\n\tPROMPT_COMMAND=__brig_done\n\t" + strings.Join(words, " ") + "\n" + `	__brig_last=$?
	__brig_jobs -n
	__brig_stop=$(cat "$__brig_status.jobs")
	__brig_jobs -p %1
	__brig_pid=$(cat "$__brig_status.jobs")
	[ -n "$__brig_pid" ] || __brig_code=$__brig_last
	__brig_done
	[ -n "$__brig_stop" ] && echo "$__brig_stop"
}
`)
	b.WriteString("PROMPT_COMMAND=__brig_run\n")
	return b.String()
}

// plainWord needs no quoting in a POSIX shell.
var plainWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// word is s as one shell word, quoted only if it must be.
func word(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return quote(s)
}

// loginShell is the interactive login shell, with job control, that
// runs the command on a terminal.
var loginShell = []string{"/bin/bash", "-il"}

// execTTY runs e, the guest user's login shell, on the host terminal,
// which ssh is given and holds. It follows the modes the output turns
// on, and after resets those still on, as it does always when a signal
// ended the session (a TUI may set modes in ways it doesn't follow),
// and puts the terminal back. brig's messages meanwhile wait until then,
// so a TUI's alternate screen going away doesn't take them with it.
func (s *session) execTTY(ctx context.Context, e backend.ExecSpec) (int, error) {
	defer s.holdSay()()
	modes := newTermModes()
	e.Stdout = io.MultiWriter(s.io.Out, modes)
	code, err := s.vm.Exec(ctx, e)
	if t := s.io.Term; t != nil {
		ending := s.ending.Load()
		if ending || modes.left() {
			t.ResetModes()
		}
		// ssh put the terminal back itself unless it was killed
		// (ending), died (255) or couldn't run: then what was typed for
		// the guest, raw and unread, goes, not to the host's shell.
		t.Restore(ending || code == 255 || err != nil)
	}
	return code, err
}

// quoteAll makes each word one word for a POSIX shell.
func quoteAll(words []string) string {
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = quote(w)
	}
	return strings.Join(q, " ")
}
