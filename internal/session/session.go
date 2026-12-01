//go:build linux

// Package session runs one brig session: a fresh VM on an overlay of the
// prepared image, the user's folder mounted in it, the agent's history
// beside it, the proxy as its only way out, and the command run as the
// guest user in the folder. Everything it starts it stops, in reverse,
// on success, on any error and on SIGINT, SIGTERM or SIGHUP.
package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
	"github.com/Mavergreen/brig/internal/clone"
	"github.com/Mavergreen/brig/internal/creds"
	"github.com/Mavergreen/brig/internal/history"
	"github.com/Mavergreen/brig/internal/hostcheck"
	"github.com/Mavergreen/brig/internal/image"
	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/pidfile"
	"github.com/Mavergreen/brig/internal/preset"
	"github.com/Mavergreen/brig/internal/proxy"
	"github.com/Mavergreen/brig/internal/workspace"
	"github.com/Mavergreen/brig/pins"
)

// The guest's fixed addresses for what brig serves.
const (
	proxyIP          = "10.0.2.100"
	proxyHTTPPort    = 80
	proxyConnectPort = 3128
	workspaceIP      = "10.0.2.101"
	historyIP        = "10.0.2.102"
	nfsPort          = 2049
)

// guestGID is the guest user's group in the prepared image, staff
// (brig setup's userScript). Its uid is in the image's manifest. The NFS
// exports show every file as theirs; the guest-files script checks the
// uid before the command runs, a backstop for a manifest that is wrong.
const guestGID = 20

// Files brig keeps in a session dir besides the backend's.
const (
	brigPIDFile = "brig.pid" // the brig process running the session
	keepFile    = "keep"     // --keep: the dir outlives the session
	wsSocket    = "ws.sock"
	histSocket  = "history.sock"
	proxyLog    = "proxy.log"
)

// Options are one session's choices.
type Options struct {
	Preset preset.Preset // preset.Get(name, image.GuestHome(User)), or preset.Run
	Args   []string      // after the preset's Argv, unchanged
	Folder string        // the host folder to mount; "" is the current one
	// GUI logs the guest user in on a desktop (implies Screen). Forge is
	// refused: the guest has no git yet.
	Clone, Keep, Screen, GUI, Forge, Prompts bool
	Allow                                    []string // CONNECT host:port, beyond the preset's
	User                                     string   // the guest user (image.HostGuestUser)
	Home                                     string   // the host home the preset's Settings are read from
}

// Stdio is the session command's standard I/O.
type Stdio struct {
	In       io.Reader
	Out, Err io.Writer
	TTY      bool // In (and Out) are a terminal: the command gets one too
	// Term is the host terminal, with TTY: brig resets and restores it
	// after the command, and gives the guest its editing keys.
	Term Terminal
}

// deps are what a session needs from the host, swapped by tests.
var deps = struct {
	hostCheck   func() error
	image       func(d paths.Dirs, user string) (img string, m image.Manifest, err error)
	serveFS     func(ctx context.Context, sock, root string, p workspace.Policy, o workspace.Owner) (string, func() error, error)
	serveProxy  func(ctx context.Context, c proxy.Config, dir string) (string, string, func() error, error)
	newID       func() string
	cloneReturn func(folder, work, branch string) (string, error)
}{
	hostCheck: func() error { return hostcheck.Check(hostcheck.Root("/"), exec.LookPath) },
	image: func(d paths.Dirs, user string) (string, image.Manifest, error) {
		p, err := image.LoadPins(bytes.NewReader(pins.Products))
		if err != nil {
			return "", image.Manifest{}, err
		}
		return image.CurrentManifest(d, p, user)
	},
	serveFS:     workspace.Serve,
	serveProxy:  proxy.Serve,
	newID:       paths.NewSessionID,
	cloneReturn: clone.Return,
}

// session is one Run's state.
type session struct {
	d   paths.Dirs
	b   backend.Backend
	o   Options
	io  Stdio
	p   preset.Preset
	say func(format string, args ...any)

	id, dir   string
	work      string // the workspace's guest path
	vm        backend.Session
	undo      []func() // teardown, run last first
	returnErr error    // --clone: Return failed; the session dir is kept
	guiLogin  bool     // --gui set a password in the overlay
	stopCtx   context.Context

	ending atomic.Bool // a signal is ending the session

	// brig's messages go out in order through one printer; while the
	// command holds the terminal they wait until brig has put it back
	// (see emit).
	sayMu     sync.Mutex
	sayOn     bool // the printer runs
	sayClosed bool // and has been drained: write directly
	sayHeld   bool
	sayQ      []string
	sayCh     chan string
	sayStop   chan struct{}
	sayDone   chan struct{}
	sayWrite  func(m string) // the actual write, to Stdio.Err
}

// How long Run waits, at the end, for the printer to write what it was
// given (the terminal may have stalled), and how many messages it holds.
var (
	sayDrainWait = 2 * time.Second
	sayBuffer    = 16
)

// startSay starts the printer and returns how to drain it: it waits
// for the messages already given, for at most sayDrainWait; later ones
// are written directly (or, from the signal path, dropped).
func (s *session) startSay() (drain func()) {
	s.sayCh = make(chan string, sayBuffer)
	s.sayStop = make(chan struct{})
	s.sayDone = make(chan struct{})
	go func() {
		defer close(s.sayDone)
		for {
			select {
			case m := <-s.sayCh:
				s.sayWrite(m)
			case <-s.sayStop:
				for {
					select {
					case m := <-s.sayCh:
						s.sayWrite(m)
					default:
						return
					}
				}
			}
		}
	}()
	s.sayMu.Lock()
	s.sayOn = true
	s.sayMu.Unlock()
	return func() {
		s.sayMu.Lock()
		s.sayClosed = true
		s.sayMu.Unlock()
		close(s.sayStop)
		select {
		case <-s.sayDone:
		case <-time.After(sayDrainWait):
		}
	}
}

// emit says m through the printer, in order. From the signal path
// (wait false) it never waits: a message the printer has no room for
// (a stalled terminal) is dropped, as is one after the drain. While the
// command holds the terminal, messages wait until brig has reset its
// modes and put it back, so that a TUI's alternate screen going away
// doesn't take them with it.
func (s *session) emit(m string, wait bool) {
	s.sayMu.Lock()
	switch {
	case !s.sayOn || s.sayClosed:
		s.sayMu.Unlock()
		if wait {
			s.sayWrite(m)
		}
		return
	case s.sayHeld:
		s.sayQ = append(s.sayQ, m)
		s.sayMu.Unlock()
		return
	case !wait:
		s.sendSay(m)
		s.sayMu.Unlock()
		return
	}
	s.sayMu.Unlock()
	select {
	case s.sayCh <- m:
	case <-s.sayDone:
		s.sayWrite(m)
	}
}

// sayLater says a message from the signal path, which must not wait.
func (s *session) sayLater(format string, args ...any) {
	s.emit(fmt.Sprintf(format, args...), false)
}

// sendSay hands m to the printer, never waiting; s.sayMu is held.
func (s *session) sendSay(m string) {
	select {
	case s.sayCh <- m:
	default: // the printer is sayBuffer behind on a stalled terminal
	}
}

// holdSay holds messages until the returned func, which hands them to
// the printer.
func (s *session) holdSay() (release func()) {
	s.sayMu.Lock()
	s.sayHeld = true
	s.sayMu.Unlock()
	return func() {
		s.sayMu.Lock()
		defer s.sayMu.Unlock()
		for _, m := range s.sayQ {
			if s.sayOn && !s.sayClosed {
				s.sendSay(m)
			}
		}
		s.sayHeld, s.sayQ = false, nil
	}
}

// Run runs o in a fresh VM and returns the command's exit status. A
// refusal or failure before the command ran is an error (exit 1); a
// signal is 128 plus its number. Teardown always runs.
func Run(ctx context.Context, d paths.Dirs, b backend.Backend, o Options, stdio Stdio) (exit int, err error) {
	s := &session{d: d, b: b, o: o, io: stdio, p: o.Preset}
	s.sayWrite = func(m string) { fmt.Fprintf(stdio.Err, "brig: %s\n", m) }
	s.say = func(format string, args ...any) { s.emit(fmt.Sprintf(format, args...), true) }
	defer s.startSay()()

	// The first signal stops the command and tears down (a kept guest
	// shuts down); a second forces the VM off.
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	stopCtx, force := context.WithCancel(context.WithoutCancel(ctx))
	defer force()
	s.stopCtx = stopCtx
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	// A signal decides the exit status only while the session is running
	// (booting or running the command), not during teardown after the
	// command has exited.
	var mu sync.Mutex
	running := true
	var got syscall.Signal
	done := make(chan struct{})
	defer close(done)
	go func() {
		n := 0
		for {
			select {
			case sig := <-sigs:
				n++
				mu.Lock()
				if running && got == 0 {
					got = sig.(syscall.Signal)
				}
				mu.Unlock()
				// Nothing here may wait on the terminal: the next
				// signal (force) is read here too. So the teardown
				// starts first, and the word goes out on its own.
				s.ending.Store(true)
				if n == 1 {
					cancelRun()
				} else {
					force()
				}
				if n == 1 {
					s.sayLater("%v; stopping the session", sig)
				} else {
					s.sayLater("%v again; forcing the VM off", sig)
				}
			case <-done:
				return
			}
		}
	}()
	defer func() {
		if s.returnErr != nil && err == nil && exit == 0 {
			exit = 1
		}
	}()
	defer s.teardown()

	code, err := s.run(runCtx)
	mu.Lock()
	running = false
	sig := got
	mu.Unlock()
	if sig != 0 {
		return 128 + int(sig), nil
	}
	// ssh killed or unable to start gives -1; os.Exit(-1) would be 255,
	// which reads as the command's own.
	if err != nil && code <= 0 {
		code = 1
	}
	return code, err
}

// push adds a teardown step.
func (s *session) push(f func()) { s.undo = append(s.undo, f) }

func (s *session) teardown() {
	for i := len(s.undo) - 1; i >= 0; i-- {
		s.undo[i]()
	}
	s.undo = nil
}

func (s *session) run(ctx context.Context) (int, error) {
	o := s.o
	switch {
	case o.Forge:
		return 1, errForge
	case o.User == "":
		return 1, errors.New("session: no guest user")
	}
	argv := s.argv()
	if len(argv) == 0 {
		return 1, errors.New("brig run needs a command: brig run CMD [args...]")
	}
	agent := s.p.GuestHome != ""
	ghome := image.GuestHome(o.User)
	if agent && !strings.HasPrefix(s.p.GuestHome, ghome+"/") {
		return 1, fmt.Errorf("session: the %s preset's history %s is not in the guest user's home %s", s.p.Name, s.p.GuestHome, ghome)
	}
	folder := o.Folder
	if folder == "" {
		var err error
		if folder, err = os.Getwd(); err != nil {
			return 1, err
		}
	}
	folder, err := filepath.Abs(folder)
	if err != nil {
		return 1, err
	}
	base := filepath.Base(folder)
	if base == "/" || base == "." {
		return 1, fmt.Errorf("brig mounts a folder, not %s", folder)
	}
	s.work = ghome + "/work/" + base
	if err := refuseBrigDirs(s.d, folder); err != nil {
		return 1, err
	}

	// 1. the host; 2. the image; 3. the login.
	if err := deps.hostCheck(); err != nil {
		return 1, err
	}
	img, m, err := deps.image(s.d, o.User)
	if err != nil {
		return 1, err
	}
	uid := m.UID
	if o.GUI && m.Resolution != image.Resolution {
		return 1, fmt.Errorf("--gui needs the image's fixed screen size %s, and this image has %q; run brig setup", image.Resolution, m.Resolution)
	}
	var l *login
	if s.p.Mode == preset.Swap && len(s.p.Auth) > 0 {
		if l, err = pickLogin(s.d, s.p, s.say); err != nil {
			return 1, err
		}
	}
	if o.Prompts && agent && len(s.p.PromptsFlags) == 0 {
		s.say("%s has no permission prompts; --prompts changes nothing", s.p.Name)
	}
	if l != nil && s.p.Name == "pi" && l.v.Provider == preset.ProviderAnthropic && l.v.Kind == creds.KindToken {
		s.say("pi on a Claude subscription is a third-party harness: Anthropic bills it as extra usage, per token, not against your plan's limits")
	}

	// 4. the session dir and identity.
	sweep(s.d, s.say)
	if s.id, s.dir, err = newSessionDir(s.d, o.Keep); err != nil {
		return 1, err
	}
	s.push(s.finish)
	var avoid []string
	if m.Booted != nil {
		avoid = append(avoid, m.Booted.MAC) // fast start's
	}
	uuid, mac, err := backend.DrawIdentity(s.d.State, s.dir, avoid...)
	if err != nil {
		return 1, err
	}
	owner := workspace.Owner{UID: uint32(uid), GID: guestGID}
	// The servers outlive a signal until the VM is down: a guest shutting
	// down with its NFS server gone hangs.
	srvCtx, cancelSrv := context.WithCancel(context.WithoutCancel(ctx))
	s.push(cancelSrv)

	// 5. the workspace: the folder, or with --clone a clone of its HEAD
	// in the session dir, whose work comes back as a branch once the VM
	// has stopped and the servers are down, before the dir goes.
	root := folder
	if o.Clone {
		w, note, err := clone.Prepare(folder, s.dir)
		if err != nil {
			return 1, err
		}
		// Kept until its work is back: a brig that dies before then
		// leaves the clone, and the sweep keeps it.
		if err := os.WriteFile(filepath.Join(s.dir, keepFile), nil, 0o600); err != nil {
			return 1, err
		}
		if note != "" {
			s.say("--clone: %s", note)
		}
		root = w
		branch := "brig/" + s.p.Name + "-" + s.id
		s.push(func() { s.giveBack(folder, w, branch) })
	}
	wsSock := filepath.Join(s.dir, wsSocket)
	_, stopWS, err := deps.serveFS(srvCtx, wsSock, root, workspace.Folder{}, owner)
	if err != nil {
		return 1, err
	}
	s.push(func() { s.report("stopping the workspace server", stopWS()) })
	fwd := []backend.Forward{{GuestIP: workspaceIP, GuestPort: nfsPort, HostAddr: wsSock}}

	// 6. the folder's history, with the preset's Config, its Settings
	// and the pre-warm links read-only.
	var hist string
	if agent {
		var ro []string
		hist, ro, err = prepareHistory(s.d, s.p, folder, o.Home, o.User, s.io.Err, s.say)
		if err != nil {
			return 1, err
		}
		hSock := filepath.Join(s.dir, histSocket)
		_, stopHist, err := deps.serveFS(srvCtx, hSock, hist, workspace.ReadOnly(ro), owner)
		if err != nil {
			return 1, err
		}
		s.push(func() { s.report("stopping the history server", stopHist()) })
		fwd = append(fwd, backend.Forward{GuestIP: historyIP, GuestPort: nfsPort, HostAddr: hSock})
	}

	// 7. the proxy, and what the guest needs to reach it.
	env := maps.Clone(s.p.Env)
	if env == nil {
		env = map[string]string{}
	}
	files := slices.Clone(s.p.Files)
	allow := append(slices.Clone(s.p.Allow), o.Allow...)
	if agent || len(allow) > 0 {
		cfg := proxy.Config{Allow: allow}
		markers := map[string]string{preset.Workspace: s.work, preset.LastRefresh: time.Now().UTC().Format(time.RFC3339)}
		logf, err := os.OpenFile(filepath.Join(s.dir, proxyLog), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return 1, err
		}
		cfg.Log = logf
		var release func(context.Context) error
		if l != nil {
			r, toks, m, rel, err := l.wire(s.d, s.p.Name, logf)
			if err != nil {
				logf.Close()
				return 1, err
			}
			cfg.Routes, cfg.Tokens, release = []proxy.Route{r}, toks, rel
			maps.Copy(markers, m)
			maps.Copy(env, l.v.Env)
			files = append(files, l.v.Files...)
		}
		files, err = substitute(files, markers)
		if err == nil && agent {
			files, err = writeHistoryFiles(hist, s.p.GuestHome, files)
		}
		if err != nil {
			logf.Close()
			if release != nil {
				release(context.Background())
			}
			return 1, err
		}
		raw := replacer(markers, nil)
		for k, v := range env {
			env[k] = raw.Replace(v)
		}
		httpSock, connSock, stopProxy, err := deps.serveProxy(srvCtx, cfg, s.dir)
		if err != nil {
			if release != nil {
				release(context.Background())
			}
			logf.Close()
			return 1, err
		}
		s.push(func() {
			s.slow("the proxy is finishing a login refresh, so the rotated login is saved", func() error {
				err := stopProxy()
				if release != nil {
					err = errors.Join(err, release(context.Background()))
				}
				return err
			})
			logf.Close()
		})
		if len(cfg.Routes) > 0 {
			fwd = append(fwd, backend.Forward{GuestIP: proxyIP, GuestPort: proxyHTTPPort, HostAddr: httpSock})
		}
		fwd = append(fwd, backend.Forward{GuestIP: proxyIP, GuestPort: proxyConnectPort, HostAddr: connSock})
		p := fmt.Sprintf("http://%s:%d", proxyIP, proxyConnectPort)
		env["HTTPS_PROXY"], env["https_proxy"] = p, p
		np := strings.Join([]string{proxyIP, workspaceIP, historyIP}, ",")
		env["NO_PROXY"], env["no_proxy"] = np, np
	}

	// 8. the VM: the image's saved boot state resumed when the backend
	// can, else cold booted. --gui always cold boots: its login reboots
	// the guest anyway.
	vm, err := s.b.Start(ctx, backend.SessionSpec{
		ID: s.id, UUID: uuid, MAC: mac, Image: img, Dir: s.dir,
		AdminKey: image.AdminKeyPath(s.d), Forwards: fwd, Screen: o.Screen || o.GUI, Keep: o.Keep,
		Saved: saved(img, m, o.GUI),
	})
	if err != nil {
		return 1, err
	}
	s.vm = vm
	s.push(s.stopVM)
	if o.Screen || o.GUI {
		// The password goes to the user's terminal, and nowhere else.
		fmt.Fprintf(s.io.Err, "VNC: %s (password %s)\n", vm.ScreenAddr(), vm.ScreenPassword())
	}

	// 8a. --gui: the user logged in on the console, after a reboot, so
	// before the mounts.
	bootstrap := 0
	if o.GUI {
		if bootstrap, err = s.gui(ctx, uid); err != nil {
			if ctx.Err() != nil {
				return 1, nil // a signal: Run gives its status
			}
			return 1, err
		}
	}

	// 9. the mounts.
	if err := vm.Mount(ctx, workspaceIP, s.work); err != nil {
		return 1, err
	}
	if agent {
		if err := vm.Mount(ctx, historyIP, s.p.GuestHome); err != nil {
			return 1, err
		}
	}

	// 10. a Fallback preset's token outlives the session.
	if s.p.Mode == preset.Fallback {
		s.say("%s signs in inside the VM: a token used there stays valid until you revoke it", s.p.Name)
	}

	// 11. the guest's files, then the command, as the guest user, in the
	// workspace.
	exitFile := "/tmp/brig-exit-" + s.id
	script := filesScript(files, uid)
	if s.io.TTY {
		keys := ""
		if s.io.Term != nil {
			keys = s.io.Term.Keys()
		}
		script += shellScript(ghome, s.id, s.work, exitFile, keys, argv)
	}
	var out bytes.Buffer
	code, err := vm.Exec(ctx, backend.ExecSpec{User: o.User, Argv: []string{"/bin/sh", "-s"},
		Stdin: strings.NewReader(script), Stdout: &out, Stderr: &out})
	if err != nil {
		return 1, err
	}
	if code != 0 {
		return 1, fmt.Errorf("preparing the guest exited %d: %s", code, bytes.TrimSpace(out.Bytes()))
	}
	e := backend.ExecSpec{
		User: o.User, Bootstrap: bootstrap, Argv: append([]string{"/bin/sh", "-c", wrapper, "brig", s.work, exitFile}, argv...),
		Env: env, TTY: s.io.TTY, Stdin: s.io.In, Stdout: s.io.Out, Stderr: s.io.Err,
	}
	if s.io.TTY {
		e.Argv = loginShell
		env[runEnv] = s.id // only this shell runs the command
		code, err = s.execTTY(ctx, e)
	} else {
		code, err = vm.Exec(ctx, e)
	}
	switch {
	case ctx.Err() != nil:
		return code, nil // a signal: Run gives its status
	case err != nil && code == 255:
		// ssh's own failure, or the command's 255? The guest's record says.
		var rec bytes.Buffer
		c, cerr := vm.Exec(ctx, backend.ExecSpec{Argv: []string{"cat", exitFile}, Stdout: &rec, Stderr: io.Discard})
		if cerr == nil && c == 0 && strings.TrimSpace(rec.String()) == "255" {
			return 255, nil
		}
		return 255, err
	}
	return code, err
}

// refuseBrigDirs refuses a folder that is, is in, or holds one of brig's
// own dirs: its logins, its state (sessions, history) and its data (the
// images and the admin key) must never reach a guest.
func refuseBrigDirs(d paths.Dirs, folder string) error {
	real, err := history.Resolve(folder)
	if err != nil {
		return err
	}
	for _, dir := range []string{d.Config, d.State, d.Data} {
		b, err := history.Resolve(dir)
		if err != nil {
			return err
		}
		if within(real, b) || within(b, real) {
			return fmt.Errorf("brig won't mount %s: it is or holds brig's own %s, which no guest may see; run brig in a project folder", folder, dir)
		}
	}
	return nil
}

// within says whether p is dir or under it.
func within(p, dir string) bool {
	return p == dir || dir == "/" || strings.HasPrefix(p, dir+"/")
}

// saved is the image's saved boot state for a session to resume, or nil
// for --gui. With none recorded its SHA256 is "", and the backend says
// it cold boots.
func saved(img string, m image.Manifest, gui bool) *backend.Saved {
	if gui {
		return nil
	}
	dir := filepath.Dir(img)
	sv := &backend.Saved{State: filepath.Join(dir, image.BootedState), Disk: filepath.Join(dir, image.BootedDisk)}
	if m.Booted != nil {
		sv.SHA256, sv.UUID, sv.MAC = m.Booted.StateSHA256, m.Booted.UUID, m.Booted.MAC
	}
	return sv
}

// argv is the command: the preset's Argv, less its prompts flags with
// --prompts, then the user's arguments.
func (s *session) argv() []string {
	var a []string
	for _, w := range s.p.Argv {
		if s.o.Prompts && slices.Contains(s.p.PromptsFlags, w) {
			continue
		}
		a = append(a, w)
	}
	return append(a, s.o.Args...)
}

// wrapper runs the command ("$@" after the work dir and the status
// file) in the work dir and records its exit status, so a 255 from the
// command can be told from ssh's own. A Ctrl-C in the guest's terminal,
// or a kill %1 at its shell, reaches the command; the traps (handlers,
// which exec resets, unlike an ignore) keep sh alive to record what it
// exited with, for the signals kill sends (INT, TERM, QUIT, ABRT, USR1,
// USR2, ALRM, PIPE). SIGHUP (a dropped ssh, or a hung-up guest shell)
// goes in a file of its own beside the record, for the login shell
// (shellScript), so that ssh's failure still shows. SIGKILL leaves
// neither.
const wrapper = `f=$2
cd "$1" || { echo 125 > "$f" 2>/dev/null; exit 125; }
shift 2
trap : INT TERM QUIT ABRT USR1 USR2 ALRM PIPE
trap 'echo 129 > "$f.hup" 2>/dev/null; exit 129' HUP
"$@"
s=$?
echo "$s" > "$f" 2>/dev/null
exit "$s"`

// stopVM stops the guest. A discarded session is synced, so the NFS
// client's last writes reach the host, and then forced off, since
// nothing in its overlay is kept; a kept one shuts down.
func (s *session) stopVM() {
	if s.o.Keep {
		s.report("stopping the VM", s.vm.Stop(s.stopCtx))
		return
	}
	sctx, cancel := context.WithTimeout(s.stopCtx, 15*time.Second)
	s.vm.Exec(sctx, backend.ExecSpec{Argv: []string{"/bin/sync"}, Stdout: io.Discard, Stderr: io.Discard})
	cancel()
	forced, cancel := context.WithCancel(context.Background())
	cancel()
	s.vm.Stop(forced) // its "forced" error is the point here
}

// giveBack returns the clone's work to the folder as a branch. If that
// fails the session dir stays kept, so no work is lost: finish leaves it,
// and the sweep does too. Once it is back, the dir is no longer kept
// (unless --keep).
func (s *session) giveBack(folder, work, branch string) {
	msg, err := deps.cloneReturn(folder, work, branch)
	if err != nil {
		s.returnErr = err
		s.say("could not bring the session's work back: %v", err)
		s.say("the work is kept in %s", filepath.Join(s.dir, "clone"))
		return
	}
	s.say("%s", msg)
	if !s.o.Keep {
		s.report("unmarking the returned clone", removeIfThere(filepath.Join(s.dir, keepFile)))
	}
}

// finish discards the session dir, or says where it is kept.
func (s *session) finish() {
	if s.guiLogin && (s.o.Keep || s.returnErr != nil) {
		s.say("the kept overlay contains an auto-login password for %s (/etc/kcpassword)", s.o.User)
	}
	if s.returnErr != nil {
		s.say("kept the session in %s", s.dir)
		return
	}
	if s.o.Keep {
		s.say("kept the session in %s", s.dir)
		return
	}
	if s.vm != nil {
		if err := s.vm.Discard(); err != nil {
			s.report("discarding the session", err)
			if s.guiLogin {
				s.say("the overlay left in %s contains an auto-login password for %s (/etc/kcpassword)", s.dir, s.o.User)
			}
			return
		}
	}
	s.report("removing the session dir", os.RemoveAll(s.dir))
}

func (s *session) report(what string, err error) {
	if err != nil {
		s.say("%s: %v", what, err)
	}
}

// slow runs f, saying once what it waits for if it takes a while.
func (s *session) slow(what string, f func() error) {
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		s.report("stopping the proxy", err)
		return
	case <-time.After(2 * time.Second):
	}
	s.say("waiting: %s", what)
	s.report("stopping the proxy", <-done)
}

// newSessionDir makes <State>/sessions/<id> exclusively, drawing a
// new ID while one is taken, and records brig's PID there.
func newSessionDir(d paths.Dirs, keep bool) (id, dir string, err error) {
	if err := os.MkdirAll(filepath.Join(d.State, "sessions"), 0o700); err != nil {
		return "", "", err
	}
	for range 100 {
		id = deps.newID()
		dir = paths.Session(d, id)
		err = os.Mkdir(dir, 0o700)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", "", err
		}
		werr := pidfile.Record(filepath.Join(dir, brigPIDFile))
		if werr == nil && keep {
			werr = os.WriteFile(filepath.Join(dir, keepFile), nil, 0o600)
		}
		if werr != nil {
			os.RemoveAll(dir)
			return "", "", werr
		}
		return id, dir, nil
	}
	return "", "", fmt.Errorf("session: no free session ID under %s", filepath.Join(d.State, "sessions"))
}
