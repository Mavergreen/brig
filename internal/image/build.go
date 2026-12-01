package image

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
	"github.com/Mavergreen/brig/internal/backend/qemu"
	"github.com/Mavergreen/brig/internal/hostcheck"
	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/pidfile"
	"github.com/Mavergreen/brig/internal/proxy"
)

// AdminUser is the guest's admin. The
// non-admin guest user takes the host user's name (HostGuestUser).
const AdminUser = "brigadmin"

// SetupHosts are the hosts:ports the build guest may reach, through
// brig's own proxy's CONNECT allowlist, while it provisions: each agent's
// launcher downloads its upstream on first run (as the guest user), and
// longboat's `sdk install 10.9` (afterInstall, as root) downloads the
// 10.9 SDK clang22 needs from github.com and release-assets, so trimming
// either breaks clang22's install too. MEASURED by brig setup on
// 2026-11-28 (the proxy logs each tunnel), the same hosts the first
// measurements saw. Sessions never get these.
var SetupHosts = []string{
	"downloads.claude.ai:443",                  // claude: the upstream binary
	"github.com:443",                           // codex: the Mavergreen codex-builds release; longboat: the 10.9 SDK
	"release-assets.githubusercontent.com:443", // codex and longboat: where github.com redirects the download
	"pi.dev:443",                               // pi: the release metadata and tarball
	"registry.npmjs.org:443",                   // pi: npm ci of its dependencies
}

// Guest addresses of the build guest's proxy.
const (
	proxyGuestIP   = "10.0.2.100"
	proxyGuestPort = 3128
)

// The box files Build uses.
const (
	boxDisk  = "box_0.img"
	ovmfCode = "OVMF_CODE.fd"
	ovmfVars = "OVMF_VARS.fd"
	ocImage  = "opencore.img"
)

// lookPath finds setup's tools; checkHost is the session host check,
// which setup needs too. Tests replace both.
var (
	lookPath  = exec.LookPath
	checkHost = func() error { return hostcheck.Check(hostcheck.Root("/"), exec.LookPath) }
)

// beforeRecord runs between packer's start and its record; tests slow it.
var beforeRecord = func() {}

// Build makes the prepared image for p under Dir(d, p):
//
//  1. checks the host;
//  2. fetches each pin's asset into <Data>/cache/ and verifies it;
//  3. builds the plugin's mavericks base box, then its Aqua Transport
//     layer over it (the plugin README's two-step flow), with packer and
//     the pinned plugin under <Data>/packer/;
//  4. unpacks each box;
//  5. boots the layer on a writable overlay through the qemu backend;
//  6. installs every .pkg pin, creates the guest user (named after the
//     host user, as Lima does), pre-warms each agent as that user
//     through the setup-only allowlist, turns their update checks off,
//     and checks each runs with the network cut; the fixed resolution
//     goes into brig's own copy of opencore.img;
//  7. shuts down, converts the overlay and its box into one standalone
//     prepared.qcow2;
//  8. boots that on a new overlay to its login window, saves the RAM to
//     booted.state and keeps the overlay as booted.qcow2, for sessions
//     to resume (a failure here only costs fast starts), and writes the
//     manifest last.
//
// The boxes depend only on the plugin pins and the admin key, so they
// live apart, under <Data>/boxes/<hash of both>/: a changed product pin reuses them, and
// an interrupted build resumes after the last finished box. Boxes of
// other plugin pins are deleted once a new layer is built.
func Build(ctx context.Context, d paths.Dirs, p []Pin, user string, out io.Writer) error {
	t0 := time.Now()
	say := func(format string, args ...any) {
		fmt.Fprintf(out, "brig setup: "+format+"\n", args...)
	}
	if err := checkHost(); err != nil {
		return err
	}
	pieces, err := Roles(p)
	if err != nil {
		return err
	}
	dir := Dir(d, p)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	unlock, err := lockDir(dir)
	if err != nil {
		return err
	}
	defer unlock()
	// A current image needs none of the build-only tools.
	if img, err := Current(d, p, user); err == nil {
		say("the prepared image is already current: %s", img)
		return nil
	}
	if err := hostcheck.CheckSetup(lookPath); err != nil {
		return err
	}
	if err := checkStatePath(d); err != nil {
		return err
	}
	// The manifest goes last; an older one here is no longer true, nor
	// is a saved boot state of the image it described.
	for _, f := range []string{ManifestName, BootedState, BootedState + ".verified", BootedDisk} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	cache := filepath.Join(d.Data, "cache")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return err
	}
	for _, x := range p {
		dst := filepath.Join(cache, x.Asset)
		if cached(dst, x.SHA256) {
			continue
		}
		say("fetching %s", x.URL())
		if err := fetch(ctx, http.DefaultClient, x.URL(), dst, x.SHA256); err != nil {
			return err
		}
	}

	key, err := adminKey(ctx, d)
	if err != nil {
		return err
	}

	boxes := filepath.Join(d.Data, "boxes")
	// The boxes authorize the admin key too, so it is part of their key.
	boxKey := sha256.Sum256([]byte(PinsHash([]Pin{pieces.Plugin, pieces.BaseTemplate, pieces.LayerTemplate}) + "\n" + adminPub(d) + "\n"))
	work := filepath.Join(boxes, hex.EncodeToString(boxKey[:]))
	if err := os.MkdirAll(work, 0o755); err != nil {
		return err
	}
	unlockBoxes, err := lockDir(work)
	if err != nil {
		return err
	}
	defer unlockBoxes()
	// packer's setup dir records it while it runs (see packer.run).
	pdir, err := setupDir(d)
	if err != nil {
		return err
	}
	defer os.RemoveAll(pdir)
	pk := &packer{d: d, out: out, rec: pdir}
	if err := pk.installPlugin(ctx, filepath.Join(cache, pieces.Plugin.Asset), work); err != nil {
		return err
	}
	baseBox := filepath.Join(work, "base-box")
	layerBox := filepath.Join(work, "layer-box")
	if !done(layerBox) {
		if !done(baseBox) {
			say("building the base box (packer-plugin-macosx's mavericks template); this takes about an hour")
			tb := time.Now()
			box, err := pk.build(ctx, filepath.Join(cache, pieces.BaseTemplate.Asset), "templates/mavericks/",
				filepath.Join(work, "base-template"), baseVars(key), "output/mavericks-10.9.5-libvirt.box")
			if err != nil {
				return err
			}
			if err := unpackDone(box, baseBox); err != nil {
				return err
			}
			say("base box built in %s", time.Since(tb).Round(time.Second))
		}
		say("building the Aqua Transport layer over the base box")
		tl := time.Now()
		box, err := pk.build(ctx, filepath.Join(cache, pieces.LayerTemplate.Asset), "templates/mavericks-aquatransport/",
			filepath.Join(work, "layer-template"), layerVars(key, baseBox), "output/mavericks-10.9.5-aquatransport-libvirt.box")
		if err != nil {
			return err
		}
		if err := unpackDone(box, layerBox); err != nil {
			return err
		}
		say("layer built in %s", time.Since(tl).Round(time.Second))
		if err := removeOthers(boxes, filepath.Base(work)); err != nil {
			return err
		}
	}
	// The layer's disk stands alone (use_backing_file = false).
	for _, x := range []string{baseBox, filepath.Join(work, "base-template"), filepath.Join(work, "layer-template")} {
		if err := os.RemoveAll(x); err != nil {
			return err
		}
	}

	fw := qemu.Firmware{
		Code:     filepath.Join(dir, ovmfCode),
		Vars:     filepath.Join(dir, ovmfVars),
		OpenCore: filepath.Join(dir, ocImage),
	}
	for _, f := range []struct{ from, to string }{
		{filepath.Join(layerBox, ovmfCode), fw.Code},
		{filepath.Join(layerBox, ovmfVars), fw.Vars},
		{filepath.Join(layerBox, ocImage), fw.OpenCore},
	} {
		if err := copyFile(f.from, f.to); err != nil {
			return err
		}
	}
	say("setting the fixed resolution %s in brig's copy of opencore.img", Resolution)
	if err := setOpenCoreResolution(ctx, fw.OpenCore, Resolution); err != nil {
		return err
	}

	tp := time.Now()
	b := qemu.New(qemu.Config{AdminUser: AdminUser, AgentUser: user, Firmware: fw, BootTimeout: 10 * time.Minute, StopTimeout: 3 * time.Minute})
	overlay, uid, err := provision(ctx, b, d, filepath.Join(layerBox, boxDisk), key, user, pieces.Pkgs, cache, say, out)
	if err != nil {
		return err
	}
	defer os.RemoveAll(filepath.Dir(overlay))
	say("provisioned in %s", time.Since(tp).Round(time.Second))

	say("writing %s", filepath.Join(dir, PreparedName))
	tmp := filepath.Join(dir, PreparedName+".tmp")
	if err := run(ctx, out, "qemu-img", "convert", "-p", "-O", "qcow2", overlay, tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, PreparedName)); err != nil {
		return err
	}
	m := NewManifest(p, user, uid)
	m.AdminKey = adminPub(d)
	say("booting the prepared image to its login window and saving that state, for fast starts")
	tb := time.Now()
	if m.Booted, err = saveBooted(ctx, b, d, dir, key, say); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		say("no fast start: %v; every session will cold boot", oneLine(err))
	} else {
		say("saved the boot state in %s", time.Since(tb).Round(time.Second))
	}
	if err := WriteManifest(dir, m); err != nil {
		return err
	}
	say("done in %s: %s", time.Since(t0).Round(time.Second), filepath.Join(dir, PreparedName))
	return nil
}

// saveBooted boots dir's prepared image with the image's own fixed
// identity on a new overlay, waits for the guest to be idle at the login
// window with nobody logged in, saves its RAM to dir/booted.state and
// keeps the overlay, never written again, as dir/booted.qcow2: a session
// resumes the one on a fresh overlay over the other. On failure it
// leaves neither.
func saveBooted(ctx context.Context, b backend.Backend, d paths.Dirs, dir, key string, say func(string, ...any)) (booted *Booted, err error) {
	state, disk := filepath.Join(dir, BootedState), filepath.Join(dir, BootedDisk)
	sdir, err := setupDir(d)
	if err != nil {
		return nil, err
	}
	var s backend.Session
	defer func() {
		if s != nil {
			forced, cancel := context.WithCancel(context.Background())
			cancel()
			s.Stop(forced)
		}
		os.RemoveAll(sdir)
		if err != nil {
			for _, f := range []string{state, state + ".verified", disk} {
				os.Remove(f)
			}
		}
	}()
	uuid, mac, err := backend.DrawIdentity(d.State, sdir)
	if err != nil {
		return nil, err
	}
	if s, err = b.Start(ctx, backend.SessionSpec{
		ID: "setup-boot", UUID: uuid, MAC: mac, Image: filepath.Join(dir, PreparedName), Dir: sdir, AdminKey: key, Keep: true,
	}); err != nil {
		s = nil
		return nil, err
	}
	if err := waitLoginWindow(ctx, s, 10*time.Minute, 5*time.Second); err != nil {
		return nil, err
	}
	saver, ok := s.(interface {
		SaveState(context.Context, string) error
	})
	if !ok {
		return nil, errors.New("image: this backend can't save a state")
	}
	if err := saver.SaveState(ctx, state); err != nil {
		return nil, err
	}
	s = nil // QEMU has quit
	if err := moveFile(filepath.Join(sdir, "overlay.qcow2"), disk); err != nil {
		return nil, err
	}
	// Read-only before hashing: the hash's record keys on the ctime.
	for _, f := range []string{disk, state} {
		if err := os.Chmod(f, 0o444); err != nil {
			return nil, err
		}
	}
	sum, err := qemu.StateSHA256(state)
	if err != nil {
		return nil, err
	}
	return &Booted{UUID: uuid, MAC: mac, StateSHA256: sum}, nil
}

// idleScript says whether loginwindow runs, who owns the console (root:
// nobody is logged in) and how idle the CPU is over a second.
const idleScript = `ps -axco command= | grep -qx loginwindow && echo loginwindow
echo "console $(stat -f %Su /dev/console)"
top -l 2 -n 0 -s 1 | grep '^CPU usage' | tail -1`

var idleRE = regexp.MustCompile(`([0-9.]+)% idle`)

// waitLoginWindow waits until the guest shows its login window with
// nobody logged in and its CPU at least 90% idle on two checks running.
func waitLoginWindow(ctx context.Context, s backend.Session, timeout, every time.Duration) error {
	deadline := time.Now().Add(timeout)
	calm, last := 0, ""
	for {
		var out bytes.Buffer
		code, err := s.Exec(ctx, backend.ExecSpec{Argv: []string{"/bin/sh", "-c", idleScript}, Stdout: &out, Stderr: &out})
		if err != nil {
			return err
		}
		last = strings.TrimSpace(out.String())
		idle := 0.0
		if m := idleRE.FindStringSubmatch(last); m != nil {
			idle, _ = strconv.ParseFloat(m[1], 64)
		}
		if code == 0 && strings.Contains(last, "loginwindow\n") && strings.Contains(last, "console root\n") && idle >= 90 {
			calm++
		} else {
			calm = 0
		}
		if calm == 2 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("image: the guest was not idle at its login window within %s (last: %q)", timeout, last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
	}
}

// moveFile renames from to to, copying across file systems.
func moveFile(from, to string) error {
	err := os.Rename(from, to)
	if !errors.Is(err, syscall.EXDEV) {
		return err
	}
	if err := copyFile(from, to); err != nil {
		os.Remove(to)
		return err
	}
	return os.Remove(from)
}

// oneLine is err's first line.
func oneLine(err error) string {
	line, _, _ := strings.Cut(err.Error(), "\n")
	return line
}

// removeOthers deletes every entry of dir but keep, skipping a directory
// another brig setup holds the lock of (a build of other plugin pins).
func removeOthers(dir, keep string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.Name() == keep {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if e.IsDir() {
			unlock, err := lockDir(path)
			if err != nil {
				continue
			}
			err = os.RemoveAll(path)
			unlock()
			if err != nil {
				return err
			}
		} else if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

// lockDir holds an exclusive flock on dir/.lock, so two brig setups of
// the same pins don't build over each other.
func lockDir(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("image: another brig setup is building %s", dir)
	}
	return func() { f.Close() }, nil
}

// cached says whether path holds bytes with this sha256.
func cached(path, sha string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == sha
}

// fetch downloads url to dst, keeping it only if its sha256 matches.
func fetch(ctx context.Context, c *http.Client, url, dst, sha string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("image: fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("image: fetch %s: %s", url, resp.Status)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), resp.Body); err != nil {
		tmp.Close()
		return fmt.Errorf("image: fetch %s: %w", url, err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sha {
		return fmt.Errorf("image: %s has sha256 %s, but brig's pin says %s", url, got, sha)
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

// adminKey is brig's key for the guest's admin user, <Data>/keys/brigadmin
// (mode 0600, in a 0700 dir), made on first use.
func adminKey(ctx context.Context, d paths.Dirs) (string, error) {
	dir := filepath.Join(d.Data, "keys")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	key := AdminKeyPath(d)
	if _, err := os.Stat(key); errors.Is(err, os.ErrNotExist) {
		out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "brig-"+AdminUser, "-f", key).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("image: ssh-keygen: %v: %s", err, bytes.TrimSpace(out))
		}
	}
	for _, f := range []string{key, key + ".pub"} {
		if err := os.Chmod(f, 0o600); err != nil {
			return "", err
		}
	}
	return key, nil
}

func baseVars(key string) []string {
	return varArgs(
		"user="+AdminUser,
		"authorized_key="+key+".pub",
		"ssh_private_key_file="+key,
		"updates=security",
		"cpu="+qemu.CPU,
		"accelerator=kvm",
		"headless=true",
	)
}

// layerVars are the base's, as the layer's variables.pkr.hcl asks: what
// the base box was built with. It has no authorized_key or updates.
func layerVars(key, baseBox string) []string {
	return varArgs(
		"base_box="+baseBox,
		"user="+AdminUser,
		"ssh_private_key_file="+key,
		"cpu="+qemu.CPU,
		"accelerator=kvm",
		"headless=true",
	)
}

func varArgs(kv ...string) []string {
	var a []string
	for _, x := range kv {
		a = append(a, "-var", x)
	}
	return a
}

// packer runs packer with brig's own plugin and cache directories.
type packer struct {
	d   paths.Dirs
	out io.Writer
	rec string // a setup dir, where packer is recorded while it runs
}

// pluginPath is packer's plugin dir, brig's own.
func (k *packer) pluginPath() string { return filepath.Join(k.d.Data, "packer", "plugins") }

func (k *packer) env() []string {
	root := filepath.Join(k.d.Data, "packer")
	return append(os.Environ(),
		"PACKER_PLUGIN_PATH="+k.pluginPath(),
		"PACKER_CONFIG_DIR="+filepath.Join(root, "config"),
		"PACKER_CACHE_DIR="+packerCache(k.d),
		"CHECKPOINT_DISABLE=1",
	)
}

// packerCache is the plugin's download and build cache. Its length is
// free: when it is too long for EDK II's 64-byte workspace limit, the
// plugin builds the firmware in a short per-user dir of its own instead.
func packerCache(d paths.Dirs) string { return filepath.Join(d.Data, "pc") }

// run runs packer in dir in a process group of its own, which it leads.
// packer re-execs itself and starts plugins, and the mavericks-firmware
// data source runs builds that outlive a packer that has quit (MEASURED:
// an interrupted brig setup left build_oc.tool compiling). So a cancelled
// ctx interrupts the whole group, waits up to 3 minutes for packer to
// stop its QEMU, and on the way out the group is killed, by the leader's
// recorded PID, so nothing it started survives.
// packerGate holds packer back until brig has recorded it: it execs
// packer (keeping its PID, the group's) only once "go" comes on fd 3, and
// if brig dies first the pipe closes and packer never runs.
const packerGate = `IFS= read -r go <&3 && [ "$go" = go ] || exit 125
exec 3<&-
exec "$0" "$@"`

func (k *packer) run(ctx context.Context, dir string, args ...string) error {
	path, err := exec.LookPath("packer")
	if err != nil {
		return err
	}
	gate, release, err := os.Pipe()
	if err != nil {
		return err
	}
	defer release.Close()
	c := exec.CommandContext(ctx, "/bin/sh", append([]string{"-c", packerGate, path}, args...)...)
	c.Dir, c.Env, c.Stdout, c.Stderr = dir, k.env(), k.out, k.out
	c.ExtraFiles = []*os.File{gate}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGINT) }
	c.WaitDelay = 3 * time.Minute
	err = c.Start()
	gate.Close()
	if err != nil {
		return err
	}
	pgid := c.Process.Pid
	// The record lets the sweep kill packer's group after a brig setup
	// that was SIGKILLed, which no deferred kill here survives.
	rec := filepath.Join(k.rec, pidfile.PackerFile)
	beforeRecord()
	if k.rec != "" {
		if err := pidfile.RecordPID(rec, pgid); err != nil {
			syscall.Kill(-pgid, syscall.SIGKILL)
			c.Wait()
			return err
		}
		defer os.Remove(rec)
	}
	io.WriteString(release, "go\n")
	release.Close()
	err = c.Wait()
	// Best effort: whatever of packer's group outlived it (a plugin's
	// firmware build) goes too. pgid is the one packer was started with,
	// never a pattern. Once Wait has reaped packer, the group may be
	// empty, and only then could the kernel hand pgid to a new process
	// group; that takes the PID counter wrapping all the way round
	// (pid_max) in the moment between Wait and this kill, so the risk is
	// accepted rather than leave packer's children running. An empty
	// group gets ESRCH, which is ignored.
	syscall.Kill(-pgid, syscall.SIGKILL)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// installPlugin installs the pinned plugin binary into brig's plugin
// dir, so packer init never fetches another macosx plugin, and removes
// any other version first: the templates' ~> constraint would take the
// newest installed one, not the pinned one.
func (k *packer) installPlugin(ctx context.Context, zipPath, work string) error {
	bin := filepath.Join(work, "plugin")
	if err := os.RemoveAll(bin); err != nil {
		return err
	}
	if err := unzip(zipPath, "", bin); err != nil {
		return err
	}
	ents, err := os.ReadDir(bin)
	if err != nil {
		return err
	}
	if len(ents) != 1 {
		return fmt.Errorf("image: %s holds %d files, want the plugin binary alone", zipPath, len(ents))
	}
	exe := filepath.Join(bin, ents[0].Name())
	if err := os.Chmod(exe, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(bin)
	if err := os.RemoveAll(filepath.Join(k.pluginPath(), "github.com", "mavergreen", "macosx")); err != nil {
		return err
	}
	return k.run(ctx, work, "plugins", "install", "--path", exe, "github.com/mavergreen/macosx")
}

// build unpacks a template zip into dir and runs packer init and build
// there, returning the box it made.
func (k *packer) build(ctx context.Context, zipPath, prefix, dir string, vars []string, box string) (string, error) {
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := unzip(zipPath, prefix, dir); err != nil {
		return "", err
	}
	if err := k.run(ctx, dir, "init", "."); err != nil {
		return "", fmt.Errorf("image: packer init in %s: %w", dir, err)
	}
	args := append([]string{"build", "-force", "-color=false"}, vars...)
	if err := k.run(ctx, dir, append(args, ".")...); err != nil {
		return "", fmt.Errorf("image: packer build in %s: %w (its log is above)", dir, err)
	}
	return filepath.Join(dir, box), nil
}

// done says whether a stage's directory was finished.
func done(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".done"))
	return err == nil
}

// unpackDone unpacks box into dir, marks it finished and deletes box.
func unpackDone(box, dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := unpackBox(box, dir); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ".done"), nil, 0o644); err != nil {
		return err
	}
	return os.Remove(box)
}

// safeRel refuses a member name that is absolute or climbs out.
func safeRel(name string) (string, error) {
	c := path.Clean(name)
	if name == "" || path.IsAbs(name) || c == ".." || strings.HasPrefix(c, "../") {
		return "", fmt.Errorf("image: archive member %q escapes its directory", name)
	}
	return c, nil
}

// unzip extracts the files under prefix in zipPath into dst, prefix
// removed. It refuses a member outside prefix or one that escapes.
func unzip(zipPath, prefix, dst string) error {
	z, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer z.Close()
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	for _, f := range z.File {
		if _, err := safeRel(f.Name); err != nil {
			return err
		}
		rel, ok := strings.CutPrefix(f.Name, prefix)
		if !ok {
			return fmt.Errorf("image: %s: %q is not under %s", zipPath, f.Name, prefix)
		}
		if f.FileInfo().IsDir() || rel == "" {
			continue
		}
		rel, err := safeRel(rel)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return err
		}
		r, err := f.Open()
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if f.Mode()&0o111 != 0 {
			mode = 0o755
		}
		w, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			r.Close()
			return err
		}
		_, err = io.Copy(w, r)
		r.Close()
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// unpackBox extracts a Vagrant box (a gzipped tar of plain files) into
// dst. Every member must be a regular file at the top level.
func unpackBox(box, dst string) error {
	f, err := os.Open(box)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("image: %s: %w", box, err)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("image: %s: %w", box, err)
		}
		name, err := safeRel(h.Name)
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeDir && name == "." {
			continue
		}
		if h.Typeflag != tar.TypeReg || strings.Contains(name, "/") {
			return fmt.Errorf("image: %s: member %q is not a top-level file", box, h.Name)
		}
		w, err := os.OpenFile(filepath.Join(dst, name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, tr)
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
}

func copyFile(from, to string) error {
	r, err := os.Open(from)
	if err != nil {
		return err
	}
	defer r.Close()
	w, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, r); err != nil {
		w.Close()
		return err
	}
	return w.Close()
}

var resolutionRe = regexp.MustCompile(`(<key>Resolution</key>\s*<string>)([^<]*)(</string>)`)

// setResolution sets OpenCore's one UEFI > Output > Resolution value.
func setResolution(plist []byte, res string) ([]byte, error) {
	if n := len(resolutionRe.FindAllIndex(plist, -1)); n != 1 {
		return nil, fmt.Errorf("image: OpenCore's config.plist has %d Resolution keys, want 1", n)
	}
	return resolutionRe.ReplaceAll(plist, []byte("${1}"+res+"${3}")), nil
}

// firstPartitionOffset is the byte offset of the first partition in a
// GPT disk image (OpenCore's EFI system partition).
func firstPartitionOffset(img string) (int64, error) {
	f, err := os.Open(img)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	const lba = 512
	hdr := make([]byte, 92)
	if _, err := f.ReadAt(hdr, lba); err != nil {
		return 0, err
	}
	if string(hdr[:8]) != "EFI PART" {
		return 0, fmt.Errorf("image: %s has no GPT", img)
	}
	entry := make([]byte, 128)
	if _, err := f.ReadAt(entry, int64(binary.LittleEndian.Uint64(hdr[72:]))*lba); err != nil {
		return 0, err
	}
	if bytes.Equal(entry[:16], make([]byte, 16)) {
		return 0, fmt.Errorf("image: %s's first GPT entry is empty", img)
	}
	return int64(binary.LittleEndian.Uint64(entry[32:])) * lba, nil
}

// setOpenCoreResolution rewrites EFI/OC/config.plist in the OpenCore
// image with mtools.
func setOpenCoreResolution(ctx context.Context, img, res string) error {
	off, err := firstPartitionOffset(img)
	if err != nil {
		return err
	}
	vol := fmt.Sprintf("%s@@%d", img, off)
	const plistPath = "::/EFI/OC/config.plist"
	var plist, errb bytes.Buffer
	c := exec.CommandContext(ctx, "mcopy", "-n", "-i", vol, plistPath, "-")
	c.Stdout, c.Stderr = &plist, &errb
	if err := c.Run(); err != nil {
		return fmt.Errorf("image: mcopy out of %s: %v: %s", img, err, bytes.TrimSpace(errb.Bytes()))
	}
	b, err := setResolution(plist.Bytes(), res)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "brig-config-*.plist")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	if out, err := exec.CommandContext(ctx, "mcopy", "-o", "-i", vol, tmp.Name(), plistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("image: mcopy into %s: %v: %s", img, err, out)
	}
	return nil
}

func run(ctx context.Context, out io.Writer, name string, args ...string) error {
	c := exec.CommandContext(ctx, name, args...)
	c.Stdout, c.Stderr = out, out
	if err := c.Run(); err != nil {
		return fmt.Errorf("image: %s: %w", name, err)
	}
	return nil
}

// sunPathMax is the room for a unix socket path, NUL included, on Linux.
const sunPathMax = 108

// stateSockets are the longest unix socket paths brig makes under the
// state dir, relative to it: setup's proxy (os.MkdirTemp's suffix is at
// most 10 digits) and each session's.
func stateSockets() []string {
	return []string{
		filepath.Join("setup-4294967295", proxy.ConnectSocket),
		filepath.Join(strings.TrimPrefix(paths.Session(paths.Dirs{State: "/"}, paths.NewSessionID()), "/"), proxy.ConnectSocket),
	}
}

// maxStateDir is the longest state dir whose sockets all fit.
func maxStateDir() int {
	n := sunPathMax - 1
	for _, s := range stateSockets() {
		n = min(n, sunPathMax-1-len("/"+s))
	}
	return n
}

// checkStatePath refuses a state dir too deep for the unix sockets brig
// makes under it, before anything is built: setup's proxy would
// otherwise refuse it only after the image's packer builds, most of an
// hour in.
func checkStatePath(d paths.Dirs) error {
	if max := maxStateDir(); len(d.State) > max {
		return &hostcheck.Refusal{
			What: fmt.Sprintf("brig's state dir %s is %d bytes, too deep for the sockets brig makes in it (max %d)", d.State, len(d.State), max),
			Fix:  fmt.Sprintf("set XDG_STATE_HOME to a path of at most %d bytes (brig adds /brig, to make at most %d)", max-len("/brig"), max),
		}
	}
	return nil
}

// setupDir makes a <State>/setup-* dir for one of setup's VMs and records
// brig's PID there first, so a later brig's sweep can tell a dead setup's
// dir (and its QEMU) from a live one's.
func setupDir(d paths.Dirs) (string, error) {
	if err := os.MkdirAll(d.State, 0o700); err != nil { // a fresh host has none yet
		return "", err
	}
	dir, err := os.MkdirTemp(d.State, "setup-")
	if err != nil {
		return "", err
	}
	if err := pidfile.Record(filepath.Join(dir, "brig.pid")); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// provision boots disk on an overlay with b, installs pkgs, creates the
// guest user user, pre-warms and checks the agents as user, and shuts
// down. It returns the overlay (in a session dir under <State>, which
// the caller removes) and the user's uid.
func provision(ctx context.Context, b backend.Backend, d paths.Dirs, disk, key, user string, pkgs []Pin, cache string,
	say func(string, ...any), out io.Writer) (overlay string, uid int, err error) {
	if err := os.MkdirAll(d.State, 0o700); err != nil {
		return "", 0, err
	}
	sdir, err := setupDir(d)
	if err != nil {
		return "", 0, err
	}
	pctx, cancelProxy := context.WithCancel(ctx)
	var s backend.Session
	stopProxy := func() error { return nil }
	// On failure (Ctrl-C included) the guest stops first, while its
	// known_hosts, monitor socket and overlay are still in sdir, then the
	// proxy whose sockets are there too; only then does sdir go.
	defer func() {
		if err == nil {
			return
		}
		if s != nil {
			s.Stop(context.WithoutCancel(ctx))
		}
		stopProxy()
		cancelProxy()
		os.RemoveAll(sdir)
	}()
	_, connectSock, stop, err := proxy.Serve(pctx, proxy.Config{Allow: SetupHosts, Log: prefixed(out, "brig setup: ")}, sdir)
	if err != nil {
		return "", 0, err
	}
	stopProxy = stop

	uuid, mac, err := backend.DrawIdentity(d.State, sdir)
	if err != nil {
		return "", 0, err
	}
	say("booting the layer on an overlay")
	s, err = b.Start(ctx, backend.SessionSpec{
		ID: "setup", UUID: uuid, MAC: mac, Image: disk, Dir: sdir, AdminKey: key,
		Forwards: []backend.Forward{{GuestIP: proxyGuestIP, GuestPort: proxyGuestPort, HostAddr: connectSock}},
		Keep:     true,
	})
	if err != nil {
		s = nil
		return "", 0, err
	}

	sh := func(as, script string, env map[string]string) error {
		code, err := s.Exec(ctx, backend.ExecSpec{User: as, Argv: []string{"/bin/sh", "-c", script}, Env: env, Stdout: out, Stderr: out})
		if err != nil {
			return err
		}
		if code != 0 {
			return fmt.Errorf("image: in the guest, as %s, exited %d:\n%s", orAdmin(as), code, script)
		}
		return nil
	}

	if err := sh("", "mkdir -p "+guestPkgs, nil); err != nil {
		return "", 0, err
	}
	proxyURL := fmt.Sprintf("http://%s:%d", proxyGuestIP, proxyGuestPort)
	warmEnv := map[string]string{"HTTPS_PROXY": proxyURL, "https_proxy": proxyURL}
	for _, x := range pkgs {
		say("copying %s", x.Asset)
		if err := s.CopyIn(ctx, filepath.Join(cache, x.Asset), guestPkgs+"/"+x.Asset); err != nil {
			return "", 0, err
		}
	}
	for _, x := range pkgs {
		if err := sh("root", installScript(x.Asset), nil); err != nil {
			return "", 0, err
		}
		if after, ok := afterInstall[x.Name]; ok {
			say("after %s, through the setup-only allowlist", x.Name)
			if err := sh("root", after, warmEnv); err != nil {
				return "", 0, err
			}
		}
	}
	if err := sh("root", "rm -rf "+guestPkgs, nil); err != nil {
		return "", 0, err
	}
	say("creating the guest user %s", user)
	if err := sh("root", userScript(user), nil); err != nil {
		return "", 0, err
	}
	var idOut bytes.Buffer
	if code, err := s.Exec(ctx, backend.ExecSpec{Argv: []string{"id", "-u", user}, Stdout: &idOut, Stderr: out}); err != nil || code != 0 {
		return "", 0, fmt.Errorf("image: id -u %s in the guest: exit %d, %v", user, code, err)
	}
	if uid, err = strconv.Atoi(strings.TrimSpace(idOut.String())); err != nil || uid <= 0 {
		return "", 0, fmt.Errorf("image: id -u %s in the guest printed %q, not a uid", user, idOut.String())
	}
	say("pre-warming the agents as %s, through the setup-only allowlist", user)
	for _, c := range agentChecks {
		if err := sh(user, c, warmEnv); err != nil {
			return "", 0, err
		}
	}
	say("turning the agents' update checks off")
	if err := sh("root", offlineScript(user), nil); err != nil {
		return "", 0, err
	}
	stopProxy()
	cancelProxy()
	say("checking every agent and tool runs with the network cut")
	for _, c := range append(slices.Clone(agentChecks), toolChecks...) {
		if err := sh(user, c, nil); err != nil {
			return "", 0, err
		}
	}
	if err := sh("", "dsmemberutil checkmembership -U "+user+" -G admin | grep -qx 'user is not a member of the group'", nil); err != nil {
		return "", 0, fmt.Errorf("image: %s is in the admin group: %w", user, err)
	}
	say("shutting the guest down")
	stopping := s
	s = nil // stopped here, not again on failure
	if err := stopping.Stop(context.WithoutCancel(ctx)); err != nil {
		return "", 0, err
	}
	return filepath.Join(sdir, "overlay.qcow2"), uid, nil
}

func orAdmin(u string) string {
	if u == "" {
		return AdminUser
	}
	return u
}

// prefixed writes each line to w after prefix.
func prefixed(w io.Writer, prefix string) io.Writer {
	return writerFunc(func(b []byte) (int, error) {
		for _, line := range strings.SplitAfter(string(b), "\n") {
			if line != "" {
				if _, err := io.WriteString(w, prefix+line); err != nil {
					return 0, err
				}
			}
		}
		return len(b), nil
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }
