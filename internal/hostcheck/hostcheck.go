// Package hostcheck says whether this Linux host can run brig's VMs, and
// if not, what to do about it.
package hostcheck

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Refusal is a host that can't run brig: what is missing and how to fix it.
// The fix is said, never run.
type Refusal struct {
	What, Fix string
}

func (r *Refusal) Error() string { return r.What + " (fix: " + r.Fix + ")" }

// ReadWritableFS is an fs.FS that can also say whether this process may
// open a file for reading and writing, as QEMU opens /dev/kvm. Check falls
// back on the file's mode bits for an FS without it.
type ReadWritableFS interface {
	fs.FS
	ReadWritable(name string) bool
}

// Root is the real file system under dir; Root("/") is the host.
type Root string

func (r Root) Open(name string) (fs.File, error) { return os.DirFS(string(r)).Open(name) }

// ReadWritable asks the kernel, so ACLs and group membership count.
func (r Root) ReadWritable(name string) bool {
	const rOK, wOK = 4, 2
	return syscall.Access(filepath.Join(string(r), filepath.FromSlash(name)), rOK|wOK) == nil
}

const ignoreMSRs = "sys/module/kvm/parameters/ignore_msrs"

// tools are the host programs a session runs, each with how to get it.
var tools = []struct{ name, fix string }{
	{"qemu-system-x86_64", "install QEMU (qemu-system-x86 on Debian and Ubuntu)"},
	{"qemu-img", "install qemu-img (qemu-utils on Debian and Ubuntu)"},
	{"ssh", "install the OpenSSH client"},
	{"scp", "install the OpenSSH client"},
	{"socat", "install socat"},
}

// Check reads proc/cpuinfo, the kvm module's ignore_msrs and dev/kvm under
// fsys, then looks up each tool. It returns the first failure as a *Refusal.
func Check(fsys fs.FS, lookPath func(string) (string, error)) error {
	if !readWritable(fsys, "dev/kvm") {
		return &Refusal{
			What: "/dev/kvm is missing or not readable and writable",
			Fix:  "load kvm_intel or kvm_amd, and add yourself to the kvm group",
		}
	}
	cpuinfo, err := fs.ReadFile(fsys, "proc/cpuinfo")
	if err != nil {
		return &Refusal{
			What: "can't read /proc/cpuinfo to check the host CPU",
			Fix:  "run brig where /proc is mounted and readable, not in a sandbox that masks it",
		}
	}
	if !hasFlag(cpuinfo, "avx") {
		return &Refusal{
			What: "the host CPU has no AVX, so it can't run Claude Code for 10.9",
			Fix:  "use a host whose CPU has AVX (Intel Sandy Bridge, AMD Bulldozer or later)",
		}
	}
	if v, err := fs.ReadFile(fsys, ignoreMSRs); err != nil || !isYes(v) {
		return &Refusal{
			What: "kvm's ignore_msrs is off, so 10.9 panics at boot",
			Fix:  "echo Y | sudo tee /sys/module/kvm/parameters/ignore_msrs, and kvm.ignore_msrs=1 in modprobe.d",
		}
	}
	for _, t := range tools {
		if _, err := lookPath(t.name); err != nil {
			return &Refusal{What: t.name + " is not on PATH", Fix: t.fix}
		}
	}
	return nil
}

// readWritable says whether name opens O_RDWR. Without the kernel to ask,
// it wants one class (owner, group or other) to have both bits.
func readWritable(fsys fs.FS, name string) bool {
	if w, ok := fsys.(ReadWritableFS); ok {
		return w.ReadWritable(name)
	}
	fi, err := fs.Stat(fsys, name)
	if err != nil {
		return false
	}
	p := fi.Mode().Perm()
	return p&0o600 == 0o600 || p&0o060 == 0o060 || p&0o006 == 0o006
}

// hasFlag says whether every CPU's flags line lists flag.
func hasFlag(cpuinfo []byte, flag string) bool {
	seen := false
	sc := bufio.NewScanner(bytes.NewReader(cpuinfo))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok || strings.TrimSpace(k) != "flags" {
			continue
		}
		seen = true
		found := false
		for _, f := range strings.Fields(v) {
			if f == flag {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return seen
}

func isYes(v []byte) bool {
	s := strings.TrimSpace(string(v))
	return s == "Y" || s == "1"
}

// setupTools are what brig setup needs beyond Check's: packer, ssh-keygen
// for the admin key, the plugin's prerequisites (packer-plugin-macosx's README)
// and mtools for the OpenCore image's fixed resolution.
var setupTools = []struct{ name, fix string }{
	{"packer", "install Packer from https://developer.hashicorp.com/packer/install"},
	{"ssh-keygen", "install the OpenSSH client"},
	{"dmg2img", "install dmg2img"},
	{"mkfs.hfsplus", "install hfsprogs (Debian and Ubuntu), which has mkfs.hfsplus"},
	{"gcc", "install gcc (13 through 16 are known to work with packer-plugin-macosx)"},
	{"mcopy", "install mtools"},
}

// CheckSetup looks up the tools brig setup needs beyond Check's and
// returns the first missing one as a *Refusal.
func CheckSetup(lookPath func(string) (string, error)) error {
	for _, t := range setupTools {
		if _, err := lookPath(t.name); err != nil {
			return &Refusal{What: t.name + " is not on PATH (brig setup needs it)", Fix: t.fix}
		}
	}
	return nil
}
