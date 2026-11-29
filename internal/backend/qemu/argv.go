package qemu

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Mavergreen/brig/internal/backend"
)

// CPU boots 10.9 under KVM: Sandy Bridge has AVX, which Claude Code needs,
// and 10.9's kernel predates x2APIC and the TSC deadline timer.
const CPU = "SandyBridge,vendor=GenuineIntel,-x2apic,-tsc-deadline,enforce"

// MountOptions mount the workspace over a guestfwd.
// locallocks gives flock and fcntl locks within the guest, which SQLite
// and codex need; with nolocks beside it 10.9 refuses every lock
// (ENOTSUP, measured in a real session).
const MountOptions = "vers=3,tcp,port=2049,mountport=2049,locallocks"

const (
	defaultCPUs  = 2
	defaultMemMB = 4096
)

// Firmware is the UEFI pair and OpenCore image the box boots with.
type Firmware struct {
	Code, Vars, OpenCore string
}

// FirmwareBeside is the box layout: OVMF_CODE.fd, OVMF_VARS.fd and
// opencore.img next to the image.
func FirmwareBeside(image string) Firmware {
	d := filepath.Dir(image)
	return Firmware{
		Code:     filepath.Join(d, "OVMF_CODE.fd"),
		Vars:     filepath.Join(d, "OVMF_VARS.fd"),
		OpenCore: filepath.Join(d, "opencore.img"),
	}
}

// Argv is QEMU's arguments for s, with the firmware beside s.Image, ssh
// forwarded from 127.0.0.1:sshPort, and VNC on 127.0.0.1 display
// vncDisplay when s.Screen.
func Argv(s backend.SessionSpec, sshPort, vncDisplay int) []string {
	return argvWith(s, FirmwareBeside(s.Image), sshPort, vncDisplay, "")
}

// argvWith carries the devices bin/gate-vm.sh in packer-plugin-macosx boots
// the box with, on an isolated user-mode network. A nonempty incoming is
// a saved state's file, which QEMU loads and then waits, paused, for cont.
func argvWith(s backend.SessionSpec, fw Firmware, sshPort, vncDisplay int, incoming string) []string {
	cpus, mem := s.CPUs, s.MemMB
	if cpus <= 0 {
		cpus = defaultCPUs
	}
	if mem <= 0 {
		mem = defaultMemMB
	}
	in := func(name string) string { return filepath.Join(s.Dir, name) }

	net := []string{"user", "id=net0", "restrict=on",
		fmt.Sprintf("hostfwd=tcp:127.0.0.1:%d-:22", sshPort)}
	for _, f := range s.Forwards {
		// One socat per guest connection; the tcp: chardev form muxes them
		// all onto one host socket. Never -d: socat's stderr is the guest's.
		// A HostAddr starting with "/" is a unix socket.
		to := "TCP:" + f.HostAddr
		if strings.HasPrefix(f.HostAddr, "/") {
			to = "UNIX-CONNECT:" + f.HostAddr
		}
		net = append(net, fmt.Sprintf("guestfwd=tcp:%s:%d-cmd:socat - %s", f.GuestIP, f.GuestPort, to))
	}

	argv := []string{
		"-name", "brig-" + s.ID,
		"-uuid", s.UUID,
		"-machine", "q35,vmport=off",
		"-accel", "kvm",
		"-cpu", CPU,
		"-m", strconv.Itoa(mem) + "M",
		"-smp", strconv.Itoa(cpus),
		"-parallel", "none",
		"-drive", "if=pflash,format=raw,unit=0,readonly=on,file=" + fw.Code,
		"-drive", "if=pflash,format=raw,unit=1,snapshot=on,file=" + fw.Vars,
		"-drive", "id=target,if=none,format=qcow2,detect-zeroes=unmap,discard=unmap,file=" + in("overlay.qcow2"),
		"-device", "ide-hd,bus=ide.0,drive=target",
		"-drive", "id=opencore,if=none,format=raw,snapshot=on,file=" + fw.OpenCore,
		"-device", "virtio-blk-pci,drive=opencore,bootindex=0,bus=pcie.0,addr=0x10",
		"-netdev", strings.Join(net, ","),
		"-device", "e1000-82545em,netdev=net0,mac=" + s.MAC,
		"-device", "ich9-usb-ehci1,id=ehci,bus=pcie.0,addr=0x1d.0",
		"-device", "usb-kbd,bus=ehci.0",
		"-device", "usb-tablet,bus=ehci.0",
		"-device", "VGA,vgamem_mb=64",
		"-display", "none",
	}
	if s.Screen {
		argv = append(argv, "-vnc", fmt.Sprintf("127.0.0.1:%d,password=on", vncDisplay))
	}
	if incoming != "" {
		argv = append(argv, "-incoming", "exec:cat "+quote(incoming))
	}
	return append(argv,
		"-serial", "file:"+in("serial.log"),
		"-monitor", "unix:"+in("mon.sock")+",server,nowait",
		"-pidfile", in("qemu.pid"),
	)
}

var plain = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// quote makes s one word for a POSIX shell.
func quote(s string) string {
	if plain.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func quoteAll(words []string) string {
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = quote(w)
	}
	return strings.Join(q, " ")
}

// remoteCommand is the line the admin's shell runs for e: argv with e.Env,
// through sudo and a login bash as e.User when that is someone else, and
// with a Bootstrap, from root's launchctl bsexec into that namespace, as
// e.User or the admin.
func remoteCommand(admin string, e backend.ExecSpec) string {
	var words []string
	if len(e.Env) > 0 {
		keys := make([]string, 0, len(e.Env))
		for k := range e.Env {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		words = append(words, "env")
		for _, k := range keys {
			words = append(words, k+"="+e.Env[k])
		}
	}
	words = append(words, e.Argv...)
	user := e.User
	if e.Bootstrap > 0 && user == "" {
		user = admin // bsexec runs as root; come back down
	}
	if user != "" && (user != admin || e.Bootstrap > 0) {
		// Not sudo -i: it hands the words to the user's login shell with
		// every character escaped but $, so "$X" in an argument or a value
		// would expand there (measured on 10.9's sudo). sudo -H execs bash
		// directly, words intact; bash -l reads the login profile and cd
		// goes home, as -i would.
		words = append([]string{"sudo", "-n", "-u", user, "-H", "--",
			"/bin/bash", "-lc", `cd && exec "$0" "$@"`}, words...)
	}
	if e.Bootstrap > 0 {
		words = append([]string{"sudo", "-n", "/bin/launchctl", "bsexec", strconv.Itoa(e.Bootstrap)}, words...)
	}
	return quoteAll(words)
}

// mountCommand mounts the NFSv3 export at ip:/ on path, owned by owner.
func mountCommand(ip, path, owner string) string {
	p := quote(path)
	return "sudo -n mkdir -p " + p +
		" && sudo -n mount_nfs -o " + MountOptions + " " + quote(ip+":/") + " " + p +
		" && sudo -n chown " + quote(owner) + " " + p
}

func (q *session) sshOptions() []string {
	return []string{
		"-F", "/dev/null",
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile=" + filepath.Join(q.spec.Dir, "known_hosts"),
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=10",
		"-o", "LogLevel=ERROR",
		"-i", q.spec.AdminKey,
	}
}

// sshArgs reach the admin user, with a terminal when tty.
func (q *session) sshArgs(tty bool) []string {
	a := append(q.sshOptions(), "-p", strconv.Itoa(q.sshPort))
	if tty {
		// -tt: a pty even though brig takes ssh's output through a
		// pipe. No escape character: what the user types is the
		// guest's, ~. included.
		a = append(a, "-tt", "-e", "none")
	}
	return append(a, q.admin+"@127.0.0.1")
}

func (q *session) scpArgs(from, to string) []string {
	return append(q.sshOptions(), "-q", "-P", strconv.Itoa(q.sshPort), "--", from, to)
}
