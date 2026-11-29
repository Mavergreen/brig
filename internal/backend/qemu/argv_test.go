package qemu

import (
	"context"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/Mavergreen/brig/internal/backend"
)

func spec() backend.SessionSpec {
	return backend.SessionSpec{
		ID:    "20261128-120000-abcdef",
		UUID:  "0c7d4f2e-1111-4222-8333-444455556666",
		MAC:   "52:54:00:aa:bb:cc",
		CPUs:  2,
		MemMB: 4096,
		Image: "/data/brig/images/box/box_0.img",
		Dir:   "/state/brig/sessions/s1",
		Forwards: []backend.Forward{
			{GuestIP: "10.0.2.101", GuestPort: 2049, HostAddr: "127.0.0.1:12049"},
			{GuestIP: "10.0.2.110", GuestPort: 3128, HostAddr: "127.0.0.1:18790"},
			{GuestIP: "10.0.2.102", GuestPort: 2049, HostAddr: "/state/brig/sessions/s1/history.sock"},
		},
	}
}

// opt returns the value following flag each time it appears.
func opt(argv []string, flag string) []string {
	var vs []string
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == flag {
			vs = append(vs, argv[i+1])
		}
	}
	return vs
}

func one(t *testing.T, argv []string, flag string) string {
	t.Helper()
	vs := opt(argv, flag)
	if len(vs) != 1 {
		t.Fatalf("%s appears %d times in %q, want once", flag, len(vs), argv)
	}
	return vs[0]
}

func TestArgvIsolation(t *testing.T) {
	s := spec()
	argv := Argv(s, 40022, 0)

	netdev := strings.Split(one(t, argv, "-netdev"), ",")
	if netdev[0] != "user" {
		t.Errorf("netdev %q is not user-mode", netdev)
	}
	for _, want := range []string{
		"restrict=on",
		"hostfwd=tcp:127.0.0.1:40022-:22",
		"guestfwd=tcp:10.0.2.101:2049-cmd:socat - TCP:127.0.0.1:12049",
		"guestfwd=tcp:10.0.2.110:3128-cmd:socat - TCP:127.0.0.1:18790",
		"guestfwd=tcp:10.0.2.102:2049-cmd:socat - UNIX-CONNECT:/state/brig/sessions/s1/history.sock",
	} {
		if !slices.Contains(netdev, want) {
			t.Errorf("netdev %q lacks %q", netdev, want)
		}
	}
	var fwds int
	for _, o := range netdev {
		if strings.HasPrefix(o, "guestfwd=") {
			fwds++
			if strings.Contains(o, " -d") {
				t.Errorf("%q passes -d to socat; its stderr would reach the guest", o)
			}
		}
		if strings.HasPrefix(o, "hostfwd=") && o != "hostfwd=tcp:127.0.0.1:40022-:22" {
			t.Errorf("unexpected %q", o)
		}
	}
	if fwds != len(s.Forwards) {
		t.Errorf("%d guestfwds, want %d", fwds, len(s.Forwards))
	}

	if got := one(t, argv, "-uuid"); got != s.UUID {
		t.Errorf("-uuid %q, want %q", got, s.UUID)
	}
	nicOK := false
	for _, d := range opt(argv, "-device") {
		if strings.HasPrefix(d, "e1000-82545em,") && slices.Contains(strings.Split(d, ","), "mac="+s.MAC) {
			nicOK = true
		}
	}
	if !nicOK {
		t.Errorf("no e1000-82545em with mac=%s in %q", s.MAC, argv)
	}
	if got := one(t, argv, "-cpu"); got != "SandyBridge,vendor=GenuineIntel,-x2apic,-tsc-deadline,enforce" {
		t.Errorf("-cpu %q", got)
	}
	if got := one(t, argv, "-accel"); got != "kvm" {
		t.Errorf("-accel %q, want kvm", got)
	}
	if slices.Contains(argv, "-vnc") {
		t.Errorf("-vnc without Screen: %q", argv)
	}
	if got := one(t, argv, "-display"); got != "none" {
		t.Errorf("-display %q, want none", got)
	}
}

func TestArgvScreenLoopbackOnly(t *testing.T) {
	s := spec()
	s.Screen = true
	argv := Argv(s, 40022, 17)
	// The password is set over the monitor once QEMU runs, never on argv.
	if got := one(t, argv, "-vnc"); got != "127.0.0.1:17,password=on" {
		t.Errorf("-vnc %q, want 127.0.0.1:17,password=on", got)
	}
}

func TestArgvSessionFiles(t *testing.T) {
	argv := Argv(spec(), 40022, 0)
	for flag, want := range map[string]string{
		"-pidfile": "/state/brig/sessions/s1/qemu.pid",
		"-monitor": "unix:/state/brig/sessions/s1/mon.sock,server,nowait",
		"-serial":  "file:/state/brig/sessions/s1/serial.log",
		"-m":       "4096M",
		"-smp":     "2",
	} {
		if got := one(t, argv, flag); got != want {
			t.Errorf("%s %q, want %q", flag, got, want)
		}
	}
}

func TestArgvDefaults(t *testing.T) {
	s := spec()
	s.CPUs, s.MemMB = 0, 0
	argv := Argv(s, 40022, 0)
	if got := one(t, argv, "-m"); got != "4096M" {
		t.Errorf("-m %q, want the 4096M default", got)
	}
	if got := one(t, argv, "-smp"); got != "2" {
		t.Errorf("-smp %q, want the 2 default", got)
	}
}

// TestArgvMatchesBoxDevices pins the devices bin/gate-vm.sh in
// packer-plugin-macosx boots the box with.
func TestArgvMatchesBoxDevices(t *testing.T) {
	argv := Argv(spec(), 40022, 0)
	box := "/data/brig/images/box"
	if got := one(t, argv, "-machine"); got != "q35,vmport=off" {
		t.Errorf("-machine %q", got)
	}
	if got := one(t, argv, "-parallel"); got != "none" {
		t.Errorf("-parallel %q", got)
	}
	wantDrives := []string{
		"if=pflash,format=raw,unit=0,readonly=on,file=" + box + "/OVMF_CODE.fd",
		"if=pflash,format=raw,unit=1,snapshot=on,file=" + box + "/OVMF_VARS.fd",
		"id=target,if=none,format=qcow2,detect-zeroes=unmap,discard=unmap,file=/state/brig/sessions/s1/overlay.qcow2",
		"id=opencore,if=none,format=raw,snapshot=on,file=" + box + "/opencore.img",
	}
	if got := opt(argv, "-drive"); !slices.Equal(got, wantDrives) {
		t.Errorf("-drive\n got %q\nwant %q", got, wantDrives)
	}
	wantDevices := []string{
		"ide-hd,bus=ide.0,drive=target",
		"virtio-blk-pci,drive=opencore,bootindex=0,bus=pcie.0,addr=0x10",
		"e1000-82545em,netdev=net0,mac=52:54:00:aa:bb:cc",
		"ich9-usb-ehci1,id=ehci,bus=pcie.0,addr=0x1d.0",
		"usb-kbd,bus=ehci.0",
		"usb-tablet,bus=ehci.0",
		"VGA,vgamem_mb=64",
	}
	if got := opt(argv, "-device"); !slices.Equal(got, wantDevices) {
		t.Errorf("-device\n got %q\nwant %q", got, wantDevices)
	}
}

func TestArgvFirmwareNamed(t *testing.T) {
	fw := Firmware{Code: "/fw/C.fd", Vars: "/fw/V.fd", OpenCore: "/fw/oc.img"}
	argv := argvWith(spec(), fw, 40022, 0, "")
	d := strings.Join(opt(argv, "-drive"), " ")
	for _, p := range []string{"file=/fw/C.fd", "file=/fw/V.fd", "file=/fw/oc.img"} {
		if !strings.Contains(d, p) {
			t.Errorf("drives %q lack %s", d, p)
		}
	}
}

func TestRemoteCommand(t *testing.T) {
	for _, c := range []struct {
		name string
		e    backend.ExecSpec
		want string
	}{
		{"admin", backend.ExecSpec{Argv: []string{"sw_vers", "-productVersion"}},
			"sw_vers -productVersion"},
		{"admin by name", backend.ExecSpec{User: "brigadmin", Argv: []string{"true"}},
			"true"},
		{"admin with env", backend.ExecSpec{Argv: []string{"sh", "-c", "echo $B"}, Env: map[string]string{"B": "x y", "A": "1"}},
			"env A=1 'B=x y' sh -c 'echo $B'"},
		{"other user", backend.ExecSpec{User: "someone", Argv: []string{"claude", "it's"}, Env: map[string]string{"HOME": "/Users/someone"}},
			`sudo -n -u someone -H -- /bin/bash -lc 'cd && exec "$0" "$@"' env HOME=/Users/someone claude 'it'\''s'`},
		{"other user no env", backend.ExecSpec{User: "someone", Argv: []string{"id"}},
			`sudo -n -u someone -H -- /bin/bash -lc 'cd && exec "$0" "$@"' id`},
		{"other user in a bootstrap", backend.ExecSpec{User: "someone", Bootstrap: 84, Argv: []string{"id"}, Env: map[string]string{"A": "1"}},
			`sudo -n /bin/launchctl bsexec 84 sudo -n -u someone -H -- /bin/bash -lc 'cd && exec "$0" "$@"' env A=1 id`},
		{"admin in a bootstrap", backend.ExecSpec{Bootstrap: 84, Argv: []string{"id"}},
			`sudo -n /bin/launchctl bsexec 84 sudo -n -u brigadmin -H -- /bin/bash -lc 'cd && exec "$0" "$@"' id`},
	} {
		if got := remoteCommand("brigadmin", c.e); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestMountCommand(t *testing.T) {
	got := mountCommand("10.0.2.101", "/Users/someone/work", "someone")
	want := "sudo -n mkdir -p /Users/someone/work && " +
		"sudo -n mount_nfs -o vers=3,tcp,port=2049,mountport=2049,locallocks 10.0.2.101:/ /Users/someone/work && " +
		"sudo -n chown someone /Users/someone/work"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestSSHArgs(t *testing.T) {
	q := &session{admin: "brigadmin", sshPort: 40022, spec: backend.SessionSpec{Dir: "/d", AdminKey: "/k"}}
	got := q.sshArgs(true)
	for _, want := range [][]string{
		{"-o", "BatchMode=yes"},
		{"-o", "UserKnownHostsFile=/d/known_hosts"},
		{"-o", "StrictHostKeyChecking=accept-new"},
		{"-i", "/k"},
		{"-p", "40022"},
		{"-tt"},
		{"-e", "none"},
	} {
		if !containsRun(got, want) {
			t.Errorf("ssh args %q lack %q", got, want)
		}
	}
	if got[len(got)-1] != "brigadmin@127.0.0.1" {
		t.Errorf("ssh args %q do not end with brigadmin@127.0.0.1", got)
	}
	if containsRun(q.sshArgs(false), []string{"-tt"}) || containsRun(q.sshArgs(false), []string{"-t"}) {
		t.Error("-t without TTY")
	}
}

// Every ssh and scp but the terminal's leads a process group of its
// own, so the terminal's signals reach brig alone; the terminal's stays
// in brig's, which holds the terminal. Each dies with brig.
func TestSSHProcessGroup(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		cmd *exec.Cmd
		own bool
	}{{sshCommand(ctx, false, "ssh", "x"), true}, {sshCommand(ctx, false, "scp", "x"), true}, {sshCommand(ctx, true, "ssh", "x"), false}} {
		if c.cmd.SysProcAttr == nil || c.cmd.SysProcAttr.Setpgid != c.own {
			t.Errorf("%s %q: a process group of its own %v, want %v", c.cmd.Path, c.cmd.Args, c.cmd.SysProcAttr.Setpgid, c.own)
		}
		if runtime.GOOS == "linux" && c.cmd.SysProcAttr.Pdeathsig != syscall.SIGKILL {
			t.Errorf("%s: outlives brig", c.cmd.Path)
		}
	}
}

func containsRun(s, run []string) bool {
	for i := 0; i+len(run) <= len(s); i++ {
		if slices.Equal(s[i:i+len(run)], run) {
			return true
		}
	}
	return false
}

// The guest user takes the host user's name, so there is no default
// owner for a mount: Mount refuses without one, before any ssh.
func TestMountNeedsAnAgentUser(t *testing.T) {
	q := New(Config{}).(*qemuBackend)
	if q.cfg.AgentUser != "" {
		t.Fatalf("AgentUser defaulted to %q", q.cfg.AgentUser)
	}
	s := &session{cfg: q.cfg}
	if err := s.Mount(context.Background(), "10.0.2.101", "/Users/someone/work"); err == nil {
		t.Fatal("Mount without an AgentUser went ahead")
	}
}

// A session dir too deep for QEMU's monitor socket is refused naming
// what the user can change: XDG_STATE_HOME.
func TestLongDirNamesXDGStateHome(t *testing.T) {
	s := spec()
	s.Dir = "/" + strings.Repeat("d", 120)
	s.AdminKey = "/k"
	err := validate(s, Firmware{Code: "/c", Vars: "/v", OpenCore: "/o"})
	if err == nil || !strings.Contains(err.Error(), "XDG_STATE_HOME") {
		t.Fatalf("err = %v", err)
	}
}
