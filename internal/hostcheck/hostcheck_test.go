package hostcheck

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// goodHost is a root that passes every check.
func goodHost(t *testing.T) fstest.MapFS {
	return fstest.MapFS{
		"proc/cpuinfo":                          {Data: fixture(t, "cpuinfo-avx")},
		"sys/module/kvm/parameters/ignore_msrs": {Data: []byte("Y\n")},
		"dev/kvm":                               {Mode: fs.ModeDevice | fs.ModeCharDevice | 0o660},
	}
}

func allTools(string) (string, error) { return "/usr/bin/x", nil }

func toolsWithout(missing string) func(string) (string, error) {
	return func(name string) (string, error) {
		if name == missing {
			return "", errors.New("not found")
		}
		return "/usr/bin/" + name, nil
	}
}

func refusal(t *testing.T, err error) *Refusal {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("got %v, want a *Refusal", err)
	}
	if r.What == "" || r.Fix == "" {
		t.Fatalf("refusal %+v: What and Fix must both be set", r)
	}
	if strings.Contains(r.Error(), "\n") {
		t.Fatalf("refusal %q is not one line", r.Error())
	}
	return r
}

func TestHostCheckOK(t *testing.T) {
	if err := Check(goodHost(t), allTools); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestHostCheckIgnoreMSRsAsOne(t *testing.T) {
	h := goodHost(t)
	h["sys/module/kvm/parameters/ignore_msrs"] = &fstest.MapFile{Data: []byte("1\n")}
	if err := Check(h, allTools); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestHostCheckNoAVX(t *testing.T) {
	h := goodHost(t)
	h["proc/cpuinfo"] = &fstest.MapFile{Data: fixture(t, "cpuinfo-noavx")}
	r := refusal(t, Check(h, allTools))
	if !strings.Contains(r.What, "can't run Claude Code for 10.9") {
		t.Fatalf("What = %q, want it to say the CPU can't run Claude Code for 10.9", r.What)
	}
}

func TestHostCheckIgnoreMSRsOff(t *testing.T) {
	h := goodHost(t)
	h["sys/module/kvm/parameters/ignore_msrs"] = &fstest.MapFile{Data: []byte("N\n")}
	r := refusal(t, Check(h, allTools))
	want := "echo Y | sudo tee /sys/module/kvm/parameters/ignore_msrs, and kvm.ignore_msrs=1 in modprobe.d"
	if r.Fix != want {
		t.Fatalf("Fix = %q, want %q", r.Fix, want)
	}
}

func TestHostCheckIgnoreMSRsAbsent(t *testing.T) {
	h := goodHost(t)
	delete(h, "sys/module/kvm/parameters/ignore_msrs")
	refusal(t, Check(h, allTools))
}

func TestHostCheckNoKVM(t *testing.T) {
	h := goodHost(t)
	delete(h, "dev/kvm")
	r := refusal(t, Check(h, allTools))
	if !strings.Contains(r.What, "/dev/kvm") {
		t.Fatalf("What = %q, want it to name /dev/kvm", r.What)
	}
}

func TestHostCheckKVMReadOnly(t *testing.T) {
	h := goodHost(t)
	h["dev/kvm"] = &fstest.MapFile{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o440}
	refusal(t, Check(h, allTools))
}

// QEMU opens /dev/kvm O_RDWR, so write without read is a refusal.
func TestHostCheckKVMWriteOnly(t *testing.T) {
	h := goodHost(t)
	h["dev/kvm"] = &fstest.MapFile{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o220}
	refusal(t, Check(h, allTools))
}

// An unreadable cpuinfo is not a CPU without AVX.
func TestHostCheckCPUInfoUnreadable(t *testing.T) {
	h := goodHost(t)
	delete(h, "proc/cpuinfo")
	r := refusal(t, Check(h, allTools))
	if !strings.Contains(r.What, "can't read /proc/cpuinfo") || strings.Contains(r.What, "AVX") {
		t.Fatalf("What = %q, want it to say /proc/cpuinfo can't be read, not that AVX is missing", r.What)
	}
}

// A session needs no packer; only brig setup does, before it downloads
// anything.
func TestHostCheckNoPacker(t *testing.T) {
	if err := Check(goodHost(t), toolsWithout("packer")); err != nil {
		t.Fatalf("a session refused without packer: %v", err)
	}
	r := refusal(t, CheckSetup(toolsWithout("packer")))
	if !strings.Contains(r.What, "packer") {
		t.Fatalf("What = %q, want it to name packer", r.What)
	}
}

func TestHostCheckEveryTool(t *testing.T) {
	for _, tool := range []string{"qemu-system-x86_64", "qemu-img", "ssh", "scp", "socat"} {
		r := refusal(t, Check(goodHost(t), toolsWithout(tool)))
		if !strings.Contains(r.What, tool) {
			t.Errorf("missing %s: What = %q, want it named", tool, r.What)
		}
	}
}

func TestRootReadWritable(t *testing.T) {
	dir := t.TempDir()
	for name, mode := range map[string]os.FileMode{"rw": 0o600, "ro": 0o400, "wo": 0o200} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, mode); err != nil {
			t.Fatal(err)
		}
	}
	r := Root(dir)
	if !r.ReadWritable("rw") {
		t.Error("rw: want read-writable")
	}
	if os.Geteuid() != 0 {
		if r.ReadWritable("ro") {
			t.Error("ro: want not read-writable")
		}
		if r.ReadWritable("wo") {
			t.Error("wo: want not read-writable (QEMU opens /dev/kvm O_RDWR)")
		}
	}
	if r.ReadWritable("absent") {
		t.Error("absent: want not read-writable")
	}
	if _, err := fs.Stat(r, "rw"); err != nil {
		t.Errorf("Stat through Root: %v", err)
	}
}

func TestCheckSetupEveryTool(t *testing.T) {
	if err := CheckSetup(allTools); err != nil {
		t.Fatalf("CheckSetup with every tool: %v", err)
	}
	for _, tool := range []string{"ssh-keygen", "dmg2img", "mkfs.hfsplus", "gcc", "mcopy"} {
		r := refusal(t, CheckSetup(toolsWithout(tool)))
		if !strings.Contains(r.What, tool) || r.Fix == "" {
			t.Errorf("missing %s: %+v, want it named with a fix", tool, r)
		}
	}
}
