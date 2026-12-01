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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/paths"
	"github.com/Mavergreen/brig/internal/pidfile"
	"github.com/Mavergreen/brig/pins"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestFetchVerifies(t *testing.T) {
	body := []byte("a package")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	dir := t.TempDir()
	dst := filepath.Join(dir, "x.pkg")

	if err := fetch(context.Background(), srv.Client(), srv.URL, dst, sum([]byte("other"))); err == nil {
		t.Fatal("fetch accepted bytes that don't match the sha256")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("a refused fetch left %s (%v)", dst, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("a refused fetch left %d files", len(ents))
	}
	if err := fetch(context.Background(), srv.Client(), srv.URL, dst, sum(body)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); !bytes.Equal(b, body) {
		t.Fatalf("fetched %q", b)
	}
}

func TestCachedChecksTheSum(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x")
	os.WriteFile(p, []byte("abc"), 0o644)
	if !cached(p, sum([]byte("abc"))) {
		t.Error("cached refused a matching file")
	}
	if cached(p, sum([]byte("abd"))) {
		t.Error("cached accepted a file that doesn't match")
	}
	if cached(filepath.Join(dir, "missing"), sum(nil)) {
		t.Error("cached accepted a missing file")
	}
}

func zipOf(t *testing.T, files map[string]string) string {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for n, c := range files {
		f, err := w.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		f.Write([]byte(c))
	}
	w.Close()
	p := filepath.Join(t.TempDir(), "x.zip")
	os.WriteFile(p, b.Bytes(), 0o644)
	return p
}

func TestUnzipStrips(t *testing.T) {
	z := zipOf(t, map[string]string{"templates/mavericks/a.pkr.hcl": "a", "templates/mavericks/verify.sh": "v"})
	dst := t.TempDir()
	if err := unzip(z, "templates/mavericks/", dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "a.pkr.hcl")); string(b) != "a" {
		t.Fatalf("a.pkr.hcl = %q", b)
	}
}

func TestUnzipRefusesEscapes(t *testing.T) {
	for _, n := range []string{"templates/mavericks/../../x", "other/x", "/etc/x"} {
		z := zipOf(t, map[string]string{n: "x"})
		if err := unzip(z, "templates/mavericks/", t.TempDir()); err == nil {
			t.Errorf("unzip accepted %q", n)
		}
	}
}

func boxOf(t *testing.T, files map[string]string) string {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for n, c := range files {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg})
		tw.Write([]byte(c))
	}
	tw.Close()
	gz.Close()
	p := filepath.Join(t.TempDir(), "x.box")
	os.WriteFile(p, b.Bytes(), 0o644)
	return p
}

func TestUnpackBox(t *testing.T) {
	box := boxOf(t, map[string]string{"./box_0.img": "disk", "metadata.json": "{}", "OVMF_CODE.fd": "c"})
	dst := t.TempDir()
	if err := unpackBox(box, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "box_0.img")); string(b) != "disk" {
		t.Fatalf("box_0.img = %q", b)
	}
	for _, n := range []string{"../x", "a/b", "/x"} {
		if err := unpackBox(boxOf(t, map[string]string{n: "x"}), t.TempDir()); err == nil {
			t.Errorf("unpackBox accepted %q", n)
		}
	}
}

const plist = `<dict>
	<key>Output</key>
	<dict>
		<key>Resolution</key>
		<string>1280x800@32</string>
		<key>TextRenderer</key>
		<string>BuiltinGraphics</string>
	</dict>
</dict>`

func TestSetResolution(t *testing.T) {
	got, err := setResolution([]byte(plist), "1440x900@32")
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(plist, "1280x800@32", "1440x900@32", 1); string(got) != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if _, err := setResolution([]byte("<dict></dict>"), "1440x900@32"); err == nil {
		t.Error("setResolution accepted a plist with no Resolution key")
	}
	twice := plist + plist
	if _, err := setResolution([]byte(twice), "1440x900@32"); err == nil {
		t.Error("setResolution accepted a plist with two Resolution keys")
	}
}

func TestFirstPartitionOffset(t *testing.T) {
	img := make([]byte, 64*512)
	hdr := img[512:]
	copy(hdr, "EFI PART")
	binary.LittleEndian.PutUint64(hdr[72:], 2) // entries at LBA 2
	entry := img[2*512:]
	copy(entry, bytes.Repeat([]byte{1}, 16)) // a type GUID: in use
	binary.LittleEndian.PutUint64(entry[32:], 2048)
	p := filepath.Join(t.TempDir(), "oc.img")
	os.WriteFile(p, img, 0o644)
	off, err := firstPartitionOffset(p)
	if err != nil {
		t.Fatal(err)
	}
	if off != 2048*512 {
		t.Fatalf("offset %d, want %d", off, 2048*512)
	}
	copy(img[512:], "NOT GPT!")
	os.WriteFile(p, img, 0o644)
	if _, err := firstPartitionOffset(p); err == nil {
		t.Error("firstPartitionOffset accepted a disk with no GPT")
	}
}

func TestPackerVars(t *testing.T) {
	v := baseVars("/k/brigadmin")
	for _, want := range []string{
		"user=brigadmin", "authorized_key=/k/brigadmin.pub", "ssh_private_key_file=/k/brigadmin",
		"updates=security", "cpu=SandyBridge,vendor=GenuineIntel,-x2apic,-tsc-deadline,enforce",
		"accelerator=kvm", "headless=true",
	} {
		if !hasVar(v, want) {
			t.Errorf("base vars %v lack %s", v, want)
		}
	}
	l := layerVars("/k/brigadmin", "/w/base-box")
	for _, want := range []string{"base_box=/w/base-box", "user=brigadmin", "ssh_private_key_file=/k/brigadmin", "accelerator=kvm", "headless=true"} {
		if !hasVar(l, want) {
			t.Errorf("layer vars %v lack %s", l, want)
		}
	}
	if hasVar(l, "authorized_key=/k/brigadmin.pub") {
		t.Error("the layer template has no authorized_key variable")
	}
}

func hasVar(args []string, kv string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-var" && args[i+1] == kv {
			return true
		}
	}
	return false
}

// A state dir too deep for setup's and the sessions' sockets is refused
// before setup builds anything. The longest state dir that fits is 56
// bytes, XDG_STATE_HOME/brig, so XDG_STATE_HOME may have 51.
func TestCheckStatePath(t *testing.T) {
	at := func(n int) paths.Dirs { return paths.Dirs{State: "/" + strings.Repeat("d", n-1)} }
	if err := checkStatePath(at(56)); err != nil {
		t.Errorf("56 bytes: %v", err)
	}
	err := checkStatePath(at(57))
	if err == nil || !strings.Contains(err.Error(), "XDG_STATE_HOME") || !strings.Contains(err.Error(), "max 56") || !strings.Contains(err.Error(), "at most 51 bytes") {
		t.Errorf("57 bytes: %v", err)
	}
}

// A current image needs none of setup's tools: Build looks for it before
// it checks for packer and the rest, and a stale one is checked.
func TestBuildChecksSetupToolsOnlyWhenStale(t *testing.T) {
	d := testDirs(t)
	real, err := LoadPins(bytes.NewReader(pins.Products))
	if err != nil {
		t.Fatal(err)
	}
	moved := slices.Clone(real)
	moved[len(moved)-1].Tag += "-next"
	fakeImage(t, d, real)
	saved := lookPath
	defer func() { lookPath = saved }()
	var asked []string
	lookPath = func(name string) (string, error) {
		asked = append(asked, name)
		if name == "packer" {
			return "", errors.New("not found")
		}
		return "/usr/bin/" + name, nil
	}
	savedHost := checkHost
	defer func() { checkHost = savedHost }()
	checkHost = func() error { return nil }
	var out strings.Builder
	if err := Build(context.Background(), d, real, testUser, &out); err != nil {
		t.Fatalf("a current image: %v", err)
	}
	if slices.Contains(asked, "packer") || !strings.Contains(out.String(), "already current") {
		t.Errorf("asked for %v; said %q", asked, out.String())
	}
	if err := Build(context.Background(), d, moved, testUser, &out); err == nil || !strings.Contains(err.Error(), "packer") {
		t.Errorf("a stale image without packer: %v", err)
	}
}

// While packer runs, setup's dir records it, PID and start time, for the
// sweep after a brig setup that was SIGKILLed; the record goes when
// packer does. Packer starts only once it is recorded.
func TestPackerRecordedWhileItRuns(t *testing.T) {
	bin, rec := t.TempDir(), t.TempDir()
	script := "#!/bin/sh\ncp '" + filepath.Join(rec, pidfile.PackerFile) + "' '" + filepath.Join(rec, "seen") + "'\necho $$ > '" + filepath.Join(rec, "me") + "'\n"
	if err := os.WriteFile(filepath.Join(bin, "packer"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	// however long brig takes to write the record (a loaded host)
	saved := beforeRecord
	defer func() { beforeRecord = saved }()
	beforeRecord = func() { time.Sleep(300 * time.Millisecond) }
	k := &packer{d: testDirs(t), out: io.Discard, rec: rec}
	if err := k.run(context.Background(), rec, "version"); err != nil {
		t.Fatal(err)
	}
	seen, _ := os.ReadFile(filepath.Join(rec, "seen"))
	me, _ := os.ReadFile(filepath.Join(rec, "me"))
	f := strings.Fields(string(seen))
	if len(f) != 2 || f[0] != strings.TrimSpace(string(me)) {
		t.Fatalf("recorded %q while packer %q ran", seen, me)
	}
	if _, err := os.Stat(filepath.Join(rec, pidfile.PackerFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the record outlived packer: %v", err)
	}
}

// On a fresh host no brig dir exists yet: setup's dir makes its parent.
func TestSetupDirOnAFreshHost(t *testing.T) {
	d := paths.Dirs{State: filepath.Join(t.TempDir(), "state", "brig")}
	dir, err := setupDir(d)
	if err != nil {
		t.Fatalf("setupDir on a fresh host: %v", err)
	}
	if fi, err := os.Stat(d.State); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("state dir %v, %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "brig.pid")); err != nil {
		t.Error(err)
	}
}

// Only the pinned plugin is left for packer to find: a newer one already
// installed (a brig downgrade) would otherwise win the templates' ~>
// constraint and build silently.
func TestInstallPluginLeavesOnlyThePinnedOne(t *testing.T) {
	d := testDirs(t)
	bin := t.TempDir()
	// A packer that installs as `packer plugins install --path` does.
	os.WriteFile(filepath.Join(bin, "packer"), []byte(`#!/bin/sh
[ "$1 $2 $3" = "plugins install --path" ] || exit 3
dst="$PACKER_PLUGIN_PATH/github.com/mavergreen/macosx"
mkdir -p "$dst" && cp "$4" "$dst/" && echo installed > "$dst/$(basename "$4")_SHA256SUM"
`), 0o755)
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	k := &packer{d: d, out: io.Discard}
	dst := filepath.Join(d.Data, "packer", "plugins", "github.com", "mavergreen", "macosx")
	os.MkdirAll(dst, 0o755)
	newer := "packer-plugin-macosx_v0.20991231.1_x5.0_linux_amd64"
	os.WriteFile(filepath.Join(dst, newer), []byte("newer"), 0o755)
	os.WriteFile(filepath.Join(dst, newer+"_SHA256SUM"), []byte("x"), 0o644)
	pinned := "packer-plugin-macosx_v0.20261105.15_x5.0_linux_amd64"
	z := zipOf(t, map[string]string{pinned: "pinned"})
	if err := k.installPlugin(context.Background(), z, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dst)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if len(names) != 2 || names[0] != pinned || names[1] != pinned+"_SHA256SUM" {
		t.Errorf("plugin dir holds %q, want the pinned plugin alone", names)
	}
}

// A brig that dies before it has recorded packer (its end of the gate
// closes without "go") never runs it.
func TestPackerGateHoldsWithoutGo(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	fake := filepath.Join(dir, "packer")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\ntouch '"+marker+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, said := range []string{"", "nope\n"} {
		gate, release, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		c := exec.Command("/bin/sh", "-c", packerGate, fake, "build")
		c.ExtraFiles = []*os.File{gate}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		gate.Close()
		io.WriteString(release, said)
		release.Close()
		err = c.Wait()
		if _, serr := os.Stat(marker); serr == nil || err == nil {
			t.Errorf("said %q: packer ran (wait %v)", said, err)
		}
	}
}
