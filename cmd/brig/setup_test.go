package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/image"
	"github.com/Mavergreen/brig/internal/paths"
)

// A hangup (the ssh session dropping), like Ctrl-C and SIGTERM, cancels
// brig setup's build, which then stops its own QEMU and packer, instead
// of killing brig and leaving them running.
func TestSetupStopsOnSignals(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM} {
		root := t.TempDir()
		for _, v := range []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"} {
			t.Setenv(v, filepath.Join(root, v))
		}
		saved := buildImage
		started := make(chan struct{})
		var stopped bool
		buildImage = func(ctx context.Context, _ paths.Dirs, _ []image.Pin, _ string, _ io.Writer) error {
			close(started)
			select {
			case <-ctx.Done():
				stopped = true
				return ctx.Err()
			case <-time.After(10 * time.Second):
				return nil
			}
		}
		go func() {
			<-started
			syscall.Kill(os.Getpid(), sig)
		}()
		var stderr bytes.Buffer
		code := setup(nil, io.Discard, &stderr)
		buildImage = saved
		if code != 1 || !stopped || !strings.Contains(stderr.String(), "interrupted") {
			t.Errorf("%v: exit %d, build stopped %v:\n%s", sig, code, stopped, stderr.String())
		}
	}
}
