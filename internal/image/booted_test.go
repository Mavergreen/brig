package image

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Mavergreen/brig/internal/backend"
)

// idleGuest answers idleScript from a list of replies, the last repeating.
type idleGuest struct {
	backend.Session
	replies []string
	n       int
}

func (g *idleGuest) Exec(_ context.Context, e backend.ExecSpec) (int, error) {
	r := g.replies[min(g.n, len(g.replies)-1)]
	g.n++
	fmt.Fprint(e.Stdout, r)
	return 0, nil
}

const (
	atLogin  = "loginwindow\nconsole root\nCPU usage: 2.10% user, 3.40% sys, 94.50% idle\n"
	busy     = "loginwindow\nconsole root\nCPU usage: 40.0% user, 30.0% sys, 30.00% idle\n"
	loggedIn = "loginwindow\nconsole tester\nCPU usage: 2.10% user, 3.40% sys, 94.50% idle\n"
	booting  = "console root\nCPU usage: 2.10% user, 3.40% sys, 94.50% idle\n"
)

// The state is saved only at the login window, nobody logged in, the CPU
// idle on two checks running.
func TestWaitLoginWindow(t *testing.T) {
	for name, c := range map[string]struct {
		replies []string
		ok      bool
		checks  int
	}{
		"idle at once":       {[]string{atLogin}, true, 2},
		"busy, then idle":    {[]string{busy, atLogin, busy, atLogin, atLogin}, true, 5},
		"no loginwindow yet": {[]string{booting, booting, atLogin}, true, 4},
		"someone logged in":  {[]string{loggedIn}, false, 0},
	} {
		g := &idleGuest{replies: c.replies}
		err := waitLoginWindow(context.Background(), g, 50*time.Millisecond, time.Millisecond)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if c.ok && g.n != c.checks {
			t.Errorf("%s: %d checks, want %d", name, g.n, c.checks)
		}
		if !c.ok && (err == nil || !strings.Contains(err.Error(), "console tester")) {
			t.Errorf("%s: error %v does not say what it last saw", name, err)
		}
	}
}
