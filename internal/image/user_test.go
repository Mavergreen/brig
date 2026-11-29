package image

import (
	"errors"
	"os/user"
	"strings"
	"testing"
)

func TestGuestUserTakesTheHostName(t *testing.T) {
	for _, n := range []string{"someone", "a", "j-doe", "x_1", "abcdefghijklmnopqrstuvwxyz01234"} {
		if got, ok := GuestUser(n); got != n || !ok {
			t.Errorf("GuestUser(%q) = %q, %v", n, got, ok)
		}
	}
}

func TestGuestUserFallsBack(t *testing.T) {
	for _, n := range []string{
		"", "root", "daemon", "nobody", "guest", "brigadmin", "admin", "wheel", "staff",
		"_spotlight", "_www", "shared", "Shared", "ROOT", "1abc", "-x", "a.b", "a b", "a/b", "abcdefghijklmnopqrstuvwxyz012345",
		"user\n", "DOMAIN\\someone",
	} {
		if got, ok := GuestUser(n); got != FallbackUser || ok {
			t.Errorf("GuestUser(%q) = %q, %v; want %q, false", n, got, ok, FallbackUser)
		}
	}
}

// An uppercase host name is lowercased (10.9's short names are
// lowercase), and HostGuestUser says so in one line.
func TestGuestUserLowercases(t *testing.T) {
	if got, ok := GuestUser("JDoe"); got != "jdoe" || !ok {
		t.Errorf("GuestUser(JDoe) = %q, %v", got, ok)
	}
	var note strings.Builder
	got := HostGuestUser(func() (*user.User, error) { return &user.User{Username: "JDoe"}, nil }, &note)
	if got != "jdoe" || !strings.Contains(note.String(), `"jdoe"`) || strings.Count(note.String(), "\n") != 1 {
		t.Fatalf("got %q, note %q", got, note.String())
	}
}

func TestHostGuestUserNotesAFallback(t *testing.T) {
	var note strings.Builder
	got := HostGuestUser(func() (*user.User, error) { return &user.User{Username: "root"}, nil }, &note)
	if got != FallbackUser || !strings.Contains(note.String(), "root") || strings.Count(note.String(), "\n") != 1 {
		t.Fatalf("got %q, note %q", got, note.String())
	}
	note.Reset()
	got = HostGuestUser(func() (*user.User, error) { return nil, errors.New("no passwd") }, &note)
	if got != FallbackUser || note.Len() == 0 {
		t.Fatalf("lookup error: got %q, note %q", got, note.String())
	}
	note.Reset()
	if got := HostGuestUser(func() (*user.User, error) { return &user.User{Username: "someone"}, nil }, &note); got != "someone" || note.Len() != 0 {
		t.Fatalf("got %q, note %q", got, note.String())
	}
}

func TestGuestHome(t *testing.T) {
	if h := GuestHome("someone"); h != "/Users/someone" {
		t.Fatal(h)
	}
}
