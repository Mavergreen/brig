package image

import (
	"fmt"
	"io"
	"os/user"
	"regexp"
	"strings"
)

// FallbackUser is the guest user's name when the host user's can't be
// used.
const FallbackUser = "user"

// shortName is what brig accepts as a 10.9 short name: a lowercase
// letter, then up to 30 lowercase letters, digits, '_' or '-'. No dot
// (sudo ignores a sudoers.d file named with one) and nothing a shell,
// QEMU's comma parsing or a path would read twice.
var shortName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,30}$`)

// reserved are names the guest user may not take: brig's admin, the
// Guest account, and every account or group 10.9 ships without a leading
// underscore (those with one are refused by shortName).
var reserved = map[string]bool{
	AdminUser: true, "guest": true,
	"root": true, "daemon": true, "nobody": true,
	"wheel": true, "staff": true, "admin": true, "everyone": true, "kmem": true, "sys": true,
	"tty": true, "operator": true, "mail": true, "bin": true, "procview": true, "procmod": true,
	"owner": true, "group": true, "nogroup": true, "certusers": true, "utmp": true,
	"authedusers": true, "interactusers": true, "netusers": true, "consoleusers": true,
	"localaccounts": true, "netaccounts": true, "dialer": true, "network": true, "accessibility": true,
	// /Users/shared is /Users/Shared on 10.9's case-insensitive HFS+
	"shared": true,
}

// GuestUser is the guest user's name for a host user named host: host,
// lowercased as 10.9's short names are, when that is a usable, unreserved
// 10.9 short name (ok), else FallbackUser.
func GuestUser(host string) (name string, ok bool) {
	name = strings.ToLower(host)
	if !shortName.MatchString(name) || reserved[name] {
		return FallbackUser, false
	}
	return name, true
}

// HostGuestUser is GuestUser for the user running brig (as Lima names
// its guest user), saying in one line on note when it falls back.
func HostGuestUser(current func() (*user.User, error), note io.Writer) string {
	u, err := current()
	if err != nil {
		fmt.Fprintf(note, "brig: can't read your user name (%v); the guest user is %q\n", err, FallbackUser)
		return FallbackUser
	}
	name, ok := GuestUser(u.Username)
	switch {
	case !ok:
		fmt.Fprintf(note, "brig: your user name %q can't be a 10.9 guest user's; the guest user is %q\n", u.Username, FallbackUser)
	case name != u.Username:
		fmt.Fprintf(note, "brig: 10.9 short names are lowercase; the guest user is %q\n", name)
	}
	return name
}

// GuestHome is the guest user's home.
func GuestHome(name string) string { return "/Users/" + name }
