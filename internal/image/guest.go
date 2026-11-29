package image

import "strings"

// What provision runs in the build guest. Scripts run as root (through
// the admin user's passwordless sudo) unless they say otherwise.

// guestPkgs is where the packages are copied before installer runs.
const guestPkgs = "/private/tmp/brig-pkgs"

// installScript installs one package.
func installScript(pkg string) string {
	return "set -eu\necho \"brig setup: installer -pkg " + pkg + "\"\n/usr/sbin/installer -pkg " + guestPkgs + "/" + pkg + " -target /\n"
}

// afterInstall is what a pin needs run once it is installed: longboat
// installs the 10.9 SDK (sdk109), which clang22's preinstall requires. It
// downloads it from github.com, through the setup-only allowlist, and
// checks it against the SHA-256 longboat pins.
var afterInstall = map[string]string{
	"longboat": "set -eu\nlongboat sdk install 10.9\n",
}

// userScript makes the guest user name (a GuestUser, so safe in a
// script unquoted): not an admin, no password (Password "*" refuses
// every password login), home GuestHome(name), bash.
func userScript(name string) string {
	return `set -eu
U=` + name + `
H=` + GuestHome(name) + `
if ! dscl . -read "$H" >/dev/null 2>&1; then
  uid=$(dscl . -list /Users UniqueID | awk 'BEGIN { m = 501 } $2 > m && $2 < 60000 { m = $2 } END { print m + 1 }')
  dscl . -create "$H"
  dscl . -create "$H" UniqueID "$uid"
  dscl . -create "$H" PrimaryGroupID 20
  dscl . -create "$H" UserShell /bin/bash
  dscl . -create "$H" RealName "$U"
  dscl . -create "$H" NFSHomeDirectory "$H"
  dscl . -create "$H" Password '*'
  createhomedir -c -u "$U"
fi
test -d "$H"
id "$U"
# The family's products link into /usr/local/mavergreen/bin, which
# path_helper puts after /usr/bin, so 10.9's /usr/bin/clang (the
# command-line tools stub) would win. The user's login shell, which every
# session command runs in, puts the family's first.
cat > "$H/.bash_profile" <<'EOF'
# brig: the Mavergreen family's tools before 10.9's own.
PATH=/usr/local/mavergreen/bin:/usr/local/mavergreen/sbin:$PATH
export PATH
# brig: sessions have no network for these; never try.
DISABLE_AUTOUPDATER=1 PI_OFFLINE=1
export DISABLE_AUTOUPDATER PI_OFFLINE
EOF
chown "$U":staff "$H/.bash_profile"
chmod 644 "$H/.bash_profile"
`
}

// agentChecks run as the guest user: first through the setup-only
// allowlist (each launcher downloads its upstream once), then again with
// the network cut.
var agentChecks = []string{
	"claude --version",
	"codex --version",
	"pi --version",
}

// toolChecks run as the guest user with the network cut. The cmake
// product exports no command of its own (its exports-exclude): shipyard
// exports shipyard-cmake, shipyard-ctest and shipyard-cpack over it.
var toolChecks = []string{
	"command -v clang shipyard-cmake rg fd",
	"clang --version",
	"shipyard-cmake --version",
	"rg --version",
	"fd --version",
}

// PrewarmHome holds what the agents' launchers downloaded and keep in a
// directory the session mounts its history over (codex's ~/.codex, pi's
// ~/.pi/agent): each is moved here and linked back, so a session can
// link it into the history mount too, and never download it again.
func PrewarmHome(name string) string { return GuestHome(name) + "/Library/brig-prewarm" }

// Prewarmed are the pre-warmed downloads: Link, relative to the guest
// user's home, is a symlink to PrewarmHome/Dir. A session whose history
// mount covers Link makes the same link inside it.
var Prewarmed = []struct{ Link, Dir string }{
	{".codex/packages", "codex-packages"},
	{".pi/agent/install", "pi-install"},
}

// ToolLinks are links an agent makes at first run, in a directory the
// session mounts its history over, to the family's own tools: pi links
// ~/.pi/agent/bin/fd and rg (measured: "pi: cannot link …; fd is not
// wired" when it can't). The history export refuses a guest symlink to
// an absolute path, so a session makes each on the host. Link is
// relative to the guest user's home.
var ToolLinks = []struct{ Link, Target string }{
	{".pi/agent/bin/fd", "/usr/local/mavergreen/fd/bin/fd"},
	{".pi/agent/bin/rg", "/usr/local/mavergreen/rg/bin/rg"},
}

// prewarmPairs is Prewarmed as offlineScript's "link:dir" words.
func prewarmPairs() string {
	w := make([]string, len(Prewarmed))
	for i, p := range Prewarmed {
		w[i] = p.Link + ":" + p.Dir
	}
	return strings.Join(w, " ")
}

// offlineScript keeps a session off the network for the agents' own
// sake: it moves the pre-warmed downloads out of the history mounts'
// way, and turns off each update check a session could make, for the
// guest user name.
func offlineScript(name string) string {
	return `set -eu
U=` + name + `
H=` + GuestHome(name) + `
K=` + PrewarmHome(name) + `
mkdir -p "$K"
chown "$U":staff "$K"
for pair in ` + prewarmPairs() + `; do
  from="$H/${pair%%:*}"
  to="$K/${pair#*:}"
  if [ -d "$from" ] && [ ! -L "$from" ]; then
    mv "$from" "$to"
    ln -s "$to" "$from"
    chown -h "$U":staff "$from"
  fi
  if [ ! -L "$from" ] || [ ! -d "$to" ]; then
    echo "brig setup: $from was not pre-warmed" >&2
    exit 1
  fi
done

# claude: its launcher and Claude Code itself both honour
# DISABLE_AUTOUPDATER from the managed settings, which nothing a session
# mounts or writes can hide.
M="/Library/Application Support/ClaudeCode"
mkdir -p "$M"
printf '{"env":{"DISABLE_AUTOUPDATER":"1"}}\n' > "$M/managed-settings.json"
chmod 644 "$M/managed-settings.json"

# codex: the system config layer (/etc/codex/config.toml, which codex
# 0.165 reads), under the one in ~/.codex.
mkdir -p /etc/codex
printf 'check_for_update_on_startup = false\n' > /etc/codex/config.toml
chmod 644 /etc/codex/config.toml

# pi: PI_OFFLINE (in the user's .bash_profile and the preset) gates its
# version check.

# Every family product's Sparkle update check is a LaunchAgent that loads
# only in a console (Aqua) login, which a session has only with --gui:
# disabled for the user in its per-user launchd overrides.
uid=$(id -u "$U")
O=/var/db/launchd.db/com.apple.launchd.peruser.$uid
mkdir -p "$O"
chown "$U":wheel "$O"
chmod 700 "$O"
for p in /Library/LaunchAgents/dev.mavergreen.*-updatecheck.plist; do
  [ -f "$p" ] || continue
  label=$(/usr/libexec/PlistBuddy -c 'Print :Label' "$p")
  defaults write "$O/overrides" "$label" -dict Disabled -bool true
done
chown "$U":wheel "$O/overrides.plist"
chmod 600 "$O/overrides.plist"
defaults read "$O/overrides"
`
}
