# brig

**This README has not been read or edited by a human yet.** Until it has, this project cannot cut
its first release.

brig runs a coding agent (Claude Code, Codex or pi), or any command, in a fresh Mac OS X 10.9 VM.
The current folder is mounted in the VM. The agent gets a real Mavericks machine with the family's
developer toolchain, and the VM is thrown away when the session ends. brig is one binary, and runs
with no root.

This release runs on Linux hosts with KVM. Support for 10.9 Macs, through VMware Fusion, is planned.

## What brig is, and isn't

brig is a boundary around an agent. A session gets this folder, a non-admin user, the one network
route its agent needs, and nothing else. If an agent goes wrong, whether it's confused or a repo
tricks it, the damage stays in a VM that brig discards.

brig doesn't make the agent itself any safer: it confines the agent and doesn't change it. Inside
the VM the agent's own permission prompts are off by default, because the VM is the boundary.
`--prompts` turns them back on.

## Host requirements

brig runs entirely as you. Before a session or `brig setup` starts, brig checks the host and stops
at the first thing missing, saying what to do about it. It never runs the fix itself.

| brig refuses when | The fix |
|---|---|
| `/dev/kvm` is missing or not readable and writable | load `kvm_intel` or `kvm_amd`, and add yourself to the `kvm` group |
| it can't read `/proc/cpuinfo` | run brig where `/proc` is mounted and readable, not in a sandbox that masks it |
| the host CPU has no AVX (Claude Code for 10.9 needs it, and under KVM the guest can't have more than the host) | use a host with AVX: Intel Sandy Bridge, AMD Bulldozer or later |
| kvm's `ignore_msrs` is off (10.9 panics at boot) | `echo Y \| sudo tee /sys/module/kvm/parameters/ignore_msrs`, and `kvm.ignore_msrs=1` in modprobe.d |
| `qemu-system-x86_64` is not on PATH | install QEMU (`qemu-system-x86` on Debian and Ubuntu) |
| `qemu-img` is not on PATH | install qemu-img (`qemu-utils` on Debian and Ubuntu) |
| `ssh` or `scp` is not on PATH | install the OpenSSH client |
| `socat` is not on PATH | install socat |

`brig setup` also needs these:

| brig setup refuses when | The fix |
|---|---|
| `packer` is not on PATH | install Packer from https://developer.hashicorp.com/packer/install |
| `ssh-keygen` is not on PATH | install the OpenSSH client |
| `dmg2img` is not on PATH | install dmg2img |
| `mkfs.hfsplus` is not on PATH | install hfsprogs (Debian and Ubuntu) |
| `gcc` is not on PATH | install gcc (13 through 16 are known to work with packer-plugin-macosx) |
| `mcopy` is not on PATH | install mtools |
| brig's data dir is too deep for the plugin's firmware build, which takes a path of 64 bytes at most | set `XDG_DATA_HOME` to a directory of at most 28 bytes |

And a session refuses these:

| A session refuses when | The fix |
|---|---|
| there's no prepared image for this brig, or it is stale | `brig setup` |
| the agent has no login on this host | the `brig login` command brig names |
| the folder is on a case-insensitive filesystem, where protected paths can't be enforced | run brig in a folder on a case-sensitive filesystem |
| a host dotfile links into the folder (see Protected paths) | run brig in another folder |
| the folder is `/` | run brig in a project folder |
| the folder is, is in, or holds one of brig's own directories (your logins, its state, its images) | run brig in a project folder |
| `--clone` outside a git work tree, or below its top | run brig at the top of a git work tree |
| `--clone`'s branch already exists | remove or rename that branch |
| `--gui` on an image without the fixed screen size | `brig setup` |
| `--forge` | none yet (see `--forge`, below) |

## Install

Download `brig-<version>-linux-x86_64.tar.gz` and `SHA256SUMS` from a release, check the archive and
unpack it. No root is needed:

```sh
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf brig-*-linux-x86_64.tar.gz -C ~/.local
export PATH="$HOME/.local/opt/mavergreen/brig/bin:$PATH"   # and in your shell's startup file
```

The binary is static. It needs nothing beyond the host tools above.

## brig setup

```sh
brig setup
```

`brig setup` builds the prepared 10.9 image, once, and again after an upgrade of brig that changes
what the image is made of. The first run takes about 55 minutes. A rebuild that keeps the
packer-plugin-macosx pin takes about 10, because the base boxes are kept. If setup is interrupted,
by Ctrl-C, SIGTERM or its terminal going away, it stops its own VM and packer; run it again and it
carries on. What a setup or session that brig didn't live to finish left behind (even a brig
killed with SIGKILL: its VM, or packer and everything packer started), the next brig clears, and
says so.

The image is made of:

- Mac OS X 10.9.5 from packer-plugin-macosx's `mavericks-aquatransport` template: its `mavericks`
  base box plus Aqua Transport, which Codex needs;
- the family's 10.9 products: Claude Code, Codex and pi, shipyard, cmake, clang22 with the 10.9
  SDK, rg, fd, and what each of those needs;
- a non-admin user named after you (see The guest user).

Each of those is a release pinned by brig, with its sha256, in `pins/products.tsv`, which the
binary carries. When a newer brig moves a pin, it calls the prepared image stale and asks for
`brig setup` again.

The image has no git, because there is no family git product yet. Git runs on the host: see
`--clone` and `--forge`.

Setup needs about 40 GiB under `~/.local/share/brig`: about 15 GiB for the image, 8 for the kept
boxes, 14 for the plugin's packer cache and 1 for downloads. **Old images are never pruned.** Each
upgrade that moves the pins leaves the previous image (about 15 GiB) in
`~/.local/share/brig/images/` until you delete it.

While it builds, the build guest can reach five hosts through brig's proxy, so the agents can fetch
their upstream builds: `downloads.claude.ai`, `github.com`, `release-assets.githubusercontent.com`,
`pi.dev` and `registry.npmjs.org`. Sessions reach none of them. **Some of what setup downloads is not
pinned by brig,** so two runs of the same brig can build images that differ in these parts:

- the agents' own upstream downloads (Claude Code's `latest`, Codex's build, pi's npm packages),
  which each family wrapper fetches at its first run;
- longboat's `latest`, which builds the 10.9 SDK package;
- the HashiCorp `qemu` and `vagrant` Packer plugins, which the pinned templates require as `~> 1`,
  resolved by `packer init`.

## Logins

```sh
claude setup-token          # on the host: mints a long-lived Claude subscription token
brig login claude           # paste it; it isn't echoed
brig login openai           # an OpenAI API key
```

For a ChatGPT subscription, make brig a login of its own on the host, in a throwaway codex home:

```sh
export CODEX_HOME=$(mktemp -d)
codex -c 'cli_auth_credentials_store="file"' login
brig login chatgpt < "$CODEX_HOME/auth.json"
rm -rf "$CODEX_HOME"; unset CODEX_HOME
```

**Make brig its own ChatGPT login, and never copy your host's `~/.codex/auth.json`.** Each refresh of
a ChatGPT login replaces its refresh token, and brig refreshes on the host. A login copied from your
own codex would leave one of the two holding a spent token, and OpenAI may then sign both out. Log in
once more for brig, in a throwaway `CODEX_HOME` as above, and give brig that login.

`brig login` keeps one login per account in `~/.config/brig/creds/`, readable only by you. A login
never enters a VM.

brig checks a login's shape before it saves it. An Anthropic login is an `sk-ant-oat01-…` token or an
`sk-ant-api03-…` key, an OpenAI login is an `sk-…` key, and a ChatGPT login is codex's JSON, on stdin.
brig trims whitespace around a pasted login, and refuses control characters, inner whitespace and an
implausible length with a one-line reason. When it refuses, nothing is saved.

`brig login claude` is `brig login anthropic`. Codex and pi can use more than one account, so log in
to each account you have by its name. A session uses the first saved login its agent can use,
subscription first.

| Agent | Logins it can use | What the guest holds |
|---|---|---|
| claude | `anthropic`: a `claude setup-token` token, or an Anthropic API key | a placeholder of the same shape; brig's proxy swaps in the real login on requests to Anthropic's API |
| codex | `chatgpt` (codex's `auth.json`), or `openai` | a placeholder `auth.json` and config; the proxy swaps in the real login, and refreshes a ChatGPT login on the host |
| pi | `anthropic`, `chatgpt` or `openai` | placeholders; the proxy swaps, and refreshes a ChatGPT login on the host |

All three agents use the swap. brig's design has a fallback for an agent that refuses the swap, where
the agent signs in inside the VM, but no agent needs it today. **A token minted for an agent stays
valid until you revoke it.** That's true of a `claude setup-token` token, and of any fallback token
used inside a VM: discarding the VM doesn't revoke it.

pi on a Claude subscription is a third-party harness, so Anthropic bills it as extra usage, per
token, and not against your plan's limits. brig says so when it starts pi that way.

Codex and pi share brig's one ChatGPT login. When the proxy refreshes it, the refreshed login is
saved on the host for the next session, and a session stopping mid-refresh waits for it to be saved.

When a saved login is malformed, an agent that can use another saved login uses that one, and says
which it passed over and how to fix it.

## Usage

| Command | Does |
|---|---|
| `brig setup` | build the prepared 10.9 image (once, and after an upgrade) |
| `brig login <agent\|account>` | store a login on the host: `claude`, `anthropic`, `chatgpt` or `openai` |
| `brig [flags] claude [args...]` | run Claude Code in a fresh VM on this folder |
| `brig [flags] codex [args...]` | run Codex |
| `brig [flags] pi [args...]` | run pi |
| `brig run [flags] CMD [args...]` | run any command, with no network |
| `brig teleport [--agent A] <id\|--list>` | copy a session into your real agent history |
| `brig --version` | print brig's version (`dev` for a build that isn't a release) |

Flags go before the agent's name. Everything after the name goes to the agent unchanged, so
`brig claude --resume` resumes a brig session. brig exits with the command's exit status.

A first SIGINT, SIGTERM or SIGHUP to brig stops the session, and a second forces the VM off. Either
way the VM is discarded. When the session has a terminal, Ctrl-C goes to the agent in the VM, as it
would on the host, not to brig: quit the agent, or signal brig from elsewhere. Without a terminal,
Ctrl-C reaches brig.

## Flags

| Flag | Does |
|---|---|
| `--keep` | keep the session dir (the VM's overlay and logs) and say where it is |
| `--screen` | give the VM a screen, on VNC at the address and with the one-session password brig prints |
| `--prompts` | keep the agent's own permission prompts on (pi has none) |
| `--allow host:port,...` | let the VM open HTTPS tunnels to these hosts; a local or private address is refused |
| `--clone` | work on a clone of HEAD; the work comes back as the branch `brig/<preset>-<id>` |
| `--gui` | log the guest user in on a desktop, for computer use (implies `--screen`) |
| `--forge` | refused: it needs git in the guest, which waits on a family git product |

## What a session can and can't do

### The workspace

Only the current folder is visible to the guest. It's mounted read-write at
`/Users/<you>/work/<folder name>`, over NFS, from a server brig runs as you on a socket in a private
session directory, so no other local user can reach it.

### Protected paths

Inside the mounted folder, the guest can't change anything that host tools would later run or
trust. **Every protected path is denied by the server, so the change never happens. None is only
checked after the session.** The guest can't write, create, remove, rename, chmod, chown, link or
symlink:

- **anything under a `.git` directory, at any depth, or anything named `.git`.** `.git` is read-only
  to the guest, and it can't make a new one, as a directory or as a `gitdir:` file. A writable `.git`
  would let a guest plant hooks, or change what host git shows, through the many files host git
  trusts there: config, the index, objects, rebase and sequencer state. The guest has no git anyway.
  Agents commit under `--clone`;
- a file named `HEAD` anywhere, or `objects` or `refs` beside a `HEAD`, so no git directory can be
  built outside `.git`;
- at the top of the folder: `.gitconfig`, `.envrc`, `.bashrc`, `.bash_profile`, `.bash_login`,
  `.profile`, `.zshrc`, `.zshenv`, `.zprofile`, `.zlogin`, `.vscode/` and `.idea/`;
- a symlink whose target is absolute or climbs out of the folder, when it's made or renamed, and a
  hard link to any symlink.

Everything else stays writable, including the folder's ordinary files. Damage to those is what
mounting the folder accepts, and `--clone` is the way to keep a session away from them.

**A symlink the guest made can still point outside the folder.** brig checks a symlink's target when
the link is made or moved, but not when the guest renames a directory above it: a link made at
`a/b/l` to `../../x` stays inside the folder, and once the guest renames `a/b` to `b` it points one
level above the folder. The server itself never follows a guest's symlink out of the folder, so this
matters only to host tools. **Don't let host tools follow symlinks in a session's folder:** a host
program, or your host agent, that writes through such a link writes outside the folder.

**brig refuses to serve a folder that one of your host dotfiles links into,** as in a dotfiles repo:
`~/.gitconfig`, `~/.config/git/config` (or under `XDG_CONFIG_HOME`), `~/.envrc`, your bash and zsh
startup and logout files, and `~/.ssh/config`, `~/.ssh/authorized_keys`, `~/.ssh/rc` and
`~/.ssh/environment`. A path is protected by its name, and a file reached through a link
has another name. **brig checks links, not includes.** A gitconfig `[include]`, an rc file that
`source`s a file in the folder, and `ZDOTDIR` or `GIT_CONFIG_GLOBAL` pointing into it are not caught.
Don't point host config at a folder you give to brig.

**Hard links that already exist on the host are a residual.** If the host has hard-linked a file in
`.git` to an ordinary path (`cp -al` of a repo does that), writing through the ordinary name changes
the `.git` file. The server goes by name and can't see the link. No guest operation makes one.

**Host git's patch level is part of the boundary.** The guest can't write `.git`, but it writes the
work tree and files such as `.gitattributes`, which host git reads when you run it, and under
`--clone` brig runs host git over a tree the guest wrote. A filter driver you configured globally
(git-lfs is the common one) runs on the guest's files when brig brings `--clone` work back, as it
would in any checkout. Keep host git patched. brig was measured
against git 2.43.0, Ubuntu noble's package.

**File locks are local to the guest.** `flock` and `lockf` work inside the VM, so SQLite and Codex's
lock work there, but the host doesn't see the guest's locks. A host program and a guest program that
both write one lock-protected file can race.

### The network

The guest has no route and no DNS. It reaches only what brig forwards: the workspace and history
servers, and a proxy on the host. An agent reaches its own provider through the proxy, on the paths
that agent uses; any other path gets a 403, without the real login. `brig run` gets no network
unless you give `--allow`, which can't name a local or private address.

**The provider's own tools are a way out.** The paths an agent needs carry the provider's
server-side tools, such as Anthropic's web search and web fetch, so a guest can have the provider
fetch a URL it names, with what it puts in that URL. Treat what the folder holds as readable by
whoever the agent can be talked into contacting.

The agents' update checks are off in the image, and nothing updates them during a session.

### The guest user

The guest user is named after you, as in Lima, lowercased, as 10.9's short names are. If your name
isn't a valid 10.9 short name, or it's reserved (`root`, `daemon`, `nobody`, `guest`, `shared`, a
10.9 system account, a leading underscore), brig uses `user`. Either way it says so in one line. The user is not an admin and has no password: brig reaches it
by ssh key. An image built for another name is stale.

### `--clone`

The guest works on a clone of the folder's `HEAD` in the session dir. When the session ends, brig
brings the work back as the new branch `brig/<preset>-<id>` in your repo. It never moves an existing
branch. brig runs host git there with hooks, fsmonitor and signing off. If bringing the work back
fails, brig keeps the clone and prints where, so no work is lost. If brig itself dies mid-session
(killed, or the machine loses power), the next brig keeps that session's clone and says where it is.
The clone's `.git` is read-only to the guest too.

### `--forge`

`--forge` is to let the agent push its own branch, with the host proxy holding your GitHub
credential. It needs git in the guest, and there's no family git product to put there yet, so brig
refuses it. Push from the host.

### `--gui`

`--gui` logs the guest user in on the VM's console at a fixed 1440x900, so a computer-use tool inside
the guest can see and drive the screen. Watch it, or take over, at the VNC address brig prints.
The VNC server listens on 127.0.0.1 only, and takes a random password that brig makes for each
session and prints beside the address, on your terminal only. Anyone who can read your terminal
can use it while the session runs. To
log in, brig sets a random password for the guest user, `/etc/kcpassword` and auto-login, in that
session's overlay only. `--gui` always cold-boots. **A kept `--gui` overlay contains that auto-login
password,** and brig says so when it keeps one.

## Fast start

A session usually starts in about 3.5 to 4 seconds instead of 37 to 44. `brig setup` boots the
prepared image once, saves the booted, idle VM and freezes its disk. A session resumes that VM on a
fresh overlay, then sets the guest's clock and reseeds its random number generator from the host.

The saved VM carries the image's network identity (its MAC and UUID), **so one session at a time
holds it.** Any other session cold-boots with a fresh identity of its own, so concurrent sessions are
always distinct machines. Resumed guests share the image's in-guest IOPlatformUUID, one holder at a
time. Fast start applies only at the default CPU and memory (2 CPUs, 4 GiB), and never to `--gui`.

brig checks the saved state's sha256 at setup, and caches the result against the file's device,
inode, size, mtime and ctime. A change to any of those rehashes it. **The residual is on-disk
corruption that changes no file metadata,** which isn't caught: a corrupted state resumes a broken
guest, and that session fails. Delete `booted.state` from the image's directory and sessions
cold-boot until the next `brig setup`.

## History and teleport

brig keeps each agent's history on the host, apart from your real `~/.claude`, `~/.codex` and `~/.pi`,
**one per folder**: in `~/.local/state/brig/history/<agent>/<key>/`, where the key is a hash of the
folder's full path. Each session of that folder mounts it, so `brig claude --resume` works across
brig sessions of one project, and a session in one folder never sees another folder's history.
Nothing from your own history goes into a guest. Your global `~/.claude/CLAUDE.md`, or Codex's or
pi's `AGENTS.md`, is copied in read-only at the start.

**What an agent runs or trusts from its history is brig's, not the guest's.** Settings and hooks,
commands, agents, skills, plugins, extensions, MCP server lists, rules, themes, environment files
(Codex's `.env`) and login files are reset at every start to what brig puts there (usually
nothing), and are read-only to the guest. So a session that a
hostile repo talks into planting a hook can't run it in a later session. Transcripts, and the
agents' memory of a project, stay writable, because the agent resumes from them. So do pi's trust
decisions for the folder's own `.pi` resources: pi crashes when it can't save them, and they
concern only files the guest can already change.

History from a brig older than this layout, kept in one place for every folder, is not migrated.
brig says so once, naming each of its paths, and leaves them for you to delete.

```sh
brig teleport --list                  # this folder's brig sessions (claude's, by default)
brig teleport <session-id>            # copy one into your real ~/.claude
brig teleport --agent codex --list
```

`brig teleport` copies one session for this folder into your real history, one way. It adds files
and never overwrites. It translates path-derived names, so the host agent can resume the session
here. brig treats the history as untrusted, because the guest wrote it: it checks the session id,
follows no symlinks, copies only regular files of bounded size, and creates each file anew. **A
teleported transcript is still guest-written.** When your host agent resumes it, the agent reads
what the guest wrote as its own past conversation, so resume only sessions you'd trust.

**Codex prints a warning at start that it couldn't make its PATH aliases.** That's on purpose. Codex
makes them as symlinks to absolute paths, and brig refuses absolute symlinks in the history folder,
because host tools read that folder.

## The terminal

A session gets a terminal only when brig's stdin and stdout both are one. When either is piped, the
command runs without a pty, so a piped stdout gets the command's own output, with no carriage
returns and no stderr mixed in.

## Where brig keeps things

| Path | Holds |
|---|---|
| `~/.config/brig/creds/` | your logins, readable only by you |
| `~/.local/share/brig/` | the images, boxes, packer cache and downloads |
| `~/.local/state/brig/history/` | each agent's brig history, per folder |
| `~/.local/state/brig/sessions/` | running sessions, and kept ones |

They follow `XDG_CONFIG_HOME`, `XDG_DATA_HOME` and `XDG_STATE_HOME`.

**Apple's OS stays on your disk.** The images contain Mac OS X, so brig never publishes, uploads or
shares one, and no brig release contains any part of one. Each user builds their own with
`brig setup`.

## Known limits

- Claude's login swap is confirmed with a real subscription login. Codex's and pi's were measured
  without a real login, and a real ChatGPT login may still need a fix.
- The workspace server takes about 17 ms per file created, so a large checkout or build in the
  mounted folder is slower than on the host.
- brig tracks its own QEMU by pidfile. It never inspects or kills another program's QEMU.

## Releases

A release is a Linux x86_64 archive with a `SHA256SUMS`, versioned `YYYYMMDD.N`. A maintainer cuts
each one deliberately.
