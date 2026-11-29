#!/bin/sh
# platform: host-agnostic
#   usage: package.sh VERSION BIN OUT
#          Writes OUT/brig-VERSION-linux-x86_64.tar.gz from BIN, a linux/amd64 brig: opt/mavergreen/brig/bin/brig,
#          with the README, LICENSE and THIRD_PARTY_LICENSES under opt/mavergreen/brig/share/doc/brig/.
#          Owned by root, every mtime SOURCE_DATE_EPOCH (else the commit time of HEAD), gzip without a name or
#          time. Prints the archive's path.
# spec: README.md "Install" -- the archive unpacks under any prefix, ~/.local with no root
set -eu

[ $# -eq 3 ] || { echo "usage: package.sh VERSION BIN OUT" >&2; exit 2; }
VER=$1; BIN=$2; OUT=$3
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ -n "$VER" ] || { echo "package: empty VERSION" >&2; exit 2; }
{ [ -f "$BIN" ] && [ -x "$BIN" ]; } || { echo "package: no executable $BIN" >&2; exit 1; }
: "${SOURCE_DATE_EPOCH:=$(git -C "$ROOT" log -1 --format=%ct)}"

mkdir -p "$OUT"
T="$OUT/brig-$VER-linux-x86_64"
rm -rf "$T" "$T.tar"
mkdir -p "$T/opt/mavergreen/brig/bin" "$T/opt/mavergreen/brig/share/doc/brig"
cp "$BIN" "$T/opt/mavergreen/brig/bin/brig"
cp "$ROOT/README.md" "$T/opt/mavergreen/brig/share/doc/brig/README.md"
for f in LICENSE THIRD_PARTY_LICENSES; do
  cp "$ROOT/$f" "$T/opt/mavergreen/brig/share/doc/brig/$f"
done
chmod 755 "$T/opt/mavergreen/brig/bin/brig"
find "$T" -type d -exec chmod 755 {} +
find "$T" -type f ! -name brig -exec chmod 644 {} +

# platform: BSD date reads the epoch with -r and GNU date with -d @; touch -t takes [[CC]YY]MMDDhhmm[.SS]
stamp=$(date -u -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S 2>/dev/null || date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S)
find "$T" -exec touch -t "$stamp" {} +

# platform: GNU tar sets ownership with --owner/--group, bsdtar 3 with --uid/--gid, and bsdtar 2.8.3 (10.9) has neither
owner=""
if tar --owner=0 --group=0 --numeric-owner -cf /dev/null -T /dev/null 2>/dev/null; then
  owner="--owner=0 --group=0 --numeric-owner"
elif tar --uid 0 --gid 0 -cf /dev/null -T /dev/null 2>/dev/null; then
  owner="--uid 0 --gid 0"
fi
out="$T.tar.gz"
rm -f "$out"
# shellcheck disable=SC2086
tar $owner -cf "$T.tar" -C "$T" opt
gzip -n -c "$T.tar" > "$out"
rm -rf "$T" "$T.tar"
echo "$out"
