#!/bin/bash
# Builds the small kernel that tools/with_ipv6.py uses on a machine without IPv6.
# Takes about two minutes, 260 MB of download and 1.3 GB of space while it runs. The result is 7 MB.
# Tried on Ubuntu 24.04, x86-64. Needs: gcc make flex bison bc curl
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-${XDG_CACHE_HOME:-$HOME/.cache}/firmware-agents/linux-ipv6}
# Linux 7.0 without changes, from Ubuntu's archive. The checksum is the one in Ubuntu's signed index
URL=http://archive.ubuntu.com/ubuntu/pool/main/l/linux-hwe-7.0/linux-hwe-7.0_7.0.0.orig.tar.gz
SUM=c6343795c8c7e4feff55f5b309365c8e0eaf49cd6abcb412e32315313f149536

[ "$(uname -m)" = x86_64 ] || { echo "only for x86-64"; exit 1; }
missing=; for tool in gcc make flex bison bc curl; do command -v $tool >/dev/null || missing="$missing $tool"; done
[ -z "$missing" ] || { echo "first install:$missing"; exit 1; }
WORK=$(mktemp -d "${TMPDIR:-/tmp}/kernel-XXXXXX")
trap 'rm -rf -- "$WORK"' EXIT
cd "$WORK"
echo "downloading"
curl -fsS --retry 3 -o source.tar.gz "$URL"
echo "$SUM  source.tar.gz" | sha256sum -c --quiet
echo "unpacking"  # without the code of drivers and processors that are not used
skip=(); for d in drivers/gpu drivers/net/ethernet drivers/net/wireless drivers/media drivers/infiniband drivers/staging sound \
  tools/testing arch/arm arch/arm64 arch/powerpc arch/mips; do skip+=("--exclude=*/$d/*.[chSs]" "--exclude=*/$d/*.dts*"); done
tar -xzf source.tar.gz --strip-components=1 "${skip[@]}" --exclude='*.rst'
rm source.tar.gz
echo "building"
KCONFIG_ALLCONFIG="$HERE/kernel.config" make -s ARCH=um SUBARCH=x86_64 allnoconfig
grep '^CONFIG_' "$HERE/kernel.config" | while read -r line; do grep -qxF "$line" .config || echo "note: not taken: $line"; done
make -s ARCH=um SUBARCH=x86_64 -j"$(nproc)" KCFLAGS=-w linux
mkdir -p "$(dirname "$OUT")"
strip -o "$OUT.new" linux
mv "$OUT.new" "$OUT"
echo "done: $OUT"
