#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# debian/build.sh [OUT]: build the Debian packages of the committed HEAD in a
# throwaway debian:forky container for this machine's architecture, into OUT
# (default ../keyhold-deb). The arm64 package comes from GitHub Actions, which
# runs this on an arm64 machine; ARCH=arm64 on another machine emulates arm64
# with qemu-user. Uncommitted changes are not part of the build.
#
# The version is <project version>+git<commit date UTC, YYYYMMDD.HHMMSS>
# .g<commit>, so every later commit builds a higher version.
set -euo pipefail
cd "$(dirname "$0")/.."
ARCH=${ARCH:-$(case $(uname -m) in aarch64) echo arm64 ;; x86_64) echo amd64 ;; *) uname -m ;; esac)}
SUITE=${SUITE:-forky}
OUT=$(mkdir -p "${1:-../keyhold-deb}" && cd "${1:-../keyhold-deb}" && pwd)
fail() { echo "build.sh: $*" >&2; exit 1; }

[ -z "$(git status --porcelain --untracked-files=no)" ] \
	|| echo "build.sh: uncommitted changes are left out, building HEAD" >&2
up=$(sed -n 's/^project(keyhold .*VERSION \([0-9.]*\)).*/\1/p' CMakeLists.txt)
[ -n "$up" ] || fail "no project version in CMakeLists.txt"
stamp=$(TZ=UTC git log -1 --date=format-local:%Y%m%d.%H%M%S --format=%cd HEAD)
rev=$(git rev-parse --short=7 HEAD)
V=$up+git$stamp.g$rev
echo "keyhold $V for $ARCH"

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
S=$W/keyhold-$V
mkdir -p "$S"
git archive HEAD | tar -x -C "$S"

# This build's changelog entry, dated by the commit
branch=$(git rev-parse --abbrev-ref HEAD)
{
	printf 'keyhold (%s) %s; urgency=medium\n\n' "$V" "$SUITE"
	printf '  * Build of %s at %s.\n\n' "$branch" "$(git rev-parse HEAD)"
	printf ' -- %s  %s\n\n' "$(sed -n 's/^Maintainer: //p' debian/control)" "$(git log -1 --format=%cD HEAD)"
	cat debian/changelog
} > "$S/debian/changelog"

docker run --rm --platform "linux/$ARCH" -e V="$V" -e HUID="$(id -u)" -e HGID="$(id -g)" \
	-v "$W:/b" -v "$OUT:/out" "debian:$SUITE" sh -c '
set -eu
trap "chown -R \$HUID:\$HGID /out /b" EXIT
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
apt-get update -qq > /tmp/apt.log 2>&1 || { tail -20 /tmp/apt.log; exit 1; }
apt-get install -y -qq --no-install-recommends build-essential dpkg-dev fakeroot ca-certificates xz-utils >> /tmp/apt.log 2>&1 \
	|| { tail -20 /tmp/apt.log; exit 1; }
cd /b/keyhold-$V
apt-get build-dep -y --arch-only --no-install-recommends ./ >> /tmp/apt.log 2>&1 || { tail -40 /tmp/apt.log; exit 1; }
export DEB_BUILD_OPTIONS="nocheck noautodbgsym parallel=$(nproc)"
dpkg-buildpackage --build=source,any -us -uc > /b/build.log 2>&1 || { cp /b/build.log /out/failed_build.log; tail -80 /b/build.log; exit 1; }
cd /b
cp ./*_$V*.deb keyhold_$V.dsc keyhold_$V.tar.* keyhold_$V*.buildinfo /out/
cp build.log /out/keyhold_${V}_build.log'

cd "$OUT"
deb=keyhold_${V}_$ARCH.deb
[ -f "$deb" ] || fail "no $deb"
dpkg-deb -c "$deb" > "$W/contents"
for file in libexec/keyhold/keyholdd libexec/keyhold/keyhold-account libexec/keyhold/keyhold-software bin/keyholdctl \
	lib/systemd/system/keyhold.service; do
	grep -q "/usr/$file\$" "$W/contents" || fail "$deb: no $file"
done
grep -q '/security/pam_keyhold.so$' "$W/contents" || fail "$deb: no pam_keyhold.so"
# test builds stay at home
if grep -q simulator "$W/contents"; then fail "$deb: contains the simulator"; fi
[ -f "keyhold-demo_${V}_$ARCH.deb" ] || fail "no keyhold-demo"
qml=qml6-module-io-github-masterxq-keyhold_${V}_$ARCH.deb
[ -f "$qml" ] || fail "no $qml"
dpkg-deb -c "$qml" > "$W/contents-qml"
grep -q '/io/github/masterxq/keyhold/qmldir$' "$W/contents-qml" || fail "$qml: no QML module"
sha256sum -- *_"$V"* > SHA256SUMS."$V"
cp SHA256SUMS."$V" SHA256SUMS
echo "version=$V" > VERSION
cat SHA256SUMS
