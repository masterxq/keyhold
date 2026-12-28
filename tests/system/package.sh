#!/bin/bash
# package.sh BUILD-DIRECTORY: builds the Debian package of the working tree and tests it installed, in a container that
# runs systemd: the units with all their restrictions, activation, and what systemd keeps over a crash.
set -euo pipefail
src=$(cd "$(dirname "$0")/../.." && pwd)
build=$(mkdir -p "$1/package" && cd "$1/package" && pwd)
image=keyhold-dev:testing
docker run --rm --network none --memory 4g --memory-swap 4g -v "$src:/src:ro" -v "$build:/out" $image sh -euc '
	mkdir -p /b && cp -r /src /b/keyhold && cd /b/keyhold && rm -rf .git
	DEB_BUILD_OPTIONS="noautodbgsym parallel=$(nproc)" dpkg-buildpackage -b -us -uc > /out/build.log 2>&1 || { tail -40 /out/build.log; exit 1; }
	rm -f /out/*.deb && cp /b/*.deb /out/
	lintian --no-tag-display-limit /b/*.deb || true'
container=$(docker run -d --network none --memory 2g --memory-swap 2g --cap-add SYS_ADMIN --cap-add SYS_PTRACE \
	--security-opt apparmor=unconfined --security-opt seccomp=unconfined --cgroupns private --tmpfs /run --tmpfs /tmp \
	-e container=docker -v "$src:/src:ro" -v "$build:/out:ro" $image \
	sh -c 'mount -o remount,rw /sys/fs/cgroup; exec /lib/systemd/systemd --log-target=console')
trap 'docker rm -f "$container" > /dev/null' EXIT
for _ in $(seq 100); do
	state=$(docker exec "$container" systemctl is-system-running 2> /dev/null || true)
	case $state in running | degraded) break ;; esac
	sleep 0.1
done
# a module behind the password check that wants the password too, as the ones of a finger sensor or a wallet do
docker exec "$container" sh -c 'printf "Name: test\nDefault: yes\nPriority: 128\nAuth-Type: Additional\nAuth:\n\toptional\tpam_exec.so quiet expose_authtok /usr/bin/tee /tmp/seen\n" > /usr/share/pam-configs/test
	mkdir -p /var/backups'
# an image of a container keeps packages from starting and stopping their services; a phone does not
docker exec "$container" rm -f /usr/sbin/policy-rc.d
# the service alone: its screens need the desktop, the acceptance tests have them
docker exec "$container" sh -c 'dpkg -i /out/keyhold_*.deb > /tmp/dpkg.log 2>&1 || { cat /tmp/dpkg.log; exit 1; }'
docker exec "$container" python3 -uB /src/tests/system/installed.py
