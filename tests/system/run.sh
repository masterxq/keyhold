#!/bin/sh
# run.sh BUILD-DIRECTORY [identity|wallet|prompt|store|settings|pam [TEST...]]: the system tests, each group in a container of its
# own. The build directory is the one tests/container/run.sh filled. Mount namespaces need more than a container
# usually has.
set -u
src=$(cd "$(dirname "$0")/../.." && pwd)
build=$(cd "$1" && pwd)
shift
group() {
	name=$1
	shift
	docker run --rm --init --network none --memory 2g --memory-swap 2g --ulimit core=0 --cap-add SYS_ADMIN --cap-add SYS_PTRACE \
		--security-opt apparmor=unconfined --security-opt seccomp=unconfined \
		-v "$src:/src:ro" -v "$build:/build:ro" keyhold-dev:testing python3 -B "/src/tests/system/test_$name.py" "$@"
}
if [ $# -gt 0 ]; then
	group "$@"
	exit
fi
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT
for name in identity wallet prompt store settings pam; do
	{ group $name > "$logs/$name" 2>&1 || touch "$logs/failed"; } &
done
wait
cat "$logs/identity" "$logs/wallet" "$logs/prompt" "$logs/store" "$logs/settings" "$logs/pam"
[ ! -e "$logs/failed" ]
