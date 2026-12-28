#!/bin/sh
# conformance.sh CONFORMANCE BACKEND: starts the backend in a directory of its own and runs the suite against it
set -eu
work=$(mktemp -d)
control=
case $2 in *simulator) control=$work/control ;; esac
"$2" "$work/socket" "$work" $control &
backend=$!
trap 'kill $backend 2>/dev/null; wait $backend || true; rm -rf "$work"' EXIT
for _ in $(seq 100); do
	[ -S "$work/socket" ] && break
	sleep 0.05
done
"$1" "$work/socket" $control
