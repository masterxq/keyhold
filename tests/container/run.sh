#!/bin/bash
# run.sh BUILD-DIRECTORY [COMMAND...]: runs a command (default: configure, build and ctest) in the test container, as
# root of that container, with the sources read-only at /src and the build directory at /build.
set -euo pipefail
src=$(cd "$(dirname "$0")/../.." && pwd)
build=$(mkdir -p "$1" && cd "$1" && pwd)
shift
image=keyhold-dev:testing
docker image inspect $image > /dev/null 2>&1 || docker build -q -t $image "$src/tests/container"
[ $# -gt 0 ] || set -- sh -c 'export QT_LOGGING_RULES="keyhold.*=false"; cmake -S /src -B /build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DTEST_POINTS=ON -DQML_MODULE=OFF -DDEMO=OFF \
	-DCMAKE_CXX_COMPILER_LAUNCHER=ccache -DCMAKE_C_COMPILER_LAUNCHER=ccache > /build/cmake.log || { cat /build/cmake.log; exit 1; }
	{ ninja -C /build > /build/ninja.log || { grep -A12 -E "error|warning" /build/ninja.log | head -80; exit 1; }; } && { grep -A6 "warning:" /build/ninja.log || true; } && ctest --test-dir /build --timeout 100 --output-on-failure -j8'
exec docker run --rm --network none --memory 6g --memory-swap 6g --ulimit core=0 \
	-e CCACHE_DIR=/build/ccache -v "$src:/src:ro" -v "$build:/build" $image "$@"
