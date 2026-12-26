#!/bin/bash
# Supply the two .rlib paths from one completed Linux build.
set -euo pipefail
cd "$(dirname "$0")/.."
soft=${1:?softbuffer rlib required}
winit=${2:?winit rlib required}
[[ -f $soft && -f $winit ]]
deps=()
for dir in target/linux/deps target/linux/build/*/*/out; do
    if [[ -d $dir ]]; then deps+=("-Ldependency=$dir"); fi
done
mkdir -p target/resize
nice -n 19 ionice -c3 rustc --edition 2021 -C panic=abort -C codegen-units=1 \
    linux/test-buffer-age.rs "${deps[@]}" --extern softbuffer="$soft" --extern winit="$winit" \
    -o target/resize/test-buffer-age
exec nice -n 19 ionice -c3 linux/isolate.sh bash -ec '
exec env -i HOME="$(mktemp -d /run/kitsune.XXXXXX)" PATH=/usr/bin TMPDIR=/run \
    KITSUNE_TEST_NETNS="$KITSUNE_TEST_NETNS" KITSUNE_TEST_MNTNS="$KITSUNE_TEST_MNTNS" \
    dbus-run-session -- linux/headless.sh timeout 25 target/resize/test-buffer-age'
