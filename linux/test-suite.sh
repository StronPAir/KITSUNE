#!/bin/bash
# Only run via linux/isolate.sh. Do not inherit a desktop session, HOME or XDG directories.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -n ${KITSUNE_TEST_NETNS:-} && $(readlink /proc/self/ns/net) == "$KITSUNE_TEST_NETNS" ]]
[[ -n ${KITSUNE_TEST_MNTNS:-} && $(readlink /proc/self/ns/mnt) == "$KITSUNE_TEST_MNTNS" ]]
[[ $(findmnt -no FSTYPE /run | sort -u) == tmpfs && -d /sys/class/net/dummy0 ]]
[[ $(findmnt -no PROPAGATION /) == private ]]
exe=$(realpath "${1:?path to compiled test executable required}")
test -x "$exe"
test -x linux/dist/xray
home=$(mktemp -d /run/kitsune.XXXXXX)
exec env -i HOME="$home" TMPDIR=/run PATH=/usr/bin LANG=C.UTF-8 GIO_USE_VFS=local NO_AT_BRIDGE=1 \
    KITSUNE_TEST_XRAY="$PWD/linux/dist/xray" KITSUNE_TEST_MNTNS="$KITSUNE_TEST_MNTNS" \
    KITSUNE_TEST_NETNS="$KITSUNE_TEST_NETNS" dbus-run-session -- timeout 480 "$exe" \
    --include-ignored --test-threads=1 --show-output
