#!/bin/bash
set -eu
parent_net=$(readlink /proc/self/ns/net)
parent_mount=$(readlink /proc/self/ns/mnt)
export parent_net parent_mount
exec unshare -Urnm -- bash -eu -c '
export KITSUNE_TEST_NETNS=$(readlink /proc/self/ns/net)
[[ -n "$KITSUNE_TEST_NETNS" && "$KITSUNE_TEST_NETNS" != "$parent_net" ]]
export KITSUNE_TEST_MNTNS=$(readlink /proc/self/ns/mnt)
[[ -n "$KITSUNE_TEST_MNTNS" && "$KITSUNE_TEST_MNTNS" != "$parent_mount" ]]
unset parent_net parent_mount
mount -t tmpfs tmpfs /run
mount -t sysfs sysfs /sys
ip link set lo up
ip link add dummy0 type dummy
ip link set dummy0 up
ip addr add 192.0.2.1/24 dev dummy0
ip route add default via 192.0.2.2
exec "$@"
' bash "$@"
