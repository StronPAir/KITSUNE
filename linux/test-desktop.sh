#!/bin/bash
# Run only under linux/isolate.sh. No host paths are written by the fixture.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -n ${KITSUNE_TEST_NETNS:-} && $(readlink /proc/self/ns/net) == "$KITSUNE_TEST_NETNS" ]]
[[ -n ${KITSUNE_TEST_MNTNS:-} && $(readlink /proc/self/ns/mnt) == "$KITSUNE_TEST_MNTNS" ]]
[[ $(findmnt -no FSTYPE /run | sort -u) == tmpfs && -d /sys/class/net/dummy0 ]]
[[ $(findmnt -no PROPAGATION /) == private ]]
exe=$(realpath "${1:-linux/dist/KITSUNE}")
test -x "$exe"
test -x "$(dirname "$exe")/xray"
home=$(mktemp -d /run/kitsune.XXXXXX)
# No system bus, no privilege escalation. Stand-ins are mounted in the
# private mount namespace and disappear when this test session ends.
cat >"$home/polkit" <<'STUB'
#!/bin/bash
set -eu
[[ $1 == --disable-internal-agent && $2 == /usr/bin/setpriv ]]
touch "$HOME/polkit-called"
if [[ -f $HOME/deny ]]; then exit 126; fi
if [[ -f $HOME/hold ]]; then exec sleep 60; fi
while [[ $# -gt 0 && $1 != "$TEST_XRAY" ]]; do shift; done
[[ $1 == "$TEST_XRAY" ]]
exec /usr/bin/setpriv --pdeathsig SIGTERM "$@"
STUB
cat >"$home/vault" <<'STUB'
#!/bin/bash
umask 077
case $1 in
lookup) [[ -s "$HOME/key" ]] && cat "$HOME/key";;
store) cat >"$HOME/key";;
*) exit 2;;
esac
STUB
chmod 700 "$home"/{polkit,vault}
mount --bind "$home/polkit" /usr/bin/pkexec
mount --bind "$home/vault" /usr/bin/secret-tool
old=""
if [[ -n ${2:-} ]]; then
    old=$(realpath "$2")
    test -x "$old"
    test -x "$(dirname "$exe")/update-client.sh"
fi
exec env -i PREVIOUS="$old" HOME="$home" TEST_XRAY="$(dirname "$exe")/xray" LANG=C.UTF-8 PATH=/usr/bin GIO_USE_VFS=local NO_AT_BRIDGE=1 linux/headless.sh dbus-run-session -- timeout 360 python3 -I -u linux/test-desktop.py "$exe"
