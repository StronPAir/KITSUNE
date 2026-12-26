#!/bin/bash
# Run the project's Slint preview on a private Wayland display.
set -euo pipefail
runtime=$(mktemp -d)
export XDG_RUNTIME_DIR="$runtime" WAYLAND_DISPLAY=kitsune-test
unset DISPLAY HYPRLAND_INSTANCE_SIGNATURE
weston --backend=headless --renderer=pixman --width=1440 --height=900 --socket="$WAYLAND_DISPLAY" --idle-time=0 --no-config >"$runtime/log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true; rm -rf "$runtime"' EXIT
for i in {1..100}; do
    if [[ -S "$runtime/$WAYLAND_DISPLAY" ]]; then break; fi
    if ! kill -0 "$pid"; then cat "$runtime/log"; exit 1; fi
    sleep .05
done
"$@"
