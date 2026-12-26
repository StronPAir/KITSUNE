#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
dest="$HOME/.local/opt/kitsune"
apps="$HOME/.local/share/applications"
if [[ -f SHA256SUMS ]]; then
    # A truncated manifest can still pass sha256sum -c for its remaining lines.
    for item in KITSUNE xray geoip.dat geosite.dat mark.svg LICENSE; do
        grep -Eq "^[[:xdigit:]]{64}  \./${item//./\\.}$" SHA256SUMS || exit 1
    done
    sha256sum -c --strict SHA256SUMS
    bundle=.
else
    [[ -f ../Cargo.toml && -x ./build.sh ]] || exit 1
    ./build.sh
    bundle=dist
fi
if [[ -e "$dest/KITSUNE" ]]; then exec ./update-client.sh; fi
[[ ! -L $dest && ! -e $dest && ! -e $apps/kitsune.desktop && ! -L $apps/kitsune.desktop ]]
mkdir -p "$(dirname "$dest")" "$apps"
stage=$(mktemp -d "$(dirname "$dest")/.install.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
install -m755 "$bundle"/{KITSUNE,xray} "$stage/"
install -m644 "$bundle"/{LICENSE,geoip.dat,geosite.dat,mark.svg} "$stage/"
cat > "$stage/kitsune.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=KITSUNE
Comment=Выборочный VPN для России
Exec="$dest/KITSUNE"
Icon=$dest/mark.svg
Terminal=false
Categories=Network;
Keywords=VPN;Xray;Incy;
DESKTOP
desktop-file-validate "$stage/kitsune.desktop"
mv -T "$stage" "$dest"
install -m644 "$dest/kitsune.desktop" "$apps/"
