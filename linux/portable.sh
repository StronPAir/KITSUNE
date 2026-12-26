#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
version=$(awk -F'"' '/^version *=/{print $2;exit}' ../Cargo.toml)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]]
name="KITSUNE-$version-linux-x86_64"
stage=$(mktemp -d dist/.pack.XXXXXX)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/$name"
cmp dist/KITSUNE ../target/linux/kitsune
install -m755 install.sh update-client.sh dist/{KITSUNE,xray} "$stage/$name/"
install -m644 ../vendor/softbuffer/LICENSE-MIT "$stage/$name/LICENSE-softbuffer"
install -m644 xray-stats.py dist/{LICENSE,geoip.dat,geosite.dat,mark.svg} README.md ../LICENSE-quircs "$stage/$name/"
(cd "$stage/$name" && sha256sum ./* > SHA256SUMS)
tar -C "$stage" -cf - "$name" | gzip -1 > "$stage/$name.tar.gz"
mv "$stage/$name.tar.gz" dist/
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
