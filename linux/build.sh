#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p dist
nice -n 19 ionice -c3 cargo build --offline --manifest-path ../Cargo.toml --profile linux --locked -j1
cp ../target/linux/kitsune dist/KITSUNE
cd dist
if [[ ! -f xray.zip ]]; then
    curl -fLSs --retry 2 -o xray.zip.part https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip
    mv xray.zip.part xray.zip
fi
echo 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82  xray.zip' | sha256sum -c
unzip -oq xray.zip xray LICENSE
chmod +x xray
cp --reflink=auto ../../{geoip.dat,geosite.dat} ../../src/art/mark.svg .
