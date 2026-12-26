#!/bin/bash
# Works next to a verified portable bundle or in the source checkout.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
dest="$HOME/.local/opt/kitsune"
[[ -d $dest && ! -L $dest && -f $dest/KITSUNE && ! -L $dest/KITSUNE ]]
exec 9<"$dest"
flock -n 9
case "${1:-}" in
    --rollback)
        [[ ${2:-} =~ ^KITSUNE\.before-[0-9]{8}-[0-9]{6}(-[0-9]+)?$ ]]
        source="$dest/$2"
        if [[ -f $source.sha256 ]]; then
            (cd "$dest" && sha256sum --strict -c "$2.sha256")
        fi
        ;;
    "")
        if [[ -f SHA256SUMS ]]; then
            # A truncated manifest can still pass sha256sum -c for its remaining lines.
            for item in KITSUNE xray geoip.dat geosite.dat mark.svg LICENSE; do
                grep -Eq "^[[:xdigit:]]{64}  \./${item//./\\.}$" SHA256SUMS || exit 1
            done
            sha256sum --strict -c SHA256SUMS
        else
            [[ -f ../Cargo.toml && -x ./build.sh ]] || exit 1
            cd dist
            cmp KITSUNE ../../target/linux/kitsune
        fi
        source="$PWD/KITSUNE"
        ;;
    *) exit 2;;
esac
[[ -x $source && -f $source && ! -L $source ]]
if cmp -s "$source" "$dest/KITSUNE"; then echo 'Версия уже установлена'; exit 0; fi
stage=$(mktemp -d "$dest/.update.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
install -m755 "$source" "$stage/KITSUNE"
cmp "$source" "$stage/KITSUNE"
backup="$dest/KITSUNE.before-$(date +%Y%m%d-%H%M%S)-$$"
previous=$(sha256sum < "$dest/KITSUNE")
cp --reflink=auto -p "$dest/KITSUNE" "$stage/backup"
cmp "$dest/KITSUNE" "$stage/backup"
ln "$stage/backup" "$backup"
[[ $(sha256sum < "$backup") == "$previous" ]]
printf '%s  %s\n' "${previous%% *}" "${backup##*/}" > "$stage/checksum"
ln "$stage/checksum" "$backup.sha256"
(cd "$dest" && sha256sum --strict -c "${backup##*/}.sha256")
sync "$stage/KITSUNE" "$backup" "$backup.sha256" "$dest"
mv -Tf "$stage/KITSUNE" "$dest/KITSUNE"
sync "$dest"
cmp "$source" "$dest/KITSUNE"
printf 'Резервная копия %s\n' "$backup"
