#!/bin/sh
# Per-user laboratory installer. No sudo, no network, no overwrite.
set -eu
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { echo 'Usage: sh INSTALL-UNIX.sh /path/to/extracted/Applications [new-destination]' >&2; exit 2; }
case "$(uname -s):$(uname -m)" in
 Linux:x86_64) target=Linux-x64;;
 Darwin:arm64) target=macOS-arm64;;
 Darwin:x86_64) target=macOS-x64;;
 *) echo 'Unsupported host' >&2; exit 1;;
esac
src=$(cd "$1/$target" && pwd -P)
dest=${2:-"$HOME/.local/share/EVA-GALAXY-VAULT-Prototype17-TitaniumX"}
[ ! -e "$dest" ] && [ ! -L "$dest" ] || { echo 'Destination already exists; choose a new directory.' >&2; exit 1; }
verify() (
 cd "$1"
 [ -f SHA256SUMS.txt ]
 # Package paths are relative, and no symlinks or special files are permitted.
 if find . ! -type f ! -type d -print | grep -q .; then echo 'Unsupported file type' >&2; exit 1; fi
 if ! awk 'length($1)!=64 || $1 ~ /[^0-9a-f]/ || substr($0,65,2)!="  " || substr($0,67) ~ /(^\/|(^|\/)\.\.?(\/|$)|\\)/ || length(substr($0,67))==0 {exit 1} {print substr($0,67)}' SHA256SUMS.txt > "$tmp/list"; then echo 'Unsafe manifest' >&2; exit 1; fi
 LC_ALL=C sort "$tmp/list" > "$tmp/expected"
 find . -type f ! -path './SHA256SUMS.txt' -print | sed 's|^./||' | LC_ALL=C sort > "$tmp/actual"
 cmp "$tmp/expected" "$tmp/actual"
 case "$target" in Linux-*) sha256sum -c SHA256SUMS.txt >/dev/null;; *) shasum -a 256 -c SHA256SUMS.txt >/dev/null;; esac
)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT HUP INT TERM
verify "$src"
mkdir -p "$(dirname "$dest")"; mkdir "$dest"
# Retain partial directory on failure rather than deleting an uncertain path.
cp -Rp "$src/." "$dest/"
verify "$dest"
for f in vault vault-prototype vault-recovery-lab vault-qualify guardian-native.test nx2-native.test vault-trinity-lab.test; do chmod u+x "$dest/$f"; done
if [ "$target" = Linux-x64 ]; then chmod u+x "$dest/runtime/bin/python3.13"; fi
printf 'Installed laboratory application: %s\n' "$dest"
printf 'Backend qualification: %s/vault-qualify\n' "$dest"
if [ "$target" = Linux-x64 ]; then printf 'GUI: sh "%s/START-VAULT-LOCAL-RUNTIME.sh"\n' "$dest"; else printf 'GUI (requires Python/Tk): sh "%s/START-VAULT.sh"\n' "$dest"; fi
