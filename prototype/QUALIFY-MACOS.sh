#!/bin/sh
# Native synthetic evidence only. Existing Python/Tk required on macOS.
set -eu
cd "$(dirname "$0")"
[ "$(uname -s)" = Darwin ] || { echo 'Native macOS required.' >&2; exit 1; }
exec python3 -I -S -B native_qualification.py --zip-evidence --expect-os Darwin --output "../TITANIUM-MACOS-$(date -u +%Y%m%dT%H%M%SZ)-$$"
