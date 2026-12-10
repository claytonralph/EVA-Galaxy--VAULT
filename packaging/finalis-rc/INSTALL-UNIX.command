#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
base=$(pwd -P)
(cd App; if [ "$(uname -s)" = Darwin ]; then shasum -a 256 -c SHA256SUMS.txt; else sha256sum -c SHA256SUMS.txt; fi) >/dev/null
work=$(mktemp -d "${TMPDIR:-/tmp}/vault-install-runtime.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
unset PYTHONHOME PYTHONPATH PYTHONSTARTUP TCLLIBPATH TK_LIBRARY TCL_LIBRARY LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH
tar -xzf "$base/App/Runtime.tar.gz" -C "$work"
if [ "$#" -eq 0 ]; then printf 'New absolute installation folder: '; IFS= read -r dest; set -- "$dest"; fi
"$work/python/bin/python3.13" -I -B "$base/App/INSTALL-LAB.py" "$@"
