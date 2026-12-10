#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
base=$(pwd -P)
# Validate the application manifest before extracting its bundled interpreter.
(cd App; if [ "$(uname -s)" = Darwin ]; then shasum -a 256 -c SHA256SUMS.txt; else sha256sum -c SHA256SUMS.txt; fi) >/dev/null
work=$(mktemp -d "${TMPDIR:-/tmp}/vault-rc-runtime.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
unset PYTHONHOME PYTHONPATH PYTHONSTARTUP TCLLIBPATH TK_LIBRARY TCL_LIBRARY LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH
tar -xzf "$base/App/Runtime.tar.gz" -C "$work"
"$work/python/bin/python3.13" -I -B "$base/QUALIFY.py" "$@"
