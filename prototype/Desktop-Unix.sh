#!/bin/sh
cd "$(dirname "$0")" || exit 1
command -v python3 >/dev/null 2>&1 || { echo 'Python 3 with Tk required. Use Start-Unix.sh for the native demo.' >&2; exit 1; }
exec python3 desktop.py
