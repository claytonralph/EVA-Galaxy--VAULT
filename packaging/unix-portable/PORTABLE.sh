#!/bin/sh
# Synthetic laboratory launcher. No system Python fallback or installation.
set -eu
umask 077
cd "$(dirname "$0")"
base=$(pwd -P)
mode=${1:-start}
case "$mode" in start|qualify) ;; *) echo 'Usage: PORTABLE.sh [start|qualify]' >&2; exit 2;; esac
# The outer trusted digest must be obtained separately. This manifest detects
# corruption, not an attacker able to replace the entire package.
case "$(uname -s)" in
 Linux) host=Linux; arch=$(uname -m); check='sha256sum';;
 Darwin) host=Darwin; arch=$(uname -m); if [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ]; then arch=arm64; fi; check='shasum';;
 *) echo 'Unsupported operating system' >&2; exit 2;;
esac
[ "$(cat TARGET.txt)" = "$host/$arch" ] || { echo 'Native target mismatch' >&2; exit 2; }
verify() (
 export LC_ALL=C
 [ -z "$(find . ! -type d ! -type f -print -quit)" ] || { echo 'Nonregular kit entry' >&2; return 1; }
 checkdir=$(mktemp -d "${TMPDIR:-/tmp}/vault-manifest.XXXXXXXX") || return 1
 trap 'rm -rf -- "$checkdir"' EXIT
 # Every listed path must be safe and unique; then compare the exact path set.
 awk 'length($0)<67 || substr($0,1,64) ~ /[^0-9a-f]/ || substr($0,65,2)!="  " {exit 1}
 {n=substr($0,67); k=tolower(n); if(n ~ /[[:cntrl:]\\:]/ || n ~ /^\// || n ~ /(^|\/)\.\.?($|\/)/ || n ~ /\/\// || n ~ /[. ]($|\/)/ || n=="SHA256SUMS.txt" || seen[k]++) exit 1; print "./" n}
 END {if(NR==0) exit 1}' SHA256SUMS.txt > "$checkdir/listed" || { echo 'Invalid or duplicate manifest entry' >&2; return 1; }
 sort "$checkdir/listed" > "$checkdir/expected"
 find . -type f ! -path './SHA256SUMS.txt' -print | sort > "$checkdir/actual"
 cmp -s "$checkdir/expected" "$checkdir/actual" || { echo 'Manifest coverage mismatch' >&2; return 1; }
 if [ "$check" = sha256sum ]; then sha256sum -c SHA256SUMS.txt > /dev/null; else shasum -a 256 -c SHA256SUMS.txt > /dev/null; fi
)
verify
# The shipped upstream tarball is validated at build time for member paths,
# symlink targets and size, and checked by hash above before extraction.
# Linux case-sensitive terminfo paths remain isolated from the app manifest.
work=$(mktemp -d "${TMPDIR:-/tmp}/vault-runtime.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
unset PYTHONHOME PYTHONPATH PYTHONSTARTUP TCLLIBPATH TK_LIBRARY TCL_LIBRARY LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH
# Do not extract into the application tree.
tar -xzf "$base/Runtime.tar.gz" -C "$work"
python="$work/python/bin/python3.13"
[ -x "$python" ] || { echo 'Private Python missing' >&2; exit 1; }
if [ "$mode" = start ]; then "$python" -I -S -B "$base/Application/desktop.py"; exit $?; fi
out=$(mktemp -d "$(dirname "$base")/VAULT-$host-PORTABLE-RESULTS.XXXXXXXX")
# Preserve failure logs; do not make a failed step look successful.
r=0; a=0; c=0; p=0
"$python" -I -S -B "$base/runtime_probe.py" > "$out/runtime.log" 2>&1 || r=$?
"$python" -I -S -B "$base/Application/native_qualification.py" --expect-os "$host" --output "$out/application" > "$out/application-console.log" 2>&1 || a=$?
NX2_REPLAY_VECTORS_DIR="$base/Vectors" "$base/Codec/nx2-portable.test" -test.v -test.count=1 '-test.run=^(TestZstd.*|TestNX2ZstdSingleFramePreflight|TestReplayArchiveVectors)$' > "$out/portable-codec.log" 2>&1 || c=$?
verify > "$out/postflight.log" 2>&1 || p=$?
"$python" -I -S -B -c 'import json,sys,pathlib,zipfile,hashlib; d=pathlib.Path(sys.argv[1]); m=pathlib.Path(sys.argv[2]); r,a,c,p=map(int,sys.argv[3:]); (d/"summary.json").write_text(json.dumps(dict(runtime_exit=r,application_exit=a,codec_exit=c,postflight_exit=p,production_approval=False,synthetic_only=True,kit_manifest=hashlib.sha256(m.read_bytes()).hexdigest()),indent=2)+"\n"); z=zipfile.ZipFile(str(d)+".zip","x",zipfile.ZIP_DEFLATED); [z.write(f,f.relative_to(d)) for f in sorted(d.rglob("*")) if f.is_file()]; z.close()' "$out" "$base/SHA256SUMS.txt" "$r" "$a" "$c" "$p"
printf 'Runtime=%s Application=%s Codec=%s Postflight=%s\nUpload this ZIP: %s.zip\n' "$r" "$a" "$c" "$p" "$out"
[ "$r$a$c$p" = 0000 ]
