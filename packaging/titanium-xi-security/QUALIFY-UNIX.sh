#!/bin/sh
# Synthetic fixtures only. Logs retained even after a failure.
set -eu
umask 077
cd "$(dirname "$0")"
root=$(pwd -P)
case "$(uname -s):$(uname -m)" in
 Linux:x86_64) target=linux-amd64; check=sha256sum;;
 Darwin:x86_64) target=darwin-amd64; check=shasum;;
 Darwin:arm64) target=darwin-arm64; check=shasum;;
 *) echo 'Unsupported host'; exit 2;;
esac
# Reject translated execution on Apple Silicon.
if [ "$target" = darwin-amd64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ]; then
 echo 'Run in a native ARM64 terminal'; exit 2
fi
verify() (
 export LC_ALL=C
 [ -z "$(find . ! -type d ! -type f -print -quit)" ] || { echo 'Nonregular kit entry'; return 1; }
 tmp=$(mktemp -d "${TMPDIR:-/tmp}/vault-security-manifest.XXXXXXXX") || return 1
 trap 'rm -rf -- "$tmp"' EXIT
 awk 'length($0)<67 || substr($0,1,64) ~ /[^0-9a-f]/ || substr($0,65,2)!="  " {exit 1}
 {n=substr($0,67); k=tolower(n); if(n ~ /[[:cntrl:]\\:]/ || n ~ /^\// || n ~ /(^|\/)\.\.?($|\/)/ || n ~ /\/\// || n ~ /[. ]($|\/)/ || k=="sha256sums.txt" || seen[k]++) exit 1; print "./" n}
 END {if(NR==0) exit 1}' SHA256SUMS.txt > "$tmp/listed" || { echo 'Invalid or duplicate manifest entry'; return 1; }
 sort "$tmp/listed" > "$tmp/expected"
 find . -type f ! -path './SHA256SUMS.txt' -print | sort > "$tmp/actual"
 cmp -s "$tmp/expected" "$tmp/actual" || { echo 'Manifest coverage mismatch'; return 1; }
 if [ "$check" = sha256sum ]; then sha256sum -c SHA256SUMS.txt; else shasum -a 256 -c SHA256SUMS.txt; fi
)
# Results are outside the hashed kit. Preserve even preflight failures.
out=$(mktemp -d "$(dirname "$root")/VAULT-XI-VII-$target-RESULTS.XXXXXXXX")
pre=0; rc=125; post=125
verify >"$out/preflight.log" 2>&1 || pre=$?
if [ "$pre" -eq 0 ]; then
 export NX2_REPLAY_VECTORS_DIR="$root/Vectors"
 unset NX2_RECOVERY_MATRIX_DIR NX2_VECTORS_DIR
 rc=0
 "$root/nx2-security-$target.test" -test.count=1 -test.v -test.run '^(TestNX2PlanMutationAdmission|TestNX2PlanCallbackIsolation|TestNX2PlanCallbackTransaction|TestNX2AdmissionCatalogueIsolation|TestNX2InspectionMutationAdmission|TestNX2RecoveryFactorMatrix|TestSenderTrustBoundary|TestReplayArchiveVectors|TestZstdPortableResourceAndConcurrency|TestZstdFrameProfile|TestNX2ZstdSingleFramePreflight|TestZstdRoundTripAllModes|TestZstdIncompressibleStaysRaw|TestZstdForgedBlocksRejected)$' >"$out/qualification.log" 2>&1 || rc=$?
 # Require exact named passes, one final PASS, no unexpected or duplicate outcomes.
 if [ "$rc" -eq 0 ]; then
  awk '
   FNR==NR {if ($0=="" || expected[$0]++) bad=1; next}
   /^[[:space:]]*--- (PASS|FAIL|SKIP): Test[^[:space:]]+ \(/ {
    if ($2!="PASS:" || !($3 in expected) || seen[$3]++) bad=1
   }
   /^PASS[[:space:]]*$/ {terminal++}
   /^FAIL[[:space:]]*$/ {bad=1}
   END {for (n in expected) if (seen[n]!=1) bad=1; if (bad || terminal!=1) exit 1}
  ' "$root/EXPECTED-TESTS.txt" "$out/qualification.log" || rc=124
 fi
 post=0; verify >"$out/postflight.log" 2>&1 || post=$?
else
 printf 'Not executed: preflight failed\n' >"$out/qualification.log"
 printf 'Not executed: preflight failed\n' >"$out/postflight.log"
fi
printf '%s\n' "$rc" >"$out/exit.txt"
printf '%s\n' "$target" >"$out/target.txt"
printf 'preflight=%s\ntests=%s\npostflight=%s\n' "$pre" "$rc" "$post" >"$out/status.txt"
if [ "$check" = sha256sum ]; then sha256sum SHA256SUMS.txt >"$out/manifest-hash.txt" 2>&1 || true; else shasum -a 256 SHA256SUMS.txt >"$out/manifest-hash.txt" 2>&1 || true; fi
tar -C "$out" -czf "$out.tar.gz" preflight.log qualification.log postflight.log exit.txt target.txt status.txt manifest-hash.txt
printf 'Preflight=%s Tests=%s Postflight=%s\nEvidence: %s.tar.gz\n' "$pre" "$rc" "$post" "$out"
[ "$pre$rc$post" = 000 ]
