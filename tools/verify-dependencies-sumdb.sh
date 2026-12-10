#!/bin/sh
# TRINITY III dependency provenance check (AC-1 / A1 supply chain).
# Run on AUTHORISED compute with Internet access to proxy.golang.org and
# sum.golang.org, using the pinned Go 1.27.4 toolchain, from the repository root.
#
# It establishes upstream provenance, which `go mod verify` alone does not:
#  1. a fresh, empty module cache (nothing pre-seeded);
#  2. download through the official proxy with the checksum database forced
#     ON (GOSUMDB=sum.golang.org, no GONOSUMDB/GONOSUMCHECK/GOFLAGS overrides);
#     the go command verifies every module against the signed, append-only
#     transparency log and against go.sum, and fails on any mismatch;
#  3. a direct lookup of each pinned module in sum.golang.org, compared with
#     the pinned go.sum lines;
#  4. go mod verify on the fresh cache.
# Exit status 0 only if every step passes.
set -eu
GO=${GO:-go}
"$GO" version | grep -q 'go1.27.4' || { echo "need Go 1.27.4"; exit 2; }
CACHE=$(mktemp -d)
trap 'chmod -R u+w "$CACHE" 2>/dev/null; rm -rf "$CACHE"' EXIT
export GOMODCACHE="$CACHE" GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOFLAGS=-mod=readonly
unset GONOSUMDB GONOSUMCHECK GOPRIVATE GONOPROXY GOINSECURE 2>/dev/null || true
echo "== download with checksum database enforcement"
"$GO" mod download -json all > "$CACHE.download.json"
echo "== direct checksum database lookup"
fail=0
while read -r mod ver hash; do
  case "$ver" in */go.mod) continue;; esac
  rec=$(curl -fsS "https://sum.golang.org/lookup/$mod@$ver" | grep "^$mod $ver h1:" | awk '{print $3}')
  if [ "$rec" = "$hash" ]; then echo "OK   $mod $ver $hash"; else echo "FAIL $mod $ver go.sum=$hash sumdb=$rec"; fail=1; fi
done < go.sum
echo "== go mod verify (fresh cache)"
"$GO" mod verify
[ "$fail" = 0 ] && echo "ALL DEPENDENCIES AUTHENTICATED AGAINST sum.golang.org" || { echo "MISMATCH"; exit 1; }
