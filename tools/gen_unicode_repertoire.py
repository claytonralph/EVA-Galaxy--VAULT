#!/usr/bin/env python3
"""Generate the frozen VAULT-PW-1 repertoire: code points assigned (General
Category != Cn) in Unicode 15.1.0, excluding surrogates. Run with a Python whose
unicodedata.unidata_version is exactly 15.1.0 (CPython 3.13). Output is the
shared table read by Go (go:embed) and by tools/vault_independent.py."""
import json, sys, unicodedata
if unicodedata.unidata_version != "15.1.0":
    sys.exit(f"need Unicode 15.1.0 tables, have {unicodedata.unidata_version}")
ranges, start, prev = [], None, None
for cp in range(0x110000):
    ok = unicodedata.category(chr(cp)) not in ("Cn", "Cs")
    if ok and start is None:
        start = cp
    if not ok and start is not None:
        ranges.append([start, cp - 1]); start = None
if start is not None:
    ranges.append([start, 0x10FFFF])
count = sum(b - a + 1 for a, b in ranges)
json.dump({"policy": "VAULT-PW-1", "unicode_version": "15.1.0",
           "definition": "General_Category != Cn and != Cs in Unicode 15.1.0",
           "generator": f"CPython {sys.version.split()[0]} unicodedata {unicodedata.unidata_version}",
           "code_points": count, "ranges": ranges},
          open(sys.argv[1], "w"), separators=(",", ":"))
print(len(ranges), "ranges,", count, "code points")
