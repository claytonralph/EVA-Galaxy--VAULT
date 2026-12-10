#!/usr/bin/env python3
"""Generate the frozen EGV-NAME-1 filename character table (NEXUS II / MONOLITH,
specification/NEXUS-II-MONOLITH-CONTENT.md §8).

Allowed component characters: code points ASSIGNED in Unicode 15.1.0 (the same
version frozen for VAULT-PW-1) whose General_Category is not Cc, Cf, Cs, Co, Cn,
Zl, Zp or Zs, plus U+0020 SPACE, minus the separator and Windows-reserved
punctuation / \\ : * ? " < > |.

The table also records two SHA-256 digests over every allowed code point, in
increasing order, so that Go (Unicode 17 tables) and Python (Unicode 15.1)
can prove they agree exhaustively for single code points:

  fold_digest = SHA-256( for cp: utf8(cp) 00 utf8(NFD(casefold(NFD(cp)))) 01 )
  nfc_digest  = SHA-256( for cp: utf8(cp) 00 utf8(NFC(cp)) 01 )

Run with CPython whose unicodedata.unidata_version is exactly 15.1.0."""
import hashlib, json, sys, unicodedata

if unicodedata.unidata_version != "15.1.0":
    sys.exit(f"need Unicode 15.1.0 tables, have {unicodedata.unidata_version}")
FORBIDDEN_GC = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"}
FORBIDDEN_CHARS = set('/\\:*?"<>|')


def allowed(cp):
    c = chr(cp)
    if c in FORBIDDEN_CHARS:
        return False
    if cp == 0x20:
        return True
    return unicodedata.category(c) not in FORBIDDEN_GC


ranges, start = [], None
fold, nfc = hashlib.sha256(), hashlib.sha256()
for cp in range(0x110000):
    ok = allowed(cp)
    if ok:
        c = chr(cp)
        key = unicodedata.normalize("NFD", unicodedata.normalize("NFD", c).casefold())
        fold.update(c.encode() + b"\0" + key.encode() + b"\1")
        nfc.update(c.encode() + b"\0" + unicodedata.normalize("NFC", c).encode() + b"\1")
    if ok and start is None:
        start = cp
    if not ok and start is not None:
        ranges.append([start, cp - 1])
        start = None
if start is not None:
    ranges.append([start, 0x10FFFF])
count = sum(b - a + 1 for a, b in ranges)
json.dump({"policy": "EGV-NAME-1", "unicode_version": "15.1.0",
           "definition": "assigned in Unicode 15.1.0; General_Category not in Cc Cf Cs Co Cn Zl Zp Zs (U+0020 allowed); not / \\ : * ? \" < > |",
           "generator": f"CPython {sys.version.split()[0]} unicodedata {unicodedata.unidata_version}",
           "code_points": count, "fold_digest": fold.hexdigest(), "nfc_digest": nfc.hexdigest(),
           "ranges": ranges},
          open(sys.argv[1], "w"), separators=(",", ":"))
print(len(ranges), "ranges,", count, "code points, fold", fold.hexdigest()[:16], "nfc", nfc.hexdigest()[:16])
