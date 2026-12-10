# MONOLITH II | logical content laboratory

7 December 2026. Experimental, synthetic inputs only. No format ID allocated. No change to A1, EGV-CORE 4, EGVARC01, shipped CLI or desktop, review register, or release gates.

## Proposed logical grammar (unallocated)

One encrypted plaintext record per MONOLITH I frame; integers big-endian. The outer caller must obtain HH, exact wire limits and sender identity from an independently authenticated canonical header. The fixture uses public AES-GCM keys/indexed nonces only; this is NOT a proposed production key schedule.

| Kind | Private payload after kind byte |
|---|---|
| 1 directory | u16 UTF-8 byte length, path bytes |
| 2 file begin | u16 path byte length, path bytes, u64 declared logical size |
| 3 data | u8 codec, u32 logical bytes, encoded bytes |
| 4 file end | 32-byte SHA-256 over logical file data |
| 5 archive end | u64 entry count, u64 file count, u64 total logical bytes |

Raw codec 0 requires an exact length. Codec 1 is reserved ONLY for the isolated C1 adapter experiment, not a production codec assignment. Max logical data per record is 1 MiB minus 8192 bytes to leave room for experimental padding/metadata. Empty files have no data record. Explicit parents precede children; no interleaved file streams; every file must terminate with the correct digest; the sole terminal record must match totals and exact framing count/byte admission and EOF. All failure paths return zero summary and call private abort; abort failure is propagated, not declared cleaned. Private stages must never publish; the current tests exercise memory/digest sinks, not real filesystem security or crash durability. Cancellation is cooperative; no guarantee for blocked synchronous I/O or callbacks.

The raw writer pre-admits all paths and declared byte limits and reads immutable snapshot sources one chunk at a time. It checks declared size and exact EOF, hashes logical bytes, and aborts its private sink on failure. It does not own real source snapshots, compute the authenticated header, derive keys, sign or publish. Source mutation protection, exact planning of wire lengths, header dependency graph and safe transactions remain mandatory.

## Provisional Unicode policy

Use strict UTF-8, NFC via pinned x/text v0.44.0, case-fold collision detection, explicit `/` hierarchy, component byte cap 255 and path cap 1024. Reject empty, dot, dot-dot, leading/trailing whitespace, terminal dots, controls, format characters, line/paragraph separators, backslash, Windows reserved punctuation, device aliases (including superscript COM/LPT), and duplicate or differently cased parents. Entry map is capped at 16,384. This deliberately conservative candidate is not a frozen policy or proof of native filesystem safety. Windows short names, platform normalisation/casing, links, device/reparse semantics, filesystem path limits and Unicode table version review need native qualification. VAULT-PW-1 is unchanged.

## Reproduction

Go 1.27.4, already authenticated module content against the pinned go.sum. Use `go test -count=1 -v ./research/monolith`, `go test -short -count=1 -tags c1lab ./research/monolith ./research/compression` (Linux cgo libzstd only), `go test -run '^$' -fuzz '^FuzzLogicalRecord$' -fuzztime 10000x -parallel 2 ./research/monolith`, and `go vet ./research/monolith`. The 1 GiB experiment uses a lazy encrypted stream and a digest-only sink; it is not a signed A1 archive or disk extraction benchmark. C1 adapter decodes only after per-frame authentication, with an admitted per-record logical bound, into a non-public stage; archive completeness still required. This is a new research trust contract requiring review, not the previously shipped C1 whole-archive workflow. Compression remains optional and disabled by default; portable dependency, side-channel/leakage and chosen-input reviews remain open. No confidential files or real credentials.

Next: independently review complete format/header commitments, implement bounded portable codec and authenticated signed integration, native private staging and journal recovery, physical platform qualification. 100 GB remains a target only. Q4 is not closed; all previous gates remain open.
