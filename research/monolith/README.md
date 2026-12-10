# MONOLITH I | isolated authenticated framing experiment

7 December 2026. Research only. No format identifier is allocated; no A1 gate is closed. Do not use real credentials or confidential files. C1 compression remains separate. Current desktop release is Prototype.8.

## Proposed framing experiment

Each frame has a 12-byte big-endian prefix: sequence u64, ciphertext length u32. Sequences start at zero and are consecutive. The ciphertext length is greater than 16 and at most 1 MiB + 16. The admitted count is nonzero and less than 2^32; the admitted wire-byte count includes prefixes. AAD is the literal experimental domain string `EGV-MONOLITH-LAB-AAD-1|`, the exact 32-byte HH, and the complete 12-byte prefix. HH must be obtained from the independently authenticated canonical header, not a frame or UI. The test callback authenticates ciphertext and interprets an encrypted terminal indicator. Only the last admitted frame may be terminal. Reject all trailing bytes, incorrect count, byte-budget mismatch and incomplete reads. The parser does not expose plaintext or provide a publication sink. The synchronous reader and authentication callback are trusted; cancellation and I/O deadlines belong to the future caller. The callback must not retain the reused ciphertext buffer.

The current A1 Core format 4 binds chunk_bytes and chunk_count in contentCtx and has a 128-record cap. A new approved version/profile is necessary for larger counts; merely raising the constant, or writing new records under an old ID, is forbidden. The new header dependency graph must preserve canonical Core, slot commitments and sender signatures without cycles. Plan exact count/length before finalising HH, or obtain approval for a different canonical count commitment. Compare two-pass source snapshots versus bounded private temporary staging; measure disk overhead and prevent source changes between passes. Do not replace A1 slot cryptography. A content key derivation and nonce schedule must be reviewed with K9 and PO-4; the test uses public fixture keys and indexed nonces solely to exercise AAD. This is not a proposed production key schedule.

## Next design decisions (open)

- Define a complete encrypted logical grammar: file and directory records, canonical metadata, compression algorithm and lengths, per-file digest and authenticated end-of-archive totals. No logical data may be published before complete authentication, signature verification, trusted sender policy and validation of all logical contents.
- Define reviewed fresh-key/nonce usage and per-key usage limits, role labels, exact HH definition and authenticated sender transcript. The test demonstrates a literal HH field in experimental AAD, not Q4 closure or integration with actual Core.
- Adopt a portable authenticated Zstandard implementation after dependency, advisory and licence review. Bound expansion, decoder window, count, disk, CPU and cancellation; no dictionaries by default. Authenticate compression flags and logical lengths. Analyse chosen-input leakage, public frame lengths, padding overhead and repeated archive creation. Default compression/padding off until reviewed.
- Select a versioned Unicode policy, freeze normalisation data, reject traversal, case/normalisation collisions, Windows devices, alternate streams, symlinks, reparse points, ambiguous path components and filesystem-specific unsafe names. Require native tests. VAULT-PW-1 remains unchanged and is not automatically a filename policy.
- Test signed three-mode streaming archives, logical mutation corpus, independent Go/Python vectors, multi-gigabyte round trips, measured peak RSS and time, and native transactional recovery. 100 GB is a qualification target only.
- Recovery slots need a separate partial-compromise proof and must not weaken FORTRESS AND. No runtime override of operational gates. H-2 remains deferred.

## Reproduction

Use Go 1.27.4 and the authenticated module baseline. `go test -count=1 -v ./research/monolith`; `go test -run '^$' -fuzz FuzzFraming -fuzztime 10000x -parallel 2 ./research/monolith`; `go vet ./research/monolith`. The synthetic generator authenticates 130 full-sized records (136,318,520 wire bytes) without retaining the complete stream. This is not a full archive or measured peak-memory guarantee. No shipped application imports this research package.
