# GUARDIAN V | private filesystem staging laboratory

7 December 2026. Independent of the pending MONOLITH format and A1 review. Synthetic inputs only; no new archive format, signing policy, credential path, publication API, or shipped desktop changes.

## Contract

`DiskLab.Validate` reserves a declared logical disk charge in the existing VJ01 journal before creating an exclusive random staging directory, feeds the already existing logical reader through a private disk adapter, verifies the complete tree and rereads all files against their observed logical digests, then removes only the known entries in reverse order. No final output is published. A successful result implies this synthetic disk validation and normal cleanup finished. Error results carry a zero summary, plus a retained-accounting flag and optional path hint, not deletion authority. Cancellation is cooperative; the result preserves the context error even when the underlying logical decoder returns its general rejection error. Failed close or unknown contents retain the reservation. Abrupt termination leaves an unresolved intent; a new coordinator refuses admission. The journal stores no file paths. No automatic recovery or reconciliation is implemented.

`os.Root` provides handle-relative confinement, and exclusive creation avoids normal overwrite. The stage must be under a stable, private parent and controlled by a single trusted owner; Windows inherited ACLs and ancestor paths are the owner's responsibility. Root methods can follow links within the root and do not rule out mount traversal or hostile concurrent changes. Identity observations and complete inventories are not race-free proofs; do not rely on them against a hostile writer. Removal is not secure erasure. No cross-process locking, physical filesystem quota, directory fsync / power-loss guarantee, hostile filesystem traversal resistance, disk-full fault injection, or production publishing is claimed. Journal charges are conservative declared reservations, not allocation measurements. Do not provide arbitrary private files or credentials to this lab.

## Native evidence

Run `go test -short -count=1 -v -run '^TestDisk' ./research/monolith` for focused checks; omit `-short` for the actual >1 GiB disk fixture (requires sufficient temporary disk space). Linux cgo/libzstd experiment: `go test -short -count=1 -tags c1lab -v -run '^TestDisk' ./research/monolith`. The latter remains nonportable. The tests cover valid Unicode hierarchy, empty files, late authentication failure, trailing bytes, bad digest, size limits, cancellation, altered files, replacement, symlink, unexpected entries, concurrent admission, forced process termination and journal reopen. The gigabyte fixture uses public synthetic test AEAD keys and generated repeated data; it is not a signed A1 archive. Windows/macOS cross-builds are not native execution evidence.

## Open gates

MONOLITH format, H-1/Q4, key schedule, all independent review gates, portable Zstandard, signed three-mode streaming integration, native Windows/macOS runtime, filesystem/security review, safe durable publication, persistent ownership reconciliation, real credentials and production qualification remain open. No changes to the existing release register or format allocations.
