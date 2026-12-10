# NEXUS II | MONOLITH | M1 intake and integration

The research candidate was received and reconciled with Prototype.9. This is engineering intake, not independent review or production approval. All original gates remain open.

## Provenance
- Prototype.9: a8cf240a9d85a7d0da7b6d107d2834b8897e3d53.
- Research: f9bc02501e23c25eb0f442a9b9410d044e95710a.
- Common ancestor: 0c68a9a526ef33a223e765532e46bb07709a5b4f.
- Research manifest: 572/572; SDK manifest: 805/805. Integrity is not a signature.
- Merged code is isolated. No shipped command imports research/nexus2; format 4 remains the default. No identifiers allocated; recovery slots disabled.

## M1 disposition proposals (not reviewer approval)
| Item | Proposed disposition / remaining work |
|---|---|
| R-1 | Keep every proof obligation open; obtain independent review of A1 dependencies, NX2 construction, parser and extraction. In PO-NX-6 distinguish canonical grammar from unique compressed representation: multiple valid Zstandard encodings may decode identically. |
| R-2 | Compression OFF by default; informed opt-in; warn about repeated mixed attacker-controlled and secret content and observed length. No compression secrecy guarantee. |
| R-3 | Padding OFF by default; recommend reviewed Padme when compression is enabled, explain residual class leakage and overhead. |
| R-4 | Retain conservative lab limits. Set production budgets after disk/CPU/RSS/native tests; 100 GB remains a qualification target. |
| R-5 | Reconcile proposed VJ02 with GUARDIAN VII persistent receipts, locking, pre-rename fingerprint, explicit reconciliation and no-delete policy. Avoid a parallel incompatible recovery subsystem. |
| R-6 | Review revision chaining and rollback/fork semantics before enabling revisions; only revision 1 in lab. |
| R-7 | No allocation until M1–M4 and independent approval; preserve lab placeholders. |
| D-1 | Evaluate portable pure-Go Zstandard (or pinned reviewed libzstd); pin version only after source, licence, advisory, upstream checksum and decoder profile review. |
| Q4 | Literal HH evidence received; reviewer must disposition H-1/H-2 and PO-NX-3. |
| P-1/P-2 | Reuse GUARDIAN VI/VII native candidates only after native execution and durability/name-safety qualification. |

## Cancellation patch
The imported Prototype.8 regression now runs against Prototype.9. The original proposed message could say nothing published even for a published result or residue, and for creation after the archive commit. Intake tightens this: create and uncertain results use a conservative message, a failed scratch acquisition remains uncertain, and restoration parent identity and destination absence are rechecked before a clean accounting outcome. Scratch cleanup and guard.finish remain independent checks. This is a laboratory policy refinement, not production recovery approval. Further deterministic injection and native tests are required.

## New verification
Go 1.27.4 Linux, pinned module export (go.sum unchanged; offline proxy restricted to already authenticated export). go mod verify passed. Merged short suite: 1,185 named passes, 15 skips, zero failures; 16 packages passed, one command has no tests. Focused cancellation: 12 closed-channel cancellations and 4 late cancellations observed. Tagged NX2 short suite: 33 passes, 4 skips (local libzstd 1.5.7). Non-short NX2 suite and go vet passed. The Python replay failed at import: cryptography 46.0.4 lacks mldsa; original research used a different runtime. Original 44-vector/15-byte-exact, format-4 Python interop, fuzz, race and 16 GiB evidence are supplied historical results, not independently repeated in this intake. No native Windows/macOS runs, full race campaign, 100 GB run, desktop rebuild or GitHub CI dispatched. No confidential inputs.
