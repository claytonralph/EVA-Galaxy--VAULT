# NEXUS II | MONOLITH: acceptance matrix

7 December 2026. One row per NEXUS II objective. **Every review gate is OPEN.**

**Column key:**
- "Lab" means implemented in `research/nexus2` (not shipped, not imported by any command or desktop path).
- Evidence types are [IMPL] implementation tests, [INTEROP] the independent Python implementation, and [COND] conditional argument (see `review/NEXUS-II-SECURITY-ANALYSIS.md`).
- "Remaining" lists what independent review or platform work must still establish.

| # | Objective | Spec | Lab | Evidence | Remaining before any gate |
|---|---|---|---|---|---|
| 1 | Streaming multi-GB encryption and decryption with bounded memory | §6, §10.4 | Yes | [IMPL] 4.5 GiB and 16 GiB round trips: peak RSS 12.4 / 12.1 MiB (seal), 13.0 / 13.2 MiB (extract); independent re-hash of published files; 2 and 5 key segments | 100 GB qualification target; native platforms; slow and removable media; I/O error injection |
| 2 | Optional per-file Zstandard | §9 | Yes (cgo libzstd, tag `nx2zstd`) | [IMPL] round trip in all modes; forged frames (two frames, trailing byte, truncated, corrupt, other content); incompressible stays raw; codec-less reader → `ErrCodec` before staging. [INTEROP] Python decodes and re-encodes byte-exactly (same libzstd 1.5.5) | D-1 portable dependency selection (licence, advisories, supply chain); R-2 enablement policy |
| 3 | Authenticated size-bucket padding and explicit leakage analysis | §6.4, §12.2; analysis §5 | Yes (Padmé on N) | [IMPL] Padmé properties (monotone, idempotent, ≤ 12%); N equation enforced; [INTEROP] Padmé KAT, Padmé archives. Leakage analysis written | R-3 default; reviewer acceptance of the leakage statement (PO-NX-7) |
| 4 | Literal H-1 header hash in every chunk's AAD (Q4) | §5.3 | Yes | [IMPL] `TestAADBindsEveryField`; core swap and core bit rejected; relabelled core fails Commit. [INTEROP] AAD KAT | **Q4 disposition (H-1 vs H-2) remains with the reviewer**; PO-NX-3 |
| 5 | Role-separated per-chunk key derivation and nonce uniqueness | §5.1–5.3 | Yes | [IMPL] distinct segment and role keys; meta↔data substitution rejected; [INTEROP] segment-key and nonce KATs; byte-exact re-encryption | PO-NX-1 (usage bounds, hybrid) |
| 6 | Deterministic Unicode filename policy, cross-platform safety | §8 | Yes (EGV-NAME-1, frozen Unicode 15.1 table) | [IMPL] accept/reject table, forged names; [INTEROP] exhaustive fold and NFC digests (149,616 code points) agree in Go and Python. **Found and fixed:** x/text Cherokee folding deviates from CaseFolding.txt | P-2 native qualification (Windows short names, long paths, APFS, reparse points); PO-NX-10 review |
| 7 | Encrypted logical metadata | §7 | Yes | [IMPL] catalogue fuzz (3.34 M execs, re-encode property); 20 forged-content cases; [INTEROP] fixture catalogue KAT, 17 content-class vectors | Optional sanitised attributes (future catalogue version) |
| 8 | Detect truncation, reordering, duplication, substitution, incomplete archives | §4.2, §5.3, §12.1 | Yes | [IMPL] 19 public mutations; 8 re-signed content attacks; [INTEROP] 8 public and 17 content vectors | PO-NX-2 review |
| 9 | Safe transactional extraction and crash recovery | §11 | Yes (Linux `renameat2`; `os.Root`; VJ01) | [IMPL] SIGKILL mid-staging → nothing published, journalled residue, read-only inventory, successful re-extraction; cancellation classified at every phase; existing destination and symlink refused; quota before staging | P-1 Windows and macOS no-replace primitives; R-5 publish-intent record; PO-NX-8 |
| 10 | Compatibility, migration, versioning | §3, §14 | Profile boundary yes; migration procedure specified | [IMPL] no cross-profile decode (Go); [INTEROP] Python profile-aware decoder; format-4 interop unchanged 85/85 | R-6 PreviousManifest; R-7 allocation; migration tool (roadmap M6) |
| 11 | Independent test vectors and interoperability requirements | §13 | Yes | [INTEROP] 44 archive vectors, KATs; Python reader agrees on all; Python writer byte-exact 15/15 | Third implementation (e.g. Rust) recommended before release |
| 12 | Threat model, proof obligations, acceptance criteria | Security analysis | Written | This matrix; PO-NX-1 … PO-NX-10 | All proof obligations OPEN |
| R | Recovery credential without weakening FORTRESS | Recovery study | R1 exercised with existing A1 multi-slot; **route not enabled** | [IMPL] full partial-compromise matrix; weaker recovery slot types not encodable | PO-NX-9; A1 Q2 and CR-4 review; UX for recovery-kit custody |
| — | Prototype.8 finding 1: cancellation reported as tampering | — | Fixed in `internal/labarchive/desktop_fixture_test.go` | [IMPL] `TestDesktopCancelIsNotTamper`: 12 closed-channel runs never report a mismatch; fails on the old code with the original symptom; real mode mismatch and tamper messages unchanged | Owner rebuilds the desktop release |
| — | Prototype.8 finding 2: a reopen cancelled after accounting began retained the journal entry and lock, so the demo folder refused every later reopen | — | Fixed: a *certain* cancellation finishes accounting clean; uncertain outcomes are retained as before; creation is unchanged | [IMPL] same test: 4 post-accounting cancels, then `pending=0 retained=0` and a successful reopen; fails on the previous code with "accounting retained" | Owner review of the policy refinement (GUARDIAN: "uncertain failures retain") |

## Unchanged invariants (verified in this package)

- **A1 is unchanged.** There is no change to any derivation, label, slot layout or error class. Profile selection affects only the format byte and chunk admission. The format-4 credential tests and the 85/85 Python interop still pass.
- **No operational credential route uses NX2.** No shipped command or desktop path imports `research/nexus2`.
- **No format value is allocated.** `EGVXNX02` and `0xE5` are placeholders.
- **No review gate is closed.** That covers Q1–Q10, PO-1–PO-7, AC-1–AC-17 and PO-NX-1–10.
