# TRINITY III | Security acceptance matrix

7 December 2026. Candidate: EGV-CORE format 4 (ABSOLUTE III candidate A1, laboratory) plus the EGVARC01 signed container over the unchanged NEXUS VLC1 capsule.

**Every gate, criterion, amendment and obligation below remains OPEN.** No row is closed by this work, by test results or by agreement between implementations or AI systems (ABSOLUTE III 07, 10). The status columns record what kind of evidence now exists:

- **IMPL**: implementation behaviour checked by automated tests in this tree;
- **INTEROP**: agreement between independent implementations (Go; Python written from the specification; pyca/cryptography Rust/OpenSSL HPKE);
- **ARG**: conditional argument, written for review;
- **EST**: a published, established result, as cited by ABSOLUTE III;
- **—**: none.

The **Remaining** column is what an independent party must still do. No row has a formally established security property for this exact construction.

## RELIC VIII release gates A1–A9

| Gate | Requirement | IMPL | INTEROP | ARG | Remaining |
|---|---|---|---|---|---|
| A1 | Pinned suite, exact implementation and draft correspondence, interop, vectors | Suite byte 1 only; no fallback; stored vectors `evidence/trinity-iii/lab04-vectors.json` | 85/85 Go⇄Python; X-Wing/HPKE three-way triangulation (Go, pyca Rust, Python RFC 9180 schedule) | — | Record the X-Wing/HPKE-PQ draft revision Go 1.27.4 implements and test against that revision's official vectors (AM-3); Q3, Q8 |
| A2 | Common pre-release failure contract | One class-C value; class-P separate and credential-free; cancellation separate | Go and Python classify all 30 Core and 6 decode vectors identically | 06 §1 class split | Physical-platform timing (AC-7, Q6, Q9); reviewer's equalisation choice |
| A3 | Reviewed slot commitment | Tcom before unwrap; 0 unwraps for invalid credentials in all modes; fail-closed decapsulation | Fail-closed reproductions rejected by both implementations | 03 §2–3: UtC/HtE mapping; SHA-256 collision reduction | **Q1/PO-1** |
| A4 | Unified domain-separated key derivation | Single PRK_FK schedule; prefix-free labels; 32-byte keys enforced; single-issue sealing keys | Content keys equal across implementations for every opened vector | — | Review of label registry and K9 content-format question (§ K9) |
| A5 | Bounded admission and resources | Count admission before allocation (creation and open); per-slot and aggregate work; shared limiter for both; measured memory margin; hostile parameters refused in < 20 ms | Boundary vectors classify identically | — | Memory on Windows/macOS; deadlines on blocking I/O; extraction quotas beyond the NEXUS caps; 24 h fuzz (AC-17) |
| A6 | FORTRESS cryptographic AND | KS = Extract(salt = e, IKM = Argon2id); single slot type; single-factor routes refused before credential work | FORTRESS vectors incl. cross-factor and malformed-enc agree | 02 §3 (Backendal swap-PRF with idealised Argon2id) | **Q2/PO-2**; recovery policy |
| A7 | No erasure guarantees; withdrawn claims stay withdrawn | Best-effort clearing only, stated in code and spec | — | — | Claim review (A8) |
| A8 | Truthful claims and limitations | Spec labels every property IMPL/INTEROP/ARG/EST; limitations listed (§ AM-8) | — | — | Independent copy review against the claim register |
| A9 | Pinned-sender signatures | ML-DSA-65 over HH, Commit and the capsule digest; pin from local configuration; capsule signer must equal archive signer; unsigned archives are not accepted by `Open` | Python verifies both signatures independently | — | Q10 insider model; UNSIGNED handling policy for future product use |

## ABSOLUTE I acceptance criteria AC-1…AC-17 (with the ABSOLUTE III overlay)

| AC | Subject | IMPL | INTEROP | ARG | Remaining |
|---|---|---|---|---|---|
| AC-1 | Exact suite and version | ✓ | ✓ (85/85; triangulation) | — | Draft-revision vectors (AM-3) |
| AC-2 | Unified derivation | ✓ reference-model recomputation test | ✓ | — | Review |
| AC-3 | Archive context commitment | ✓ every byte bound (PERSONAL 211/211, QUANTUM 1338/1338; FORTRESS sampled) | ✓ mutation vectors | — | Review of field set (K3) |
| AC-4 | Slot commitment | ✓ | ✓ | ✓ 03 §3 | **Q1** |
| AC-5 | Slot context isolation | ✓ slotCtx excludes other slots (CR-4); insider-rewritten sibling rejected by Commit | ✓ | — | Review |
| AC-6 | Observable failure contract | ✓ one class-C value | ✓ | ✓ 06 | Reviewer |
| AC-7 | Work profile | Container measurements, ≥ 10,000 per class at the full level for QUANTUM and 100,000 per class at the tail level for all modes (`TIMING.md`) | — | — | **Independent physical-platform qualification** (06 §5): every OS, CPU and build; reviewer equalisation choice |
| AC-8 | Plaintext publication | ✓ NEXUS complete authentication before staging; exclusive publication; tampering, wrong credentials and cancellation publish nothing | ✓ Python verifies everything before writing | — | Filesystem-trace review per OS |
| AC-9 | Mode policy | ✓ declared mode from local policy; F0 | ✓ | — | UI display (AM-4) |
| AC-10 | FORTRESS composition | ✓ both factors required | ✓ | ✓ | **Q2** |
| AC-11 | FORTRESS commitment | ✓ crafted malformed-enc FORTRESS slot rejected | ✓ | — | Reviewer-approved robustness evidence |
| AC-12 | Password resource bounds | ✓ pre-evaluation and aggregate admission | ✓ | — | Calibration per platform |
| AC-13 | Header privacy | — | — | — | Field and leakage audit. Mode, slot count, Argon2id parameters, **recipient fingerprints** (A1 slotInfo) and encapsulations are public. **No anonymity** (AM-8) |
| AC-14 | Sender authentication | ✓ | ✓ | — | Trust-policy review (Q10) |
| AC-15 | Content binding (H-1) | ✓ lifecycle H-1 (fresh FK per seal, T2 test) | ✓ | ✓ spec §4 equivalence argument | **Q4**: literal HH-in-chunk-AAD not implemented (NEXUS AEGIS unchanged) |
| AC-16 | Password normalisation | ✓ VAULT-PW-1 | ✓ **exhaustive: 287,346 code points identical** | — | Reviewer approval; Windows/macOS input-path tests |
| AC-17 | Parser resilience | ✓ bounded allocations; fuzzing (see evidence) | — | — | **24-hour fuzz qualification** (job provided) |

## ABSOLUTE III amendments AM-1…AM-10

| AM | Status of implementation evidence |
|---|---|
| AM-1 Lifecycle L1–L7 | IMPL: L1/L2 structural (no FK API); L3 single-issue sealing keys; L4 revision rule; T1, T2, T4 tests. T3 (static audit) by inspection: `NewSealer` is the only FK source |
| AM-2 32-byte keys, prefix-free labels, canonical encodings | IMPL (length panics, prefix-free test, canonical decode, fuzz); INTEROP |
| AM-3 Suite registry, no fallback, export-only wrapper | IMPL: suite byte 1 only; HPKE context used only for `Export` inside the package (no exported wrapper exposes `Seal`/`Open`). Draft revision record: **open** |
| AM-4 Declared FORTRESS mode re-checked at creation and restore | IMPL (library); UI display **open** |
| AM-5 Concurrency and aggregate memory | IMPL: shared limiter for creation and opening; measured margin |
| AM-6 Class P / class C; commitment before use | IMPL; timing evidence (container) |
| AM-7 Credential-free inspection | IMPL: `labarchive.Inspect` |
| AM-8 Limitation statements | Spec §4, §8 and the dossier |
| AM-9 32-byte Tcom and Commit, 128-bit classical target, no quantum claim | Specification text only |
| AM-10 Physical-platform qualification procedure | Harness and analysis tool provided; **not performed** |

## Proof obligations PO-1…PO-7 and questions Q1…Q10

| | Status |
|---|---|
| PO-1 / Q1 Commitment | ARG (ABSOLUTE III 03 §3), IMPL and INTEROP behaviour. **Requires an independent cryptographer** |
| PO-2 / Q2 FORTRESS key-holder case | ARG (ABSOLUTE III 02 §3). **Requires an independent cryptographer** |
| PO-3, PO-4, PO-6 | Original text not supplied (ABSOLUTE III 08); not assessed |
| PO-5 / Q6 Failure handling and timing | IMPL and container measurements. Qualification obligation per platform |
| PO-7 Claims and limitations | Documentation (A8) |
| Q3 HPKE export | AES-256-GCM ID kept; three-way triangulation of the base-mode schedule. Reviewer choice versus ExportOnly (0xFFFF) |
| Q4 H-1 versus H-2 | H-1 lifecycle kept; literal AAD binding not implemented (spec §4) |
| Q5 Tcom as password verifier (K5) | One Argon2id per guess, same as the wrapped FK itself. Reviewer decision |
| Q7 Composition proof | Not started |
| Q8 Standards drift | Suite registry allows a future ID; no migration code |
| Q9 Side channels | Not assessed; container timing only |
| Q10 Insider model | Signature required for opening; an FK holder can rebuild any Core (stated limitation) |

## Contract items (CREDENTIAL-INTEGRATION-CONTRACT.md)

| Item | Evidence now | Open |
|---|---|---|
| K3 full Core commitment | CoreFull covers every header byte; all-byte flip tests | Field-set review |
| K5 no standalone verifier | No extra verifier field; Tcom only | Q5 |
| K6 per-slot committing unwrap | Tcom before unwrap; fail-closed | Q1 |
| K9 unified schedule, stateless indexed chunk keys | A1 single PRK_FK schedule; one K_chunk per seal with indexed records (A1 and NEXUS AEGIS both use one key with an authenticated index) | Whether K9's "indexed chunk keys" requires per-index keys beyond A1: reviewer |
| A2, A5, A6 | See gates above | See gates above |
| Acceptance evidence items 1–6 | Specification, vectors, synthetic checks and native integration exist in laboratory form | **Independent review (1–3), reviewer decision (6) and platform qualification remain** |
