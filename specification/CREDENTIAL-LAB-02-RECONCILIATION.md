# TRINITY II | Credential Core lab-02 reconciliation and review obligations

**SUPERSEDED** (TRINITY III) by review/TRINITY-III-SECURITY-ACCEPTANCE-MATRIX.md and review/TRINITY-III-REVIEW-DOSSIER.md. It described the withdrawn format 2.


7 December 2026. Candidate: `internal/credential` (EGV-CORE format 2, suite 1), specified in CREDENTIAL-CORE-LAB-02.md. Synthetic data only. **No gate, K-item, A-item, AC criterion, AM item, PO or Q question is closed by this document.** Every status below describes laboratory evidence presented for independent review. No operational credential route is enabled: nothing in `cmd/`, AEGIS, SEAL, NEXUS or the prototype calls this package.

## 1. Reconciliation against CREDENTIAL-INTEGRATION-CONTRACT.md

| Req | Candidate mechanism | Laboratory evidence | Still required (OPEN) |
|---|---|---|---|
| **K3** full Core commitment | C = Commitment(file_key, D_full). D_full covers suite, mode, archive_id, revision, previous_manifest, chunk_bytes, max_chunks, n and every slot byte (descriptor, T_i, wrapped_i). Acyclic graph in spec §3 | Every byte of a PERSONAL (242/242) and QUANTUM (1337/1337) Core flipped, and 298 of 1362 FORTRESS bytes: none opened. Sibling-slot modification rejected for the honest slot. Python agrees on all mutation vectors | Independent review of the field set (the current revision's own manifest identity, metadata-schema digest and signer pin are **not** in the Core), revision semantics, and whether D_base or D_full should key content |
| **K6** per-slot committing unwrap | T_i = HKDF(K_i, ctx_i, "slot-commit"), compared in constant time **before** AES-GCM unwrap; W_i is an independent HKDF output. No GHASH construction | `TestInvalidCredentialNeverReachesUnwrap`: zero AEAD opens across all slots for wrong passwords and wrong recipients; exactly one for a valid credential | Review of the construction and its assumptions (HKDF-SHA256 collision resistance; low-entropy password-derived K_i); its relation to the published committing-AE fixes; 32-byte target (AM-9, Q1) |
| **K5** no extra password verifier | No standalone verifier field. T_i is checkable evidence for a password guess, but the GCM-wrapped key already permits the same offline check at the same Argon2id cost | Argument only | Reviewer decision on whether T_i counts as an additional verifier under K5/Q5, and the full observable-evidence assessment |
| **K9** unified file-key schedule | `Schedule`: one DeriveLabKey with salt = archive_id and role-separated contexts; stateless indexed chunk keys, index < max_chunks ≤ 65,536 | Role separation test; Go and Python agree on metadata, manifest, chunk 0 and last-chunk keys for 4 opened Cores | AEGIS/SEAL integration; nonce and usage budget per chunk key; label registry review (AM-2) |
| **A2** common failure contract | Two public classes (`ErrAdmission`, `ErrPasswordInput`, both credential-independent) and **one** credential class (`ErrCredential`) for every credential-dependent failure. Every slot is always processed | Go and Python classify all 20 Core vectors and 4 raw vectors identically | Timing: a matching T adds one GCM open and one HKDF. No physical-target measurement (AC-7 needs ≥ 10,000 observations per class). Remote exposure policy |
| **A5** bounded admission | Decode ≤ 10,028 bytes; per-slot profile admission; aggregate Σ memory × passes ≤ 1,572,864 KiB·passes; mode and factor checks; non-blocking process-wide `Limiter` (≤ 4 operations, ≤ 1 GiB) — all before any KDF, KEM or AEAD | Hostile profiles refused in < 20 ms. 8 concurrent opens against a 2-operation limiter: 2 admitted, 6 refused, never over-reserved, no leak, race detector clean. 5-minute fuzz of Decode (10.7 M executions) | Real Argon2id/GC memory versus reserved memory; caller deadlines; the 24-hour fuzz qualification (AC-17); extraction and decompression bounds are outside this package |
| **A6** FORTRESS cryptographic AND | K_i = HKDF(P_i ‖ Q_i, ctx_i, "fortress-and"): one slot type, no alternative slots, no HPKE PSK mode. Factors must match the declared mode | Password-only, key-only and empty factor sets are refused before credential work. Right password + wrong key and wrong password + right key both give `ErrCredential` | Q2/PO-2: combiner proof (security when exactly one input is secret rests on HMAC-SHA256 as an extractor/dual-PRF); recipient-key-holder offline guessing (inherent; bounded only by Argon2id); recovery policy |

## 2. Archive-level commitment versus per-slot committing unwrap

| | Per-slot commitment T_i | Archive commitment C |
|---|---|---|
| Binds | the slot key K_i to that slot's context ctx_i (and through it to D_params, D_base and archive_id) | the one file key to every Core byte (D_full) |
| Checked | before the slot's unwrap | after a candidate exists, before release |
| Gives | rejection of an invalid credential **before** any candidate file key exists (K6); one ciphertext cannot be opened by two keys (partitioning resistance per slot) | at most one file key accepted per Core; any change to any slot or field is detected by every honest opener (K3) |
| Does not give | binding of the file key; integrity of other slots (an insider holding K_B can make slot B wrap any key with a valid T_B) | early rejection (without T_i, a wrong credential would still run the unwrap); authorship (anyone holding the file key can rebuild the whole Core) |

`TestArchiveVersusSlotCommitment` shows each property failing without the other: an insider-rewritten slot B with a valid T_B is rejected only by C, and with C alone an invalid credential would reach the unwrap. **Neither replaces the other** (ABSOLUTE I intake; envelope boundary item 4).

## 3. Multi-slot header integrity: complete statement

For an attacker who does **not** know the file key:
1. Changing any Core byte, including another slot's T or wrapped bytes, makes every honest slot fail (C over D_full).
2. Reordering slots fails (ctx_i binds the index; D_params and D_full bind the order).
3. Adding, removing or duplicating slots fails (n is in the prefix, D_params and D_full).
4. Moving a slot into another archive fails (ctx_i → D_params → D_base → archive_id).
5. Exactly one file key is accepted per Core.

**Not provided** (these are explicit limitations, not claims):
6. An **insider** who opens any slot learns the file key and can produce a fully valid new Core: add or remove slots, lock others out, or re-wrap. Detecting this needs pinned-sender signatures over the Core (A1/A9, AC-14) or external state.
7. **Rollback** to an older, complete, valid Core cannot be detected offline. `previous_manifest` chains forward only.
8. **Header privacy** (AC-13): mode, slot count, Argon2id parameters and encapsulations are public. There are no recipient identifiers; every slot is tried.

## 4. Consistent Go and Python limits

`internal/credential/limits-lab-02.json` is the single table. The Go test `TestLimitsMatchSharedTable` fails if any Go constant differs from it, and `tools/vault_independent.py` reads it at import. Boundary vectors (aggregate work at and above the ceiling, slot memory above the caller ceiling, slot count above the caller limit, 32 MiB profile, chunk size, revision rules, truncated, trailing, n field 9, version 1) classify identically in both.

Two LAB-01 inconsistencies are fixed:
- the Python CLI stripped trailing CR/LF from stdin passwords; it now reads raw file bytes;
- the Python 256 MiB budget was hard-coded; it now comes from the caller's policy.

## 5. QUANTUM and FORTRESS within ABSOLUTE III

The design follows the ABSOLUTE I intake exactly: QUANTUM uses pinned X-Wing with HPKE base-mode export; FORTRESS uses an application-level AND with no password-derived PSK mode; separate archive and slot commitments; H-1 retained (H-2 not used).

| AM | How the candidate relates | Status |
|---|---|---|
| AM-1 | every NewLab is a complete new seal: fresh file key, archive_id, salts and encapsulations | OPEN |
| AM-2 | fixed 32-byte keys, registered NUL-terminated labels, byte-exact contexts, canonical rejection | OPEN |
| AM-3 | single suite byte, no fallback; stored vectors | OPEN: draft revision correspondence (Q3, Q8) |
| AM-4 | declared mode from local policy; one slot type per mode | OPEN |
| AM-5 | aggregate and concurrent admission (§1, A5) | OPEN |
| AM-6 | public admission separated from credential outcome; T_i before use | OPEN: timing |
| AM-9 | 32-byte T_i and C; classical collision target about 2^128 | OPEN: quantum target (Q1) |

HPKE triangulation: a Go `hpke.Seal` was opened by pyca/cryptography's Rust/OpenSSL HPKE using a key rebuilt from the Go seed by the Python X-Wing expansion. A pyca encryption was opened by the independent Python RFC 9180 key schedule, and the Python export reproduced every Go QUANTUM and FORTRESS file key. That makes three implementations, consistent with each other only; this is not a conformance claim against a pinned draft.

Open design question for Q3: suite 1 uses AEAD id 0x0002 with export only. HPKE also defines an export-only AEAD id (0xFFFF), and ABSOLUTE III records author-reported export-only Open errors. pyca/cryptography does not expose export-only. Choosing between these needs review.

## 6. Unresolved professional-review obligations (all OPEN)

1. **Q1 / PO-1 / AC-4 / K6**: slot-commitment construction, written argument, low-entropy keys, classical and quantum targets.
2. **K3 / AC-3**: final Core field set and revision semantics; whether content keys use D_base or D_full.
3. **K5 / Q5**: whether T_i is an additional verifier; the complete observable-evidence path.
4. **Q2 / PO-2 / AC-10 / AC-11 / A6**: FORTRESS combiner proof, partial-compromise and password model.
5. **Q3 / A1 / AC-1 / AM-3**: exact HPKE-PQ and X-Wing draft revisions; AEAD id versus export-only; standards drift (Q8).
6. **A2 / AC-6 / AC-7 / Q6 / Q9 / PO-5**: timing on physical targets (≥ 10,000 observations per class), side channels, remote exposure.
7. **A5 / AC-12 / AC-17**: real memory accounting, deadlines, 24-hour fuzz qualification.
8. **AC-16 / PO-7**: Unicode version policy (§5 options a–c of the spec), cross-platform input tests on Windows, macOS and Linux.
9. **A9 / AC-14 / Q10**: sender signatures over the Core to address insider rewrite (§3 item 6); rollback (§3 item 7).
10. **AC-13**: header privacy audit.
11. **K9 / AC-2 / AC-15**: AEGIS/SEAL integration with the unified schedule; per-key usage budget; H-1 on the actual format.
12. **AC-8**: complete authenticated restoration before plaintext publication, once integrated.
13. **Dependency provenance**: golang.org/x/text v0.44.0 was taken from the official GitHub mirror and hashed locally (`h1:YItdp/mQNGnsmrgpcdA5yQ3bnRxCfo/Tj/iByGW9GGo=`). Unlike x/crypto, it has **not** been checked against the Go checksum database or a RELIC record. Run `go mod verify` with the checksum database on authorised compute before any further use. Licence and advisory review are also outstanding.
14. Go memory clearing is best effort; there is no erasure claim.

The contract's acceptance evidence items 1–6 are all still outstanding. Agreement between implementations written by the same author (including AI-assisted ones) is not independent review.
