# NEXUS II | MONOLITH: security analysis, threat model and proof obligations

7 December 2026. This is a companion to `specification/NEXUS-II-MONOLITH-CONTENT.md`.

**Status of this document.** It is an engineering security analysis for independent review. **It closes no gate.**

Every statement below is labelled with the kind of evidence it rests on:

| Label | Meaning |
|---|---|
| **[IMPL]** | Implementation correctness: tests of the laboratory Go reference. They show the code does what the specification says, on the tested inputs. |
| **[INTEROP]** | Interoperability evidence: an independent Python implementation, written from the specification, agrees on vectors and re-encodes byte-exactly. It shows the specification is unambiguous on those inputs. |
| **[COND]** | Conditional security argument: a reduction sketch from the specification to standard assumptions about the primitives. It is **not** a reviewed proof. |
| **[FORMAL]** | A formally established property. **No NX2-specific property is formally established.** Only published results about the primitives (AES-GCM, HKDF, ML-DSA-65, SHA-256) are cited, and their applicability to this composition is itself an obligation. |

---

## 1. Assets and security goals

| Asset | Goal |
|---|---|
| File contents | Confidentiality and integrity against everyone without a full slot factor set |
| Logical metadata (names, structure, per-file sizes, digests) | Confidentiality and integrity, as for contents |
| Archive completeness and order | No truncation, extension, reordering, duplication or substitution goes undetected |
| Sender identity | Authenticity of the sender (pinned ML-DSA-65); a key holder cannot forge a sender |
| Extraction target | Nothing outside the confined stage is ever written; nothing is visible before full verification; nothing is replaced |
| Credential secrets (passwords, X-Wing keys, FK) | As in A1, unchanged |

## 2. Adversaries

| ID | Adversary | Capabilities |
|---|---|---|
| A-STORE | Storage or network attacker | Reads, modifies, truncates, replays, reorders and splices archives; holds other archives from the same sender; chooses when the victim opens them |
| A-PART | Partial credential holder | A-STORE plus some factors (a FORTRESS password without the key, or the reverse; one slot's factors) |
| A-RECIP | Legitimate recipient (key holder) | Can open the archive and therefore knows FK, `K_meta` and `K_chunk`; tries to make a *different* archive appear to come from the sender |
| A-SENDER | Malicious or buggy sender | Holds the signing key and the FK. Produces validly signed archives with adversarial content: non-canonical encodings, hostile names, decompression bombs, oversized declarations, adversarial Zstandard frames |
| A-CHOSEN | Chosen-plaintext observer | Influences part of the plaintext that is sealed, and observes the resulting archive lengths, possibly repeatedly (compression oracle) |
| A-LOCAL | Concurrent local process | Races the extractor in the destination parent: creates the destination, plants symlinks, alters the archive file between passes |

These are out of scope:
- a compromised host while it is unlocked (key material in memory; no erasure guarantee, AM-8);
- hardware side channels;
- a coerced user;
- traffic analysis beyond archive length and sender identity.

## 3. Trust assumptions

- **T-1.** A1 assumptions are unchanged. They are listed in ABSOLUTE III and the TRINITY III dossier, and PO-1…PO-7 remain open.
- **T-2.** The sender pin is distributed authentically, out of band, as in EGVARC01.
- **T-3.** The destination parent directory and the journal are private to the user (the GUARDIAN assumption).
- **T-4.** The writer's source snapshot is not concurrently modified by a hostile local process. Changes are *detected* (§6.3 of the specification), but detection is not a security boundary.
- **T-5.** libzstd (or a future pure-Go decoder) is memory-safe on adversarial input inside the frame profile. This is a dependency assumption (D-1), reduced but not removed by the profile pre-check.

## 4. Threat analysis

| # | Threat | Adversary | Mitigation | Evidence |
|---|---|---|---|---|
| T1 | Read contents or metadata | A-STORE, A-PART | AES-256-GCM under keys derived from FK (A1 slots, AND semantics) | [COND] PO-NX-1; [IMPL] wrong-factor tests per mode |
| T2 | Truncate, drop or extend | A-STORE | Exact length equation; N and final in AAD; signature | [IMPL] public and content matrices; [INTEROP] 8 public vectors |
| T3 | Reorder or duplicate | A-STORE | Index in nonce and AAD | [IMPL] re-signed matrix; [INTEROP] `content-reorder`, `content-duplicate` |
| T4 | Splice across archives, roles or segments | A-STORE | HH in AAD; per-archive FK; role/segment keys | [IMPL] cross-archive, meta/data; `TestAADBindsEveryField` |
| T5 | Edit the header (slots, N, revision) | A-STORE | Signature (P); Commit (C); HH in every AAD | [IMPL] core bit, core swap, relabel test |
| T6 | Forge a sender | A-RECIP | ML-DSA-65 over Core, N and stream digest | [COND] PO-NX-5; [IMPL] unpinned-sender test |
| T7 | Ambiguous or non-canonical encodings (parser differentials) | A-SENDER | Canonical N, block split, sorted catalogue, zero padding, exact lengths | [IMPL] 20 forged cases; [IMPL] FuzzCatalogue re-encode property; [INTEROP] byte-exact Python encoder |
| T8 | Path traversal, device names, collisions, Unicode confusion | A-SENDER | EGV-NAME-1, strict order, exact parents; `os.Root`; exclusive creates | [IMPL] name and forgery tests; [INTEROP] exhaustive digest, 7 name vectors |
| T9 | Decompression bomb or decoder abuse | A-SENDER | Profile pre-check; exact-size output ≤ 1 MiB; L authenticated and quota-checked before decoding; window ≤ 1 MiB | [IMPL] zstd forged tests; FuzzZstdFrameHeader |
| T10 | Oversized declarations (memory, disk) | A-SENDER | M ≤ 256, E ≤ 16384, path caps; quota on authenticated L and E before staging | [IMPL] quota test; §10.4 bound |
| T11 | Destination race or symlink planting | A-LOCAL | Exclusive stage; `os.Root`; `RENAME_NOREPLACE` (Linux); refuse an existing destination | [IMPL] symlink and existing-destination tests. Non-Linux: conditional (P-1) |
| T12 | Archive modified between passes (TOCTOU) | A-LOCAL | File-identity re-check; core re-compare; re-hash and re-verify the signature at the end of the decrypt pass; AEAD per chunk | [IMPL] by construction; covered by the content matrix |
| T13 | Crash or cancellation leaves partial output | — | Staging plus atomic publish; journal; read-only inventory; cancellation classified separately | [IMPL] `TestCrashDuringExtraction` (SIGKILL), `TestCancellationIsClassified` |
| T14 | Length-based inference | A-STORE, A-CHOSEN | Fixed chunks; encrypted catalogue; optional Padmé; compression off by default | Analysis §5 |
| T15 | Compression oracle | A-CHOSEN | Per-block independence; off by default; explicit opt-in (R-2) | Analysis §5.3 |
| T16 | Error oracle (partitioning) | A-STORE | Class P before credentials; A1 class C unchanged; content errors only after a successful credential | [IMPL] class tests; [COND] PO-NX-4 |

## 5. Leakage analysis

### 5.1 What an archive reveals publicly

| Item | Reveals | Notes |
|---|---|---|
| Sender public key | Sender identity | By design (pinned sender) |
| Core mode, slot count, Argon2id profile | Protection policy and work factor | As in A1 |
| Recipient fingerprints (QUANTUM, FORTRESS) | Which recipient keys can open the archive; linkability across archives | A1 property; no recipient anonymity (AM-8). Also applies to recovery keys (recovery study §6) |
| Archive ID, revision, previous-manifest chain | Linkability of revisions | Chain value reveals no content (R-6) |
| N (hence length) | `M + max(1, ceil(D/64 KiB))`, or its Padmé class | See §5.2 |

### 5.2 What N reveals about content

- **Without padding:** N − M gives D to 64 KiB precision. M is not public, but it is small (1 for catalogues under 64 KiB). In practice N reveals the encoded total size to about 64 KiB.
- **With Padmé:** within an octave [2^E, 2^(E+1)) chunks, N takes at most 2^(⌊log2 E⌋+1) values. Padmé leaks O(log log N) bits beyond the octave, with discrete padding overhead at most 15/129 (approximately 11.63%). Worked examples:

| Size range | E | Distinct padded values per octave | Granularity |
|---|---|---|---|
| 128–256 chunks (8–16 MiB) | 7 | ≤ 8 | 1/16 of the octave |
| 65536–131072 chunks (4–8 GiB) | 16 | ≤ 32 | 1/32 |

- **Never revealed:** entry count, names, per-file sizes, directory structure, which files are compressed, and block boundaries. Fixed chunk size and the encrypted catalogue hide them all. This is a strict improvement over C1 (per-entry envelope lengths) and MONOLITH I (public per-frame lengths). [IMPL] All chunks are 65552 bytes; the verifier rejects any other length.

### 5.3 Compression

With compression on, D depends on compressibility and encoder implementation/version/configuration, which may fingerprint the writer via N. An A-CHOSEN adversary who can:
- (a) insert data next to a secret inside the same 1 MiB block of the same file,
- (b) cause repeated seals, and
- (c) observe each archive's N,

obtains a CRIME/BREACH-style oracle. The granularity is 64 KiB (or the Padmé class), which makes the oracle much coarser than in TLS, but it is not eliminated.

Mitigations:
- each block is compressed independently, with no dictionaries and no cross-block window, so the oracle is confined to one block;
- compression is OFF by default;
- R-2 requires explicit, informed opt-in, and R-3 recommends Padmé whenever compression is on.

**No claim of length confidentiality is made with compression enabled.**

### 5.4 Side channels

There are no constant-time claims for Argon2id, X-Wing decapsulation, AES-GCM (the stdlib uses hardware AES where available), SHA-256, Zstandard decoding, or filesystem I/O.

Error *classes* are designed so that class P is decided from public data only. Content errors occur only after a successful credential, so they give no credential oracle. Timing within class C is A1's existing scope (TRINITY III timing options (i) and (ii)).

## 6. Proof obligations

| ID | Obligation | Status |
|---|---|---|
| PO-NX-1 | **Content confidentiality.** IND-CPA of the chunk stream (catalogue and data) under A-STORE and A-PART, assuming A1 FK secrecy (PO-1…PO-7), HKDF-Expand as a PRF keyed by `K_role`, and multi-user AES-GCM privacy with unique nonces. Includes the segment-key hybrid and the usage bounds (§12.4 of the specification). | [COND] sketch §7.1; review required |
| PO-NX-2 | **Stream integrity.** INT-CTXT for the *sequence*: any accepted stream equals the sealed one, including length, order and completeness. Uses N fixed in HH, the index and final flag in AAD (STREAM/nOAE), and GCM INT-CTXT. | [COND] sketch §7.2 |
| PO-NX-3 | **Header binding.** No chunk is accepted under a Core other than the one it was sealed under, including Cores with the same FK. Uses literal HH in AAD and collision resistance of SHA-256. Addresses Q4's "literal HH-in-chunk-AAD" in implementation; H-1 versus H-2 disposition remains with the reviewer. | [IMPL] + [COND] |
| PO-NX-4 | **Content key commitment.** A1 Commit fixes FK, so `K_meta`/`K_chunk` and all segment keys are fixed. No ciphertext can be valid under two credentials that both pass Commit. This inherits A1 CR-2/Q1. GCM's own lack of key commitment is not relied on. | Inherits open A1 obligations |
| PO-NX-5 | **Sender authenticity.** EUF-CMA of ML-DSA-65 plus collision resistance of SHA-256 over the stream digest. A-RECIP cannot produce an accepted archive that the sender did not sign. | [COND]; ML-DSA security per FIPS 204 [FORMAL for the primitive only] |
| PO-NX-6 | **Canonical encoding.** Canonical catalogue, block splitting, zero padding and length rules; writer determinism for fixed codec implementation/version/configuration. Cross-encoder compressed bytes need not be unique. Parser differential and conformance obligations remain open. | [IMPL] FuzzCatalogue re-encode, forged-content tests; [INTEROP] historical libzstd 15/15; NEMESIS portable review 9/15 byte-exact, 44/44 outcomes. Review remains open. |
| PO-NX-7 | **Leakage statement.** Exactly the items of §5.1 are public, and N is the only content-dependent public value. | Analysis; review |
| PO-NX-8 | **Extraction safety.** No write outside the stage; no visibility before full verification; no replacement; crash leaves inventory-only residue. | [IMPL] Linux; P-1/P-2 for Windows and macOS |
| PO-NX-9 | **Recovery slots preserve FORTRESS AND.** | Study document §4; [COND] |
| PO-NX-10 | **Name-policy determinism.** All conforming implementations accept the same paths and compute identical collision keys. | [INTEROP] exhaustive single-code-point digests, Go and Python; stability policies extend this to strings [COND] |

## 7. Argument sketches (conditional, for the reviewer)

### 7.1 PO-NX-1 (confidentiality)

Hybrid over the following games:
1. replace FK with a uniform value independent of the Core (A1 PO-1…PO-7);
2. `PRK_FK` → `K_meta`, `K_chunk` uniform (HKDF PRF, distinct labels "meta|" and "chunk|");
3. `K_{role,s}` uniform and independent (HKDF-Expand PRF keyed by `K_role`, distinct infos `label ‖ role ‖ u32 s`);
4. each segment is a multi-user AES-GCM instance with unique nonces (§5.3). Apply the GCM privacy bound per key, summed over at most 33 keys.

The catalogue and data are both under step 4. The AAD is public and does not affect privacy.

### 7.2 PO-NX-2 (sequence integrity)

Suppose the reader accepts a sequence (c'_0 … c'_{N'−1}) under Core′.
- By the length equation and the signature (if A-STORE lacks the sender key), Core′ = Core and N′ = N.
- Without the signature step (A-RECIP, A-SENDER holding FK), each accepted c'_i must be a valid GCM ciphertext under `K_{role(i),seg(i)}` with nonce i and `AAD(HH, i, N, role, final)`.
- By GCM INT-CTXT per key, and nonce and AAD uniqueness per i, each c'_i equals the unique sealed c_i, except with forgery probability. Reordering and duplication change i; truncation changes N or `final`; substitution changes HH or the key.

A-RECIP *can* produce new valid ciphertexts, because it holds the keys. That is precisely why sender authenticity (PO-NX-5) is a separate, mandatory signature, and why the reader re-verifies it at the end of the decrypt pass.

### 7.3 PO-NX-6 (canonicality)

Given (tree, pad, compress, codec):
- the catalogue bytes are determined by sorted entries and fixed-width fields;
- M by the catalogue length;
- blocks by the canonical split and the deterministic codec;
- D and N by §6.4;
- padding is all zeros.

The reader enforces the structural rules but does not require the exact compressed byte sequence emitted by one particular encoder. NEMESIS demonstrated two accepted encodings of the same tree with different D. Writer determinism is conditional on the same codec implementation, version and configuration; uniqueness of accepted compressed encodings is withdrawn. PO-NX-6 remains open.

## 8. Evidence summary (this package)

| Area | Evidence | Type |
|---|---|---|
| A1 unchanged (format 4) | Credential suite incl. interop vectors; Python interop 85/85 | [IMPL] [INTEROP] |
| NX2 profile boundary | `profile_nx2_test.go` (all modes, no cross-profile decode, relabel fails Commit) | [IMPL] |
| Round trip, all modes, raw, Padmé, Zstandard | `TestRoundTripAllModes`, `TestZstdRoundTripAllModes` | [IMPL] |
| Attack matrix | 19 public mutations; 8 re-signed content attacks; 20 forged-content cases; 5 forged Zstandard cases | [IMPL] |
| Interop | 44 vectors (15 ok, 8 public, 4 credential, 17 content); KATs; historical libzstd byte-exact writer 15/15; NEMESIS portable 9/15; exhaustive name digests | [INTEROP] |
| Crash, cancel, source change | SIGKILL test; cancellation at every phase; mutation between passes | [IMPL] |
| Fuzzing | Catalogue, frame header, names, full extract stream (signed) | [IMPL] |
| Bounded memory, multi-GB | `evidence/nexus-ii/LARGE.md` | [IMPL], measured |

**Not established:**
- any formal proof (PO-NX-1 … PO-NX-10);
- native Windows and macOS qualification;
- side-channel resistance;
- portable Zstandard dependency qualification;
- production limits.
