# EVA-GALAXY VAULT 1.0 | NEXUS II | MONOLITH
## Streaming authenticated content format: technical specification (laboratory profile NX2)

**Date:** 7 December 2026.
**Status:** this is an engineering specification with a laboratory reference implementation (`research/nexus2`) and an independent Python reader and encoder (`tools/nx2_independent.py`).

- It is **not** an allocated format. The values `EGVXNX02` (container magic) and `0xE5` (Core format byte) are laboratory placeholders.
- ABSOLUTE III remains the authoritative research baseline. Candidate A1 remains CONDITIONAL GO and is used here unchanged.
- No operational credential route uses this format.
- No independent review gate is closed by this document, its code, or its evidence. Q4 is addressed in implementation but **not** closed.

Keywords MUST, MUST NOT, SHOULD and MAY are used in the RFC 2119 sense.

---

## 0. Summary

NX2 encrypts a file tree into one signed archive with these properties:

1. **Bounded memory.** It streams with memory bounded independently of archive size: O(catalogue) + O(1 MiB). There is no size-dependent buffering on either side (§10.4).
2. **A1 keys unchanged.** It uses A1's own content keys. `K_chunk` and `K_meta` from the unchanged A1 schedule seed per-segment AES-256-GCM keys through HKDF-Expand, with role separation (§5).
3. **Literal HH in every chunk.** Every chunk's AAD carries the literal HH: the SHA-256 of the complete canonical Core, including Commit. It also carries the chunk index, the total chunk count N, the role and a final flag (§5.3). This addresses Q4 in implementation; disposition remains with the reviewer.
4. **Exact chunk count fixed before encryption.** A deterministic two-pass plan fixes N before any key exists. A1 binds `ChunkCount` into `contentCtx`, so this is required, not optional (§6).
5. **Encrypted logical metadata.** All logical metadata (names, sizes, digests, policies) lives in an encrypted catalogue under the metadata role key (§7). The public bytes reveal only N (§12.2).
6. **Optional compression.** Zstandard is optional, per canonical 1 MiB block, under a strict RFC 8878 frame profile (§9).
7. **Optional padding.** Padmé padding over the total chunk count is optional and authenticated (§6.4).
8. **Frozen filename policy.** EGV-NAME-1 is a deterministic, frozen, cross-platform filename policy, verified exhaustively across implementations (§8).
9. **Public pass before credentials.** A public signature pass runs before any credential work. Then a decrypt pass with confined staging, and an atomic no-replace publish only after every check. Journalled accounting and read-only recovery inventory follow GUARDIAN policy (§10, §11).

Compression and padding are **OFF by default** (§12.2).

---

## 1. Scope, baselines and non-goals

### 1.1 Baselines (unchanged)

| Baseline | Use in NX2 |
|---|---|
| ABSOLUTE III candidate A1 (EGV-CORE canonical header, slots, Tcom, Commit, PRK_FK, `K_chunk`, `K_meta`, HH) | Used byte-for-byte. Profile `ProfileNX2Lab` changes only the format byte and chunk admission (§3). |
| PERSONAL / QUANTUM / FORTRESS, policy F0 (every slot's type is the mode) | Unchanged. All three modes are tested end to end (§13). |
| VAULT-PW-1 password preparation | Unchanged. EGV-NAME-1 is a separate policy (§8). |
| EGVARC01 sender model (pinned ML-DSA-65, signed statement) | Same model, new statement (§4.4). |
| NEXUS C1 (EGC1LAB1) | Its rules are adopted: Zstandard frame profile, "compress only if strictly smaller", no dictionaries, exact output allocation, padding authenticated and private. Its whole-archive envelope is **not** reused (§9.5). |
| MONOLITH I and II | Literal HH in the AAD, terminal binding, explicit parents, case-fold collisions, digest per file, totals. Refined here (Appendix B). |
| GUARDIAN lifecycle (VJ01 journal, inventory-only recovery, owned residue) | Used for extraction accounting and crash recovery (§11). |

### 1.2 Non-goals

NX2 does not attempt any of the following:
- random access to individual files without authenticating the whole archive;
- appending or in-place editing (every change is a full re-seal under a fresh FK, H-1/AM-1);
- recipient anonymity (RELIC VIII C1);
- hiding the archive's existence, the sender identity, or the size class N;
- deduplication across archives;
- preserving timestamps, permissions, ownership, extended attributes, links or special files.

The last point is deliberate. Section 7.4 explains why, and how a later catalogue version could add it.

---

## 2. Notation

- `‖` is concatenation. Integers are unsigned big-endian unless stated otherwise. `u8`/`u16`/`u32`/`u64` are 1/2/4/8 bytes.
- `SHA-256`, `HKDF-Extract/Expand` (RFC 5869, SHA-256) and `AES-256-GCM` (NIST SP 800-38D, 96-bit nonce, 128-bit tag).
- `ML-DSA-65` follows FIPS 204, deterministic signing, with a context string.
- `C = 65536` (chunk plaintext bytes), `B = 1048576` (logical block bytes), `N` (chunk count), `M` (metadata chunk count).

---

## 3. Credential Core: profile NX2 (A1 unchanged)

The Core is A1's canonical header (`CREDENTIAL-CORE-LAB-04.md`). NX2 differs from format 4 **only** in the following:

| Field | Format 4 (AEGIS-LAB-01) | NX2 laboratory profile |
|---|---|---|
| format byte (offset 8) | `4` | `0xE5` (placeholder; final value allocated at review) |
| `ChunkBytes` | 1048576 | 65536 (`C`) |
| `ChunkCount` | ≤ 128 | exact `N`, 2 ≤ N ≤ 33 × 2^16 in the 2.0 capacity candidate (the field allows 2^32−1) |

These are unchanged formulas:
- `slotInfo`, `slotCtx`, `KS`, `Kenc`, `Tcom`, the wrap, `CoreFull` and `Commit`;
- `PRK_FK = Extract("EGVAULT FK v2", FK)`;
- `contentCtx = SHA-256("EGVAULT content v2|" ‖ suite ‖ "|" ‖ archiveID ‖ u32 ChunkBytes ‖ u32 ChunkCount)`;
- `K_chunk = Expand(PRK_FK, "chunk|" ‖ contentCtx)` and `K_meta = Expand(PRK_FK, "meta|" ‖ contentCtx)`;
- `HH = SHA-256(Core ‖ Commit)`.

**Consequences:**
- `CoreFull` covers the format byte. A format-4 Core relabelled `0xE5` fails Commit (test `TestNX2ProfileAdmission`).
- A decoder accepts exactly one profile. There is no version negotiation (§14).
- `ChunkCount` is inside `contentCtx`, so `K_chunk` and `K_meta` depend on N. **The exact N must be known before the sealer is created** (§6).
- `PreviousManifest`: for an NX2 revision > 1 the value SHOULD be `SHA-256("EGV-NX2-LAB manifest|" ‖ HH_prev ‖ streamDigest_prev)`. That is a public chaining value which reveals nothing about the previous content. The laboratory writes revision 1 only, and this definition is review item **R-6**.

---

## 4. Container `EGVXNX02`

### 4.1 Layout

```
offset  size                field
0       8                   magic "EGVXNX02"                     (placeholder)
8       4                   core_len u32                         105 ≤ core_len ≤ MaxHeaderBytes
12      core_len            Core (profile NX2, §3)
12+cl   N × 65552           chunks: AES-256-GCM(65536-byte plaintext) ‖ 16-byte tag
…       1952                sender public key (ML-DSA-65)
…       3309                signature (ML-DSA-65, context "EVA-GALAXY VAULT NX2 LAB 01")
```

### 4.2 Exact length

```
|archive| = 12 + core_len + N·65552 + 5261
```

A reader MUST reject any other length before reading chunks (class P). This single equation rejects every truncation, extension, dropped or added chunk, and trailing data.

### 4.3 No per-chunk framing

All chunks have the same size and their indices are implicit. There are no public per-record lengths, so nothing about file boundaries, block sizes or compression is visible per chunk (§12.2).

### 4.4 Signature statement

```
streamDigest = SHA-256("EGV-NX2-LAB stream|" ‖ chunk_0 ‖ … ‖ chunk_{N−1})      (ciphertext)
Statement    = "EVA-GALAXY VAULT/nx2-statement/lab1\x00" ‖ u32 core_len ‖ Core ‖ u32 N ‖ streamDigest
signature    = ML-DSA-65.SignDeterministic(sk_sender, Statement, ctx = "EVA-GALAXY VAULT NX2 LAB 01")
```

The sender public key MUST equal the reader's pinned key byte for byte. This is the sender policy from EGVARC01. The signature authenticates the **sender**. Chunk AEAD alone cannot do that, because anyone who can open the archive knows FK and could re-encrypt. The signature is mandatory. An unsigned NX2 archive does not exist.

---

## 5. Keys, nonces and AAD

### 5.1 Roles

| Role | Byte | Chunks | Role key (from A1) |
|---|---|---|---|
| metadata | `'M'` (0x4D) | `0 … M−1` | `K_meta` |
| data | `'D'` (0x44) | `M … N−1` | `K_chunk` |

Chunk 0 is always a metadata chunk. M is learned from chunk 0's authenticated plaintext (§7.1).

### 5.2 Segment keys

```
segment(i)      = floor(i / 65536)                     (65536 chunks = 4 GiB plaintext per key)
K_{role,s}      = HKDF-Expand(PRK = K_role, info = "EGV-NX2-LAB key|" ‖ role ‖ u32 s, L = 32)
```

- `K_meta` and `K_chunk` are used **only** as HKDF PRKs, never directly as AEAD keys.
- A1 already gives one fresh pair per seal (fresh FK, AM-1). Segmenting limits the data encrypted under any single AES-GCM key (§12.4).
- Metadata uses segment 0 only (M ≤ 256).

### 5.3 Nonce and AAD

```
nonce_i = 0x00000000 ‖ u64 i
AAD_i   = "EGV-NX2-LAB chunk|" ‖ HH ‖ u64 i ‖ u32 N ‖ role ‖ final      final = 1 iff i = N−1
ct_i    = AES-256-GCM.Seal(K_{role(i),segment(i)}, nonce_i, P_i, AAD_i)   |P_i| = 65536
```

**Nonce uniqueness.**
- A key is used only for chunks of one archive (fresh FK), one role and one segment.
- Within that set, `i` is unique, so each (key, nonce) pair is used exactly once.
- This holds even under implementation bugs that repeat a segment key across roles, because the index is still unique per archive.

**Binding.**
- `HH` is literal in every chunk's AAD. A change to any Core byte, including slots, Commit, `ChunkCount` and revision, invalidates every chunk.
- `i` prevents reordering and duplication.
- `N` and `final` prevent truncation, even in a hypothetical reader that skipped the length check of §4.2.
- `role` prevents metadata/data substitution, together with the role-separated keys.
- Cross-archive substitution fails on both HH and the key.

The construction is the established STREAM / "online AE with index and final flag" pattern (Hoang–Reyhanitabar–Rogaway–Vizár, CRYPTO 2015). It is the same pattern as age and Tink streaming AEAD. N is additionally fixed in the authenticated header.

---

## 6. Planning, the chunk-count equation and padding

### 6.1 Why two passes

A1 derives `K_chunk` and `K_meta` from `contentCtx`, which includes `ChunkCount`. The sealer computes them on creation, before Commit and HH exist. Every chunk's AAD needs HH. So, without changing A1:
1. N must be exact before the sealer is created;
2. the Core must be final (Commit computed) before the first chunk is sealed.

Single-pass alternatives would all modify A1 or weaken binding. These include STREAM with an unknown count, plaintext staging, or a count trailer outside `contentCtx`. They were therefore rejected (Appendix A).

### 6.2 Pass 1 (plan): no key exists

1. Take an immutable source snapshot (§6.5) and sort entries by path bytes.
2. Validate every name (§8), parent and collision.
3. For each file, read exactly `size` bytes and then EOF, in canonical blocks of `min(B, remaining)`.
   - Hash the logical content with SHA-256.
   - Encode each block (§9), recording `encoded = Σ (9 + |body|)`.
4. Build the catalogue (§7) and set `M = ceil(|catalogue| / C)`, with 1 ≤ M ≤ 256.
5. Set `D = Σ encoded` and compute N (§6.4). Require 2 ≤ N ≤ the profile limit.

### 6.3 Pass 2 (seal)

1. `NewSealer(…, ChunkCount = N, Profile = NX2)`. This is A1 unchanged: fresh FK, archive ID, slots.
2. `CapsuleKeys()` gives `(K_chunk, K_meta)`. This is issued once (A1 schedule lifecycle).
3. `Finish()` computes Commit and destroys FK. Then compute HH and write the magic, `core_len` and Core.
4. Stream the plaintext `catalogue ‖ 0-fill to M·C ‖ data section ‖ 0-fill to N·C` through the chunk sealer (§5). The data section is each file's canonical blocks, re-read and re-encoded.
5. Each file's re-computed digest and encoded length MUST equal the plan. Otherwise abort with `ErrSource`. That catches a source that changed between passes or a non-deterministic codec.
6. Sign (§4.4) and append the trailer.
7. The output is written to a private temporary file, synced, then **renamed into place without replacement** (`CreateFile`) and the parent is synced. A publication followed by a failed parent sync is reported as incomplete, never durable success.

### 6.4 Chunk-count equation (canonical N)

```
dataMin = max(1, ceil(D / C))
Nmin    = M + dataMin
N       = Nmin                if pad = 0 (none)
N       = Padmé(Nmin)         if pad = 1 (PADMÉ-1)
```

Padmé (Nikitin et al., PETS 2019) works on the chunk count:

```
E = ⌊log2 L⌋,  S = ⌊log2 E⌋ + 1,  mask = 2^(E−S) − 1,  Padmé(L) = (L + mask) & ~mask    (L ≥ 2; Padmé(0)=0, Padmé(1)=1)
```

- A reader MUST recompute N from the authenticated `(M, D, pad)` and require equality with the Core's `ChunkCount`.
- Every byte after the data section MUST be zero, and so must every byte after the catalogue in the metadata section.
- The archive length is therefore a function of `(core_len, M, D, pad)` only. This determines N for a given encoded D and policy. Compressed D can vary across conforming encoders and versions; uniqueness of the accepted encoding is not claimed (PO-NX-6 remains open).

### 6.5 Source snapshot contract

The writer requires an immutable snapshot. The laboratory `Source` interface has two reference implementations: memory, and a test generator. For a filesystem source, the production writer MUST:
- open files with no-follow semantics;
- refuse links, devices, FIFOs, sockets, reparse points and alternate streams;
- record each file's identity and size in pass 1 and re-check them in pass 2.

Content changes between passes are caught by the per-file digest equality (§6.3 step 5). That check fails closed and is not a security boundary against a hostile local writer.

---

## 7. Encrypted catalogue (logical metadata)

### 7.1 Encoding

The catalogue is the plaintext of chunks `0 … M−1`, zero-filled to `M·C`.

```
0   8   magic "EGVNX2CT"
8   1   catalogue version = 1
9   1   name policy       = 1 (EGV-NAME-1)
10  1   pad policy        ∈ {0 none, 1 PADMÉ-1}
11  1   compress policy   ∈ {0 none, 1 Zstandard allowed}
12  4   M                 1 ≤ M ≤ 256
16  4   E entry count     ≤ 16384
20  8   L total logical bytes
28  8   D data-section bytes (exact, before padding)
36  4   catalogue length  (M−1)·C < length ≤ M·C
40  …   E entries
```

Each entry is laid out as follows:

```
u8 kind (1 directory, 2 file) ‖ u8 flags (MUST be 0) ‖ u16 path length (1..1024) ‖ path (UTF-8)
file only: u64 logical size ‖ u64 encoded length ‖ 32-byte SHA-256(logical content)
```

### 7.2 Data section

For each file entry, in catalogue order, the data section holds `ceil(size/B)` blocks:

```
u8 codec (0 raw, 1 Zstandard) ‖ u32 logical length ‖ u32 encoded length ‖ body
```

- **Canonical split.** The logical length of a file's j-th block MUST be `min(B, remaining)`.
- **Raw blocks.** The encoded length MUST equal the logical length.
- **Zstandard blocks.** They are allowed only if compress policy = 1. The encoded length must satisfy `1 ≤ encoded < logical`, and the body must pass §9.2.
- **Empty files.** An empty file has no blocks.
- **Totals.** `Σ (9 + encoded)` over a file MUST equal the entry's encoded length.

### 7.3 Validation rules

The planner and the reader apply the same rules:
- the policy bytes are known values, and flags are 0;
- E ≤ 16384;
- every path passes EGV-NAME-1 (§8);
- paths are **strictly increasing in byte order**, which makes them unique and puts parents before children;
- collision keys are pairwise distinct;
- every parent path exists **exactly**, as a directory entry;
- directory entries carry zero size, zero encoded length and a zero digest;
- for every file, `encoded` lies in `[9k + size, 9k + size]` for raw-only archives, or in `[10k, 9k + size]` when compression is allowed, where `k = ceil(size/B)`;
- the sums equal L and D, with overflow rejected;
- the catalogue length equals the parsed length exactly, and the metadata padding is zero;
- the N equation holds (§6.4).

The catalogue MUST be fully validated **before** any staging or decompression. That lets quotas be applied to the authenticated, declared totals (§11.2).

### 7.4 Deliberately absent metadata

Timestamps, permissions, owners, ACLs and extended attributes are **not** stored. Each is a privacy leak (timestamps especially), a cross-platform ambiguity, or an extraction hazard (setuid bits, ACLs). Extracted files are created `0600` and directories `0700`. A future catalogue version MAY add an optional, sanitised attribute record. That requires a new catalogue version byte, never reinterpretation of flags.

---

## 8. EGV-NAME-1: deterministic filename policy

### 8.1 Character table (frozen)

A component character MUST meet all of the following:
- it is assigned in **Unicode 15.1.0** (the version frozen for VAULT-PW-1);
- its General_Category is not Cc, Cf, Cs, Co, Cn, Zl, Zp or Zs, with U+0020 SPACE as the only Zs allowed;
- it is not `/ \ : * ? " < > |`.

The table is `research/nexus2/egv-name-1-unicode-15.1.json`: 149,616 code points in 720 ranges, generated by `tools/gen_name_policy.py`. All implementations read it, so the table, not each library's Unicode version, defines acceptance.

### 8.2 Path rules

All rules reject; nothing is rewritten. A path is accepted only if:
- it is strict UTF-8, at most 1024 bytes, and in NFC (`IsNormal`, not normalised);
- it is a `/`-separated list of at most 64 components;
- each component is non-empty, not `.` or `..`, and at most 255 bytes (so at most 255 UTF-16 units);
- each component has no leading space, no trailing space and no trailing dot;
- each component has no `~` followed by an ASCII digit (8.3 short-name aliases);
- each component's base passes the device-name check. The base is the collision key of the component up to its first `.`, with trailing spaces removed. It MUST NOT be `con`, `prn`, `aux`, `nul`, `conin$`, `conout$`, `clock$`, or `com`/`lpt` followed by one of `0–9 ¹ ² ³`.

### 8.3 Collision key

```
key(s) = NFD( toCasefold( NFD(s) ) )          (Unicode §3.13 D145; toCasefold = CaseFolding.txt status C+F)
```

Two paths collide iff their keys are equal. Implementations MUST use CaseFolding.txt semantics.

**Interoperability finding (fixed).** `golang.org/x/text/cases.Fold` folds Cherokee to the *lowercase* block (U+AB70–U+ABBF, U+13F8–U+13FD). CaseFolding.txt, since Unicode 8.0, folds to the *uppercase* block (U+13A0–U+13F5). The equivalence classes are identical but the key bytes differ. The Go reference applies the standard mapping explicitly (`cherokeeFold`).

**Exhaustive agreement.** The table records `fold_digest` and `nfc_digest`, SHA-256 over every allowed code point's key and NFC form. Go (x/text, Unicode 17 tables) and Python (`unicodedata` 15.1) reproduce both digests. Unicode's normalisation and case-folding stability policies extend this agreement to strings of allowed code points.

### 8.4 Platform residue (native qualification required)

- **Windows.** Short names can still collide with *other existing* names. Extraction creates exclusively in a fresh staging directory, so any unpredicted collision fails closed.
- **macOS.** APFS is normalisation-insensitive. NFC plus collision keys make that harmless.
- **Long paths.** Combined destination and path length limits (`MAX_PATH`, `PATH_MAX`) are checked at extraction. Windows requires `\\?\` long-path handling.
- **Case sensitivity.** Case-sensitive directories on Windows and NTFS's own upcase table are covered by the stricter collision key.

---

## 9. Zstandard (optional)

### 9.1 Policy

- Compression is a per-archive policy byte (§7.1). It is **off by default**.
- With compression on, each canonical block is compressed independently. There is no shared window or dictionary across blocks or files, so there is no cross-file compression context (§12.2).
- A block is stored compressed only if the frame is **strictly smaller** than the logical block (C1 rule). Otherwise it is stored raw.

### 9.2 Frame profile

The reader checks the profile before invoking any decoder (RFC 8878 §3.1.1):
- Zstandard frame magic `0xFD2FB528`. Skippable frames are rejected.
- Frame_Header_Descriptor: Unused bit (4), Reserved bit (3), Content_Checksum_flag (2) and Dictionary_ID_flag (1–0) are all zero.
- Frame_Content_Size is present and equals the block's logical length.
- The window size is at most 1 MiB. That is the Window_Descriptor value, or FCS when Single_Segment is set.
- The decoder must see exactly one frame consuming exactly the body (`ZSTD_findFrameCompressedSize`), with `windowLogMax = 20`, into a buffer of **exactly** the logical length. It must produce exactly that many bytes.

### 9.3 Resource bounds

- Decompressed output per block is at most 1 MiB.
- Total logical output is the catalogue's L, which is authenticated and quota-checked before any decoding (§11.2). A "decompression bomb" therefore cannot exceed what the authenticated catalogue declared and the local quota admitted.
- Decoder memory is O(window) ≤ about 1.1 MiB.

### 9.4 Implementation

The laboratory uses libzstd through cgo (build tag `nx2zstd`), with the stable API only and level 3. Without the tag, an archive that declares compression is rejected with `ErrCodec` before any file data is staged.

Portable dependency selection is open item **D-1**: a pure-Go decoder such as `klauspost/compress/zstd`, after licence, advisory and supply-chain review, or a reviewed pinned libzstd. Determinism of the encoder between passes is checked, not assumed (§6.3).

### 9.5 Relation to NEXUS C1

C1's EGC1LAB1 envelope was a whole-entry container inside an ordinary file. NX2 does not reuse it, because the codec, the lengths and the padding move into the authenticated catalogue and block headers, as C1's own review notes required. C1's frame rules, the strictly-smaller rule, no dictionaries, and exact allocation are adopted unchanged.

---

## 10. Reading

### 10.1 Public pass (class P, no credential work)

1. The file must be a regular, stable file of length S. Read the magic, `core_len` and Core, and `DecodeProfile(NX2)`. Require `ChunkBytes = C` and 2 ≤ N ≤ the limit.
2. Require `S = 12 + core_len + N·65552 + 5261` exactly.
3. Stream every chunk into `streamDigest`. Require the trailer key to equal the pin, verify the signature, and require EOF.

Any failure is `ErrPublic`. Cancellation is `ErrCancelled` and is **never** reported as tampering (lesson from the Prototype.8 check).

### 10.2 Credential pass (A1 unchanged)

This is A1's `Admit`, `CheckEncapsulations`, then `OpenLab` on the shared limiter. It yields `ErrAdmission` (class P) or `ErrCredential` (class C), exactly as in format 4. Then `CapsuleKeys()` gives `(K_chunk, K_meta)`.

### 10.3 Decrypt pass

1. Re-check file identity (device/inode, size, mtime), then seek to 0. Re-read the head and require the same Core bytes.
2. Open chunk 0 (role M) and parse the fixed catalogue prefix to get M, with 1 ≤ M < N. Open chunks 1…M−1. **Fully parse and validate** the catalogue (§7.3), including the N equation and the metadata padding.
3. If compression is declared and no codec is present, return `ErrCodec`.
4. Call **`admit(catalogue)`**. This applies local quotas to the authenticated L and E, writes the journal Begin with the exact declared charge, and creates the stage (§11). **No staging exists before this point.**
5. For each entry in order: create the directory, or stream the file's blocks. For each block, check the canonical split, codec, lengths and frame profile, decode into the exact buffer, hash, and write to the stage. At the end of each file, require the encoded length and the SHA-256 digest to match.
6. All remaining data-section bytes must be zero, and all N chunks must have been consumed.
7. The trailer bytes must equal the public-pass trailer. The recomputed `streamDigest` must equal the public-pass digest. Re-verify the signature, then require EOF.
8. Only now return success. The caller publishes (§11.4).

Any failure calls `Stage.Abort` and returns `ErrContent`, `ErrCodec`, `ErrStage` or `ErrCancelled`. Nothing is published.

### 10.4 Memory bound

Peak memory is independent of archive size:

| Component | Bound |
|---|---|
| ciphertext and plaintext chunk buffers | 2 × 64 KiB |
| encoded and decoded block buffers | 2 × 1 MiB |
| catalogue, plus parse maps | ≤ 16 MiB, plus O(Σ path bytes) ≤ about 3 × 16 MiB |
| zstd decoder | about 1.1 MiB |
| AEAD key cache | ≤ 5 entries |

The writer is symmetric: block buffers, catalogue, and one chunk buffer. Measured results are in `evidence/nexus-ii/`.

---

## 11. Transactional extraction and crash recovery (GUARDIAN lifecycle)

### 11.1 Assumptions

The destination parent is a private, stable directory owned by the user. The journal is single-owner (VJ01 semantics). These are the same assumptions as NEXUS and GUARDIAN; they are not new trust.

### 11.2 Admission

Admission runs on the authenticated catalogue, before staging:
- local `MaxLogical` and `MaxEntries` checks;
- free space (production: GUARDIAN `space` gate);
- `journal.Begin(id, L + 4096·(E+1))`.

The journal records **no paths, names, keys or credentials**.

### 11.3 Confined staging

- The stage is created at `parent/.eva-nx2-stage-<hex id>`, mode 0700, with an exclusive `mkdir`.
- All operations go through `os.Root`, which refuses `..` and symlink escapes.
- Directories are created with `Mkdir`, which fails if the path exists. Files are created `O_CREATE|O_EXCL`, mode 0600.
- Each file is fsynced at EndFile.
- A collision the name policy did not predict (for example, a filesystem alias) fails closed.

### 11.4 Publication

Publication happens only after §10.3 succeeds:
1. fsync the stage directory;
2. **rename without replacement**;
3. fsync the parent.

The no-replace rename is platform-specific:

| Platform | Primitive | Laboratory status |
|---|---|---|
| Linux | `renameat2(RENAME_NOREPLACE)` | implemented |
| Windows | `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING` | implemented, native qualification outstanding |
| macOS | `renamex_np(RENAME_EXCL)` | implemented, native qualification outstanding |

Linux, Windows and macOS implement no-replace primitives (`NoReplaceAtomic = true` in code); this does not establish native durability or qualify Windows/macOS. Other platforms refuse publication.

Archive creation uses a private temporary file, fsync, then the platform no-replace rename and parent sync.

### 11.5 Outcomes

| Event | Destination | Stage | Journal |
|---|---|---|---|
| success | complete tree | renamed into place | `Finish(clean)` |
| failure, Abort succeeded | absent | removed (owned) | `Finish(clean)` |
| failure, Abort failed | absent | residue reported | `Finish(retain)` |
| cancellation | absent | removed | `ErrCancelled` |
| crash (SIGKILL) | absent | residue `.eva-nx2-stage-<id>` | pending (conservatively retained) |

### 11.6 Recovery

`RecoveryInventory(parent)` is **read-only**. It lists `.eva-nx2-stage-<id>` directories (linked to journal IDs) and `.eva-nx2-write-*` temporaries, and never deletes anything. The owner decides, then `Reconcile` changes accounting only. This is the GUARDIAN policy.

Re-extraction after a crash succeeds and leaves the residue untouched (`TestCrashDuringExtraction`).

The crash window between the rename and `Finish` leaves a pending journal entry with a complete destination. A **publish-intent** record type (proposed VJ02) would let recovery distinguish "published" from "never staged". It is open item **R-5**.

---

## 12. Security

Section 12 is a summary. The full analysis is in `review/NEXUS-II-SECURITY-ANALYSIS.md`.

### 12.1 Detection matrix

| Attack | Primary detection | Independent second detection | Evidence |
|---|---|---|---|
| truncation (any length) | §4.2 exact length (P) | N and final in AAD; signature | `TestAttackMatrixPublicPass`; vectors `public-truncated`, `public-drop-last-chunk` |
| incomplete archive (writer crash) | §4.2 (P) | signature absent | same; `CreateFile` never publishes partial output |
| reordering | index in nonce and AAD | signature | `TestAttackMatrixContentLayer` (re-signed); vector `content-reorder` |
| duplication | index in nonce and AAD | signature | same; `content-duplicate` |
| substitution, other archive | HH in AAD and different keys | signature | `cross-archive chunk`, `content-cross-archive` |
| substitution, role | role key and role in AAD | catalogue grammar | `meta chunk as data`, `content-meta-as-data` |
| header swap or edit | signature (P); Commit (C) | HH in every AAD | `cross-archive core swap`, `public-core-bit` |
| trailing data or extension | §4.2 (P) | — | `public-trailing` |
| content forgery by a key holder | signature (P) | — | re-sign tests require the *sender* key |
| non-canonical content by the sender | §6.4, §7.3, §9.2 (content class) | — | `TestForgedContentRejected` (20 cases), 17 negative vectors |

### 12.2 Leakage (summary)

- **Public:**
  - the sender public key;
  - the Core: mode, slot count, Argon2id parameters, recipient fingerprints (QUANTUM/FORTRESS), revision, previous-manifest chain value, archive ID;
  - N, and hence the archive length.
- **Hidden:** names, entry count, structure, per-file sizes, M, compression choices and block boundaries.
- **N reveals:**
  - D to within 64 KiB with padding off;
  - D's Padmé class with padding on (at most about 11% overhead; for N in [2^E, 2^(E+1)) there are at most 2^(⌊log2 E⌋+1) distinct values).
- **Compression:** with compression on, N depends on compressibility. An adversary who controls part of a file and observes N across repeated seals of otherwise-secret content in the **same 1 MiB block** has a CRIME-style length oracle. Blocks are independent, so the oracle cannot reach other blocks or files. Encoder implementation/version may also be inferred statistically through D/N. Compression therefore stays OFF by default, and enabling it MUST be an explicit, informed user choice (review item R-2).
- **Not addressed:** timing (Argon2id, decapsulation, decompression and I/O are not constant-time) and access patterns. No side-channel claim is made.

### 12.3 Error classes

Callers MUST NOT branch on anything finer than these classes:

| Class | Meaning | Credential work done? | Staging? |
|---|---|---|---|
| `ErrPublic` | structure, length, sender, signature | no | no |
| `credential.ErrAdmission` | public A1 admission | no | no |
| `credential.ErrCredential` | A1 class C | yes | no |
| `ErrCodec` | compression declared, no codec | yes | no |
| `ErrContent` | authenticated content invalid | yes | aborted |
| `ErrStage` | filesystem, quota, publication | yes | aborted or residue |
| `ErrCancelled` | cooperative cancellation | any | aborted |

### 12.4 AES-GCM usage bounds

- **Per key:** at most 65536 chunks of 4096 blocks, so about 2^28 AES blocks. The multi-user nonce-respecting GCM privacy advantage is about σ²/2^129, which is about 2^−73 per key.
- **Integrity:** about q·(ℓ+1)/2^128 per forgery attempt, with ℓ = 2^12.
- **2.0 capacity candidate maximum:** 33 × 2^16 chunks means at most 34 role/segment keys per archive. Per-key usage remains unchanged. The enlarged admission envelope requires independent review and full-size qualification.

These are **conditional** arguments over the standard GCM analyses (McGrew–Viega; Bellare–Tackmann 2016; Luykx–Paterson). They are not a proof for this composition (PO-NX-1).

---

## 13. Interoperability requirements and vectors

- A conforming implementation MUST reproduce every vector in `evidence/nexus-ii/vectors/`. That covers:
  - 44 signed archives: all three modes, raw, Padmé, Zstandard, edge cases, and 28 negatives with expected error classes;
  - known-answer tables for segment keys, AAD, nonce, Padmé, names and keys, and the fixture catalogue;
  - the EGV-NAME-1 exhaustive digests.
- A conforming **writer** must reproduce bytes for fixed tree, policies, Core, keys and the same deterministic codec implementation, version and configuration. AES-GCM is deterministic given key, nonce and AAD. Conforming compressed frames from other encoders may differ.
- `tools/nx2_independent.py` was written from this specification. It meets both requirements:
  - every vector's outcome matches;
  - 15 of 15 valid archives re-encode byte-exactly, including Zstandard archives with the same libzstd version and level.
- Compressed-stream byte equality holds only for the same codec implementation and level. Cross-codec interop requires only **decoding** equality.

---

## 14. Compatibility, migration and versioning

**No negotiation.** A reader for one (container magic, Core format byte) pair rejects every other pair:
- a format-4 reader rejects `0xE5`, and an NX2 reader rejects format 4 (tested in Go and Python);
- unknown catalogue version, name policy, pad policy, compress policy or codec values are rejected;
- new behaviour requires new values, never reinterpretation of existing ones.

**Allocation.** At review, the owner allocates final values. The proposal is Core format **5** and container magic **`EGVARC02`**. Changing the placeholders is a mechanical edit plus regenerated vectors. No laboratory archive is valid under the final values.

**Migration from EGVARC01 (format 4) to NX2:**
1. open and verify the old archive with the existing path;
2. restore it into a private stage;
3. plan and seal a **new** NX2 archive under a **fresh FK** (AM-1, H-1; never re-wrap);
4. verify the new archive with an independent full read;
5. only then may the user remove the old archive.

Revision chaining follows §3 and R-6. Downgrade from NX2 to format 4 is the same procedure in reverse. It is subject to format 4's 128 MiB laboratory limit.

**Coexistence.** EGVARC01 remains the shipped laboratory container until review. NX2 lives only in `research/nexus2`, and no shipped binary imports it.

---

## 15. Open items (this specification)

| ID | Item |
|---|---|
| R-1 | Independent review of the complete construction (PO-NX-1 … PO-NX-10) |
| R-2 | Compression enablement policy and UI wording (leakage, §12.2) |
| R-3 | Padding default (PADMÉ-1 recommended on whenever compression is on) |
| R-4 | Production limits: N, E, M, path depth, per-archive and per-operation quotas |
| R-5 | Journal publish-intent record (VJ02) |
| R-6 | `PreviousManifest` definition for NX2 revisions |
| R-7 | Final allocation of the format byte and container magic |
| D-1 | Portable Zstandard dependency selection and qualification |
| P-1 | Native no-replace publication and path handling on Windows and macOS (M4) |
| P-2 | Native filesystem qualification: case and normalisation, short names, long paths, reparse points |
| Q4 | Disposition of H-1 versus H-2 with the literal-HH evidence (unchanged ownership: reviewer) |

---

## Appendix A: rejected alternatives

| Alternative | Reason for rejection |
|---|---|
| STREAM with unknown N (count only in a trailer) | Needs `ChunkCount` outside `contentCtx`, so it changes A1. |
| Plaintext staging to disk before sealing | Puts plaintext on disk. |
| Per-file public records (MONOLITH I 12-byte prefix) | Leaks file boundaries and sizes. Fixed chunks leak only N. |
| Per-chunk HKDF keys with a zero nonce | Equivalent security, about 2^20 HKDF calls per 64 GiB. Segment keys plus index nonces are simpler and standard. |
| Bucket padding per file (C1 4 KiB) | Irrelevant once file boundaries are hidden. Total-size Padmé is the meaningful control. |
| Long-window or dictionary Zstandard | Cross-block context widens the compression oracle and the decoder memory. |
| NFKC or NFKC_Casefold collision key | Stricter than any filesystem, and rejects legitimate names. D145 matches filesystem behaviour. |
| Storing timestamps and permissions | Leakage and extraction hazards (§7.4). |

## Appendix B: changes from MONOLITH I and II

| MONOLITH | NX2 |
|---|---|
| Variable frames with a 12-byte public prefix (index, length) | Fixed 65552-byte chunks, no public prefix, length equation §4.2 |
| AAD `"EGV-MONOLITH-LAB-AAD-1|" ‖ HH ‖ prefix` | AAD `label ‖ HH ‖ index ‖ N ‖ role ‖ final` |
| Interleaved record kinds 1–5 | Catalogue first (§7), then a pure block stream (§7.2) |
| Archive-end record with totals | Totals and N equation in the catalogue; zero padding verified |
| Public fixture keys and indexed nonces (explicitly not a key schedule) | A1 `K_meta`/`K_chunk` → HKDF role/segment keys (§5) |
| NFC(fold(·)) via x/text | D145 with CaseFolding.txt (Cherokee corrected), frozen Unicode 15.1 table |
