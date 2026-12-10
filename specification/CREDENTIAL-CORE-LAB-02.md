# EGV-CORE format 2, suite 1 | Laboratory credential Core

**WITHDRAWN** (TRINITY III): this format was not ABSOLUTE III candidate A1. Superseded by CREDENTIAL-CORE-LAB-04.md. Retained as history only.


OPERATION TRINITY II, 7 December 2026. Supersedes CREDENTIAL-HEADER-LAB-01.md (EGV-CRED v1). Laboratory candidate for independent professional review. **Not** an approved format, operational credential route or closed gate. K3, K5, K6, K9, A1–A9 and AC-1…AC-17 remain OPEN. Implementation: `internal/credential`. Independent implementation: `tools/vault_independent.py`. Shared limits: `internal/credential/limits-lab-02.json`.

## 1. Suite 1 (pinned)

| Function | Exact choice |
|---|---|
| Password KDF | Argon2id, RFC 9106, version 0x13. Admitted profiles only: memory 65536, 131072 or 262144 KiB; 3 passes; 4 lanes; 16-byte salt; 32-byte output |
| Recipient KEM | HPKE RFC 9180 **base mode**, KEM 0x647A MLKEM768-X25519 (X-Wing, draft-ietf-hpke-pq as implemented by Go 1.27.4 `crypto/hpke`), KDF 0x0001 HKDF-SHA256, AEAD 0x0002 AES-256-GCM. Used for **export only**; the HPKE AEAD never encrypts. 32-byte private seed, 1216-byte public key, 1120-byte encapsulation |
| KDF | HKDF-SHA256 (RFC 5869) |
| Key wrap | AES-256-GCM, random 96-bit nonce, 128-bit tag |
| Hash | SHA-256 |

No fallback, negotiation or alternative suite exists. Any other version or suite byte is rejected.

## 2. Encoding (big-endian; offsets in bytes)

```
off  len   field
0    8     magic "EGV-CORE"
8    1     format_version = 2
9    1     suite = 1
10   1     mode: 1 PERSONAL | 2 QUANTUM | 3 FORTRESS
11   32    archive_id (random per seal)
43   8     revision
51   32    previous_manifest (all zero iff revision = 0)
83   4     chunk_bytes (must be 1,048,576)
87   4     max_chunks (1..65,536)
91   1     n = slot count (1..8)
92   …     n slots, all of type = mode
end-32 32  archive_commitment C
```

Slot layouts (`type` byte first; all slots identical in shape):

| Mode | Fields | Bytes |
|---|---|---|
| PERSONAL (1) | type 1 ‖ memory_kib 4 ‖ passes 4 ‖ lanes 1 ‖ salt 16 ‖ T 32 ‖ wrapped 60 | **118** |
| QUANTUM (2) | type 1 ‖ enc 1120 ‖ T 32 ‖ wrapped 60 | **1213** |
| FORTRESS (3) | type 1 ‖ memory_kib 4 ‖ passes 4 ‖ lanes 1 ‖ salt 16 ‖ enc 1120 ‖ T 32 ‖ wrapped 60 | **1238** |

`wrapped = nonce(12) ‖ AES-256-GCM ciphertext of the 32-byte file key (32) ‖ tag (16)`.

**Exact canonical length: `92 + n × slot_bytes(mode) + 32`.** Maximum 10,028 bytes (FORTRESS, n = 8). A decoder must reject any other length, trailing bytes, unknown version/suite/mode, `n` outside 1..8 and any slot whose type differs from the mode, before allocating anything beyond the input.

### Erratum to LAB-01

CREDENTIAL-HEADER-LAB-01.md stated the v1 length as `44 + 85·n + 32`. The v1 fixed part was 8 + 1 + 1 + 32 + 1 = **43** bytes, so the correct v1 length was **`43 + 85·n + 32` = `75 + 85·n`**. The v1 Go and Python code both used 43; only the document was wrong. v1 is superseded.

## 3. Derivations and dependency graph

All labels are byte strings ending in NUL and registered once:

```
D_base   = SHA-256("EVA-GALAXY VAULT/core-base/v2\0"   ‖ bytes[0..90])          # all prefix fields except n
D_params = SHA-256("EVA-GALAXY VAULT/core-params/v2\0" ‖ D_base ‖ n ‖ desc_0 ‖ … ‖ desc_{n-1})
           desc_i = type ‖ [argon params ‖ salt] ‖ [enc]                         # public slot descriptor
ctx_i    = SHA-256("EVA-GALAXY VAULT/slot-context/v2\0" ‖ D_params ‖ u8(i))

P_i      = Argon2id(prepared_password, salt_i, passes_i, memory_i, lanes_i, 32)        # PERSONAL, FORTRESS
info_i   = "EVA-GALAXY VAULT/quantum-info/v2\0" ‖ D_base ‖ u8(i)                         # HPKE info
Q_i      = HPKE.Export(SetupBaseR(enc_i, sk, info_i), "EVA-GALAXY VAULT/quantum-export/v2\0" ‖ ctx_i, 32)

K_i      = P_i                                                         (PERSONAL)
         = Q_i                                                         (QUANTUM)
         = HKDF(ikm = P_i ‖ Q_i, salt = ctx_i, info = "EVA-GALAXY VAULT/fortress-and/v2\0")   (FORTRESS)

W_i      = HKDF(ikm = K_i, salt = ctx_i, info = "EVA-GALAXY VAULT/slot-wrap-key/v2\0")
T_i      = HKDF(ikm = K_i, salt = ctx_i, info = "EVA-GALAXY VAULT/slot-commit/v2\0")       # stored
wrapped_i= nonce_i ‖ AES-256-GCM(W_i, nonce_i, file_key, aad = ctx_i)

D_full   = SHA-256("EVA-GALAXY VAULT/core-full/v2\0" ‖ every encoded byte except C)
C        = DeriveLabKey(file_key, salt = archive_id, context = D_full, role = Commitment(1), index 0)
```

`DeriveLabKey(k, salt, ctx, role, idx) = HKDF-SHA256(ikm = k, salt, info = "EVA-GALAXY VAULT/lab-key-schedule/v1\0" ‖ ctx ‖ u8(role) ‖ u32(idx), 32)` (existing `internal/keyschedule`).

The graph is acyclic: prefix → D_base → info_i → enc_i → D_params → ctx_i → (Q_i, T_i, W_i) → wrapped_i → D_full → C. The creator therefore generates every HPKE encapsulation first, then D_params, then the exports and wraps, then C.

## 4. Unified file-key schedule (K9)

One function, one salt (`archive_id`), distinct role bytes:

| Role | Index | Context | Use |
|---|---|---|---|
| Commitment 1 | 0 | D_full | archive commitment C (binds every Core byte, K3) |
| Metadata 2 | 0 | D_base | encrypted metadata |
| Manifest 3 | 0 | D_base | encrypted manifest |
| Chunk 4 | i < max_chunks | D_base | one key per content chunk, stateless (no counter state) |

Content keys use D_base rather than D_full, so slot ciphertexts cannot influence content keys and the graph stays acyclic. Content keys are still bound to the slots, because a file key is released only after C (over D_full) has matched. Each chunk key seals exactly one record per seal, and every seal uses a fresh file key and archive_id (AM-1). AEGIS/SEAL do **not** use this schedule yet; integration is a separate gate.

## 5. Password bytes (AC-16)

`PreparePassword(raw)`:
1. 1 ≤ len(raw) ≤ 4096 and raw is valid UTF-8. Encoded surrogates are invalid. A UTF-16 platform string must be converted to UTF-8; an unpaired surrogate cannot be represented and is rejected.
2. Enforce the PRECIS **OpaqueString** profile (RFC 8265 §4.2): non-ASCII space characters map to U+0020, then Unicode NFC. Controls (including NUL and TAB), unassigned code points, default-ignorable characters such as U+200B and U+00AD, and other disallowed characters are rejected. There is no case folding, no width mapping and no trimming; leading and trailing spaces are kept.
3. The result is 1 ≤ len ≤ 1024 bytes of UTF-8. Those exact bytes are the Argon2id input.

A refusal (`ErrPasswordInput`) is local input validation and happens before any archive is read.

**Known divergence (open).** The result depends on each implementation's Unicode version. Go 1.27.4 with x/text v0.44.0 uses Unicode 17.0; Python 3.13 uses 15.1. Code points assigned after 15.1, such as U+1FAE9 and U+1CC00, are accepted by Go and rejected by Python. A password created on the newer platform could then not be entered on the older one. Options for the reviewer: (a) freeze one derived-property table shipped with both implementations; (b) at creation, refuse code points assigned after a pinned floor version; (c) record the creator's Unicode version and refuse to open on a lower one. No option is selected.

## 6. Admission, then credentials (A5, A2, AM-5, AM-6)

**Public admission** (`ErrAdmission`). It depends only on header bytes, the caller's trusted local policy and current local load, and it runs no KDF, KEM or AEAD:
1. canonical decode (§2);
2. `mode` equals the caller's locally configured expected mode (never the archive's self-description, AM-4);
3. 1 ≤ n ≤ caller limit ≤ 8;
4. revision/previous_manifest consistency; chunk_bytes = 1 MiB; 1 ≤ max_chunks ≤ 65,536;
5. every slot's Argon2id profile is admitted and within the caller's per-slot memory ceiling;
6. aggregate work Σ(memory × passes) ≤ the caller's ceiling ≤ 1,572,864 KiB·passes (QUANTUM slots count 1,024 KiB × 1);
7. the caller's factors match the declared mode exactly (FORTRESS needs both a password and a private key; a stray factor is refused);
8. a non-blocking process-wide reservation of one operation slot and its peak memory (the maximum per-slot memory, since slots run sequentially) from a `Limiter` capped at ≤ 4 operations and ≤ 1 GiB. When the budget is exhausted the operation is refused rather than queued. Limits take precedence over work equalisation.

**Credential processing** (`ErrCredential`). For **every** slot i (no early exit): derive K_i, W_i and T_i. If T_i equals the stored T (constant-time compare) and no key has been found yet, unwrap; then accept the candidate only if C matches (constant-time compare). Every credential-dependent failure returns the single `ErrCredential`. Equal error identity does not establish equal timing: a matching T_i adds one AES-GCM open and one HKDF, which are small next to Argon2id but not zero.

## 7. Mode policy (AM-4, A6)

Every slot in a header has the header's mode. A FORTRESS header has no PERSONAL or QUANTUM slots, so no single-factor route exists. FORTRESS combines both factor keys inside one HKDF extraction (a cryptographic AND); it is not two alternative slots and not a declaration check. Password-derived HPKE PSK mode is not used. The route model agrees with `research/convergence/credential_oracle.py` (PERSONAL = password, QUANTUM = ML-KEM|X25519, FORTRESS = all three).

## 8. References

- RFC 9106 (Argon2), RFC 9180 (HPKE), RFC 5869 (HKDF), RFC 8265 (PRECIS usernames and passwords), draft-ietf-hpke-pq and the X-Wing KEM draft (exact revision to be pinned under A1).
- P. Grubbs, J. Lu, T. Ristenpart, *Message Franking via Committing Authenticated Encryption*, CRYPTO 2017.
- J. Len, P. Grubbs, T. Ristenpart, *Partitioning Oracle Attacks*, USENIX Security 2021.
- A. Albertini, T. Duong, S. Gueron, S. Kölbl, A. Luykx, S. Schmieg, *How to Abuse and Fix Authenticated Encryption Without Key Commitment*, USENIX Security 2022.
- M. Bellare, V. T. Hoang, *Efficient Schemes for Committing Authenticated Encryption*, EUROCRYPT 2022.

All references were checked against OpenAlex. The reviewer should confirm which construction in them, if any, the slot commitment of §3 corresponds to; this document does not claim a match.
