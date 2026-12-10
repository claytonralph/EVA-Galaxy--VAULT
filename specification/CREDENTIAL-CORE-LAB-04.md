# EGV-CORE format 4 | ABSOLUTE III candidate A1, laboratory implementation

TRINITY III, 7 December 2026. **Supersedes** CREDENTIAL-CORE-LAB-02.md (TRINITY II, EGV-CORE format 2) and the interim format 3. Those formats were Claude's own constructions, written before the ABSOLUTE III reconciliation was available, and they deviated from candidate A1. **Format 4 implements A1** as defined in ABSOLUTE I 02 §2 and the reference model `code/absolute_lab/slot.go`, with the ABSOLUTE III amendments AM-1…AM-10 and the TRINITY II fail-closed corrections.

Status: laboratory, synthetic data only. **No** operational credential route; nothing in `cmd/` or the desktop calls this code. RELIC VIII A1–A9, AC-1…AC-17, AM-1…AM-10 and PO-1…PO-7 all remain **OPEN**. Code: `internal/credential` (Core, slots, schedule, admission, password), `internal/labarchive` (signed container). Independent implementation: `tools/vault_independent.py`. Shared tables: `internal/credential/limits-lab-04.json` and `vault-pw-1-unicode-15.1.json`.

Evidence labels: **[IMPL]** implementation behaviour checked by tests; **[INTEROP]** agreement of independent implementations; **[ARG]** conditional argument for review; **[EST]** a published result, as cited by ABSOLUTE III. **Nothing in this document is a formally established security property of this construction.**

## 1. Suite (registry entry 1, no fallback)

`SuiteString = "EGVAULT-v2|XWing|HKDF-SHA256|AES-256-GCM"`, bound into every context.

| Function | Exact choice |
|---|---|
| Password KDF | Argon2id (RFC 9106). Admitted profiles: m ∈ {65536, 131072, 262144} KiB, t = 3, p = 4, 16-byte salt, 32-byte output |
| Recipient KEM | HPKE RFC 9180 base mode, KEM 0x647A MLKEM768-X25519 (X-Wing) as implemented by Go 1.27.4 `crypto/hpke`, KDF 0x0001 HKDF-SHA256, AEAD 0x0002 AES-256-GCM, **Export only** (ABSOLUTE III 05 §4; Q3 open) |
| KDF | HKDF-SHA256. Every HKDF key (FK, PRK_FK, KS, e, Argon2id output) is exactly 32 bytes; other lengths panic and are never padded or hashed (AM-2) |
| Slot wrap | AES-256-GCM, nonce 0^96, under a single-use Kenc |
| Hash | SHA-256 |

## 2. Canonical encoding (big-endian, fixed offsets)

```
off len  field
0   8    magic "EGV-CORE"
8   1    format_version = 4
9   1    suite = 1
10  1    mode: 1 PERSONAL | 2 QUANTUM | 3 FORTRESS   (policy F0: every slot type = mode)
11  1    password_policy: 1 (VAULT-PW-1) for PERSONAL/FORTRESS; 0 for QUANTUM
12  16   archive_id (fresh per seal)
28  4    revision (>= 1; +1 every seal, L4)
32  32   previous_manifest (all zero iff revision = 1)
64  4    chunk_bytes = 1,048,576 (AEGIS-LAB-01 record size)
68  4    chunk_count (<= 128 laboratory bound; < 2^32 always, L7)
72  1    n, slot count 1..8
73  …    n slots
end-32 32 Commit
```

| Slot (mode) | Layout | Bytes |
|---|---|---|
| PERSONAL | type 1 ‖ m u32 ‖ t u32 ‖ p u8 ‖ salt 16 ‖ Tcom 32 ‖ Wrapped 48 | **106** |
| QUANTUM | type 1 ‖ RecipFP 32 ‖ enc 1120 ‖ Tcom 32 ‖ Wrapped 48 | **1233** |
| FORTRESS | type 1 ‖ m ‖ t ‖ p ‖ salt 16 ‖ RecipFP 32 ‖ enc 1120 ‖ Tcom 32 ‖ Wrapped 48 | **1258** |

**Exact length `73 + n × slot_bytes(mode) + 32`;** maximum 10,169 bytes. The decoder rejects other lengths, trailing bytes, unknown version, suite or mode, and any slot type ≠ mode, before allocating more than the input. The slot count is checked before the slot slice is allocated. [IMPL] [INTEROP]

Errata carried forward: LAB-01 stated `44 + 85n + 32` (correct value `43 + 85n + 32`). LAB-02 (format 2) and format 3 are withdrawn.

## 3. Derivations (A1)

```
u32(x)      4-byte big-endian
ModeName and SlotTypeName: ASCII PERSONAL, QUANTUM or FORTRESS (not the password_policy byte)
contentCtx  = SHA-256("EGVAULT content v2|" ‖ Suite ‖ "|" ‖ archive_id ‖ u32 chunk_bytes ‖ u32 chunk_count)
slotInfo_i  = SHA-256("EGVAULT slot info v2|" ‖ Suite ‖ "|" ‖ ModeName ‖ "|" ‖ SlotTypeName ‖ "|"
                      ‖ archive_id ‖ u32 i ‖ salt ‖ u32 t ‖ u32 m ‖ u8 p ‖ RecipFP)
              (QUANTUM: salt empty and t = m = p = 0; PERSONAL: RecipFP empty)
slotCtx_i   = SHA-256("EGVAULT slot ctx v2|" ‖ slotInfo_i ‖ enc_i)          (PERSONAL: enc empty)

PERSONAL    KS = Argon2id(pw, salt, t, m, p, 32)
QUANTUM     enc, ctx = HPKE.SetupBaseS(pk, info = slotInfo_i);  KS = e = ctx.Export("EGVAULT slot key v2", 32)
FORTRESS    e as QUANTUM;  KS = HKDF-Extract(salt = e, IKM = Argon2id(pw, salt, t, m, p, 32))
RecipFP     = SHA-256(recipient public key, 1216 bytes)

Kenc_i      = HKDF-Expand(KS, "enc|" ‖ slotCtx_i, 32)
Tcom_i      = HKDF-Expand(KS, "com|" ‖ slotCtx_i, 32)                    stored
Wrapped_i   = AES-256-GCM(Kenc_i, 0^96, FK, aad = slotCtx_i)             48 bytes

PRK_FK      = HKDF-Extract(salt = "EGVAULT FK v2", IKM = FK)
CoreFull    = SHA-256("EGVAULT core v2 canonical|" ‖ every header byte except Commit)
Commit      = HKDF-Expand(PRK_FK, "commit|" ‖ CoreFull, 32)
K_chunk     = HKDF-Expand(PRK_FK, "chunk|" ‖ contentCtx, 32)             AEGIS-LAB-01 transcript key
K_meta      = HKDF-Expand(PRK_FK, "meta|"  ‖ contentCtx, 32)             VLC1 encrypted metadata key
```

- The HKDF-Expand labels `commit| chunk| meta| enc| com|` are a prefix-free set (AM-2) [IMPL, test].
- slotCtx contains only archive invariants and the slot's own descriptor, never other slots, Commit or the manifest (CR-4) [IMPL].
- CoreFull excludes Commit, the manifest and chunk hashes (CR-2) [IMPL].
- `TestA1DerivationsMatchReferenceModel` recomputes Tcom, the wrap, the FORTRESS Extract, Commit and both content keys from these formulas, independently of the package code [IMPL]. The Python implementation reproduces every value [INTEROP].

**Deliberate differences from the reference model, each for review:**
1. **CoreFull** hashes the canonical header bytes (AM-2 byte-exact encoding), not the lab's structured digest. It additionally binds `password_policy` and `previous_manifest` (K3).
2. **Fail-closed decapsulation.** The lab `slotKey` continues with an all-zero export after an explicit HPKE failure. That is the defect found by the TRINITY II fail-closed review. Here a failed decapsulation or export makes the slot ineligible for unwrap.
3. **Commitment-before-use, option (i).** The lab `unwrap` runs the AEAD regardless of Tcom. Here, as ABSOLUTE III 06 §3 requires, the AEAD runs only after Tcom matches.
4. The archive ID is 16 bytes and the revision is u32, as in the lab model. Argon2id uses the reviewed profiles, not the lab's 8 MiB.

## 4. Key schedule and lifecycle (K9, A4, AM-1)

- One FK-level schedule: `PRK_FK`, then `K_chunk`, `K_meta` and Commit (internal; never issued).
- **L1–L2.** FK is drawn from the OS CSPRNG inside `NewSealer`; no exported API accepts or returns FK or PRK_FK.
- **L3–L6.** Every creation is a complete seal with a fresh FK and archive ID. A credential change is a new seal with revision + 1 and `previous_manifest` = HH of the prior revision (`TestLifecycleT2ReSealOnCredentialChange`).
- **L7.** chunk_count ≤ 128 (laboratory), always < 2^32 (`TestLifecycleAM1` T4).
- A sealing schedule issues the capsule keys **once**. An opening schedule (only after Tcom, unwrap and Commit succeed) may re-derive them for verification passes.
- `Close` clears PRK_FK; every later call fails (TRINITY II review defect 2).
- Schedules are mutex-protected and non-copyable (`go vet` copylocks).
- **Memory clearing is best effort only (AM-8).**

H-1 is retained in its lifecycle sense: any header change is a full re-seal under a fresh FK. The **literal** H-1 rule (header hash HH in every chunk's AAD) is **not** implemented, because the NEXUS AEGIS-LAB-01 capsule is preserved unchanged (Prototype.3 compatibility). Its AAD is the record kind, the AEGIS header digest and the record index. The chunks are bound to this header through three things instead:
1. K_chunk derives from the header's FK and contentCtx;
2. the archive cannot open unless Commit binds that FK to CoreFull;
3. the sender signature covers HH and the capsule digest.

Whether this equivalence is acceptable is a reviewer question (Q4, AC-15). H-2 is not used.

## 5. Password bytes: VAULT-PW-1 (AC-16)

1. 1 ≤ len(raw) ≤ 4096 and valid UTF-8. UTF-16 input must be converted first; an unpaired surrogate is unrepresentable and therefore rejected.
2. **Every code point is in the frozen repertoire**: the 287,346 code points assigned (General Category ≠ Cn, ≠ Cs) in **Unicode 15.1.0**, shipped as `vault-pw-1-unicode-15.1.json` (707 ranges; SHA-256 `cd835d81…8d493ffd`) and read identically by both implementations. The count equals 149,813 graphic and format characters + 65 controls + 137,468 private-use code points in Unicode 15.1.
3. PRECIS **OpaqueString** (RFC 8265 §4.2): non-ASCII spaces become U+0020, then NFC; disallowed code points are rejected; no case folding, width mapping or trimming.
4. The result is 1…1024 bytes, used verbatim as the Argon2id input.

- **Determinism [INTEROP]:** Go (x/text v0.44.0, Unicode 17.0 tables) and Python (precis-i18n, Unicode 15.1) give identical results on **every one of the 287,346 repertoire code points** (46 identical rejected ranges, 1,133 identical mappings) and on 29 composed vectors.
- The two Unicode-16 code points that diverged in TRINITY II (U+1FAE9, U+1CC00) are now refused by both, deterministically.
- The policy ID is bound in the header and by Commit. A future policy requires a new ID.
- **Reviewer approval of the policy itself is pending (AC-16).**

## 6. Opening order and failure contract (ABSOLUTE III 06; AM-5, AM-6)

**Class P: public admission (`ErrAdmission`, may be specific).** Computable without any credential; runs no KDF, KEM or AEAD:
- canonical decode;
- mode equals the caller's locally configured mode (AM-4);
- password-policy byte; revision and previous-manifest rule; chunk size and count;
- slot count ≤ caller limit ≤ 8;
- each Argon2id profile admitted and within the caller's per-slot ceiling;
- **aggregate work** Σ m·t ≤ caller ceiling ≤ 1,572,864 KiB·passes;
- caller factors match the declared mode;
- a non-blocking reservation on the **shared** process limiter (≤ 4 operations, ≤ 1 GiB; default 2 operations and 512 MiB). The reservation covers the Argon2id block memory **+ 2 MiB measured overhead**. Exhaustion is refused, never queued.

Creation uses the same admission and the same limiter, with the slot count checked before allocation.

**Class C: credential-dependent (`ErrCredential`, one value).** For every slot, with no early exit:
- derive KS;
- compute Tcom and compare it in constant time;
- **only on a match** (and only if decapsulation did not fail explicitly) run the AEAD unwrap, then compare Commit in constant time.

Then the chunk AEAD runs, and plaintext is published only after the complete capsule is authenticated (NEXUS `RestoreLabCapsuleSeekable`, AC-8).

Timing: the timing-equalisation option is (i), the ABSOLUTE III baseline. Laboratory measurements are in `evidence/trinity-iii/TIMING.md`. **The choice belongs to the reviewer (AC-7, PO-5).**

## 7. Archive commitment versus per-slot committing unwrap

| | Tcom (per slot) | Commit (archive) |
|---|---|---|
| Construction | UtC with F = HKDF-Expand(KS, ·), HtE folding of slotCtx [ARG: ABSOLUTE III 03 §2] | HtE-style Expand(PRK_FK, "commit" ‖ CoreFull) |
| Binds | KS (and therefore the credential) to this slot's context | FK to every CoreFull byte |
| Checked | before the slot AEAD | after a candidate FK exists, before any key is issued |
| Provides | no FK candidate from an invalid credential (K6); one slot opens under at most one KS (partitioning resistance) [IMPL; ARG] | at most one FK per Core; any change to any field or slot is rejected by every honest opener [IMPL] |
| Does not provide | binding of FK, or of other slots | early rejection; authorship (an FK holder can rebuild the whole Core) |

Both properties fail without the other (`TestArchiveVersusSlotCommitment`, `TestInvalidCredentialNeverReachesUnwrap`). The security of each rests on SHA-256 collision resistance with fixed 32-byte keys and a prefix-free label set. That is ABSOLUTE III 03 §3 [ARG], reviewer question **Q1**.

## 8. Signed container EGVARC01 (CR-6, A9, AM-7)

```
"EGVARC01" ‖ u32 core_len ‖ core ‖ u64 capsule_len ‖ capsule (NEXUS VLC1, unchanged) ‖ ML-DSA-65 pk (1952) ‖ signature (3309)
statement = "EVA-GALAXY VAULT/archive-statement/v1\0" ‖ u32 core_len ‖ core ‖ u64 capsule_len ‖ SHA-256(capsule)
signature = ML-DSA-65.Sign(sk, statement, context = "EVA-GALAXY VAULT ARCHIVE LAB 03")
```

**Credential-free inspection (`Inspect`)** checks, in one bounded pass:
- structure, and the core length bounded before allocation;
- the sender pin (SHA-256 of pk) against **trusted local configuration**, never the archive;
- the archive signature;
- the capsule's own VLC1 signature under the same pin;
- that the capsule's AEGIS record count equals the Core's chunk_count;
- end of input.

It reports none of: password validity, key match, restorability.

**Creation** goes through `nexus.PublishLabVerifiedOutput`: exclusive hard-link publication, with full `Inspect` of the staged bytes before publication and residue reported. **Opening** runs `Inspect`, then `OpenLab`, then `seal.RestoreLabCapsuleSeekable` (complete authentication before plaintext staging; exclusive tree publication). The caller must own an immutable snapshot (the existing NEXUS condition). Cancellation is reported as `ErrCancelled`, never as a rejection.

## 9. References

The A1 construction and its literature mapping are ABSOLUTE I 02 and ABSOLUTE III 03–06, which hold the citations (Bellare–Hoang 2022; Backendal et al. 2023; RFC 9180, 5869, 9106, 8265; X-Wing and HPKE-PQ drafts). Four references were checked against OpenAlex in TRINITY II: Grubbs–Lu–Ristenpart 2017, Len–Grubbs–Ristenpart 2021, Albertini et al. 2022, and Bellare–Hoang 2022.
