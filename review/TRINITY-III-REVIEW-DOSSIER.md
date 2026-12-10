# EVA-GALAXY VAULT | TRINITY III | Professional cryptographic review dossier

**For:** an independent professional cryptographer.
**Subject:** the laboratory implementation of ABSOLUTE III candidate A1 (EGV-CORE format 4) and its signed archive container.
**Status:** laboratory, synthetic data only. No operational credential route exists. **Your written decisions are required before any gate, criterion or obligation can close.** Agreement between implementations, or between AI systems, is not approval.

## 0. How to use this dossier

| Read | Purpose |
|---|---|
| `specification/CREDENTIAL-CORE-LAB-04.md` | Byte-exact specification of what is implemented |
| ABSOLUTE III `03`, `02`, `06`, `05`, `09` | The arguments and questions this dossier refers to (supplied by the owner) |
| ABSOLUTE I `02 §2` and `code/absolute_lab/slot.go` | The reference definition of A1 |
| `internal/credential/*.go` | Implementation, about 900 lines including admission and password policy |
| `tools/vault_independent.py` | Independent implementation (Python), written from the specification |
| `evidence/trinity-iii/` | Vectors, interop log, timing data, end-to-end logs |
| `review/TRINITY-III-SECURITY-ACCEPTANCE-MATRIX.md` | Status of every gate and criterion |

**Evidence vocabulary.** IMPL means tests of this code. INTEROP means independent implementations agree. ARG means a conditional argument awaiting your review. EST means a published result. **No property of this exact construction is formally established.**

## 1. Construction under review (exactly as implemented)

```
PERSONAL  KS = Argon2id(pw*, salt, t=3, m∈{64,128,256} MiB, p=4, 32)        pw* = VAULT-PW-1(pw)
QUANTUM   enc, ctx = HPKE.SetupBaseS(pk, info = slotInfo)  [X-Wing 0x647a, HKDF-SHA256, AES-256-GCM 0x0002]
          KS = e = ctx.Export("EGVAULT slot key v2", 32)
FORTRESS  KS = HKDF-Extract(salt = e, IKM = Argon2id(pw*, salt, …))
Kenc = HKDF-Expand(KS, "enc|" ‖ slotCtx);  Tcom = HKDF-Expand(KS, "com|" ‖ slotCtx)
Wrapped = AES-256-GCM(Kenc, 0^96, FK, aad = slotCtx)
PRK_FK = HKDF-Extract("EGVAULT FK v2", FK)
Commit = HKDF-Expand(PRK_FK, "commit|" ‖ CoreFull)   CoreFull = SHA-256(label ‖ every header byte except Commit)
K_chunk, K_meta = HKDF-Expand(PRK_FK, "chunk|"/"meta|" ‖ contentCtx)
Open: class-P admission → every slot: KS, Tcom (constant-time) → only on a match: unwrap → Commit (constant-time)
      → complete capsule authentication → exclusive publication
```

All of `contentCtx`, `slotInfo`, `slotCtx` and the labels are given byte-exactly in the specification (§3).

**Differences from the ABSOLUTE I reference model** (spec §3), each for your confirmation:
- (a) CoreFull hashes the canonical header bytes and adds the password-policy and previous-manifest fields.
- (b) An explicit decapsulation failure makes a slot ineligible. The reference code continued with an all-zero export, a defect found by the TRINITY II fail-closed review and reproduced here.
- (c) The AEAD runs only after Tcom matches, which is option (i) of ABSOLUTE III 06 §3. The reference code ran it unconditionally.
- (d) The reviewed Argon2id profiles replace the lab's 8 MiB.

## 2. Threat model and assumptions (as implemented)

**Adversaries considered:**
- an outsider holding archives and able to craft headers;
- a holder of one slot's credential (an insider for that archive);
- a recipient-key holder without the FORTRESS password;
- a password holder without the FORTRESS recipient key.

**Not considered:** side channels (Q9), remote oracles (VAULT is offline), compromised hosts, rollback without verifier state.

**Assumptions:** SHA-256 collision resistance; HMAC-SHA256 as a PRF and, for the FORTRESS key-holder case, as a swap-PRF with a uniform 32-byte message-position key (Backendal et al. 2023, as ABSOLUTE III 02 §3 cites it); Argon2id idealised for password-derived keys (ABSOLUTE III 05 §6.2); X-Wing IND-CCA (Barbosa et al. 2024); HPKE export secrecy carrying over to X-Wing (**not established**, S2/S3); AES-256-GCM; ML-DSA-65 EUF-CMA.

## 3. PRIORITY Q1 | Commitment (PO-1; AC-4; AM-9; A3; K6)

**Question.**
- (a) Is the slot wrap a correct instance of Bellare–Hoang HtE∘UtC (Thms 3.1, 7.2) with F = HKDF-Expand-SHA256 keyed by a 32-byte KS, giving CMT-4 for single-use slot keys under SHA-256 collision resistance?
- (b) Is the reduction in ABSOLUTE III 03 §3 sound: distinct 32-byte keys give distinct padded HMAC keys, so a binding break is a SHA-256 collision?
- (c) Is a 128-bit classical target adequate for Tcom and Commit, and should a quantum target be set (which would need HMAC-SHA512)?
- (d) Are s-way multicollision bounds needed for partitioning, given one Argon2id evaluation per password candidate?

**What the implementation guarantees [IMPL]:**
- every HKDF key is exactly 32 bytes (other lengths panic);
- the labels are prefix-free (test);
- slotCtx is a fixed-length digest;
- Tcom is compared with `subtle.ConstantTimeCompare` before any AEAD;
- an invalid credential runs the unwrap **zero** times in all three modes (`TestInvalidCredentialNeverReachesUnwrap`);
- an insider who rewrites another slot with a valid Tcom is rejected by Commit (`TestArchiveVersusSlotCommitment`);
- every header byte is bound by Commit (bit-flip sweep over every byte).

**What it does not show:** any commitment property beyond behaviour on the tested inputs. **Decision requested:** accept, amend or replace the construction or its parameters.

## 4. PRIORITY Q2 | FORTRESS (PO-2; AC-10, AC-11; A6)

**Question.**
- (a) Password-holder case: is it a standard HMAC-PRF argument keyed by the HPKE export e (salt position)?
- (b) Recipient-key-holder case: is idealising Argon2id and then applying the HMAC swap-PRF result for a uniform 32-byte message-position key acceptable? Please confirm that the theorem cited by ABSOLUTE III covers the swap direction.
- (c) Does any alternative combiner have a stronger established basis?

**[IMPL]:**
- one slot type with both factors;
- single-factor and stray-factor inputs refused as class P before credential work;
- right password with the wrong key, and wrong password with the right key, both give class C;
- a crafted malformed-encapsulation FORTRESS slot with a known password is rejected (fail-closed), with **zero** unwraps.

**[INTEROP]:** FORTRESS vectors, including cross-factor and malformed cases, agree with Python.

**Stated limitation (AM-8):** the recipient-key-holder case reduces to password strength at Argon2id cost per guess. **Decision requested:** accept the argument or state the model to use; recovery policy.

## 5. PRIORITY Q6 | Failure contract and timing (PO-5; AC-6, AC-7; A2; AM-6)

**Question.**
- (a) Is the class-P / class-C split sound as implemented (spec §6)?
- (b) Which timing-equalisation option satisfies AC-7: (i) Tcom on every slot with AEAD only on a match, as implemented; or (ii) a discarded dummy AEAD on a mismatch?
- (c) Does any partitioning or timing oracle remain in multi-slot or FORTRESS archives?

**[IMPL]:**
- class P is computable without credentials and runs no KDF, KEM or AEAD (hostile parameters refused in < 20 ms);
- class C returns one value;
- every slot is processed, with no early exit;
- the explicit decapsulation-failure path does the same factor work and is ineligible.

**Measurements:** `evidence/trinity-iii/TIMING.md`. Container (2 vCPU, Linux, Go 1.27.4), randomised interleaving:
- **tail** level (factor keys precomputed; the credential-dependent branch only): 100,000 observations per class, all modes;
- **full** level: 10,000 per class for QUANTUM and 1,000 per class for PERSONAL and FORTRESS (Argon2id-dominated).

Results are reported with Welch's t, effect size, bootstrap CIs and the **minimum detectable effect**. **These are indicative only.** AC-7 requires independent physical-platform qualification (06 §5), which has not been performed. The structural difference is known and expected: a Tcom match adds one AES-GCM open and one HKDF-Expand under Commit. The data show its size relative to Argon2id.

**Decision requested:** equalisation option and qualification acceptance criteria.

## 6. Q3 | HPKE use

The AES-256-GCM suite ID (0x0002) is kept, used only for `Export`. The HPKE context never escapes the package, so `Seal`/`Open` are unreachable from callers (AM-3).

**Triangulation [INTEROP].** Three implementations agree on the base-mode key schedule:
- Go `crypto/hpke`;
- pyca/cryptography (Rust/OpenSSL) `Suite.encrypt`/`decrypt`;
- an independent Python RFC 9180 schedule built from ML-KEM-768 and X25519 primitives, with X-Wing seed expansion SHAKE256(seed) into an ML-KEM d‖z and an X25519 key, and combiner SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label).

The Python schedule then reproduces every Go `Export`. **Not established:** carry-over of RFC 9180 export secrecy to X-Wing (S2/S3), and the exact draft revision implemented by Go 1.27.4 (AM-3, A1).

**Decision requested:** 0x0002 versus ExportOnly 0xFFFF before format freeze. Switching requires regenerating all vectors; pyca does not offer export-only, so cross-checking would lose one implementation.

## 7. Remaining questions (Q4, Q5, Q7–Q10)

| Q | Implementation position | Decision requested |
|---|---|---|
| Q4 H-1 vs H-2 | H-1 lifecycle (every change is a full re-seal under a fresh FK; T2 test). **Literal HH-in-chunk-AAD not implemented** because the NEXUS AEGIS-LAB-01 capsule is preserved unchanged. Binding comes through FK-derived chunk keys, Commit and the signature over HH and the capsule digest (spec §4) | Is this equivalence acceptable for AC-15, or must a new content format carry HH in the AAD? |
| Q5 Tcom as verifier (K5) | Tcom costs one Argon2id per guess, the same as the wrapped FK, so no cheaper verifier exists | Acceptable under K5? |
| Q7 Composition proof | Not started | Who writes the game sequence? |
| Q8 Standards drift | Suite registry: new suite = new ID; no in-place migration (L6) | Policy for X-Wing / HPKE-PQ changes before RFC |
| Q9 Side channels | Not assessed. Library constant-time documentation per platform not reviewed | Qualification procedure adequacy |
| Q10 Insider model | Opening requires a valid pinned signature; any FK holder can rebuild a Core (stated) | Adequate? |

## 8. Additional review items raised by this implementation

1. **Recipient fingerprints are public** (A1 slotInfo binds RecipFP). This links archives to recipients (AC-13). Is that acceptable, or should RecipFP be removed from the encoding (bound only inside slotInfo through `enc`)?
2. **K9 wording.** The contract asks for "stateless indexed chunk keys". A1 and NEXUS both use one content key per seal with authenticated indices and fresh FK per seal. Please confirm this satisfies K9.
3. **Password policy VAULT-PW-1** (frozen Unicode 15.1 repertoire, then OpaqueString). It is exhaustively identical across the two implementations. Is the repertoire freeze acceptable for AC-16?
4. **Memory reservation.** Argon2id block memory + 2 MiB, measured on Linux only.

## 9. Integrity of the material

All source and evidence are in the TRINITY III ZIP with `SHA256SUMS.txt`. Dependencies (x/crypto v0.60.0, x/sys v0.50.0, x/text v0.44.0) still need upstream authentication on authorised compute (`tools/verify-dependencies-sumdb.sh`; `evidence/trinity-iii/DEPENDENCY-VERIFICATION.md`).
