# NEXUS II: recovery credential study (FORTRESS)

7 December 2026. This is a research study for independent review. **No gate is closed**, and **no recovery route is enabled** in any shipped command or desktop path.

## 1. Question

Can a FORTRESS archive be recoverable after loss of the everyday password or the everyday private key **without weakening FORTRESS's combined-credential property**?

## 2. The property to preserve

FORTRESS policy F0 requires every slot to be a FORTRESS slot. A FORTRESS slot i derives its key from both factors:

```
e_i  = HPKE-Export(X-Wing decap(sk_i, enc_i), info = slotInfo(i))      (requires sk_i)
pk_i = Argon2id(pw_i, salt_i, profile_i)                                (requires pw_i)
KS_i = HKDF-Extract(salt = e_i, IKM = pk_i);  Kenc_i, Tcom_i = Expand(KS_i, "enc|"/"com|" ‖ slotCtx(i))
```

**Property F-AND.** The archive opens for an adversary only if, for **some single slot i**, the adversary holds both `pw_i` and `sk_i`. (Alternatively, it breaks the primitives: X-Wing, HKDF or AES-GCM, or Argon2id given a guessable `pw_i`.)

The archive's access structure is therefore an OR over slots of an AND within each slot:

```
Open ⇔ ∨_i ( pw_i ∧ sk_i )
```

**What "does not weaken FORTRESS" means.** Every slot added for recovery must itself be a full AND of a password-class factor and a key-class factor. For each slot, those factors must be at least as hard to obtain as the everyday ones, and they must not combine with factors of any other slot.

## 3. Options considered

| Option | Construction | Preserves F-AND? | Novel crypto? | Verdict |
|---|---|---|---|---|
| **R1** | Additional **complete FORTRESS slot**: generated high-entropy recovery code `pw_R` plus an **independent offline** X-Wing key `sk_R` | **Yes.** It adds the term `(pw_R ∧ sk_R)` | None (A1 multi-slot, F0) | **Recommended** |
| R1-shared | Recovery slot with recovery code `pw_R` and the **same** everyday key `sk_E` | Yes, but the password class becomes `pw_E ∨ pw_R`. With a high-entropy `pw_R` this adds no practical weakness. It does **not** help if `sk_E` is lost | None | Acceptable for the "forgot password" case only |
| R2 | Key escrow or a single-factor recovery slot (PERSONAL or QUANTUM slot in a FORTRESS archive) | **No.** It adds a one-factor term | None | **Rejected.** It also cannot be encoded: F0 rejects mixed slot types (tested) |
| R3 | Threshold secret sharing of FK or of a recovery secret (Shamir k-of-n) | Can be made to preserve it, but requires new composition, share format and proofs | Yes | **Rejected for 1.0** (no unnecessary novelty); possible future research |
| R4 | "Password reset" by re-wrapping FK in place | n/a | n/a | **Rejected.** It violates H-1/AM-1 (every change is a full re-seal under a fresh FK) |
| R5 | Recovery by **re-seal**: a holder of one full slot re-seals with new credentials | Yes | None | Required anyway for **rotation** after recovery is used |

## 4. R1 analysis (PO-NX-9)

**Setting.** The archive has slots E (everyday: `pw_E`, `sk_E`) and R (recovery: `pw_R`, `sk_R`), with independent salts, independent X-Wing keys, and independent encapsulations bound to `slotInfo(i)`, which includes the slot index, salt, Argon2id profile and recipient fingerprint.

### 4.1 Claim (conditional)

An adversary holding any proper subset of {`pw_E`, `sk_E`} together with any proper subset of {`pw_R`, `sk_R`} has no better advantage than against a single FORTRESS slot with one factor missing.

### 4.2 Sketch

- **`KS_E` needs `e_E`.** Without `sk_E`, `e_E` is pseudorandom: X-Wing IND-CCA plus the HPKE export PRF. `slotInfo(E)` is the HPKE info, so `e_E` is specific to slot E and cannot be derived from slot R's encapsulation even under the same recipient.
- **`KS_E` also needs `pk_E = Argon2id(pw_E, salt_E)`.** Without `pw_E` it is as hard as guessing `pw_E` under Argon2id. Holding `pw_R` does not help, because the salts differ and the passwords are independent.
- **Mixing is impossible.** `KS_E = Extract(e_E, pk_E)` and `KS_R = Extract(e_R, pk_R)`. Holding `e_R` (from `sk_R`) and `pk_E` (from `pw_E`) yields neither `KS_E` nor `KS_R`.
- **The commitment is per slot.** `Tcom_i` and the wrap use `slotCtx(i)`. A1's per-slot commitment (CR-4) ensures that a candidate key for one slot cannot be confirmed against another slot's `Tcom`, so there is no cross-slot partitioning.
- **The FK and Commit are unchanged.** Both slots wrap the same FK, which is the intended OR.

### 4.3 Evidence

`research/nexus2/recovery_test.go` seals a real NX2 archive with slots E and R and checks the full matrix:

| Factors presented | Result |
|---|---|
| everyday pair | opens |
| recovery pair | opens |
| `pw_E` + `sk_R` | class C |
| `pw_R` + `sk_E` | class C |
| either password + an attacker key | class C |
| either key + a wrong password or code | class C |
| a single factor | rejected before any work (factor shape versus declared mode) |
| a PERSONAL or QUANTUM recovery slot in a FORTRESS archive | cannot be created |

This is [IMPL] evidence. The formal composition (A1 Q2 extended to multi-slot FORTRESS) is a review item.

### 4.4 Residual considerations (not weaknesses of F-AND, but real)

1. **More targets.** Two complete factor pairs exist. The recovery kit must be stored separately from the everyday factors (for example, the code on paper in one place, and `sk_R` offline on removable media in another). If both recovery factors are stored with the everyday ones, R1 degenerates to a second copy of the same pair.
2. **Code entropy.** The recovery code MUST be generated, not chosen. The tested format is 26 symbols from a 31-symbol unambiguous alphabet, grouped in fives, giving ≈ 128.8 bits. It lies within the VAULT-PW-1 repertoire and goes through the unchanged password preparation, so Argon2id is defence in depth rather than the main barrier.
3. **Public linkability.** The recovery key's fingerprint `SHA-256(pk_R)` is public in the Core (an A1 property: no recipient anonymity). Observers learn that a recovery slot exists and can link archives sharing the same recovery key. If that matters, use a distinct `sk_R` per archive set.
4. **Revocation is a re-seal (R5).** After recovery is used, or a recovery factor is suspected exposed, the archive MUST be re-sealed under a fresh FK with new slots (H-1/AM-1). Old archives remain openable by the old factors. This is inherent to static archives, and is why H-2 stays deferred.
5. **Slot count.** At most 8 slots (A1). Each slot adds about 1258 bytes and one Argon2id plus X-Wing operation to every *failed* opening attempt, since A1 processes every slot with no early exit. Admission accounts for this (aggregate work).
6. **Error classes are unchanged.** A recovery-slot failure is class C, indistinguishable from an everyday-slot failure (A1 timing scope applies).

## 5. Recommendation

- Adopt **R1** as the FORTRESS recovery design for review: an optional, user-initiated "create recovery kit" step that adds one complete FORTRESS slot with a generated code and an independent offline key.
- Do not adopt R2 or R4. Defer R3.
- Provide R1-shared only as a clearly labelled "forgot password" variant, with the trade-off stated.
- Rotation after any recovery is a mandatory re-seal (R5).
- **No new cryptography, slot type or A1 change is required.** The recovery route stays **disabled** until independent approval of PO-NX-9 and the related A1 obligations (Q2, CR-4).
