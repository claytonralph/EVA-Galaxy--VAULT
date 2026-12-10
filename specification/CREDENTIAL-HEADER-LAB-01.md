# PERSONAL credential header, laboratory v1 (EGV-CRED, suite 1)

**SUPERSEDED** by CREDENTIAL-CORE-LAB-02.md (TRINITY II). Erratum: the length below was misstated; the correct v1 length is `43 + 85·n + 32`. Retained as history only.

Status: laboratory proposal for external review. Not a final format. Not wired into AEGIS, SEAL or the prototype. No proof is claimed.

## Purpose

Wrap one random 32-byte archive file key under 1 to 8 passwords, and commit the header to that one key so that no header can open to two different file keys under two passwords.

## Encoding (all integers big-endian)

```
magic        8   "EGV-CRED"
version      1   1
suite        1   1 = Argon2id + AES-256-GCM + HKDF-SHA-256
archive_salt 32
n            1   slot count, 1..8 (caller may set a lower limit)
n × slot:
  memory_kib 4   65536 | 131072 | 262144   (aegis.AdmitPasswordProfile)
  passes     4   3
  lanes      1   4
  salt       16
  wrapped    60  nonce(12) ‖ AES-256-GCM(file_key)(32) ‖ tag(16)
commitment   32
```

Length is exactly `44 + 85·n + 32`. Missing, trailing or unknown-version bytes are rejected.

## Derivations

```
D        = SHA-256("EVA-GALAXY VAULT/credential-params/v1\0" ‖ magic ‖ version ‖ suite
                   ‖ archive_salt ‖ n ‖ for each slot: memory_kib ‖ passes ‖ lanes ‖ salt)
KEK_i    = Argon2id(password, salt_i, passes_i, memory_kib_i, lanes_i, 32)
AAD_i    = "EVA-GALAXY VAULT/credential-slot/v1\0" ‖ D ‖ byte(i)
wrapped_i= nonce_i ‖ AES-256-GCM-Seal(KEK_i, nonce_i, file_key, AAD_i)
commit   = keyschedule.DeriveLabKey(file_key, archive_salt, D, Commitment, 0)
         = HKDF-SHA-256(ikm=file_key, salt=archive_salt,
                        info="EVA-GALAXY VAULT/lab-key-schedule/v1\0" ‖ D ‖ 0x01 ‖ u32(0), L=32)
```

## Opening

1. Decode canonically; refuse if the slot count exceeds the caller's limit.
2. Admit every slot's parameters against the reviewed profiles and the caller's memory budget **before** any Argon2id run.
3. For **every** slot (no early exit): derive KEK, try to unwrap, and accept the candidate only if its commitment equals the header commitment (constant-time compare).
4. Return the key, or one uniform error for every failure.

## Properties argued (not proven)

- Any change to any public field changes D, which breaks every wrap's AAD and the commitment.
- AES-GCM is not key-committing, so a crafted slot can decrypt to a different key under a different password. The commitment means only the key that matches it is ever returned. Its strength rests on HKDF-SHA-256 collision resistance. Test: `TestKeyCommitmentBlocksTwoKeyHeader`.
- Hostile headers cannot demand more Argon2id work than `limit × 256 MiB × 3 passes`.
- The number of Argon2id runs does not depend on which slot matched. Nothing else is claimed constant-time.

## Open questions for the reviewer

- Password normalisation (Unicode NFC) is left to the UI and must be fixed before release.
- Whether a fixed 8-slot layout, which hides the slot count, is worth its cost.
- How AEGIS/SEAL keys derive from the file key (Metadata/Manifest/Chunk roles) is not yet specified.
- Erasure of keys in Go memory is best effort only.
