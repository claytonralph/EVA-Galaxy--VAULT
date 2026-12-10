# RELIC KINESIS V | EQUINOX | 5 December 2026

Baseline 6ab705321c534aec03bc78d1de4c615e966fe2af. STASIS integrity rechecked 8/8. Verified Go 1.27.3 linux/amd64, local toolchain; no new GitHub workflow run. No production changes.

## Executed laboratory control
Three fixed synthetic public records were generated using Go standard-library ML-KEM-768/X25519 (X-Wing), HKDF-SHA256 and AES-256-GCM. Public test credentials from the pinned upstream hpke-pq.json corpus only. The creation process terminated; two separately invoked read tests restored all three records and repeated recovery using fresh recipient contexts. Wrong recipient key, wrong context, wrong associated data, corrupted ciphertext and incorrect ordering were rejected. A valid first record was authenticated independently of the remaining records. This is an expected boundary of record authentication, not a cryptographic failure. A fresh context can recover the same stored data, which is archival correctness, not freshness or rollback protection.

Creation: 1 PASS entry; each read invocation: 9 PASS entries (one top-level and eight subtests); total 19. Existing local AEGIS regression checkpoint 957d98c: 42 PASS entries. go vet passed for control and existing source. Local package includes test source, public fixture, logs and 10 verified SHA-256 manifest entries. Test source SHA-256 6cd4e7d4f3a519c9a1c37cc60f8ecf69da79b90f7020926e48add55573c2067b; public fixture SHA-256 035f495a61eb375b8317aabe857f95161d3616b57e832bc482332be607a7fd3f. This is a same-library control, not an archive API, independent interoperability, FK-1 storage restoration or production security claim.

## Formal scope
Let A be the stored representation, R the full sufficient persistent restoration authority, and T a particular transient processing state. Restoration correctness implies anyone with A and R can invoke the same restore algorithm. Compromise of T alone is a different experiment; its consequences depend on derivability and isolation of R. Deterministic state evolution alone adds no fresh entropy. A dormant archive cannot evolve without computation and state changes. Original live FK-1 compromise properties must not be relabelled as protection against persistent-credential compromise.

Record authentication and epoch confirmation are not whole-archive completeness. Require independent archive-level acceptance before committing restored output. An offline verifier without trusted revision knowledge cannot distinguish a valid old copy from the latest by old-copy authenticity alone. No automatic revocation of copies. Maintain independent AEGIS protection and fail closed; no downgrade or bypass.

Candidate A: demonstrate meaningful benefit of native storage semantics beyond the control, with transient versus persistent authority explicitly scoped. Candidate B: original live channel movement passed; ordinary receiver output does not retain extra FK-1 confidentiality; require a separately reviewed persistent-protection model. Both remain open and neither has demonstrated dormant FK-1 restoration. Both require offline restore after shutdown, independent AEGIS, credential policy, complete archive acceptance and measurable benefit under a matched threat model.

Next gate: separate evidence of actual persistent FK-1 protection; production Argon2id envelope, resource policy, exact HPKE draft interoperability, archive engine and independent review remain outstanding. No changes to either original FK-1 repository.

References: https://www.rfc-editor.org/rfc/rfc9180.html (section 9.7); https://pkg.go.dev/crypto/hpke@go1.27.3; https://developers.google.com/tink/streaming-aead.
