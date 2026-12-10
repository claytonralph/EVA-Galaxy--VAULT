# RELIC research track
Separate from production: investigate TRAJECTORY segment separation, TURN archive renewal, LOCK-S revision authentication, and opt-in ECHO-R recovery. Compare against conventional authenticated streaming and key wrapping. Root-key compromise may expose all segments; static copies cannot be revoked. No inherited forward secrecy or PCS. No deployment until explicit security model, evidence and independent review. Historical FK-1 papers are in the handover reference archive, not copied into this repository.

# OPERATION RELIC | mandatory scientific programme | v1.2

Status: research planned, not demonstrated. CONNECT is data in transit; RELIC is data at rest. TRAJECTORY, TURN, LOCK-S, APEX and optional ECHO-R are research concepts, not implemented storage features.

## Eight research operations
| ID | Objective | Required deliverable |
|---|---|---|
| RELIC 01 | Existing archive cryptography and literature | Versioned literature and prior-art matrix; no unsupported novelty |
| RELIC 02 | Mathematical transformation of FK-1 into storage architecture | Storage-specific definitions, assumptions, security games and incompatibility analysis |
| RELIC 03 | TRAJECTORY state evolution and segment compartmentalisation | Explicit compromise model, bounds and counterexamples |
| RELIC 04 | TURN and archived key management | Credential lifetime, authorised revision, recovery and old-copy limitations |
| RELIC 05 | LOCK-S archive authentication | Integrity versus signer trust, completeness and rollback assumptions |
| RELIC 06 | Post-quantum security model | Primitive assumptions, hybrid composition review, concrete security limitations |
| RELIC 07 | Comparative security evaluation | Matched threat models, resource measurements, negative results |
| RELIC 08 | Consolidated mathematical specification and reference model | Reviewed specification, reproducible evidence, limitations and independent review package |

## Eight laboratory experiments
All are PLANNED. Use only synthetic fixtures and authorised local/native CI.
| ID | Objective | Acceptance evidence |
|---|---|---|
| RELIC-L01 | Library compatibility | Pinned versions, licence and advisory inventory, public vectors |
| RELIC-L02 | Streaming benchmarks | Matched workloads, throughput, memory, integrity and termination evidence |
| RELIC-L03 | Argon2id calibration | Public vectors, resource measurements, device profiles and safe bounds |
| RELIC-L04 | Restoration safety | User-selected synthetic fixtures; source preservation and transactional output |
| RELIC-L05 | Hybrid PQ compatibility | Exact draft/suite revision, independent vectors and compatibility results |
| RELIC-L06 | Credential policies | PERSONAL, QUANTUM and FORTRESS policy matrix, including missing factors |
| RELIC-L07 | PQ signatures | Public vectors; signature validity distinguished from trust |
| RELIC-L08 | Native platform acceptance | Desktop architecture and OS matrix, actual logs and resource results |

## Claim discipline
The owner reports twelve existing claim statuses; their exact register has not been supplied. Do not invent its content or acceptance outcomes. Preserve as an unresolved input. Initial review boundaries: persistent decryption capability is incompatible with unconditional retrospective secrecy after compromise of the full sufficient credentials; an offline archive cannot revoke copies previously obtained; integrity alone does not establish freshness, identity or rollback protection. Optional recovery changes the trust model. Compartmentalisation must specify precisely which secrets and segments are exposed. APEX is an integration concept, not a proof.

## Reference systems
- age v1.1.0 format: https://c2sp.org/age@v1.1.0 ; hybrid recipient protection is prior art.
- Tink streaming: https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming ; compare AES-256 configurations, not the default AES-128 recommendation.
- Go 1.27.4 HPKE: https://pkg.go.dev/crypto/hpke@go1.27.4 ; exact draft and interoperability still open.
- RFC 9106: https://www.rfc-editor.org/rfc/rfc9106.html ; Argon2id.
- libsodium Secretstream: https://doc.libsodium.org/secret-key_cryptography/secretstream ; authenticated termination reference, not AES-GCM.
- RFC 8878: https://www.rfc-editor.org/rfc/rfc8878.html ; Zstandard.
- Go os.Root: https://go.dev/blog/osroot ; traversal-resistant API, not complete extraction security.
- NIST FIPS 203 and 204: https://csrc.nist.gov/pubs/fips/203/final and https://csrc.nist.gov/pubs/fips/204/final .
- NIST SP 800-185: https://csrc.nist.gov/pubs/sp/800/185/final ; cSHAKE256 candidate; exact role requires review.

No reference system is automatically selected as the production architecture. Preserve AES-256-GCM, Argon2id, ML-KEM-768 + X25519, ML-DSA-65, cSHAKE256 as a research candidate, Zstandard and the three protection modes. No new cipher or release claim.
