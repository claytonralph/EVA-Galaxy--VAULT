# GENESIS decision register | Batch 01 | 5 December 2026

Status: provisional design and synthetic evidence only. ARCHIVE-DRAFT.md remains authoritative draft 0.1. No public wire format or production writer is approved.

| Decision | Disposition |
|---|---|
| Encoding | Propose fixed-width unsigned big-endian scalar fields; explicit lengths; reject unknown reserved values, duplicate fields and trailing data. Exact byte offsets and suite registry remain open. |
| Authentication | Bind format version, mode, suite, envelope identity and record role/order in the authenticated transcript. A terminal record must bind record count, total plaintext length and manifest identity. Test-only framing checks a fixed synthetic two-record fixture; not a production parser. |
| Resource limits | Initial in-memory record cap 1 MiB and context cap 4096 bytes; reject excess before invoking AEAD. Archive-level, KDF, manifest and decompression caps require independent testing and final approval. |
| Nonce/key lifecycle | Standard Go AES-GCM random-nonce API uses 96-bit nonce and 128-bit tag. Library specifies maximum 2^32 encryptions per key; archive-layer budget and aggregate volume must be more conservative and enforced before production. A sample of 1024 distinct nonces is only regression evidence, not proof. |
| Password protection | Argon2id per RFC 9106; candidate golang.org/x/crypto v0.60.0 not retrieved. Parameter calibration and limits remain open. No password mode or fallback. |
| Recipient protection | ML-KEM-768 plus X25519 required; review exact HPKE draft/suite and transcript before integration. No final suite selection or interoperability claim. |
| FORTRESS | Both factors mandatory. No alternate envelope allowing a single factor. Exact composition remains open. |
| Metadata | Filenames and sensitive timestamps/attributes must remain inside authenticated encrypted metadata. Public size/version/routing leakage documented. |
| Extraction | Explicit user selection; no automatic discovery, overwrite or deletion; verify complete archive before committing restored output. Path rules and atomic no-replace semantics require OS-specific review. |
| Compression | Optional Zstandard; bounds on window, output and total expansion required. Library version and decoder profile open. |
| Signatures | ML-DSA-65 mandatory for supported signing feature; optional Ed25519; distinguish signature validity from trusted identity. Exact transcript and trust policy open. |
| Recovery | No recovery guarantee, no automatic recovery envelope; explicitly authorised backups only. |
| RELIC | Separate research; no new cipher, forward secrecy or post-compromise claim in VAULT. |

Do not treat this register as a frozen format. Open choices block a public writer, archive acceptance and all three mode gates.
