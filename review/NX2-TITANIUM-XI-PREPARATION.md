# TITANIUM XI preparation | Public identity planning and portable evidence intake

8 December 2026. **Laboratory engineering only. No independent review gate closed.**

Restored exact TITANIUM X.V commit `c131efce7f1a8964ab5d0dd25fefb8d2003e39f1`, verified all 1,783 baseline manifest entries and cumulative 38-commit history. Fresh full portable-tag baseline 1,305 named Go passes, nine skips, zero failures, 17 test-bearing packages.

## Application work

Native read-only `vault identity-lab` emits four fixed synthetic public fingerprints using standard Go ML-KEM-768+X25519 and ML-DSA-65 key APIs. The deliberately public fixture seeds must NEVER be used for confidential archives. No secret bytes or key files are emitted; no credentials, arbitrary key import, persistence, real identity trust, or archive-authorisation route is provided. Desktop Identity lab validates the known synthetic catalogue, requires exact full fingerprint confirmation, rejects wrong roles, duplicate reports and missing factors, and clears stale plans on every edit. PERSONAL uses password, QUANTUM recipient private key, FORTRESS both; sender pin is a separate rehearsal. A matching public test fingerprint is not evidence of real identity trust. Operational identity/password/key management remains gated.

Source app changes commit `e483cf639114c137badeb1957c1b8d1189cbcc8b`. Portable kit source checkpoint `6a8e34534bade4ddde29cb228f8cc8de0b1e1698`. Four inspector executables rebuilt; other six per target preserved, including all archive and recovery engines and portable-codec test binaries. All runtime archives, vectors and existing codec source/licences retained. All four kits passed independent readback manifest validation. Windows and macOS binaries are cross-compiled only. No production installer or signing.

## Distribution integrity

Unix launcher now rejects duplicate/case-fold duplicate, traversal and unlisted manifest entries before runtime extraction; all four negative tests passed. Windows launcher now performs postflight verification and records `postflight_exit`; static inspection only, no native Windows execution. Windows runtime probe now checks interpreter/sys.path containment and reports machine. Runtime inventories show Tk 8.6 on Windows, Tk 9.0 on Unix. Actual Windows/macOS runtime compatibility awaits native evidence.

## Fresh completed results

- Full tagged Go run after identity code: 1,316 named passes, nine skips, zero failures, 18 test-bearing packages; `go vet` and offline module verification passed.
- Native Linux complete refreshed kit: 53 GUARDIAN + 68 NX2 + 26 desktop = 147 named application checks, 58 additional codec checks (seven top-level, 44 archive replays, seven frame subtests). Private Python 3.13.18 and Tk 9.0.4. Runtime, application, codec and postflight all returned zero. 1,028 outer files verified before and after execution.
- Offline portable evidence reviewer independently replayed the actual result ZIP against the separately trusted kit SHA-256 reference: CONSISTENT_PORTABLE_PASS. It is not authenticated host attestation or external security approval. All 13 reviewer adversarial tests passed. References for all four candidates are retained separately in evidence.
- Initial identity GUI test failure was an erroneous Python test subprocess control argument; original log retained. Corrected three tests and full 26-test desktop run passed.
- Protected source comparison against X.V shows no changes in existing credential, seal, quantum, labarchive, recovery, NX2, dependencies or specification trees.

## Remaining gates

Full TITANIUM XI security closure, independent NX2 and A1 security review, formal format allocation, production codec memory/security review, dependency advisory/licence clearance, physical native Windows/macOS runs (Windows transactional recovery remains disabled), actual operational identity/credential store and archive integration, commercial signing/installers, 50/100 GB qualification, and independent production acceptance remain open. No confidential NX2 use, no permanent identifiers, no FORTRESS weakening, no release gate bypass. No remote writes or GitHub compute. Local exact history remains authoritative pending non-force remote import/reconciliation.
