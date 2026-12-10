# CONVERGENCE XVI | Credential integration acceptance contract

6 December 2026. Design requirements, not a new cryptographic construction. Source: RELIC VIII files 10 and 11; VERITAS II file 03 section B. Earlier VERITAS I commitment is superseded.

## Release-blocking design decisions

- K3: the archive commitment must bind the full canonical Core, including suite, archive identity, revision, previous manifest, chunk parameters and every slot. The existing QUANTUM laboratory header lacks several of these fields and is not the final Core. Exact encoding, ordering, revision semantics and noncircular dependency graph require independent review.
- K6: a reviewed per-slot committing unwrap must reject invalid credentials before releasing a candidate file key. Archive-level consistency alone cannot supply this property. No experimental GHASH construction adopted. Review exact standard construction, assumptions, encoding and implementation before integrating it.
- K5: no additional standalone password verifier. Assess the complete observable evidence and credential-processing path, including any optional future VERITAS reports.
- K9: one unified file-key schedule with separate roles and stateless indexed chunk keys. Existing laboratory HKDF and VLC1 writer are not yet a unified production implementation.
- A2: externally observable pre-release credential failures must have a common contract. Error identity alone does not establish uniform timing or work. Require independent evaluation before release; do not expose differentiated local or remote credential results on the strength of the research sketch.
- A6: FORTRESS requires actual cryptographic AND, not declaration checks or two alternative slots. The Go HPKE base-mode adapter is not PSK mode; choose the reviewed construction and recovery policy first.
- A5: bound metadata, slots, work, extraction and concurrent resources before credential operations. Streaming ciphertext inspection is only one part of this gate.
- A1/A9: pin exact suite and version, independent interoperability, pinned-sender signatures and authenticated envelope metadata. Public signature evidence never confers decryption or restoration authority.

## Acceptance evidence required before opening the operational credential path

1. Independently reviewed complete byte-level specification and dependency graph.
2. Reviewed archive-level and per-slot commitment arguments; precise threat assumptions and limits.
3. Independent known-answer vectors for the exact selected construction and full canonical context.
4. Bounded synthetic correctness checks for authorised credentials, context binding, route policy and uniform public rejection; independent review of observable behaviour.
5. Native integration with the existing complete authentication and publication path, preserving no early plaintext publication.
6. Recorded reviewer decision; no code path that automatically falls back to weaker protection.

All RELIC VIII A1-A9 remain open. No original mathematical result is claimed. No approval of a concrete new commitment scheme is implied. AEON and VERITAS remain independent of baseline completion.
