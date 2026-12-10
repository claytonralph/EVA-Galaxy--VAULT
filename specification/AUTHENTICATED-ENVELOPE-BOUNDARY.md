# REFORMATION | Authenticated envelope integration boundary

5 December 2026. Laboratory design requirements, not an implemented archive format.

The native QUANTUM adapter and HKDF adapter have passed isolated runtime tests. The following composition boundaries remain mandatory before an end-to-end archive qualification:

1. Admit bounded metadata and declared credential policies before expensive credential work. The sender policy and any expected pin come from independently trusted local configuration, never the archive's self-description.
2. Define a canonical noncircular header context that binds the version, mode, algorithm identifiers, slot descriptors, and archive identity. Define separately the final signed transcript that commits to the complete archive, including its protected key envelopes and encrypted content.
3. Validate signatures against the expected pin when one exists. Default to rejection of unsigned and unknown senders; any exception must be an explicit caller policy. Invalid or incomplete signatures never qualify for an unsigned exception. Signature status is not a completeness or decryption claim.
4. Establish slot commitment with an independently reviewed construction before passing a recovered candidate key into operational content processing. The existing HKDF Commitment role alone is not a committing encryption scheme. Do not equate ordinary AES-GCM authentication, a file-key checksum, or uniform error text with key commitment. Review the exact slot and full-archive binding, the security model, the use of low-entropy password-derived keys, and the externally observable failure contract. Preserve RELIC VIII's distinction between archive-level and slot-level commitment. A3 remains open.
5. Apply the fixed role-separated key schedule and verify every authenticated record and logical file digest before any authorised publication. Existing NEXUS legacy transcript and experimental QUANTUM formats do not automatically interoperate.
6. Restore only via an explicitly authorised staging and publication lifecycle. No release on incomplete verification; no implicit replacement of existing files. Multi-file atomicity and crash recovery remain separate unresolved gates.

No production format identifiers, AEON construction, new primitives or security proof are proposed here. FORTRESS requires a separately reviewed cryptographic AND construction; base HPKE is not that construction.
