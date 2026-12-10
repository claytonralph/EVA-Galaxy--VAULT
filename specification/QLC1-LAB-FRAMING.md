# QLC1 | Laboratory container framing

CONVERGENCE XVII, 6 December 2026. Experimental signed ciphertext inspection only.

QLC1 has a fixed introductory record, the existing canonical QUANTUM header, ordered fixed-size opaque recipient slots, ML-DSA-65 public key and signature, followed by the exact VLC1 capsule. The metadata encoder and reader do not confer authentication. The integrated inspection API requires a separately trusted sender pin and explicit total-container byte budget.

Length admission occurs before variable metadata allocation. The signed statement binds the existing header, ordered envelopes and complete capsule digest. The streaming verifier separately enforces the declared exact capsule length and end of input. The prefix's length values are framing, not new independent cryptographic commitments.

This does not define the production Core, a committing unwrap, a password scheme, FORTRESS, or credential-authorised restoration. No new cipher, algorithm or dependency. Existing laboratory limits remain. Public recipient and sender metadata remains visible. Blocking I/O deadlines and aggregate operation quotas remain caller responsibilities.

Do not ship QLC1 as the final archive format. A3 remains open and every RELIC VIII release gate remains in force.
