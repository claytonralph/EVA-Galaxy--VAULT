# VAULT laboratory command-line inspection

CONVERGENCE XVIII, 6 December 2026.

Usage: vault inspect-quantum <QLC1-file> <trusted-sender-sha256-hex>

This command is a local read-only laboratory operation. Supply a 64-digit hexadecimal SHA-256 fingerprint of the independently trusted sender's canonical ML-DSA-65 public key. Never treat a fingerprint obtained only from the inspected archive as independent trust.

Only regular files with stable caller-controlled paths and bounded sizes are supported. No credential processing, key recovery, archive creation or restoration is enabled. No public-format compatibility or production security claim. Filesystem identity and metadata checks are not a hostile-filesystem snapshot, and interrupt cancellation cannot guarantee termination of a blocking OS read.

On success the command emits one JSON report: laboratory format, trusted signature status, ciphertext integrity status, inner ciphertext digest and byte count, sender fingerprint, credential_validity=not_checked, restorability=not_established. The inner digest is not the whole-container digest. Exit codes: 0 successful inspection; 1 failed operation; 2 unsupported or invalid arguments. A signature and matching bytes do not establish that the archive can be decrypted or that intended contents were included.

Native test suite pending. No new crypto construction or release gate closure.
