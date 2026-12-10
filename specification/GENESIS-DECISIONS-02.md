# GENESIS + AEGIS decision register 02

Owner-approved private development target: claytonralph/Eva-Galaxy-Vault, main. Original public FK-1 remains read-only. Batch 01 decision register and archive draft remain provisional. No public format identifier is assigned.

Synthetic acceptance model adds a bounded record count and aggregate byte budget, rejects a mismatched fixture header, binds record role/index and header digest, and checks terminal count, length and digest. Cancellation and every failed completeness check must release no restored bytes. This is a test-only model; its deliberately tiny budgets are NOT archive limits. Production streaming, cancellation during I/O, transactional staging, key lifetime enforcement and filesystem safety remain open. No claims of secure memory erasure: clearing a Go slice does not guarantee all copies are removed.

Native CI action references resolved from GitHub tag refs and pinned to commit SHAs; full dependency review still pending. Target Go 1.27.4. No Argon2id or Zstandard fallback. The mock-up is a PHOENIX reference only. RELIC stays outside production.
