# RELIC-L03 | Argon2id reference compatibility | preliminary
Local fixed public fixture, 16-byte salt, 32-byte output, Argon2id version 19, 3 passes and 4 lanes. argon2-cffi 25.1.0 (libargon2) and cryptography 46.0.4 (OpenSSL 3.5.5) agreed on all three profiles, each repeated three times. Median wall-clock milliseconds in this Linux container, not hardware acceptance:
| Memory | libargon2 | OpenSSL |
|---|---:|---:|
|64 MiB|188.2|113.0|
|128 MiB|189.9|206.5|
|256 MiB|376.9|569.1|

RFC 9106 section 7.4 second recommended profile uses 64 MiB, 3 iterations, 4 lanes, 128-bit salt and 256-bit output. The larger profiles are exploratory. Actual device calibration, KDF resource admission, authenticated envelope binding, wrong-password rejection and dependency audit remain open. No user passwords, file operations or production implementation. Test fixture is stored with .fixture extension deliberately so the isolated lab can be materialised in a temporary module without triggering the normal three-OS application build. No production go.mod changes. The single Linux Go compatibility run is pending at this checkpoint.
