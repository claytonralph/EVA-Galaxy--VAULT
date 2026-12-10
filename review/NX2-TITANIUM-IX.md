# TITANIUM IX | Independent public-vector replay

Baseline: `df7fc9cebaba6b4fec851633131039bef05038a5` (Prototype.17). All 1,148 source manifest entries verified; cumulative Git history restored. No application binary, Go source, dependency pin, credential construction, GUARDIAN VII, wire format, or gate changed. Prototype.17 remains the application distribution.

## Engineering result

The installed pyca cryptography 46.0.4 has no ML-DSA/ML-KEM Python API here and the installed environment lacks precis-i18n. The host OpenSSL 3.5.5 exposes both post-quantum primitives. An explicit public-fixture adapter supplies ML-DSA-65 verification (including context) and ML-KEM-768 deterministic public fixture seed import and decapsulation. The independent Python archive parser, X-Wing combiner, HPKE schedule, A1 key derivation, chunk schedule, AEAD, name checks and encoder remain the original implementation. The alternative route deliberately uses only printable ASCII passwords and refuses all other text, rather than claiming to implement PRECIS. Default entry points still require the original dependencies and do not silently fall back. The OpenSSL adapter is an engineering cross-implementation replay, not a third independent NX2 implementation or external reviewer endorsement.

## Fresh results

| Dataset | Archives | Byte-exact independent ciphertext re-encodings | Outcome |
|---|---:|---:|---|
| Original NEXUS II research | 44 | 15 | pass |
| TITANIUM IV regenerated | 44 | 15 | pass |
| TITANIUM IX freshly generated | 44 | 15 | pass |
| Total | 132 | 45 | pass |

Each dataset contains 15 successful, 8 public-rejection, 4 credential-rejection and 17 content-rejection cases. KATs for segment keys, names, Padme, AAD, nonce, catalogue and exhaustive EGV-NAME-1 Unicode 15.1 fold/NFC digests passed in each replay. All ten adapter tests passed, including wrong ML-DSA context/message, mutated signature, ML-KEM implicit rejection, incorrect lengths, explicit activation, ASCII refusal and mocked infrastructure failures/false success. Fresh Go vector generation and offline module verification passed. Runtime versions and local SHA-256 digests recorded; these do not authenticate upstream provenance.

The limited format-4 A1 replay passed 29/29 eligible Core cases (one non-ASCII case skipped), six malformed-Core decode cases, four eligible ASCII password cases (25 non-ASCII cases skipped), and one HPKE single-shot vector. Crossed FORTRESS factors and single-factor attempts failed as expected; low-order encapsulation cases retained their original class. This is **40 passed, 26 skipped**, not a replay of the entire historical 85-check TRINITY III suite. The exhaustive Unicode password-policy check, pyca HPKE triangulation and filesystem restore were not run in this limited replay. No new full Go suite or native platform qualification was conducted because no Go or application source changed; the prior 1,281 named Go passes and 140/140 selected Linux checks remain historical evidence.

## Reproduction on a compatible Linux host

Use only public synthetic vectors. The adapter passes the known public test seeds to OpenSSL on its command line; never supply operational secrets. Host OpenSSL must be 3.5 or newer; Python requires argon2-cffi and cryptography with X25519/AES-GCM, plus a compatible system libzstd for compressed vectors. The recorded host used Python 3.13.5, Unicode 15.1.0, libzstd 1.5.7, OpenSSL 3.5.5. No dependencies have been newly pinned or shipped.

From the source root:

```
python -I tools/test_nx2_openssl_fixture_backend.py
python -I tools/nx2_openssl_replay.py /path/to/public/nx2/vectors
python -I tools/a1_openssl_ascii_replay.py /path/to/public/lab04-vectors.json
```

The original independent Python runner remains the required route for full PRECIS and original dependency qualification when available. Alternative replay output must not be used to approve the password policy, third implementation, format allocation, or production operation.

## Remaining mandatory gates / external actions

- M1: independently disposition R-1 through R-7, D-1, Q4, P-1/P-2 and proof obligations, including full A1/Unicode dependency review. Evidence is now available from an alternative primitive backend for the public NX2 vectors.
- M2: obtain and independently review the authenticated portable Zstandard candidate. Local DNS remains unavailable; no module was introduced. The previous acquisition failure is preserved. Use existing `tools/FETCH-NX2-ZSTD-CANDIDATE.ps1` or `tools/fetch_nx2_zstd_candidate.py` on connected compute.
- M3/M4: run the existing Prototype.17 qualification on actual Windows and macOS hosts. The standalone backend needs no Python/Tk. Return evidence ZIPs and review them against the trusted Prototype.17 reference. GUI still needs authenticated standalone runtimes.
- M5/M6/M7/M8: no permanent format identifiers, operational integration, recovery credential enabling or production qualification before required approvals. R-5/VJ02 recovery reconciliation, 100 GB target, third implementation, side-channel and full fuzz requirements remain outstanding.

No remote writes, no GitHub compute, no release packaging churn. Application remains Prototype.17. This engineering checkpoint is a source and evidence revision only.
