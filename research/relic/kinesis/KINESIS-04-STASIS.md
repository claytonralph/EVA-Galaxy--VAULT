# RELIC KINESIS IV | STASIS | 5 December 2026

Baseline VAULT main 8df389a20eb7c407d115952946b31f8131107d51. Both FK-1 storage candidates remain open. No production suite selected or changed.

## Local evidence

Go 1.27.3 linux/amd64, GOTOOLCHAIN=local, GOPROXY=off, GOSUMDB=off (no external modules needed). The previously verified Go distribution supplied by the owner was used. Selected upstream tests, each uncached:

- crypto/hpke: TestRoundTrip, TestVectors, TestSingletons; 227 PASS entries, 4 upstream skips. X-Wing KEM 0x647a with HKDF-SHA256 and AES-256-GCM round trip passed. The bundled X-Wing public fixed vectors instead use ChaCha20-Poly1305.
- crypto/mlkem: TestRoundTrip, TestBadLengths, TestConstantSizes; 7 PASS entries.
- crypto/mldsa: TestGenerateKey, TestSign, TestPublicKey, TestInvalidSize; 16 PASS entries, including ML-DSA-65.
- TestStaticPublicXWingVectors: two separate uncached test processes, each opening 20 pre-existing public ciphertext records; all 40 comparisons matched without instantiating a sender. Public fixture SHA-256 963d5c3130d42d150ab0c70379c37b025effe0fa16efc9a15a9b5600a4981c95. Local test SHA-256 112a3f98a51e4a1cac5ab8ed65acdc9538c4e9c3344e9873851267d8585ffa21. No arbitrary input or archive API. These are conventional control tests, not FK-1 archive restoration or AES-256 fixed-vector interoperability evidence.
- Existing VAULT local Batch 02 commit 957d98c: 42 PASS entries in the unchanged AEGIS regression suite. No new GitHub workflow required.

## Conditional AEGIS invariant

Consider equal-length challenge messages m0 and m1. Assume an IND-CPA-secure inner construction C = Enc(K,m_b) under its intended usage limits. Assume the complete observable outer-layer output O is efficiently simulatable from C, public context and randomness independent of the inner key and plaintext. Assume no additional leakage, oracle access or alternate credential path. An adversary distinguishing O for the two messages can be converted into an inner-ciphertext distinguisher by simulating that outer processing on its challenge ciphertext and forwarding the adversary's guess. In this restricted model the advantage is bounded by the inner construction's IND-CPA advantage. This is a conditional post-processing argument, not a proof of FK-1, implementation isolation, active attack security, integrity or availability. Real outer processing may violate the assumptions. Credential dependence, metadata leakage, error paths and host compromise require separate review. No automatic fallback or release of inner ciphertext to the user on outer failure is authorised.

## Candidate comparison and next gate

Native: distinguish transient processing state from persistent restore authority; demonstrate that storage-specific semantics offer a measurable property beyond the control. Loopback: ordinary receiver output is not persistent FK-1 ciphertext; live channel success does not establish dormant restoration. Both need a separately reviewed persistence model and a full archive acceptance boundary independent of individual epoch confirmation. The conventional control demonstrates recovery from sufficient persistent credentials without a sender, not retrospective secrecy after those credentials are compromised. Neither candidate has achieved dormant restoration. Keep RELIC experimental and separate; preserve AES-256-GCM and all three credential policies. Exact draft interoperability, production key lifecycle, Argon2id envelope, independent review and release gates remain pending. Local module retrieval remains DNS blocked.

References: https://pkg.go.dev/crypto/hpke@go1.27.3 ; https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/ ; https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/ . Go's source names draft-ietf-hpke-pq without an exact revision, so exact mapping is still open. No modifications to FK-1 repositories.
