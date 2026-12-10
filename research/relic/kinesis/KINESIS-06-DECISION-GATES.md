# RELIC KINESIS VI | Comparative acceptance gates

The previously verified source and channel reproduction establish active in-memory FK-1 communication. STASIS and EQUINOX establish conventional static controls, not FK-1 persistent protection. MONOLITH supplies a common read-only laboratory container and verifier, not either RELIC candidate.

## Decision logic

Define A as the independently protected AEGIS ciphertext, S as the stored representation, and R as sufficient authorised persistent restoration authority. Correctness requires Restore(S,R)=A (up to specified failure probability) after all producer processes terminate. Exposure of S and all sufficient R permits the same restoration operation; no unconditional retrospective confidentiality against that exposure may be claimed. Temporary process-state exposure is a distinct threat model.

Ordinary loopback that stores only the receiver output S=A has no additional persistent confidentiality. This specific variant is ineligible. A revised loopback storage model and native storage are not ruled out, but remain unspecified for production. A transcript of live communication alone is not evidence of restorability; an archive that cannot restore after shutdown is not acceptable. A static archive cannot continue computing or changing states while dormant.

## Required comparative evidence (not yet passed)

1. Written candidate-specific definitions of stored representation, persistent authority, transient state, credential and trust policies, corruption handling and claimed advantage over the conventional control.
2. Independent AEGIS layer remains protective under explicitly stated outer-layer exposure assumptions, without bypass or automatic fallback. Separate confidentiality, authenticity, availability and metadata leakage analysis.
3. Fixed public synthetic fixture: successful authorised restoration after process shutdown and an independent fresh-process invocation. Incorrect or absent required credentials must reject. No production key or user data involved.
4. Distinguish exposure of temporary processing state, one credential factor and all sufficient restoration authority. Report exclusions and limitations rather than claiming transfer of live-channel forward secrecy.
5. Equal-size control comparisons, complete archive acceptance, authenticated metadata and content binding, resource limits, independent interoperability and measured performance. Credential-free attestation must never substitute for keyed verification.
6. Independent review of candidate semantics and security arguments before any format freeze or RELIC-branded release. If neither candidate meets the mandatory gate, seek owner decision.

These gates do not implement a storage transformation, establish a new security theorem, or approve any production suite. Both candidates retain their research status; ordinary receiver-output-only loopback is excluded as insufficient for the specified goal.
