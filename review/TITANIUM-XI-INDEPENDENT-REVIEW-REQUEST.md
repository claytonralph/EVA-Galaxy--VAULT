# VTM Labs | Independent review submission

8 December 2026. EVA-GALAXY VAULT / ABSOLUTE III A1 / NEXUS II MONOLITH / GUARDIAN VII. This is an engineering submission, not an approval, certification or invitation to use confidential data. All tests must use public synthetic fixtures. Source and evidence are pinned by the accompanying manifest and checkpoint metadata; no permanent NX2 identifier has been allocated.

## Requested reviewer deliverable

For each original ID, return a written decision (OPEN / REJECT / CONDITIONAL / ACCEPT), exact spec revision and source commit, assumptions, justification or proof, counterexample where applicable, required corrective work, evidence to close and reviewer identity/independence. Do not equate implementation success or AI consensus with a security proof. No conditional or partial decision automatically authorises operational NX2. Preserve the existing gates and separate approval by the owner and qualified independent reviewer.

| Question | Required independent decision |
|---|---|
| Q1 / PO-1 | Exact commitment notion, reduction, key/commitment robustness, classical and quantum targets |
| Q2 / PO-2 | FORTRESS combined factors, partial compromise including recipient-key-known password model, multi-slot and multi-target bounds |
| Q3 | Exact implemented X-Wing/HPKE-PQ draft and suite IDs, official vector comparison and exporter choice |
| Q4 / PO-6 | H-1 literal full header hash in AAD; H-2 deferred unless separately proved and approved |
| Q5 | Tcom/password-verifier requirement, cost and leakage model |
| Q6 / PO-5 | Public vs credential-dependent error classes, timing options and physical-target evidence |
| Q7 / PO-3 | Multi-user composition and responsibility boundaries; leakage, independent proof and original missing obligations |
| Q8 | Standards drift and migration, including backward compatibility |
| Q9 | Independent timing/side-channel qualification; at least 10,000 measurements per outcome class, stated detectable effect and uncertainty |
| Q10 | Insider/sender trust, authentic pin establishment, replay/rollback and revision-state policy |

Use the authoritative `specification/ABSOLUTE-III-REVIEW-REGISTER.md`, `ABSOLUTE-III-AMENDMENTS.md`, `ABSOLUTE-I-ACCEPTANCE-REGISTER.md` and `review/TRINITY-III-REMAINING-BLOCKERS.md`. Every RELIC VIII A1–A9, AC-1–17, AM-1–10 and PO-1–7 is open. Original source documents named in the register must be obtained and checked where absent; in particular, the full original Qwen ABSOLUTE II and original PO-3/4/6 material are not represented as supplied. This packet includes reconciled specifications and available evidence, not a substitute for missing originals.

## NX2 independent work

Review `specification/NEXUS-II-MONOLITH-CONTENT.md`, `review/NEXUS-II-SECURITY-ANALYSIS.md`, `review/NEXUS-II-ACCEPTANCE-MATRIX.md`, the recovery study and XI recovery/sender-boundary addenda together. Every PO-NX-1–10 and M1/R/D/P decision remains open. In particular:

- PO-NX-1: quantify the conditional multi-key confidentiality bound, segment key usage and A1 dependency.
- PO-NX-2/3/5: separate keyless stream integrity, literal HH binding and sender authenticity; do not apply AEAD authenticity to an adversary who holds the AEAD key. Explicitly decide authentic replay and rollback scope.
- PO-NX-4: content commitment inherits A1's unresolved commitment assumptions.
- PO-NX-6: distinguish canonical catalogue/grammar from multiple conforming compressed representations; no universal cross-encoder byte identity.
- PO-NX-7: evaluate public size, recipient, sender, policy and revision leakage; compression remains opt-in, no length confidentiality claim.
- PO-NX-8: qualify actual native filesystem, no-replace and crash semantics, and trusted-parent/ancestor assumptions.
- PO-NX-9: R1 is OR of complete AND pairs, not single-slot-equivalent quantitative security; review correlated and weakest-pair compromise and custody.
- PO-NX-10: frozen Unicode name policy plus native filesystem collision and alias semantics, not just code-point agreement.

## Evidence to reproduce and limits

Use the full cumulative handover and authenticated offline Go 1.27.4 SDK; the dependency addon contains pinned portable Zstandard. Example: `go test -tags nx2portable -count=1 ./...`, `go vet -tags nx2portable ./...`, then inspect native and independent evidence. Existing local evidence includes public archive replays, A1/PRECIS interoperability, three-mode 10 GB runs, recovery slot matrix and writer/reader mutation tests. Native Linux passed; Windows/macOS tests are not yet qualified. No 50/100 GB evidence, source-required 24h parser fuzz completion, independent physical timing, full upstream runtime/distribution trust review, signed installers or final SBOM/advisory clearance. The Windows ZIP is a laboratory package, not a commercial product. Report independent results against exact source and fixture hashes, including failures and unexecuted tests. A successful review is not inferred from this submission.
