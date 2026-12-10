# NEXUS II | MONOLITH: implementation roadmap

7 December 2026. This roadmap goes from the laboratory reference to a reviewed 1.0 content format. Every milestone ends with evidence, never with a self-declared gate closure. **Independent approval is required before M5 and before M8.**

| Milestone | Scope | Exit evidence | Depends on |
|---|---|---|---|
| **M0 (done, this package)** | Specification; laboratory reference `research/nexus2`; independent Python reader and encoder; vectors; attack matrix; crash, cancel and fuzz; 16 GiB bounded-memory run; recovery study; Prototype.8 cancel fix | `evidence/NEXUS-II.md` | — |
| **M1: review intake** | Owner and reviewer read the spec, the security analysis and the recovery study. Dispose of R-1 … R-7 and D-1, and decide Q4 with the literal-HH evidence | Review register entries for each item | M0 |
| **M2: portable codec** | Select and pin a Zstandard implementation (pure-Go or reviewed libzstd). Licence and advisory review; sumdb verification; cross-implementation decode vectors; decoder fuzzing on the selected library | Dependency dossier; decode KATs from two encoders | D-1 decision |
| **M3: production source and reader I/O** | No-follow snapshot of a filesystem source (refuse links, devices, reparse points, ADS); identity re-check between passes; I/O error injection; disk-full handling; GUARDIAN `space` gate in admission | Native tests on Linux, Windows and macOS | M1 |
| **M4: native publication** | Windows `MoveFileExW` (no replace) plus `\\?\` long paths; macOS `renamex_np(RENAME_EXCL)`; directory fsync semantics per OS; native name-policy qualification (P-2) | `NoReplaceAtomic = true` on all three; native extraction-race tests | M1 |
| **M5: allocation (owner and reviewer)** | Allocate the Core format byte and container magic (proposed 5 / `EGVARC02`); freeze labels; regenerate vectors; add a third implementation (e.g. Rust) for interop | Signed allocation record; vectors v1 | **Independent approval** of M1–M4 |
| **M6: integration** | Wire NX2 into the CLI and desktop *behind* the existing laboratory gates. EGVARC01 → NX2 migration tool (§14). VJ02 publish-intent record (R-5). Revision chaining (R-6) | End-to-end tests in all modes; migration round trips | M5 |
| **M7: recovery kit (if approved)** | Optional R1 recovery-slot creation with a generated code and an offline key; custody guidance; rotation by re-seal | PO-NX-9 review outcome; UX review | PO-NX-9 approval |
| **M8: qualification** | 100 GB target on all platforms; performance and memory budgets; side-channel scope statement; final acceptance-matrix review | Qualification report | **Independent approval** |

## Engineering notes for the integrator

1. **Keep A1 untouched.** The only credential-package change is `ContentProfile`, which selects the format byte and chunk admission. Any further change to `internal/credential` needs its own review.
2. **Two passes are structural.** A1 binds `ChunkCount` into `contentCtx`. Do not "optimise" into single pass by moving N out of the Core. That would be an A1 change.
3. **Admission before staging.** Keep the `admit(catalogue)` callback contract. Nothing may touch the destination filesystem before the authenticated catalogue has passed quotas.
4. **Error classes are an API.** Never surface finer distinctions than §12.3. In particular, never report cancellation as tampering (the Prototype.8 lesson).
5. **Vectors are normative.** Regenerate them with `NX2_VECTORS_DIR=… go test -tags nx2zstd -run TestGenerateVectors ./research/nexus2` and verify with `python3 -I tools/nx2_independent.py verify …` in CI on every change.
