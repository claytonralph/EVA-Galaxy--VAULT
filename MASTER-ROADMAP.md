# MASTER ROADMAP v1.0

46 tasks; all initially NOT_STARTED. Bootstrap work is preparatory, not phase acceptance.

## GENESIS | v0.1.0 | Foundation

- [ ] 01. Establish isolated LABS repository and CI. Evidence: Confirm ownership and branch; read-only public repository policy; CI test log.
- [ ] 02. Define security model. Evidence: Document assets, attacker capabilities, exclusions and assumptions.
- [ ] 03. Specify versioned archive format. Evidence: Canonical encoding, authenticated fields, resource bounds and suite identifiers reviewed.
- [ ] 04. Establish build and vector baseline. Evidence: Pin compiler, verify dependencies, record deterministic fixtures and build hashes.

Gate: all listed evidence accepted; outstanding security issues recorded.

## AEGIS | v0.2.0 | Authenticated encryption

- [ ] 05. Implement AES-256-GCM engine. Evidence: Reviewed library; known-answer and authentication rejection tests.
- [ ] 06. Implement Argon2id password protection. Evidence: Calibrated policy; salt and KDF bounds; wrong-password tests.
- [ ] 07. Implement key lifecycle and nonce policy. Evidence: No nonce reuse; documented usage limits; secret handling and cancellation tests.
- [ ] 08. Implement bounded streaming. Evidence: Explicit user selection; authenticated completeness; bounded memory and round-trip tests.

Gate: all listed evidence accepted; outstanding security issues recorded.

## NEXUS | v0.3.0 | Archive functionality

- [ ] 09. Integrate Zstandard. Evidence: Bounded decoder; compression optional; dependency inventory.
- [ ] 10. Implement files and directories. Evidence: Explicit selection, empty files, Unicode and directory round trips.
- [ ] 11. Encrypt filenames and metadata. Evidence: No names, timestamps or sensitive metadata in public headers; leakage review.
- [ ] 12. Implement safe extraction. Evidence: Reject traversal, links, device paths, collisions; no overwrite by default.
- [ ] 13. Verify archives and interrupted writes. Evidence: No partial success; originals preserved; staging cleanup and failure tests.

Gate: all listed evidence accepted; outstanding security issues recorded.

## CIPHER | v0.4.0 | Hybrid post-quantum modes

- [ ] 14. Implement recipient keys and secure storage. Evidence: Key import/export, fingerprints, secure storage and backup UX.
- [ ] 15. Integrate ML-KEM-768 and X25519. Evidence: Reviewed hybrid construction; both components required; interoperability vectors.
- [ ] 16. Validate hybrid context binding. Evidence: Pin suite/draft version; independent review; reject mismatch and downgrade.
- [ ] 17. Implement multiple recipients. Evidence: Independent authorised envelopes; explicit policy and privacy review.
- [ ] 18. Implement FORTRESS. Evidence: Password AND private key required; test each missing or incorrect factor.

Gate: all listed evidence accepted; outstanding security issues recorded.

## SEAL | v0.5.0 | Authentication and signatures

- [ ] 19. Authenticate archive manifest. Evidence: Bind structure, order, metadata and completeness; mutation tests.
- [ ] 20. Integrate ML-DSA-65 and optional Ed25519. Evidence: Signature scope and policy specified; known-answer and rejection tests.
- [ ] 21. Manage trusted signers. Evidence: Fingerprint verification, trusted/untrusted distinctions and clear UX.
- [ ] 22. Verify whole archives. Evidence: No extraction necessary; distinguish integrity from signer trust.

Gate: all listed evidence accepted; outstanding security issues recorded.

## TITANIUM | v0.6.0 | Security hardening

- [ ] 23. Cryptographic regression tests. Evidence: Known-answer, round-trip and independent interoperability evidence.
- [ ] 24. Fuzz archive parsers. Evidence: Bounded local fixtures; record corpus and runtime; fix failures.
- [ ] 25. Harden filesystem handling. Evidence: Platform-specific link and collision tests; stage output safely.
- [ ] 26. Resource and corruption testing. Evidence: Bounded KDF/decompression, cancellation, disk-full and truncation tests.
- [ ] 27. Review key management and dependencies. Evidence: SBOM, dependency audit, privacy review and secret handling evidence.

Gate: all listed evidence accepted; outstanding security issues recorded.

## PHOENIX | v0.7.0 | Desktop experience

- [ ] 28. Build unified desktop interface. Evidence: Select framework after native accessibility and footprint assessment.
- [ ] 29. Implement drag and drop. Evidence: Explicit consent and output location; preserve input files.
- [ ] 30. Build archive browser and key manager. Evidence: Authenticated listing, recipient selection and backup guidance.
- [ ] 31. Add password and recovery warnings. Evidence: No false promises; warn about permanent loss of credentials.
- [ ] 32. Progress, cancellation and OS integration. Evidence: Responsive UI, explicit right-click action, no silent background encryption.

Gate: all listed evidence accepted; outstanding security issues recorded.

## HORIZON | v0.8.0 | Native platform acceptance

- [ ] 33. Windows builds and installer. Evidence: Native run, signed installer plan, Unicode and filesystem tests.
- [ ] 34. Linux builds and packages. Evidence: Native run and package installation on selected distributions.
- [ ] 35. macOS Intel and Apple Silicon. Evidence: Native evidence on both architectures; signing/notarisation plan.
- [ ] 36. Cross-platform interoperability. Evidence: All supported writer/reader combinations across all modes.
- [ ] 37. Physical-device and performance tests. Evidence: Record hardware, timings, peak memory and large archive results.

Gate: all listed evidence accepted; outstanding security issues recorded.

## ABSOLUTE | v1.0.0 | Production release

- [ ] 38. Freeze format and compatibility. Evidence: Stable suite registry, migration and reader policy; published specification.
- [ ] 39. Independent security review. Evidence: External review of cryptography, parsing, key storage and extraction.
- [ ] 40. Resolve release-blocking findings. Evidence: No unresolved critical/high findings; residual risk register.
- [ ] 41. Publish docs and reproducibility. Evidence: Verified build recipe, SBOM, vectors, threat model and limitations.
- [ ] 42. Produce signed releases. Evidence: Installer signing, checksum verification, recovery and user documentation.

Gate: all listed evidence accepted; outstanding security issues recorded.

## ODYSSEY | v1.1.0+ | Android expansion

- [ ] 43. Integrate mobile core. Evidence: Shared engine compatibility and mobile resource budgets.
- [ ] 44. Android storage and key management. Evidence: Scoped storage, explicit file selection and platform keystore assessment.
- [ ] 45. Build Android graphical application. Evidence: Offline user workflow, accessibility and cancellation.
- [ ] 46. Verify mobile interoperability. Evidence: Native Android plus desktop archives across all supported modes.

Gate: all listed evidence accepted; outstanding security issues recorded.

## RELIC mandatory parallel gate (v1.2)

The original 46 tasks remain unchanged. RELIC 01–08 and RELIC-L01–08 are additional research and evidence workstreams, not re-numbered engineering tasks. See research/relic/README.md. Research isolation is mandatory until acceptance. RELIC acceptance and independent review are required before production format freeze and RELIC-branded release; seek owner decision if research cannot pass. No automatic release or format change.

## FINAL 1.0 execution amendment | NEXUS II MONOLITH | 7 December 2026

This amendment changes execution order, not the original 46 task IDs or RELIC gates. The private main baseline was GENESIS 14a9fdcb63fb63072013e424121fd731cd438384. Local NEXUS C1 source checkpoint is 316e37873eccccb0d4d3cb03af77dc322dec6b30 (Prototype.8 base 6822428c273ecd0d5c2ba49d5e869c3e1aa5b19a). Source synchronisation is separate from this documentation update; do not infer that the local tree is on main. Latest desktop build remains Prototype.8, synthetic only. C1 is a Linux cgo/libzstd 1.5.7 experiment, not shipped compression. Recorded C1 evidence: 422 manifest entries, 31 named compression/integration pass events, 10,000 exploratory fuzz executions, 1,018 default Go pass events, 14 packages, five skips and ten desktop tests. No production acceptance is claimed.

### Execution order and acceptance
| Operation | Deliverable and exit evidence |
|---|---|
| MONOLITH I | Review-ready new versioned content format, canonical grammar, literal header-hash AAD binding (Q4), threat/leakage model, key/nonce lifecycle, version/migration policy and independent vectors. No format allocation until approved. |
| MONOLITH II | Isolated streaming content engine with authenticated record ordering, completeness, bounded memory and mutation tests. Preserve A1; no changes to EGVARC01 or EGV-CORE 4 in place. |
| MONOLITH III | Portable authenticated Zstandard dependency, optional bounded per-file compression, reviewed bucket padding, logical hashes, expansion quotas and leakage analysis. |
| MONOLITH IV | Deterministic versioned Unicode filename policy, encrypted metadata, path/case/normalisation collision and link/device rejection on native platforms. |
| MONOLITH V | Multi-gigabyte round trips, cancellation, disk-full and RSS/throughput measurements; 100 GB is a qualification target, not a supported limit. |
| GUARDIAN V | Private staging, persistent ownership and reservation accounting, safe recovery with no automatic unidentified-file deletion, native crash and filesystem evidence. |
| TRINITY IV/V | Password and recipient identities, trusted sender pins, recovery design only after independent review; recovery must not turn FORTRESS AND into OR. No real credentials or confidential input until operational gates close. |
| NEXUS DESKTOP / TITANIUM | Complete isolated create/open/verify/extract workflows, accessible native UI, standalone packages, signed distributions, reproducibility and interoperability. |
| ABSOLUTE FINAL | Independent approval, all applicable release gates closed with evidence, approved format freeze, owner-approved manual publication. |

Run R1 review and qualification planning in parallel. Every RELIC VIII A1–A9, AC-1–17, AM-1–10 and PO-1–7 remains open. Prioritise Q1, Q2, Q6; Q3 exact suite/draft vectors, Q4 literal H-1 and Q5 Tcom; Q7–Q10 and missing original PO-3/4/6 remain required. Preserve class P/C, independent physical-platform AC-7 (at least 10,000 measurements per outcome class, stated minimum detectable effect), 24-hour credential/container fuzz campaigns, upstream dependency authentication, licence/advisory review, native Windows/macOS evidence, AC-8 filesystem and AC-13 leakage review. No runtime override of operational gates. H-2 remains deferred. No claim of absolute security, anonymity or secure erasure.

Defer multi-volume and repair records to 1.1; comments may follow 1.1; other archive imports and explorer integration to 1.2; Android to a later milestone subject to owner approval. Original ODYSSEY task IDs remain unchanged. Public EVA-GALAXY repository is out of scope. Use local computation first and one consolidated native qualification batch when necessary.

### GUARDIAN VI local engineering checkpoint (7 December 2026)

Isolated MONOLITH publication implemented and qualified on Linux: rooted native no-replace rename, directory sync, actual >1 GiB final destination readback, failure classification across the commit point, forced termination before/after publication and pending journal admission block. Darwin implementation cross-compiled only; Windows publication fails closed. 1125 named short-regression pass events, 15 packages, 9 skips, separate large fixture pass. No production gate closed. See research/monolith/GUARDIAN-VI-PUBLICATION-LAB.md. Next: persistent transaction association/recovery protocol, Windows publication and native filesystem qualification, pending independent MONOLITH research. The public and private remote repositories were not changed during this batch.

### GUARDIAN VII local engineering checkpoint (7 December 2026)

Isolated recovery session with persistent operation/stage/destination association, advisory cross-process exclusion, pre-publication logical fingerprint, bounded readback and explicit absent/published accounting reconciliation. Actual forced-stop before/after rename and a separate >1 GiB published-tree recovery experiment passed on Linux. No automatic tree deletion. Windows no-replace MoveFileEx candidate and LockFileEx tests are cross-built only; full Windows publication remains blocked pending directory durability and native qualification. No production gate closed. See research/monolith/GUARDIAN-VII-RECOVERY-LAB.md. Next: native evidence, recovery UX integration on approved content profile, and independent MONOLITH review. No remote modifications.

### NEXUS DESKTOP | Prototype.9 recovery integration (7 December 2026)

GUARDIAN VII recovery sessions are now exposed in a separate synthetic desktop tab and native command. Generated content only, ephemeral fixture key, normal publication and simulated post-rename failure, persistent inspection, transaction-ID-bound explicit published-tree verification and reconciliation. Ambiguous and absent cases stay blocked in the GUI. No automatic deletion. Windows publication remains gated; macOS cross-compiled only. Desktop false-success regression hardened against an exit-zero wrong test executable. No new archive format or A1 changes, no release gates closed. Portable Zstandard, signed MONOLITH integration, operational identity/credential workflow, standalone packaging and independent review remain mandatory.

### NEXUS II MONOLITH | M1 research intake

The NX2 research history is reconciled with the Prototype.9 NEXUS DESKTOP history, preserving GUARDIAN VII. See `review/NEXUS-II-INTAKE.md`, `specification/NEXUS-II-IMPLEMENTATION-ROADMAP.md` and `review/NEXUS-II-ACCEPTANCE-MATRIX.md`. M0 research delivered, M1 intake started; every independent review gate remains OPEN. NX2 is isolated and unallocated. No confidential operational use. Next parallel engineering: M2 portable codec evaluation, M3 source snapshot and admission, M4 native publication, TITANIUM standalone desktop. M5 allocation and M8 qualification require independent approval. M6 integration remains gated by M5; M7 recovery remains disabled. No remote writes.
### TITANIUM I | Prototype.10 local checkpoint

Authenticated public fixture browsing implemented with the existing signed EGVARC01 / Core 4 route and existing A1 credential derivation. Complete ciphertext/signature, private metadata and mapped-content verification precede row exposure; second stable read must match the exact previously inspected whole archive digest. Native Linux short regression: 1,166 named pass events, 10 skips, 15 test-bearing packages; 14/14 desktop integration tests through the bundled local runtime; Go vet and 8-module / 16-record offline checksum verification passed. Standalone Linux local-runtime candidate uses private CPython/Tcl/Tk with no system Python fallback. Upstream authenticity, redistribution review and wider Linux ABI testing remain OPEN; local package verification discrepancies are recorded. Windows x64, Linux x64 and macOS ARM64/x64 application backends and targeted native-test executables built (Windows/macOS cross-builds only). Native Windows/macOS runners supplied, Windows publication remains blocked. No credentials, archive format, suite allocation, A1 policy or mandatory review gate changed. No remote write or GitHub Actions dispatch. Next: authenticated standalone runtime selection per platform, native Windows/macOS qualification, portable authenticated Zstandard selection, independent MONOLITH research reconciliation, then signed streaming and credential/identity integration only after applicable gates.

### NEXUS II × TITANIUM II | Prototype.11 laboratory engineering checkpoint

Preserved both NX2 intake and TITANIUM I histories. M2: bounded libzstd adapter/profile fuzz and tagged regression evidence; portable Go codec acquisition blocked by DNS, D-1 open. M3: Linux no-follow snapshot candidate and signed filesystem round trips in all modes with/without compression; authenticated catalogue capacity gate and short-write injection; other OS snapshot work and disk-full/native qualification remain open. M4: native exclusive rename Linux passed, Windows extended-path and macOS native primitives cross-built; directory-sync and post-rename uncertainty classification tested on Linux; native Windows/macOS durability/name tests and VJ02 reconciliation remain open. TITANIUM: 1232 named Go pass events, 16 packages, 15 skips; tagged NX2 74 passes, 4 skips; Linux desktop 14/14, 24/24 binary builds. Bundled Linux runtime remains unauthenticated lab candidate; Windows/macOS require installed Python/Tk. All gates, A1 and GUARDIAN VII preserved. No NX2 allocation or operational route. See review/NX2-TITANIUM-II.md; M5/M6/M7/M8 remain gated. No remote writes or compute.

### NEXUS II × TITANIUM III | Prototype.12 laboratory checkpoint

M2: decoder-independent exact single-frame preflight qualified with raw/RLE and compression-tagged fixtures; portable authenticated Zstandard acquisition remains blocked, D-1 open. M3: new local fixed NTFS and Darwin descriptor-relative source candidates cross-compiled; alternate streams/resource forks, links and observed devices refused; native tests and Darwin pre-open race limitation remain open. M4: exclusive archive creation publication, explicit published/durable/residue outcomes, capacity admission, no automatic cleanup of unconfirmed staging identity; Linux fault-injection and competing-destination tests passed. VJ02 reconciliation and native durability still open. Desktop: browser mode controls, horizontal scroll and stale-listing regression; 15/15 Linux GUI tests. Combined untagged qualification 1,252 named passes, 15 skips, 16 test-bearing packages; tagged NX2 94 passes, 4 skips. Four changed NX2 test binaries rebuilt; 20 unchanged binaries reused from verified Prototype.11. See review/NX2-TITANIUM-III.md. No production gate closed. A1 and GUARDIAN VII unchanged, NX2 placeholders not allocated, no operational route, no remote writes or compute. Next: authenticated portable codec and standalone runtime acquisition; native NTFS/APFS tests; review of source race and durability; M5 only after independent approvals.

### NEXUS II × TITANIUM IV | Prototype.13 laboratory checkpoint

M3/M4: destination/directory durability preflight before extraction journal/staging; partial stage attempt tracked without optional journal, conservative residue retained. New explicit native evidence runner rejects missing or skipped coverage as full success, records named outcomes and hashes. Native Linux selected runner: 53 GUARDIAN and 58 NX2 named pass events, 15/15 GUI tests, no missing or skipped tests; two parser tests passed. Fresh untagged suite 1,255 named passes, 16 skips, 16 test-bearing packages; tagged NX2 97 passes, five skips; vet and offline module verification passed. M2: original 44 and regenerated 44 synthetic archives replayed successfully with Go; fresh independent Python replay blocked by absent ML-DSA support; 105,957 completed short Zstandard frame/decoder fuzz executions; portable dependency still blocked by DNS. Four updated NX2 test executables cross-built/native Linux; 20 unchanged backends reused. See review/NX2-TITANIUM-IV.md. All A1, GUARDIAN VII and independent review gates preserved; no permanent format values, no confidential operation, no remote writes or compute. Native Windows/macOS execution, authenticated portable codec and standalone runtime acquisition remain next critical paths.

### NEXUS II × TITANIUM V | Prototype.14 laboratory checkpoint

M3: classified regular archive input, rejection of FIFO/link/hardlink, public-pass and planning EOF cancellation classification, partial-stage admission cleanup. Linux native tests passed; Windows fixed NTFS and Darwin reader candidates cross-built, trusted selected parent and Darwin pre-open race limitations remain. TITANIUM: package SHA-256 and architecture preflight, one evidence ZIP even on failure, full bundled Linux native runner without system Python, duplicate public inspection rejection. Fresh Go 1,265 named passes, 16 skips, 16 test-bearing packages; tagged NX2 107 passes, five skips; Linux native selected runner 53 GUARDIAN, 68 NX2, 16 GUI; four runner unit tests. Four NX2 test executables built; 20 unchanged backends reused. See review/NX2-TITANIUM-V.md. Portable Zstandard dependency acquisition, runtime authentication, Windows/macOS native testing, M1/D-1 and VJ02 remain open; no new interop/fuzz campaign. No production gate closed. A1, GUARDIAN VII, format placeholders and operational gates unchanged. No remote writes or compute. Native evidence and independent approvals remain necessary before M5/M6/M7/M8.

### NEXUS II × TITANIUM VI | Prototype.15 laboratory checkpoint

Desktop public archive browser now supports digest-bound restore to a fresh destination, with explicit confirmation and native reauthentication of the previously verified SHA-256 before restore staging. Mismatch refuses publication. Output queue, record and visible log bounded; exit-zero round trips require ordered six-phase completion evidence. Native runners strip inherited test-child/export selectors. Baseline fresh untagged Go suite 1265 named passes, 16 skips, 16 test-bearing packages; changed labarchive independently replayed 25 passes, three skips; tagged NX2 107 passes, five skips; five runner unit tests; native Linux desktop 19/19 in completed direct replay. Four TRINITY fixture test executables rebuilt; 20 verified unchanged executables reused. See review/NX2-TITANIUM-VI.md and packaged native evidence. M1/D-1, native Windows/macOS evidence, authenticated portable codec and standalone runtimes remain open. No A1/GUARDIAN VII or NX2 wire changes, no format allocation, no operational route, no gate closure, no remote writes or compute.

### NEXUS II × TITANIUM VII | Prototype.16 qualification distribution

Standalone Go native backend qualification runner with explicit OS-specific test plans, package integrity preflight, architecture checks, bounded logs, named test assessment and evidence ZIP. Runs without Python/Tk; does not qualify desktop GUI. Plan consistency checked against full Python runner. Four new platform binaries, 24 existing executables unchanged. See review/NX2-TITANIUM-VII.md and external handover evidence. Native Windows/macOS execution, authenticated portable codec and runtime acquisition, independent approvals and M5/M6/M7/M8 remain open. No A1, GUARDIAN VII, cryptography or archive format changes, no remote writes or compute.

### NEXUS II × TITANIUM VIII | Prototype.17 packaging and evidence intake

Strict offline review of returned native qualification ZIPs against a separately trusted distribution digest and exact manifests, executable hashes and named test plans; 16 adversarial unit tests. Prototype.16 outer manifest contained five generated Linux Python caches absent from its inner manifest; corrected packaging revision removes them. All 28 executable bytes retained. Native Linux replay evidence is recorded separately in the handover. Cross-platform fresh-cache D-1 candidate acquisition utility added; actual attempt failed at DNS with mandatory checksum database enabled. Independent Python ML-DSA import still unavailable. No new cryptographic or archive implementation, no new independent approval or native Windows/macOS execution, no gate closed, no remote writes or compute. See `review/NX2-TITANIUM-VIII.md`. Continue native platform evidence, authenticated portable codec and runtime procurement, R-5/VJ02 and independent reconciliation before permanent format/operational integration.

### NEXUS II × TITANIUM IX | Independent public-vector interoperability

Exact Prototype.17 baseline restored (1,148/1,148 manifest entries). Explicit host OpenSSL 3.5.5 ML-DSA/ML-KEM public-fixture adapter enabled independent Python NX2 replay without changing the content/credential engine. All three 44-case vector sets passed, including a fresh Go-generated set: 132 cases, 45 byte-exact independent ciphertext re-encodings, all listed KATs and frozen Unicode name-table digests. Ten adapter regressions passed. Limited format-4 A1 replay: 40 checks passed, 26 skipped, including 29 eligible Core cases and FORTRESS cross-factor rejection. Alternative password handling is deliberately printable-ASCII-only; original Python entry points remain fail-closed without required dependencies. No full PRECIS replay, pyca HPKE triangulation, independent third NX2 implementation, external review, or gate closure. No Go/application changes; previous Prototype.17 distribution unchanged. M1–M8, D-1, R-5/VJ02, native Windows/macOS, runtime provenance and final independent qualification remain subject to existing gates. See `review/NX2-TITANIUM-IX.md`. No remote writes or GitHub compute.

### NEXUS II × TITANIUM X | Distribution completion, engineering batch 1

Restore the 29-commit TITANIUM IX bundle and all four uploaded volumes. Correct qualification-output placement and local manifest coverage, align exact named-test admission with the offline reference, isolate desktop launchers from user Python packages and prevent generated caches. Consolidate installer scripts and four platform packages; preserve 24 application/test executables byte-for-byte, rebuild only four standalone qualification runners. See `review/NX2-TITANIUM-X.md`. Retain actual qualification logs outside the source tree. No cryptographic changes, no format allocation, no operational NX2 enablement or gate closure. D-1, runtime authentication, Windows/macOS native runs and independent review remain open; commercial terms provisional. Apache-2.0 and third-party notices preserved; no commercial licensing mechanism added.

### NEXUS II × TITANIUM X.II | Laboratory qualification and release reproducibility

See `review/NX2-TITANIUM-X-II.md`. Fresh native Linux 10 GB exact-byte synthetic disk-backed round trips in all three modes; 12 restored files rehashed. 50/100 GB fail disk admission locally. Hardened benchmark harness and independent public A1 archive replay (56/56 across historical and fresh archives, limited Unicode fixture preparation only). Non-short Go suite 1,293 passes, 9 skips, no failures. Native host Zstandard research 109 passes, four skips; four fuzz campaigns total 528,586 executions. All 28 packaged Go executables compared against two same-SDK rebuilds; exact match, not independent host certification. Offline audit/inventory tool and seven regressions. Application and SDK ZIPs unchanged; no operational cryptographic changes or gate closure. No GitHub writes or compute. Continue remaining external distribution and security gates; do not promote this evidence to production approval.

### NEXUS II × TITANIUM X.III | Desktop readiness

Public authenticated archive browser gains filtering, sorting and counts without changing digest-bound restoration. Strict JSON/native completion admission and exact qualification skip summaries. Native Linux installed qualification 144/144; standalone repeat 121/121; all 963 installed hashes remain intact. Fresh Go regression 1,293 named passes, nine skips, no failures. Four platform desktop distribution updated, all 28 Go executables and installer/runtime files preserved. See `review/NX2-TITANIUM-X-III.md`. No crypto changes or operational NX2, no external gate closed; no GitHub writes or compute.

### TITANIUM X.IV portable candidate and independent A1 replay
D-1 advanced: authenticated portable Go candidate implemented and tested with cross-encoder semantic replay; production dependency review and approximate decoder memory bound remain open. Independent A1/PRECIS executable replay passed, including frozen repertoire; independent reviewer approval remains mandatory. Runtime candidates acquired; Linux Tk 9 desktop exercised, Windows one-click candidate prepared, macOS native runs outstanding. No production gate closed. See review/NX2-TITANIUM-X-IV.md and cumulative handover evidence.

### TITANIUM X.V | Unix standalone candidate distribution

All four target runtime kits now exist (Windows X.IV, Linux/macOS X.V); acquired runtime archive retained exactly and separate from strict app tree. Linux native 144/144 selected tests and portable codec suite, runtime probe and postflight passed; both macOS cross-target kits await native execution. Warmed decoder resource/concurrent caller experiment passed, not formal maximum memory evidence. Tagged short Go regression 1,298 passes, 16 skips, zero failures; non-short rerun interrupted and retained. See `review/NX2-TITANIUM-X-V.md`. Direct Git transport blocked by DNS; reconcile history via a separate non-force import branch. Production gates remain open.

### TITANIUM XI preparation | Public identity planning and portable evidence intake

Public synthetic X-Wing/ML-DSA identity catalogue and desktop mode/fingerprint confirmation implemented; no key or password input, persistence, real identity trust or archive authority. Four portable kits refreshed, only inspectors rebuilt. Native Linux 147/147 selected application and 58/58 codec checks, private runtime and postflight passed; full portable-tag Go suite 1,316 named passes, nine skips, zero failures. Exact offline portable evidence replay and 13 adversarial reviewer tests passed; four malformed Unix manifest cases rejected. Windows postflight added but not natively run; Windows/macOS qualification, real identity management, independent review, formal allocation and production acceptance remain mandatory. No cryptographic or format changes. See `review/NX2-TITANIUM-XI-PREPARATION.md` and cumulative evidence. No remote writes or compute.

### TITANIUM XI.II | Archive admission and FORTRESS recovery qualification

Fixed laboratory pass-1 plan mutation admission before key derivation and output; 13 mutation cases and one valid control passed. Full portable Go suite 1,359 named passes, nine skips, zero failures, 18 test-bearing packages. Three-slot FORTRESS factor matrix 27/27 in Go and independent Python; build-graph isolation audit 32/32 and 7 unit tests. New supplemental native qualification binaries for all four targets, native Linux 88 named pass events including 44 vector replays. Windows/macOS native runs remain open. Recovery multi-target risk, canonical compression semantics and filesystem trust assumptions clarified without changing frozen specifications. See `review/NX2-TITANIUM-XI-II.md`. Existing XI GUI kits unchanged, no independent gate closed, no operational NX2 or permanent allocation, no remote writes or compute.

### TITANIUM XI.III | Reader admission isolation and native security qualification

Corrected mutable authenticated inspection and catalogue callback aliasing; 17 targeted subtests, 1,378 full portable-tag Go named pass events, nine skips, zero failures across 18 test-bearing packages. Four security binaries built; native Linux supplement 107 named passes including 44 archive replays, 72-file pre/postflight integrity, five modified-package refusal tests and eight launcher unit tests. Fresh 32/32 source isolation audit. Existing GUI kits unchanged. See `review/NX2-TITANIUM-XI-III.md`. Independent approval and operational integration remain gated; Windows/macOS native tests and 50/100 GB qualification still outstanding. No new dependencies or remote writes.

### TITANIUM XI.IV | Application read-only file inspection stability

Reproduced same-length in-place edit with restored mtime passing the previous stable-file wrapper; corrected Unix native change stamps, Linux descriptor-based leaf classification and Darwin nonblocking no-follow admission. Six targeted scenarios passed (seven named events). Full portable-tag regression 1,385 named pass events, nine skips, zero failures, 18 test-bearing packages; 76 standalone Linux application test events, 32/32 source isolation, 71 Python tooling tests. Four inspector binaries and four application-test binaries built; four portable kits refreshed without modifying the other 24 executables. Fresh Linux portable run 147/147 selected application and 58/58 codec checks, postflight and offline evidence review passed. Windows stable-path contract unchanged; Darwin device-open race remains. No cryptographic changes, independent gate closure, operational NX2, permanent allocation, remote writes or compute. See `review/NX2-TITANIUM-XI-IV.md` and cumulative evidence.

### TITANIUM XI.V | Windows inspection candidate and sender-trust review preparation

Windows read-only inspection now uses a held native fixed-NTFS file handle, restrictive sharing, direct identity/change stamps and leaf/path admission; 21 exact native qualification events supplied but not executed on Windows. Linux full baseline 1,385 named passes, nine skips, zero failures; 76 Linux application tests, eight cross-target builds, 85 Python tooling tests and 32/32 isolation checks. Only Windows portable kit refreshed; older Linux/macOS XI.IV kits retained. New 15-case all-mode sender-trust and replay boundary test passed on Linux, qualifying PO-NX-2/5 reasoning without claiming proof or rollback prevention. Independent review packet prepared; no external gate closed, no operational NX2, no permanent identifiers, no new dependencies, no remote writes or compute. See `review/NX2-TITANIUM-XI-V.md`. Native Windows/macOS and independent professional dispositions are critical path items, not replaceable by more local prototypes.
Final full rerun including the sender-boundary test: 1,404 named pass events, nine skips, zero failures; vet passed. No shipped binary rebuild needed for the test/review-only follow-up.

### TITANIUM XI.VI | Writer callback isolation

Reproduced synchronous source callback changing the admitted chunk count after emission (334371 reported versus 268819 emitted), and writer callback affecting catalogue validation. Snapshot admitted plan before callbacks and disk admission; enforce late cancellation. Five new scenario subtests passed. Short tagged Go suite 1404 named passes, 16 skips, zero failures; full rerun interrupted after 1346 passes and six skips, not qualified. Four NX2 binaries cross-built; native Linux direct run 67 named passes including 44 archive replays. Vet and 32/32 isolation passed. See `review/NX2-TITANIUM-XI-VI.md`. Existing GUI packages unchanged; no operational gate closed, no permanent identifiers, no new dependencies or remote modifications.

### TITANIUM XI.VII | Consolidated external qualification intake
Restored XI.VI and completed its previously interrupted full portable-tag Go suite: 1,411 named passes, nine skips, zero failures, 18 passing test-bearing packages; vet, offline module verification and 32/32 source isolation passed. Consolidated 14 selected tests into 146 exact named outcomes including 44 archive replays. Native Linux kit passed all 146 and 73-file pre/postflight; independent offline consistency review accepted. Launcher tests 12/12 and reviewer tests 17/17. Original four security test binaries and graphical applications retained unchanged. One-click combined Windows application/security intake ZIP built and child digests verified; native Windows/macOS not executed. See `review/NX2-TITANIUM-XI-VII.md`. Prioritise external dispositions and native results, not endless local prototypes. No independent gate closed, no operational NX2, no permanent identifiers, no new dependencies, no remote writes or compute.

### TITANIUM XI.VIII | Combined evidence intake and distribution inventory
Offline combined Windows reviewer and exact Windows postflight evidence count, 14 added synthetic adversarial tests; complete Python tools 120/120. Actual four portable distributions verified, 33 Go binary metadata records and acquired runtime asset hashes checked, Windows runtime 3386 regular files matched original asset. Draft inventory only; native transitive dependencies, legacy Linux runtime review, licences and advisory clearance remain open. Prior native Linux evidence re-reviewed, not rerun. Go vet, module verification and 32 release-isolation checks passed. No Go application or crypto changes, no new application rebuild, no remote writes or compute. See `review/NX2-TITANIUM-XI-VIII.md`. Native Windows/macOS and independent external dispositions remain critical path.

### TITANIUM XI.IX | Native linkage and advisory intake
Verified four exact portable kits and inspected 187 native headers (including 24 vendored cross-target PE templates); 13 static/import archives inventoried but not analysed. Identified legacy Linux runtime host dependencies and six declared Debian package versions, PE delay import presence, and unmatched native import names. Built 24 exact-version advisory query inputs from embedded Go metadata, installed Python metadata and pip vendor declarations; actual OSV request blocked by DNS, no advisory clearance. Full Python tools 136/136, offline module verification, vet and 32/32 release isolation passed. No Go/application/crypto changes or application rebuilds, no new dependencies, no remote writes or compute. See `review/NX2-TITANIUM-XI-IX.md`. External qualification and independent decisions remain the release critical path; no production gate closed.

### TITANIUM XI.X | Single-runtime Linux distribution
Removed redundant local Debian runtime and launcher from the digest-pinned Linux portable candidate (935 files, 27,716,166 bytes). Retained every Go executable, upstream runtime, codec and GUI source byte-for-byte; inner launcher delegates to the outer isolated runtime. Fresh Linux portable qualification 147 selected application and 58 codec named passes, pre/postflight and independent offline review passed. 93 outer manifest entries. Native linkage now 23 inspected of 25 candidates, seven unmatched import names; host and static dependency clearance still open. Full Python tooling suite 144/144. Updated 24-query advisory intake; DNS blocked again, no clearance. See `review/NX2-TITANIUM-XI-X.md`. No independent security gate closed, no operational NX2, no permanent allocation, no remote writes or compute.

### FINALIS | Integrated synthetic archive application (after TITANIUM XI.X)
A separate opt-in research desktop now exercises NX2 create, reopen, full authenticated verification and browse, and transactional restore with VJ01 journal, with the existing GUARDIAN VII public interruption/inspection/reconciliation bridge in a separate tab. Fixed public identities and generated public source only; no arbitrary source/import route, real key store, confidential use or production approval. Existing shipped command dependency graphs remain isolated. No change to primitives, format placeholders or ABSOLUTE III A1; GUARDIAN VII remains separate. Native Linux backend and Tk integration tested; Windows/macOS candidate builds require native tests. Production integration, independent approvals, real identity and recovery management, large archives and signed installers remain open. See research/finalis/README.md and retained evidence.

### FINALIS | Real public-file application workflow

Added explicit non-confidential regular-file selection (32 files, combined 4 MiB), bounded snapshot import, public import session profile and full authenticated verification and transactional restoration. Real upstream LICENSE, README.md and go.mod from the authenticated compress v1.20.2 module restored byte-exact in PERSONAL, QUANTUM and FORTRESS on Linux. Five backend workflows and two bundled-runtime desktop integration tests passed. Public known keys remain mandatory in this lab; no confidential inputs, real identity store, permanent format allocation or independent approval. Owner-returned Windows combined qualification failed both application and security stages, including directory-sync access denial and native file admission/sharing failures; runtime and portable codec stages passed. Retain the actual evidence, and resolve Windows defects before declaring readiness. No production gate closed.

### FINALIS | SOVEREIGN local trust and identity custody
Role-specific persistent contact enrolment, local revocation and identity passphrase rewrap into a new file are integrated into the laboratory exchange desktop. Native no-replace small-record publication uses file and parent-directory sync. No automatic key rotation, global revocation, hostile-directory defence, production approval or archive format change. See `research/finalis/README.md`. Archive-creation crash recovery, NEM-11 authenticated receipts, native Windows/macOS and large archive qualification remain open.
