# TITANIUM XI.III | Verified inspection and admission isolation

8 December 2026. Laboratory engineering only. Baseline `ee2d13d1b16806ed533a195f47e13b27e52cf456`, 43 commits. Code checkpoint `1d28c60fd9054e799c7089c6be99210d20e55aa9`.

## Defect and correction
The trusted resource-admission callback received the same catalogue pointer as the extraction logic. A callback could alter authenticated names, logical/data charges and file digest checks. The deliberately malformed signed synthetic fixture with an incorrect file digest could be accepted after the callback repaired that digest. The exported `Inspection` could also be edited or reconstructed and accepted by credential admission or extraction. Baseline failure log retained. This is a trusted-caller API integrity defect, not a remote cryptographic attack or evidence of an encryption break.

`Inspect` now establishes private independently owned verified state. `OpenKeys` and `Extract` reject edited or fabricated inspection views and use detached snapshots. `Extract` hands the admission callback a detached catalogue with an independent entry slice; immediate modifications are rejected with stage cleanup, while later synchronous changes to the retained view cannot change extraction. Concurrent mutation while entering these APIs or while returning admission remains outside the API contract. The callback and stage are trusted code; this does not defend against arbitrary same-process code execution or dishonest resource decisions. No format, A1, GUARDIAN VII or credential derivation change.

## Actual evidence
- Full `nx2portable` regression with pinned Go 1.27.4: 1,378 named pass events, nine skips, zero failures, 18 test-bearing packages. Offline module verification and vet passed.
- 17 reader mutation/callback subtests passed (19 named events including two parent tests). Original failures retained. Fresh dependency isolation audit 32/32.
- All four security test binaries cross-compiled. Linux native final kit: 107 named pass events, no skips or failures, 44 historical vector replays. All 72 listed files passed before and after the tests. Five actual modified-kit preflight refusal experiments passed; eight synthetic launcher unit tests passed, including postflight mutation, path with spaces and nonzero test exit preservation. Windows/macOS launcher execution remains outstanding. The manifest is a consistency check, not publisher authentication.
- Windows and Unix security launchers now preserve test, preflight and postflight status and manifest identity outside the package. Existing graphical kits are unchanged. No new dependencies, remote writes or GitHub workflows. Windows PowerShell process-local execution policy override is used for the launcher, as with the previous portable kit; no global policy changes.

## Unclosed gates
Independent human security acceptance, formal format allocation, production codec qualification, native Windows/macOS execution, operational identities and archive integration, recovery lifecycle acceptance, 50/100 GB qualification, production signing and final installers remain open. No confidential use, no permanent identifiers, no production approval. Preserve cumulative Git history and reconcile remote branches without force pushing. Never modify the public EVA-GALAXY repository.
