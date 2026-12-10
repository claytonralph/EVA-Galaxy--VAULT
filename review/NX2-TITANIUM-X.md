# TITANIUM X | distribution engineering batch 1

Base: 6cd8f836e515b76d66bd597e6a75890afe9572d1 (29 commits). Application core remains Prototype.17, packaged previously at df7fc9cebaba6b4fec851633131039bef05038a5. This is a distribution and qualification-runner revision, not a production release.

## Corrected distribution defects

- Qualification default output was inside the immutable platform package. Strict coverage and repeated runs conflict with such generated evidence. Both qualification routes now place default evidence beside the platform directory, reject an explicit output within it and leave failed external reports intact. Use an installed copy or explicitly select an external directory if preserving the entire extracted outer directory is necessary.
- Both runners now reject unlisted files and links; exact named-test admission rejects unplanned tests and duplicate terminal markers, and the GUI verifies the reported test count. Python launchers use isolation and disable bytecode caches. Windows launcher now preserves the child exit status.
- Installer scripts and platform applications are combined in one verified ZIP. No MSI/PKG/DMG or publisher signatures are claimed. No Python/Tk redistribution for Windows or macOS; Linux local runtime remains an unapproved ABI-dependent candidate.
- The packaging tool verifies the previous ZIP against a separately trusted digest, preserves six application/test binaries on each platform, replaces only the qualifier and launcher files, records both source checkpoints and creates strict manifests and an offline qualification reference.

## Gates

The fresh checksum-database-enabled candidate acquisition of github.com/klauspost/compress v1.20.2 failed at DNS. Do not bypass authentication or pin a guessed checksum. No new dependency or core format changes. Windows/macOS native tests require real hosts; cross-compiled builds are not execution evidence. Full PRECIS, independent security dispositions, recovery reconciliation, format approval, operational integration, production qualification and authenticated runtimes are still open. No remote writes: GitHub's main and three other branch heads are not in the supplied local bundle, and comparison against the local checkpoint returned 404. Import cumulative history into a new branch via normal Git transport only after reconciliation; no force push.

Commercial review: source constitution and LICENSE specify Apache-2.0. Commercial redistribution is permitted by that licence subject to its conditions; do not remove required notices, or claim exclusive rights over previously Apache-licensed code. Go and x/crypto, x/sys, x/text licences and patents notices are retained, as are bundled local Linux runtime notices. Runtime redistribution and dependency/advisory/SBOM review remain open. No licensing mechanism, subscription or cloud dependence added. Existing archive decryption must never be blocked by licence status. Proposed prices are provisional.

## Repeat qualification correction

The first candidate's 140 selected Linux tests passed, but the next strict backend preflight failed on five newly generated Python cache files. The original failed evidence ZIP and both earlier passing reports are retained. The isolated desktop integration test subprocesses now use `-I -S -B`, including a portable replacement of the POSIX-only no-tests fixture. The Windows recovery publication test remains intentionally gated. Both native runners re-verify the complete platform package after the tests, with failure status if any mutation occurred. This corrects the observed cause rather than deleting generated caches to manufacture a pass. No protected source changed.
