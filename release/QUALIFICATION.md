# Native qualification | 10 December 2026

Private GitHub Actions run `48536153494`, qualification commit `2a9a09ec14c30b46f040db704430d32f71421be8`. Application commit `3dccd52179f85e6a563e4424ddbe67f0e02fb728`; UI commit `ea1f3e3967218792666b7df10733a9cded2ac947`. Each evidence archive was checked against GitHub's SHA-256 digest and its reported asset hashes matched the actual release packages.

| Target | Stages passed | Explicit skip lines | Native backend rebuild | Installation |
|---|---:|---:|---|---|
| windows-amd64 | 35/35 | 41 | Byte-exact | PASS |
| darwin-amd64 | 28/28 | 8 | Byte-exact | PASS |
| darwin-arm64 | 28/28 | 8 | Byte-exact | PASS |


91/91 executed stages passed. Stage counts are not individual test counts. Each runner passed six desktop workflow tests and the branding regression. Windows preflight and operational NX2 recovery tests passed. The old MONOLITH synthetic Windows demonstration remains explicitly unsupported and skipped. Timing AC-7, peak-memory and some fixture/vector/helper paths were conditionally skipped. The two macOS desktop logs each contain a non-failing CoreFoundation fork warning, retained for triage. Do not represent warning-free macOS execution. Hosted runners are not a substitute for physical crash-durability or arbitrary hardware testing.

Linux: previous frozen RC4 full Go regression passed (20 packages); redesigned packaged GUI/branding 7/7. Physical 1 GB and 4.3 GB archives passed in all three modes; 5 GB single-file FORTRESS test passed with compression/padding disabled. 50 GB and 100 GB were NOT RUN in the new native workflow. Free disk on all three runners was below the recorded admission requirements (158,589,934,592 and 308,589,934,592 bytes). These gates remain open. Full evidence and skip details are retained privately; public release summary contains no raw runner logs.

## Latest modernised UI revision

The source snapshot supplied for this repository contains the subsequent presentation-only revision of `research/finalis/desktop.py`, its regression `research/finalis/test_modern_ui.py`, and the distribution update script. Packaged Linux GUI tests passed 8/8 (six workflow tests, one branding test and one modern UI test). All four packaged backend hashes were recorded as unchanged from the preceding release candidate; 3,582 packaged files were verified. The earlier Windows/macOS run qualifies the earlier UI, not this latest presentation layer. Fresh native UI confirmation remains outstanding. Physical Windows 50/100 GB tests are not accepted as complete until the returned evidence is examined. No raw private runner logs are included.


Latest supplemental results: private-identity GUI 9/9 Linux; 50 GB PERSONAL Windows physical pass (4/4 matching SHA-256); QUANTUM final integrity result absent. Remaining large-file and current Windows/macOS GUI evidence pending. No changes to the backend.
