# VAULT 2.0 release assembly verification

Fresh local execution: Go module verification passed; four clean target builds using Go 1.27.4 reproduce the exact distributed engine SHA-256 values. Go SDK regression and Python SDK regression passed, including original executable replacement rejection and PERSONAL, QUANTUM and FORTRESS round trips. Final Linux GUI test suite: 4/4 passed using the bundled runtime; includes branding, all three modes, password generator and clipboard consent. Python 2.0.0 wheel installed successfully offline.

No new native Windows/macOS tests or large-file tests were run in this assembly. Exact engine hashes retain the prior Windows 50/100 GiB evidence. The revised installer and GUI are not natively Windows-qualified; Mac engines are cross-compiled.

## Engine SHA-256

- Windows-x64: `c9cd26167743f96ca49358b279ab7aba2f25411721ede21d77e4d1c8d01c3aab`
- Linux-x64: `d12a16d2bac60ecce54506391ecabfabc0f5b9d8e47a90b200bb11945ac033a0`
- macOS-Intel: `73d9a0187c75afe3893f129da2d604953396f50c28e90d4f7ba348340723e8df`
- macOS-ARM64: `5f3ae2638e9c8dc0137b9baee681fd7ffef3b9d869852e0f0019e2ed7eb1a824`

## Native Windows installer correction

Replaced CMD/PowerShell installation and launch with native Windows GUI executables. The earlier setup assigned to the protected PowerShell `$HOME` variable. The replacement embeds the complete verified portable payload, uses per-user staging, checks the native Python/Tk runtime at installation and attempts shortcut creation. The native launcher reports startup errors. No engine or desktop Python source changes.

Fresh local tests: 4/4 installer package tests passed, including full 3,416-file payload verification, tamper rejection and unsafe path rejection. Both executables cross-compiled for Windows x64 GUI subsystem. A clean rebuild from the published portable payload and source reproduced the installer byte-for-byte. Windows GUI installer, runtime check and shortcuts not executed natively here. Unsigned; no Windows Settings uninstall registration.

- Setup SHA-256: `66764c16b68281a98b2b835a5a976217b00cbe7260db895c0774bf2c9868c9f8`
- Portable payload SHA-256: `13c22f64f9534ff8b90dd905fe1cc6cd272258113f934d0cd2e2bbfddc5b73f8`
- Native launcher SHA-256: `740391357a9b7ed2a764066f4c840cb64423236ec5d6a9fcbb98f0933e950f7e`

## Cross-platform installation correction

- Windows: retained the native graphical Setup.exe and portable VAULT.exe. Fresh verification of all 3,416 manifest-listed payload files and the qualified engine hash passed. No native Windows installer execution here.
- Linux: new native ELF launcher and graphical per-user installer, application-menu entry, complete pinned runtime, startup diagnostics, and private temporary runtime. Native Xvfb desktop test passed: portable startup after relocation into a path containing spaces, real mouse-click installation, installed files and menu entry creation, installed GUI startup after deleting the extracted distribution, tamper rejection and unexpected-file rejection. Tested on this Linux host only.
- macOS Intel and ARM64: replaced the external-file wrapper with complete relocatable .app bundles. Native Mach-O launchers and engine architectures checked; bundled runtime paths and hashes checked. Native macOS Finder, Tk startup and Gatekeeper are untested. Intended for macOS 13+ (the launcher minimum deployment version); no Developer ID signature or notarisation.
- All four engine hashes unchanged; no repeat of 50/100 GiB tests. SDK files unchanged.
- New Unix installers do not implement an automated uninstaller; Linux has manual removal instructions.
