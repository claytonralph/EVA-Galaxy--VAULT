# EVA-GALAXY VAULT 2.0 | Official public open-source release

![VAULT icon](research/finalis/branding/vault-64.png)

**VTM Labs | Dr. Ralph Clayton**

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25102761.svg)](https://doi.org/10.5281/zenodo.25102761) · [Official 2.0 release](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/tag/v2.0.0) · [Scientific publication](https://zenodo.org/records/25102761)

VAULT is an offline encrypted archive and identity-management application. Features include PERSONAL, QUANTUM and FORTRESS protection, private identities, archive exchange, contact trust and local revocation, key rotation and passphrase rewrap, compression, size padding, authenticated listing, extraction and recovery. The modern desktop includes an OS-backed password generator. Windows x64, Linux x64, macOS Intel and Apple Silicon distributions and Go/Python SDKs are supplied.

## Scientific publication and citation

The VAULT 2.0 scientific white paper and complete software archive were published on Zenodo on 11 December 2026.

- [Read the white paper and access the scientific software deposit](https://zenodo.org/records/25102761)
- Version 2.0 DOI: [10.5281/zenodo.25102761](https://doi.org/10.5281/zenodo.25102761)
- All-versions DOI: [10.5281/zenodo.25102760](https://doi.org/10.5281/zenodo.25102760)

**Suggested citation:** Clayton, R. (2026). *EVA-GALAXY VAULT 2.0: Hybrid Post-Quantum Cryptography, Authenticated Encryption and Secure Archive Architecture | Scientific White Paper and Complete Open-Source Software Release* (Version 2.0). VTM Labs. Zenodo. https://doi.org/10.5281/zenodo.25102761

Machine-readable citation metadata: [CITATION.cff](CITATION.cff).

## Qualification

- Linux: 20 backend packages, 1,453 passing test/subtest events, 11 skips.
- Windows: 22 backend packages exit zero; 1,377 passing test/subtest events, 53 skips in the overall follow-up evidence; 12/12 application tests, 9/9 native security groups. These counts apply to the previously verified engine and UI revision.
- Encryption/compression/padding matrix: 12/12.
- Actual 50 GiB PERSONAL and 100 GiB FORTRESS encryption, verification, extraction and restored SHA-256 equality passed on Windows. The 128 GiB ceiling is theoretical.
- Existing 1.0 private archives successfully restored in all three modes.
- NEMESIS II reported no critical/high-severity vulnerabilities and no demonstrated confidentiality/integrity compromise of archives with correctly configured private credentials. Some medium/low findings remain open; see SECURITY.md.

Engine hashes remain unchanged. Current Mac engines are cross-compiled; final native installer and Mac execution remain unverified. Apache-2.0 licence terms apply; bundled dependencies retain their respective licences.

## Installation

Extract the complete matching platform archive, verify its SHA-256 against the release checksum list and launch it. Windows: launch the standalone `EVA-GALAXY-VAULT-2.0-Setup-x64.exe` for graphical per-user installation, or extract `Portable.zip` into its own folder and open `VAULT.exe`. Linux x64: double-click `Install VAULT` or run `./VAULT --install` for graphical per-user setup; `./VAULT` opens the portable app. macOS 13+: drag the self-contained `EVA-GALAXY VAULT.app` into Applications and open it. Select the matching Intel or Apple Silicon build. Unsigned packages may be subject to OS security restrictions.

SDKs are adapters for the separately supplied native engine. The developer kit provides source, pinned offline Go dependencies and build instructions. No registry publication is implied by these assets.

## Source

Active engine: `research/finalis`. Historical research documents retain their original terminology and status, and are not current release instructions. Build only with `nx2portable,finalis_lab` tags; never enable `finalis_public_fixtures` for consumer distribution. See BUILD.md.

## Developer resources

[Release assets](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/tag/v2.0.0) · [Go SDK](sdk/go/) · [Python SDK](sdk/python/) · [Build guide](BUILD.md) · [Security](SECURITY.md) · [VTM Labs](https://vtmlabs.top/)
