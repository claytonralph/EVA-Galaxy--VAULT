# EVA-GALAXY VAULT 2.0

<p align="center">
  <img src="research/finalis/branding/vault-64.png" alt="VAULT application icon" width="96">
</p>

<p align="center">
  <a href="https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/tag/v2.0.0"><img src="https://img.shields.io/badge/Release-2.0.0-167d92?style=flat-square" alt="VAULT 2.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/Licence-Apache%202.0-314e70?style=flat-square" alt="Apache 2.0 licence"></a>
  <a href="https://vtmlabs.top/"><img src="https://img.shields.io/badge/VTM-Labs-6755a4?style=flat-square" alt="VTM Labs"></a>
</p>

**Advanced encryption. Private identities. Open-source security.**

EVA-GALAXY VAULT 2.0 is a full-featured offline encryption and secure archive platform developed by **Dr. Ralph Clayton | [VTM Labs](https://vtmlabs.top/)**. It combines streaming authenticated encryption, hybrid post-quantum recipient protection and private identity management in a unified desktop application.

[Downloads](#downloads) · [Desktop](#desktop-application) · [Encryption modes](#credential-modes) · [Technology](#technology) · [Developer SDK](#developer-sdk) · [Qualification](#research-and-evidence) · [Support](#support-vtm-labs)

## Downloads

**[VAULT 2.0 release page and assets](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/tag/v2.0.0)**

The corrected 2.0 distribution includes the following packages. Check the release page for the available assets and SHA-256 manifest before installation.

| Platform | Distribution |
| --- | --- |
| Windows x64 | `EVA-GALAXY-VAULT-2.0-Setup-x64.exe` (graphical installer) and `EVA-GALAXY-VAULT-2.0-Windows-x64.zip` |
| Linux x64 | `EVA-GALAXY-VAULT-2.0-Linux-x64.tar.gz` (graphical per-user installer and portable app) |
| macOS Intel | `EVA-GALAXY-VAULT-2.0-macOS-Intel.tar.gz` |
| macOS Apple Silicon | `EVA-GALAXY-VAULT-2.0-macOS-ARM64.tar.gz` |
| Developer kit | `EVA-GALAXY-VAULT-2.0-DEVELOPER-KIT.zip` |
| Go and Python SDKs | `EVA-GALAXY-VAULT-2.0-SDK.zip` |
| Release source | `EVA-GALAXY-VAULT-2.0-SOURCE.zip` |

Use the explicit 2.0 source asset for development: synchronisation of the repository's main source tree and release tag is still pending. GitHub's automatically generated source archives may contain the earlier baseline.

## Desktop application

- Archive creation, authenticated listing, verification and extraction.
- User-generated encrypted private identities, passphrase rewrap and identity rotation.
- Authenticated archive exchange, contact fingerprints, trust management and local revocation.
- OS-backed strong password generator.
- Optional Zstandard compression and size padding.
- Transaction recovery and authenticated extraction receipts.
- Offline operation and compatibility with existing 1.0 private archives.

### Installation

- **Windows x64:** double-click the standalone Setup.exe for graphical per-user installation. Alternatively extract the supplied Portable.zip into a separate folder and open VAULT.exe.
- **Linux x64:** extract the archive, open Install VAULT or run `./VAULT --install` for graphical per-user installation. Run `./VAULT` for portable operation.
- **macOS 13+:** select the correct architecture, extract the archive, and drag the self-contained EVA-GALAXY VAULT.app into Applications.

Verify checksums, retain included licences, and keep operating-system security controls enabled. Windows executables are unsigned; macOS applications are not notarised.

## Credential modes

<p align="center">
  <img src="release/images/vault-modes.svg" alt="PERSONAL, QUANTUM and FORTRESS credential modes" width="100%">
</p>

| Feature | PERSONAL | QUANTUM | FORTRESS |
| --- | --- | --- | --- |
| Archive password | Required | Not required | Required |
| Recipient private key | Not required | Required | Required |
| Hybrid ML-KEM-768 + X25519 | No | Yes | Yes |
| Streaming authenticated archive | Yes | Yes | Yes |

Recipient confidentiality and sender authentication are distinct. Verify contact fingerprints independently and retain private credentials and backups.

## Technology

<p align="center">
  <img src="release/images/vault-architecture.svg" alt="NX2 streaming archive architecture" width="100%">
</p>

| Capability | Function |
| --- | --- |
| NX2 streaming | Authenticated archive creation, verification and restoration |
| AES-256-GCM | Authenticated content and metadata encryption |
| Argon2id | Password-based key derivation |
| Hybrid recipient protection | ML-KEM-768 and X25519 |
| Sender authentication | ML-DSA-65 with pinned sender identities |
| Compression and padding | Optional Zstandard compression and padding |
| Identity lifecycle | Encrypted identities, trust, revocation, rewrap and rotation |
| Recovery | Transaction recovery and authenticated extraction receipts |

Recovery manages interrupted transaction state; it cannot recover lost credentials. Header and size leakage and sender-authentication limitations are described in the security documentation.

## Developer SDK

| Distribution | 2.0 release package |
| --- | --- |
| Go SDK | `EVA-GALAXY-VAULT-Go-SDK-0.2.0.zip` |
| Python SDK | `eva_vault-2.0.0-py3-none-any.whl` and `eva_vault-2.0.0.tar.gz` |
| Combined SDK | `EVA-GALAXY-VAULT-2.0-SDK.zip` |
| Developer kit | Source, offline pinned Go dependencies, native engines, examples and build instructions |

Install the supplied Python wheel locally using:

```sh
python -m pip install eva_vault-2.0.0-py3-none-any.whl
```

The adapters use a separately supplied native engine and verify its expected executable hash. They support basic identity operations and archive exchange. Additional recovery and trust operations are available in the desktop application and source code. Refer to the API and build guides in the 2.0 developer kit. Publication of the new versions to Go and Python registries has not yet been verified.

## Research and evidence

| Qualification | Result |
| --- | --- |
| Actual 50 GiB PERSONAL file | Passed encryption, verification, extraction and SHA-256 comparison on Windows |
| Actual 100 GiB FORTRESS file | Passed encryption, verification, extraction and SHA-256 comparison on Windows |
| 128 GiB | Theoretical design ceiling, not physically qualified |
| Linux backend | 20 packages; 1,453 passing test/subtest events; 11 skips |
| Windows backend | 22 packages exited successfully; 1,377 passing test/subtest events |
| Windows follow-up | 12/12 application tests; 9/9 native security groups; 53 recorded skips overall |
| Mode/compression/padding matrix | 12/12 |
| Private 1.0 archives | Restored in all three modes |
| Corrected Linux installer | Native graphical installation and startup passed |

As of 11 December 2026, the NEMESIS II adversarial review reported no critical or high-severity vulnerabilities and no demonstrated compromise of archive confidentiality or integrity when correctly configured with private credentials. Medium- and low-severity findings and incomplete security qualification remain. The review predates the final packaging changes; it is not a certification.

The corrected Mac engines are cross-compiled and current native Windows installer and Mac application execution remain unverified. See the 2.0 release assets for SECURITY.md, BUILD-VERIFICATION.md and the complete checksum manifest.

## Open-source licence

VAULT is distributed under the [Apache License 2.0](LICENSE). Historical research and bundled third-party components retain their applicable licences. Developers are encouraged to inspect, modify, extend and integrate the source under the applicable terms.

## EVA-GALAXY ecosystem

<p align="center">
  <img src="release/images/vault-ecosystem.svg" alt="VAULT, GUARDIAN, KEYFORGE and FK-1 developer SDK in the VTM Labs research ecosystem." width="100%">
</p>

| Project | Focus |
| --- | --- |
| [EVA-GALAXY GUARDIAN](https://github.com/claytonralph/Eva-Galaxy) | Flying Key continuous hybrid secure-channel research |
| [EVA-GALAXY KEYFORGE](https://github.com/claytonralph/Eva-Galaxy-KEYFORGE) | Cryptographic randomness and entropy engineering |
| [FK-1 Developer SDK](https://github.com/claytonralph/Eva-Galaxy-FK01) | Go library and Python adapter for FK-1 |

### Related scientific publications

| Publication | Access | Author-identified licence |
| --- | --- | --- |
| Flying Key (FK-1) technical white paper | [Zenodo](https://zenodo.org/records/24844622) · [PDF](https://github.com/claytonralph/Eva-Galaxy/blob/main/publications/EVA-GALAXY-White-Paper-v1.0.pdf) | Apache 2.0 |
| EVA-GALAXY consolidated research | [Zenodo](https://zenodo.org/records/24853925) | CC BY 4.0 |
| KEYFORGE scientific white paper | [PDF](https://github.com/claytonralph/Eva-Galaxy-KEYFORGE/blob/main/docs/EVA-GALAXY-KEYFORGE-1.0-White-Paper%20FINAL.pdf) | See publication record |

These are related research publications, not VAULT-specific security proofs. [Publication rights](https://github.com/claytonralph/Eva-Galaxy/blob/main/publications/RIGHTS.md) · [Research references](https://github.com/claytonralph/Eva-Galaxy/blob/main/docs/REFERENCES.md) · [FK-1 Go library](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01/fk1) · [FK-1 transport](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy) · [FK-1 Python](https://pypi.org/project/eva-fk1/) · [FK-1 API](https://github.com/claytonralph/Eva-Galaxy-FK01/blob/main/docs/DEVELOPER-API.md)

## Support VTM Labs

Support independent scientific research, open-source development and laboratory hardware acquisition.

| Cryptocurrency | Donation address |
| --- | --- |
| Zcash (ZEC) | `t1g4FKjmc4jxvVKZVRYesgHjzryFJx7SwPE` |
| Bitcoin (BTC) | `bc1qtwyqjs53ea3hfhnwer49zag5w6wnqezf3rljxp` |
| Litecoin (LTC) | `ltc1qhsjqh3lt6uvg6h7upx959rkml070yk7ul99f9m` |

Use the corresponding native cryptocurrency network and verify the address before sending. Contributions are voluntary.

<p align="center">
  <a href="https://vtmlabs.top/"><b>VTM Labs</b></a> · <a href="https://github.com/claytonralph/EVA-Galaxy--VAULT">VAULT</a> · <a href="https://github.com/claytonralph/Eva-Galaxy">EVA-GALAXY</a> · <a href="https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/tag/v2.0.0">Releases</a><br>
  © 2026 Ralph Clayton
</p>
