# EVA-GALAXY VAULT 1.0

<p align="center">
  <img src="release/images/vault-banner.svg" alt="EVA-GALAXY VAULT 1.0. Offline encrypted archives and authenticated archive exchange." width="100%">
</p>

<p align="center">
  <img src="research/finalis/branding/vault-64.png" alt="Original VAULT application icon" width="68">
</p>

<p align="center">
  <a href="https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/tag/v1.0.0-experimental"><img src="https://img.shields.io/badge/Release-1.0%20Experimental-167d92?style=flat-square" alt="Release 1.0 Experimental"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/Licence-Apache%202.0-314e70?style=flat-square" alt="Licence Apache 2.0"></a>
  <a href="https://pkg.go.dev/github.com/claytonralph/EVA-Galaxy--VAULT/sdk/go@v0.1.0-experimental"><img src="https://pkg.go.dev/badge/github.com/claytonralph/EVA-Galaxy--VAULT/sdk/go.svg" alt="Go SDK"></a>
  <a href="https://pypi.org/project/eva-vault/0.1.0rc1/"><img src="https://img.shields.io/pypi/v/eva-vault?style=flat-square" alt="Python SDK on PyPI"></a>
  <a href="https://vtmlabs.top/"><img src="https://img.shields.io/badge/VTM-Labs-6755a4?style=flat-square" alt="VTM Labs"></a>
</p>

<p align="center">
  <a href="#downloads">Downloads</a> · <a href="#desktop-application">Desktop</a> · <a href="#credential-modes">Modes</a> · <a href="#technology">Technology</a> · <a href="#developer-sdk">SDK</a> · <a href="#research-and-evidence">Research</a> · <a href="#support-vtm-labs">Support</a>
</p>

**VAULT is an offline encrypted-archive research platform built around credential-based access, streaming authenticated encryption and authenticated archive exchange.** Its desktop application unifies archive management, identity and contact operations, verification, extraction and recovery.

Developed by **Dr. Ralph Clayton | [VTM Labs](https://vtmlabs.top/)**. Version 1.0 Experimental is intended for public, non-confidential evaluation data; see [security scope](SECURITY.md).

## Downloads

<p align="center">
  <a href="https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/EVA-GALAXY-VAULT-1.0-Windows-x64.zip"><img src="https://img.shields.io/badge/Download-Windows%20x64-167d92?style=for-the-badge" alt="Download Windows x64"></a>
  <a href="https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/EVA-GALAXY-VAULT-1.0-Linux-x64.tar.gz"><img src="https://img.shields.io/badge/Download-Linux%20x64-314e70?style=for-the-badge" alt="Download Linux x64"></a>
  <a href="https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/EVA-GALAXY-VAULT-1.0-macOS-ARM64.tar.gz"><img src="https://img.shields.io/badge/Download-macOS%20ARM64-6755a4?style=for-the-badge" alt="Download macOS ARM64"></a>
</p>

| Platform or package | Download |
| --- | --- |
| Windows x64 | [Application ZIP](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/EVA-GALAXY-VAULT-1.0-Windows-x64.zip) |
| Linux x64 | [Portable TAR.GZ](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/EVA-GALAXY-VAULT-1.0-Linux-x64.tar.gz) · [Debian package](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/eva-galaxy-vault-lab_1.0.rc4%2Bui3_amd64.deb) |
| macOS Apple Silicon | [ARM64 TAR.GZ](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/EVA-GALAXY-VAULT-1.0-macOS-ARM64.tar.gz) |
| macOS Intel | [Intel TAR.GZ](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/EVA-GALAXY-VAULT-1.0-macOS-Intel.tar.gz) |
| Offline developer SDK | [Complete SDK ZIP](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/EVA-GALAXY-VAULT-1.0-OFFLINE-SDK.zip) |
| Release source | [Source ZIP](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/EVA-GALAXY-VAULT-1.0-SOURCE.zip) |

[All release assets](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/tag/v1.0.0-experimental) · [SHA-256 checksums](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/SHA256SUMS.txt) · [Release notes](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/RELEASE-NOTES.md) · [Qualification](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/QUALIFICATION.md)

Verify the archive checksum, extract the complete package into a new private local folder and retain the included licences. Installers are unsigned experimental distributions; keep operating-system security controls enabled.

## Desktop application

<p align="center">
  <a href="release/images/archives.png"><img src="release/images/archives.png" alt="Actual VAULT archive manager" width="100%"></a>
</p>

<p align="center"><em>VAULT archive manager, with guided operations and the original navy, cyan and violet interface.</em></p>

| Identity and archive exchange | Recovery workspace |
| --- | --- |
| [![Identity and exchange](release/images/exchange.png)](release/images/exchange.png) | [![Recovery workspace](release/images/recovery.png)](release/images/recovery.png) |

### Quick start

- **Windows:** extract the full package and launch `START-VAULT.cmd`.
- **Linux:** run `./START-VAULT.command` from the extracted folder, or follow the Debian package instructions.
- **macOS:** select the matching processor architecture and use the supplied application wrapper or `./START-VAULT.command`.

Use an exclusive stable local workspace, not a shared or synchronised folder. Keep original files, old identities and independent backups.

## Credential modes

<p align="center">
  <img src="release/images/vault-modes.svg" alt="PERSONAL uses an archive password; QUANTUM uses recipient credentials; FORTRESS requires both password and recipient private key." width="100%">
</p>

| Feature | PERSONAL | QUANTUM | FORTRESS |
| --- | --- | --- | --- |
| Archive password | Required | Not required | Required |
| Recipient private key for opening | Not required | Required | Required |
| Hybrid ML-KEM-768 + X25519 recipient route | No | Yes | Yes |
| Streaming authenticated archive | Yes | Yes | Yes |

Recipient access and sender authentication are separate responsibilities. QUANTUM and FORTRESS use independently verified recipient contacts; archive exchange includes pinned sender identity verification.

## Technology

<p align="center">
  <img src="release/images/vault-architecture.svg" alt="Conceptual NX2 workflow: archive creation, signature and credential verification, authenticated extraction and transactional publication." width="100%">
</p>

| Capability | Function |
| --- | --- |
| **NX2 streaming** | Authenticated encrypted archive creation, verification and restoration |
| **AES-256-GCM** | Authenticated content and metadata encryption with role-separated key derivation |
| **Hybrid recipient credentials** | ML-KEM-768 and X25519 contributions for QUANTUM and FORTRESS |
| **Sender authentication** | ML-DSA-65 and independently pinned public contacts |
| **Compression and padding** | Optional Zstandard compression and padding |
| **Identity lifecycle** | Encrypted identities, local trust and revocation, passphrase rewrap and identity rotation |
| **GUARDIAN VII** | Transaction recovery and authenticated extraction receipts |

NX2 encrypts logical file names and metadata, subject to documented header and size leakage. Extraction uses authenticated checks and confined staging before publication. Recovery manages interrupted transaction state; it does not recover lost credentials or resume an incomplete encryption stream.

[Technical specifications](specification/) · [NX2 content research](specification/NEXUS-II-MONOLITH-CONTENT.md) · [Threat model](specification/THREAT-MODEL.md)

## Developer SDK

| Distribution | Version | Requirements |
| --- | --- | --- |
| [Go SDK](https://pkg.go.dev/github.com/claytonralph/EVA-Galaxy--VAULT/sdk/go@v0.1.0-experimental) | `v0.1.0-experimental` | Go 1.23+ |
| [Python SDK](https://pypi.org/project/eva-vault/0.1.0rc1/) | `0.1.0rc1` | Python 3.11+ |
| [Offline SDK](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/EVA-GALAXY-VAULT-1.0-OFFLINE-SDK.zip) | 1.0 | Full developer distribution |

### Go

```sh
go get github.com/claytonralph/EVA-Galaxy--VAULT/sdk/go@v0.1.0-experimental
```

[Go source and API guide](sdk/go/)

### Python

```sh
python -m pip install eva-vault==0.1.0rc1
```

```python
from eva_vault import Client

client = Client("/absolute/path/finalis-lab", acknowledge_experimental=True)
```

[Python source and API guide](sdk/python/)

Both adapters require the separate native engine (`finalis-lab.exe` on Windows). They verify the expected executable SHA-256 and send credentials through stdin. Supported operations include identity creation and opening, contact export and inspection, and archive creation, verification and restoration. Recovery and trust lifecycle operations remain in the desktop engine.

Local Linux AMD64 round-trip tests passed in all three modes for both adapters. Go tag publication is confirmed; public registry indexing is not independently verified in the current record. Windows and macOS adapter runtime qualification remains open.

## Research and evidence

<p align="center">
  <img src="release/images/vault-validation.svg" alt="Earlier Windows 35/35, Intel Mac 28/28, ARM Mac 28/28 executed stages; latest Linux GUI 8/8; physical 1 GB and 4.3 GB all modes and 5 GB FORTRESS tests." width="100%">
</p>

The frozen backend passed 91/91 executed stages across earlier hosted Windows and Mac workflows, with recorded skips. The latest packaged Linux interface passed 8/8 GUI tests; all four packaged backend hashes were recorded unchanged from the preceding revision, and 3,582 packaged files were verified.

Physical 1 GB and 4.3 GB archives passed in all three modes; a 5 GB FORTRESS single-file test passed with compression and padding disabled. Fresh Windows/macOS presentation-layer qualification and the 50/100 GB evidence remain open.

[Qualification report](release/QUALIFICATION.md) · [Release gates](release/RELEASE-GATES.md) · [Research directory](research/) · [Technical specification](specification/)

### Build from source

Go 1.27.4 was the tested toolchain; the engine module minimum is 1.27.3. Python 3 with Tk is required for the desktop interface. In a POSIX shell:

```sh
CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -tags 'nx2portable finalis_lab' -o research/finalis/finalis-lab ./research/finalis
CGO_ENABLED=0 go test -count=1 -tags 'nx2portable finalis_lab' ./...
CGO_ENABLED=0 go vet -tags 'nx2portable finalis_lab' ./...
```

On Windows use the equivalent PowerShell environment setting and an `.exe` output suffix. See [desktop build instructions](research/finalis/README.md), [dependencies](DEPENDENCIES.md) and the [offline SDK](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/download/v1.0.0-experimental/EVA-GALAXY-VAULT-1.0-OFFLINE-SDK.zip). The laboratory build restrictions remain intact.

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

## Security and licence

Use only public, non-confidential evaluation material. Independent professional security review and production approval remain outstanding. See [security policy](SECURITY.md), [threat model](specification/THREAT-MODEL.md) and [release gates](release/RELEASE-GATES.md) for limitations and reporting.

New VAULT source is under [Apache 2.0](LICENSE); historical research and third-party components retain their applicable licences. See [dependency documentation](DEPENDENCIES.md) and the distribution notices.

## Support VTM Labs

Support independent scientific research, open-source development and laboratory hardware acquisition.

| Cryptocurrency | Donation address |
| --- | --- |
| Zcash (ZEC) | `t1g4FKjmc4jxvVKZVRYesgHjzryFJx7SwPE` |
| Bitcoin (BTC) | `bc1qtwyqjs53ea3hfhnwer49zag5w6wnqezf3rljxp` |
| Litecoin (LTC) | `ltc1qhsjqh3lt6uvg6h7upx959rkml070yk7ul99f9m` |

Use the corresponding native cryptocurrency network and verify the address before sending. Contributions are voluntary.

<p align="center">
  <a href="https://vtmlabs.top/"><b>VTM Labs</b></a> · <a href="https://github.com/claytonralph/EVA-Galaxy--VAULT">VAULT</a> · <a href="https://github.com/claytonralph/Eva-Galaxy">EVA-GALAXY</a> · <a href="https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/tag/v1.0.0-experimental">Releases</a><br>
  © 2026 Ralph Clayton
</p>
