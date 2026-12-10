# EVA-GALAXY VAULT 1.0 Experimental

![VAULT application icon](research/finalis/branding/vault-64.png)

**VTM Labs | Dr. Ralph Clayton**

An offline desktop research prototype for encrypted archives, with a modern navy, cyan and violet interface. Target platforms: Windows x64, Linux x64, macOS Intel and macOS Apple Silicon.

**Experimental: public, non-confidential test data only. Do not use this version to protect personal information, secrets or irreplaceable files.** This source snapshot is not a production-approved cryptographic product or authorisation to publish.

## Desktop interface

![Archive manager](release/images/archives.png)

<details>
<summary>Identity and archive exchange</summary>

![Identity and exchange](release/images/exchange.png)

</details>

<details>
<summary>Recovery workspace</summary>

![Recovery workspace](release/images/recovery.png)

</details>

## Features

- PERSONAL: password-based archives. QUANTUM: hybrid ML-KEM-768 and X25519 recipient credentials. FORTRESS: both password and recipient private key required.
- Streaming NX2 archive creation, verification and transactional extraction, with optional Zstandard compression and padding. Encrypted names and metadata, subject to documented header leakage.
- Encrypted private identities, ML-DSA-65 sender authentication, independently pinned public contacts, local trust and revocation, passphrase rewrap and identity rotation.
- GUARDIAN VII transaction recovery and authenticated extraction receipts. Recovery cannot recover lost credentials or resume an incomplete encryption stream.
- Guided archive workflow, authenticated file browsers, security-mode explanations, operation status and consistent branding.

## Downloads

Application binaries, installers and the offline SDK are distributed separately through GitHub Releases when approved. This repository contains source, tests, documentation and artwork only; it does not contain packaged applications or release archives.

For approved application assets, verify their SHA-256 hashes before extraction into a new local folder. Windows: `START-VAULT.cmd`. Linux: `./START-VAULT.command`. macOS: supplied application wrapper or `./START-VAULT.command`. Installers are unsigned experimental distributions. Keep original files, old identities and independent backups. Use an exclusive stable local workspace, not a shared or synchronised folder.

## VAULT Developer SDK

The initial experimental SDK adapters are available in this repository:

- **Go:** [SDK source](sdk/go/) · [Published version tag](https://github.com/claytonralph/EVA-Galaxy--VAULT/tree/sdk/go/v0.1.0-experimental) · [Go package directory](https://pkg.go.dev/github.com/claytonralph/EVA-Galaxy--VAULT/sdk/go@v0.1.0-experimental). Go 1.23+. Git tag publication confirmed; public proxy and package directory indexing not independently verified.
- **Python:** [SDK source](sdk/python/) · [PyPI eva-vault 0.1.0rc1](https://pypi.org/project/eva-vault/0.1.0rc1/). Python 3.11+. Published pre-release confirmed by the project owner.

```sh
go get github.com/claytonralph/EVA-Galaxy--VAULT/sdk/go@v0.1.0-experimental
pip install eva-vault==0.1.0rc1
```

Both SDKs require the separately downloaded native engine from [VAULT 1.0 Experimental](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/tag/v1.0.0-experimental).

Both adapters invoke the existing VAULT 1.0 engine, verify the exact platform executable SHA-256, and send credentials via stdin rather than command-line arguments. Both passed local Linux AMD64 round-trip tests in PERSONAL, QUANTUM and FORTRESS using independent identities. Windows and macOS adapter runtime qualification remains outstanding. The adapter does not bundle the native executable, and it is not the full offline developer kit. Recovery and trust lifecycle operations remain available through the desktop engine rather than the initial adapter API. Experimental public-data-only restrictions remain in force.

## Build from source

The tested toolchain is Go 1.27.4 (module minimum 1.27.3), with the versions locked in `go.mod` and `go.sum`. Python 3 with Tk is needed for the desktop interface. For offline builds, obtain the separately distributed approved SDK. The following commands use a POSIX shell with the Go toolchain available:

```sh
CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -tags 'nx2portable finalis_lab' -o research/finalis/finalis-lab ./research/finalis
CGO_ENABLED=0 go test -count=1 -tags 'nx2portable finalis_lab' ./...
CGO_ENABLED=0 go vet -tags 'nx2portable finalis_lab' ./...
```

On Windows use the equivalent environment setting (`$env:CGO_ENABLED = '0'` in PowerShell) and an `.exe` output suffix. For the GUI, follow the [laboratory application instructions](research/finalis/README.md) and keep the backend beside `desktop.py`. The laboratory build restriction is deliberate. No production override is supplied. Historical research and commands are not equivalent to the current desktop application.

## Qualification

The frozen RC4 backend passed the earlier native hosted qualification on Windows and both Mac architectures (91/91 executed stages), including the earlier branded UI. The current modernised presentation layer retains the same four packaged backend hashes and passed 8/8 packaged Linux GUI tests. Fresh Windows/macOS UI confirmation and final review of physical large-file results remain outstanding. See [Qualification](release/QUALIFICATION.md) and [Release gates](release/RELEASE-GATES.md) for scope, skips and open requirements.

## Security and licensing

Public fixture credentials offer no confidentiality or genuine sender authentication. Private identities do not remove the public-data-only restriction. Password guessing, local trust rollback, receipt deletion/replay, and physical power-loss durability have documented limitations. See [Security](SECURITY.md) and the [threat model](specification/THREAT-MODEL.md). No claim of quantum immunity, secure erasure or independent professional certification is made.

New VAULT source is Apache-2.0; third-party components and historical research retain their own licences. See [LICENSE](LICENSE) and [DEPENDENCIES.md](DEPENDENCIES.md). Owner approval of the exact public content, artwork rights, dependency clearance and other applicable release gates remains required.

## EVA-GALAXY research ecosystem

EVA-GALAXY VAULT is part of the experimental cryptographic research programme of Dr. Ralph Clayton, VTM Labs. VAULT investigates encrypted storage and authenticated archive exchange, while the related Flying Key (FK-1) project investigates continuously renewed hybrid secure communications.

[Visit VTM Labs](https://vtmlabs.top/) · [Flying Key (FK-1)](https://github.com/claytonralph/Eva-Galaxy) · [VAULT releases](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases)

### Scientific publications

| Publication | Access | Licence identified by the author |
| --- | --- | --- |
| EVA-GALAXY: Flying Key (FK-1), Technical White Paper v1.0, 4 December 2026 | [Zenodo](https://zenodo.org/records/24844622) · [PDF](https://github.com/claytonralph/Eva-Galaxy/blob/main/publications/EVA-GALAXY-White-Paper-v1.0.pdf) | Apache 2.0 |
| EVA-GALAXY consolidated scientific research | [Zenodo](https://zenodo.org/records/24853925) | CC BY 4.0 |

[Publication details](https://github.com/claytonralph/Eva-Galaxy/blob/main/publications/README.md) · [Publication rights](https://github.com/claytonralph/Eva-Galaxy/blob/main/publications/RIGHTS.md) · [Research bibliography](https://github.com/claytonralph/Eva-Galaxy/blob/main/docs/REFERENCES.md)

These papers concern FK-1 and provide related scientific context, not a security proof or production certification for VAULT. For VAULT-specific evidence, see the [specification](specification/), [research](research/) and [qualification summary](release/QUALIFICATION.md).

### Related developer resources

- [FK-1 developer SDK](https://github.com/claytonralph/Eva-Galaxy-FK01)
- [Python SDK on PyPI](https://pypi.org/project/eva-fk1/)
- [Go FK-1 core library](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01/fk1)
- [Go EVA-GALAXY transport library](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy)
- [Developer API documentation](https://github.com/claytonralph/Eva-Galaxy-FK01/blob/main/docs/DEVELOPER-API.md)

These are separate FK-1 distributions, not the VAULT SDK or application downloads.

## Support VTM Labs

If you believe in open-source software and equal access to technology for everyone, consider donating to VTM Labs.

Your donation will go directly towards cutting-edge research and the acquisition of laboratory hardware, helping us develop, test and improve open-source technology for the benefit of everyone.

### Cryptocurrency donations

| Cryptocurrency | Donation address |
| --- | --- |
| Zcash (ZEC) | `t1g4FKjmc4jxvVKZVRYesgHjzryFJx7SwPE` |
| Bitcoin (BTC) | `bc1qtwyqjs53ea3hfhnwer49zag5w6wnqezf3rljxp` |
| Litecoin (LTC) | `ltc1qhsjqh3lt6uvg6h7upx959rkml070yk7ul99f9m` |

Please use the corresponding native cryptocurrency network and verify the address before sending. Donations are entirely voluntary.

[Visit VTM Labs](https://vtmlabs.top/)

**EVA-GALAXY VAULT · VTM Labs**
