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
