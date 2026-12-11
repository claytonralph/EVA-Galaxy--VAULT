# EVA-GALAXY VAULT Go SDK

Version 0.2.0. VTM Labs, Dr. Ralph Clayton. Apache-2.0.

This dependency-free Go 1.23+ adapter requires the separately downloaded native `finalis-lab` (Windows: `finalis-lab.exe`) from the VAULT 2.0 platform package. It verifies the exact release executable SHA-256 before every invocation. No executable is bundled or automatically downloaded. Use a stable local trusted directory; hash verification is not code signing and cannot defend against local account compromise. The adapter does not implement new cryptography.

Keep backups, independently confirm public contact fingerprints, never log secrets. Python and Go cannot guarantee erasure of secret strings. Windows 50 and 100 GiB passed on the pinned engine; 128 GiB remains a theoretical ceiling.

```go
import vault "github.com/claytonralph/EVA-Galaxy--VAULT/sdk/go"
// c, err := vault.New("/absolute/path/finalis-lab")
// report, err := c.Run(ctx, "identity-create", vault.Request{IdentityFile: path, Unlock: passphrase}, vault.Options{})
```

Supported operations: identity-create, identity-open, contact-export, contact-inspect, exchange-create, exchange-verify, exchange-restore. For archive creation supply mode, workspace, files, own identity and sender pin; QUANTUM and FORTRESS also require independently verified recipient pin and contact. PERSONAL and FORTRESS require a distinct archive password. For verify/restore supply the archive, sender card and independently verified sender pin; QUANTUM/FORTRESS require recipient identity and unlock. Restore requires a fresh trusted output parent. Refer to the desktop source specification for recovery, identity rotation and trust lifecycle; those are not exposed in this initial SDK. Preserve interrupted workspaces.

### Execution boundary

The adapter stages a private, hash-verified copy for each invocation. This mitigates replacement of the original executable between verification and launch. A trusted local account, OS, temporary directory and execution environment are still required. Active same-account tampering, DLL injection, loader compromise and debugger access are not prevented. See SECURITY.md for known limitations.
