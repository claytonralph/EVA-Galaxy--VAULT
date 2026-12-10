# EVA-GALAXY VAULT Python SDK

Version 0.1.0rc1. VTM Labs, Dr. Ralph Clayton. Apache-2.0.

This dependency-free Python 3.11+ adapter requires the separately downloaded native `finalis-lab` (Windows: `finalis-lab.exe`) from [VAULT 1.0 Experimental](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/tag/v1.0.0-experimental). It verifies the exact release executable SHA-256 before every invocation. No executable is bundled or automatically downloaded. Use a stable local trusted directory; hash verification is not code signing and cannot prevent a concurrent replacement. The adapter does not implement new cryptography.

Experimental, public non-confidential evaluation data only. No production/confidential-data approval. Keep backups, independently confirm public contact fingerprints, never log secrets. Python and Go cannot guarantee erasure of secret strings. The engine retains the 128 GiB designed ceiling, not a qualified capacity guarantee.

```python
from eva_vault import Client
from getpass import getpass
c = Client("/absolute/path/finalis-lab", acknowledge_experimental=True)
identity = c.run("identity-create", identity_file="my.egvi", unlock=getpass("New identity passphrase: "))
```

Supported operations: identity-create, identity-open, contact-export, contact-inspect, exchange-create, exchange-verify, exchange-restore. For archive creation supply mode, workspace, files, own identity and sender pin; QUANTUM and FORTRESS also require independently verified recipient pin and contact. PERSONAL and FORTRESS require a distinct archive password. For verify/restore supply the archive, sender card and independently verified sender pin; QUANTUM/FORTRESS require recipient identity and unlock. Restore requires a fresh trusted output parent. Refer to the desktop source specification for recovery, identity rotation and trust lifecycle; those are not exposed in this initial SDK. Preserve interrupted workspaces.
