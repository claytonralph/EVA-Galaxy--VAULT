# EVA-GALAXY VAULT | 1.0.0-prototype.5 desktop preview

LABORATORY ONLY. Do not use for confidential information. The persistent demonstration uses generated synthetic files and PUBLIC, reproducible test credentials. It is not a private vault or a backup. A1 format 4 and EGVARC01 remain unchanged. Production approval and operational personal credentials remain locked.

## Launch
Windows: extract the entire ZIP, then double-click START-VAULT.cmd. Python 3 with Tk must already be installed.
Linux/macOS: extract, open a terminal in the folder, run `sh START-VAULT.sh`. Python 3 with Tk is required (Linux may need python3-tk).
No Go SDK or module downloads are needed for running these binaries.

## Persistent demonstration
1. Select PERSONAL, QUANTUM or FORTRESS.
2. Click Create new demonstration vault and select a parent folder. A new EVA-PUBLIC-DEMO-* folder is created containing PUBLIC-DEMO.egv and its marker.
3. Close and reopen the desktop if desired. Select the same mode, click Reopen saved demonstration vault and select that folder.
4. The signed declared mode is checked before restoration. The restored-public folder contains the generated files, with independently regenerated file hashes compared.
5. Existing restored output is not overwritten. To repeat, create another demonstration vault. No automatic deletion is performed.

Archive laboratory tab retains ephemeral non-sensitive folder testing. TRINITY III tab runs the fixed comprehensive synthetic qualification. No operational credential route exists. Test harnesses have finite timeouts and cannot be cooperatively cancelled. Do not kill them during writes; residue may remain.

## Build and verification
Prototype.5 merges GUARDIAN I with Prototype.4. The native inspector and original NEXUS demonstration retain their inherited Prototype.4 version labels. Go 1.27.4, pinned modules, offline authenticated export. Linux AMD64 native tests passed; Windows AMD64 and macOS ARM64 are cross-compiled only. Desktop integration was tested on Linux under Xvfb. All mandatory independent security gates remain open.
