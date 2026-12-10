# EVA-GALAXY VAULT | 1.0.0-prototype.6 | GUARDIAN II

LABORATORY ONLY. Do not use for confidential information. The persistent demonstration uses generated synthetic files and PUBLIC, reproducible test credentials. It is not a private vault or a backup. A1 format 4 and EGVARC01 remain unchanged. Production approval and operational personal credentials remain locked.

## Launch
Windows: extract the entire ZIP, then double-click START-VAULT.cmd. Python 3 with Tk must already be installed.
Linux/macOS: extract, open a terminal in the folder, run `sh START-VAULT.sh`. Python 3 with Tk is required (Linux may need python3-tk). No Go SDK or module downloads are needed for running these binaries.

## Persistent demonstration
1. Select PERSONAL, QUANTUM or FORTRESS.
2. Click Create new demonstration vault and select a parent folder. A new EVA-PUBLIC-DEMO-* folder contains PUBLIC-DEMO.egv and its marker.
3. Click Verify saved demonstration vault (read-only) and select that folder. The selected mode, archive size, format, slot count and chunk count are shown only after the signed archive and marker digest agree. The marker alone does not establish authenticity. This uses a publicly reproducible test signer; it is not evidence of private identity or authenticity against anyone who knows those public credentials. No credential validity or restorability is established by this action. Nothing is restored or modified by verification.
4. Close and reopen the desktop if desired. Select the same mode, click Reopen saved demonstration vault and select that folder. The mode and signed archive are rechecked before restoration, not inherited from the earlier inspection. The restored-public folder contains the generated files, with independently regenerated file hashes compared.
5. Existing restored output is not overwritten. To repeat, create another demonstration vault. No automatic deletion is performed. Diagnostic log export requires a new file name.

Archive laboratory retains ephemeral non-sensitive folder testing. TRINITY III runs fixed comprehensive synthetic qualification. No operational credential route exists. Test harnesses have finite timeouts and cannot be cooperatively cancelled. Do not kill them during writes; residue may remain. Stable regular paths are required; this is not a hostile-filesystem snapshot.

## Qualification
Linux AMD64 native tests, module verification, Go vet and eight GUI integration tests passed. Windows AMD64 and macOS ARM64 test executables cross-compiled; their inherited native inspector and original NEXUS demo binaries are unchanged from Prototype.5 (they retain Prototype.4 version labels). Native Windows/macOS GUI testing remains outstanding. All mandatory independent security gates remain open. No compression, padding, personal credentials or standalone installers are introduced by this batch.
