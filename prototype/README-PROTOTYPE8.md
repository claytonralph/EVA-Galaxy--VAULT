# EVA-GALAXY VAULT | 1.0.0-prototype.8 | GUARDIAN IV

LABORATORY ONLY. Never store confidential data. All persistent demonstration files and credentials are synthetic and public. No operational credential route, no production approval. A1 Core format 4 and EGVARC01 unchanged.

## Start
Windows: extract entire ZIP, double-click START-VAULT.cmd. Python 3 with Tk required. TEST-DESKTOP.cmd runs the native GUI integration tests.
Linux/macOS: extract, run `sh START-VAULT.sh` in terminal. Python 3 with Tk required. Go SDK and downloads not needed to run.

## Use the Vault demonstration tab
1. Select PERSONAL, QUANTUM or FORTRESS. Create a new demonstration vault in a chosen parent. Keep the whole EVA-PUBLIC-DEMO directory, including its marker and work directory.
2. Verify it read-only. Signature and digest are checked against the public fixture signer; no private identity, credential validity or restorability is established.
3. Reopen to restore in the original demonstration directory, or Restore to a new destination to create a fresh EVA-PUBLIC-RESTORE directory in a chosen parent. Files are generated fixtures only. The signed archive is rechecked, and a bounded ciphertext copy is checked against its digest before opening. The restored file digests are compared independently. Existing output is not overwritten.
4. Cancel safely is cooperative. A cancellation can arrive after publication; inspect the log and output. Argon2id and blocked I/O are not instantly interruptible. The full TRINITY qualification button still has no cooperative cancellation.
5. Inspect potential recovery residues lists recognised names in the chosen directory and its work directory, if present. For an external restore, inspect that destination separately. No files are deleted. Inventory is not evidence of ownership and may include active or foreign entries. A present journal is parsed read-only to report pending, retained, declared bytes and record count. Unreadable/changing records are reported, not repaired. No accounting is reconciled.

## Lifecycle limitations
Each participating fixture operation uses an exclusive lock directory and the existing VJ01 journal. A conservative declared 512 MiB charge is recorded, not a measured disk use or global quota. Uncertain failures, corrupt journals, a killed process and unknown recognised scratch names block further participating writes. Manual review is required; no automatic removal or clearing is offered. A failed operation may leave an empty destination or published output with uncertain accounting. Stable private parent and exclusive ownership assumptions remain. No hostile-filesystem, directory fsync, power-loss durability or secure erasure claim. Older public fixtures without journals can be opened if their work directory is stable and has no recognised residue; no format migration.

## Qualification
Linux full regression, Tk under Xvfb, Go vet, local module verification and focused race tests passed. All nine executables rebuilt; Windows and macOS native execution outstanding. Signed small public archives for all three modes now seed container inspection fuzzing. Credential decoder short fuzz campaign passed 498,975 executions; container inspection initial campaign interrupted at 4,352 executions without a terminal result, bounded follow-up passed 1,000 executions. These are exploratory runs, not the required independent 24-hour campaigns. Official sumdb provenance, independent review, all mandatory acceptance gates, compression/padding, actual user credentials, global resource quotas and standalone runtime packaging remain open.
