# EVA-GALAXY VAULT 1.0.0-prototype.4

Experimental laboratory application only. Not a production archive application. Do not use for sensitive data. The independent credential review and every release gate remain open.

## Run the native package

- Windows: extract the entire artifact, double-click `Start-Windows.cmd`.
- Linux/macOS: extract the entire artifact and run `sh Start-Unix.sh` from the extracted directory. If necessary, run `chmod +x vault-prototype` first.
- Desktop: run `Desktop-Windows.cmd` or `sh Desktop-Unix.sh`. Python 3 with Tk is required. On Ubuntu install `python3-tk` if Tk is missing (`sudo apt install python3-tk`). The native demonstration does not require Python. On Unix, grant execute permission to `vault` and `vault-prototype` if needed.

The native binary runs without Python. It creates its own public sample files, streams them through AEGIS and SEAL with journal-owned scratch, verifies and publishes a laboratory capsule, restores it, compares the authenticated file sizes and SHA-256 digests, rejects trailing data, and checks resource accounting. The temporary workspace path appears in the log. Direct CLI runs retain the workspace for inspection by default. Both native demo launchers now remove it after verified success. The optional `test-folder --non-sensitive <absolute-test-folder>` command and desktop folder button explicitly accept a stable folder of non-sensitive test data (all its contents, up to 64 MiB and 4096 entries). They create a separate private temporary workspace and never replace or delete originals. This is a one-session round-trip test, not a backup. Do not select sensitive files. Ephemeral keys are not saved, so the resulting capsule cannot be reopened after the demo exits. Do not mistake this for an operational backup.

Restoration uses a bounded ciphertext scratch snapshot, complete authentication before plaintext staging, and a second verified streaming pass before publication. The 64 MiB logical laboratory cap remains. PERSONAL, QUANTUM and FORTRESS operational credential routes are not enabled. The separate TRINITY III qualification test executable exercises all three modes using synthetic fixtures only. No stable release or independent review is claimed. The desktop now exposes the test-folder workflow, source metadata preflight, trusted-sender QLC1 inspection, self-test and release-status reports. It supports cooperative cancellation via a private control pipe (no forced termination). Direct CLI runs retain temporary workspaces by default; `--cleanup` before `demo` or `test-folder` requests removal only after verified success. The desktop enables this option by default. Failed or uncertain workspaces are retained. Cleanup is ordinary deletion, not secure erasure. Logs may contain local paths. There is no operational credential route or production GUI qualification.

## Build from the private repository

Go 1.27.4 is required. From the repository root:

```
go test -count=1 -v ./...
go vet ./...
go build -trimpath -buildvcs=false -o prototype/vault-prototype ./cmd/vault-prototype
go build -trimpath -buildvcs=false -o prototype/vault ./cmd/vault
```

On Windows add `.exe` to both binary output names. See the accompanying Prototype.4 qualification evidence for current platform results. The owner alone publishes public releases.

## TRINITY III research qualification

Run `Run-TRINITY-Windows.cmd` or `sh Run-TRINITY-Unix.sh`, or select the TRINITY III desktop tab and run the fixed qualification. No Python is required for the native launcher. The separate Go test executable uses only its own generated fixtures when invoked through these launchers; no arbitrary archive or password input is accepted by the application. Each mode creates, exits, reopens and compares SHA-256 file digests. The test also rejects wrong credentials, wrong pins and malformed copies, and checks existing destinations. The test harness owns its temporary fixtures and does not provide production recovery or secure erasure. The five-minute test timeout is not an application cancellation protocol.

The full TRINITY III A1 format-4 source, historical evidence and independent decoder are included. Formats 2 and 3 are withdrawn. The timing option (ii) stays disabled pending reviewer decision. All release gates remain open. The old one-session user-folder workflow still uses ephemeral keys. Never use sensitive files.

Compile the isolated test runner with `go test -c -trimpath -buildvcs=false -o prototype/vault-trinity-lab.test ./internal/labarchive` (append `.exe` on Windows). Run `xvfb-run -a python3 prototype/test_desktop.py` on a Linux test host with Tk and Xvfb.
