# Native Windows installer and launcher

EVA-GALAXY VAULT 2.0. The native graphical installer replaces the old PowerShell/CMD distribution. This Go module uses Windows system APIs and the Go standard library, no external dependencies. It embeds the exact released portable ZIP and installs per user under LocalAppData/Programs/VTM Labs/EVA-GALAXY VAULT 2.0. It refuses to overwrite a different existing installation, checks SHA-256 and the bundled Python/Tk runtime, and attempts desktop and Start menu shortcut creation. The native launcher checks the installed application manifest and captures startup failures in a temporary log. Neither the engine nor the desktop Python code has changed.

To reproduce with Go 1.27.4 and Python 3.11+, extract `Portable.zip` from the Windows distribution and run:

```
python build-installer.py /path/to/Portable.zip /path/to/EVA-GALAXY-VAULT-2.0-Setup-x64.exe
```

To test the portable payload on Linux, set VAULT_SETUP_PAYLOAD to its absolute path and run `go test -v .`. Tests cover extraction, path traversal, case collisions, tampering, unexpected files and the exact qualified engine hash. Cross-compilation and local extraction verification do not constitute a native Windows installer execution. The installer remains unsigned; native GUI, shortcut creation and installation must be checked on Windows. The installer is a per-user fixed-folder installer, not an MSI, and does not yet register an uninstall entry in Windows Settings. The licence is Apache-2.0; the existing runtime licences are retained.
