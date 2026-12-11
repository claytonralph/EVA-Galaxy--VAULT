# VAULT 2.0 native Linux and macOS launchers

Linux x64: the native launcher verifies `payload/SHA256SUMS.txt` against a compiled digest, checks the complete payload, expands the pinned runtime in a private temporary directory and starts Tk. `Install VAULT` and `VAULT --install` invoke the graphical per-user installer. The installed application does not depend on the download directory. The Linux app requires a graphical desktop with X11/XWayland, glibc and compatible X11 libraries. For startup diagnostics use `VAULT --self-test`.

macOS: the complete app is in `EVA-GALAXY VAULT.app`. Payload lives inside Contents/Resources/payload and the native executable is Contents/MacOS/vault-launcher. Drag the bundle into Applications. Intended for macOS 13 or later (launcher Mach-O minimum OS). Current Mac runtime and GUI execution require native verification. No Developer ID signature or notarisation supplied. Do not change system security settings to launch an untrusted binary.

Build using Go 1.27.4 and Python 3.11+: `python build-launcher.py /path/to/payload /path/to/launcher --target linux/amd64` (or `darwin/amd64`, `darwin/arm64`). The provided payload contains the exact runtime and engine. This launcher source is independent of the cryptographic engine.

The Linux graphical installer preserves an existing matching installation and refuses to overwrite a different one. Keep private identities and archives outside the app directory. The new installer does not include an automated uninstaller; remove the installed app directory and menu entry manually if desired, without deleting personal data. Native installation on other Linux distributions, Windows and macOS remains environment-dependent.
