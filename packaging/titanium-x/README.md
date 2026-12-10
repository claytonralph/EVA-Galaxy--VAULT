# TITANIUM X distribution candidate | Prototype.17 application

Laboratory only. No confidential files or real credentials. Application core remains Prototype.17. Extract the entire distribution to a fresh directory, verify the SHA-256 from the trusted handover and the package manifest before running anything. These checks do not constitute publisher signatures.

Windows x64: double-click INSTALL-WINDOWS.cmd from the distribution root or run the PowerShell installer with -Applications pointing to Applications. Use START-VAULT.cmd for the graphical interface (requires Python 3.12+ with Tk). Run vault-qualify.exe for selected backend qualification and QUALIFY-WINDOWS.cmd for GUI plus backend tests. Evidence goes beside the installed directory, not inside it.

Linux x64: sh INSTALL-UNIX.sh Applications. GUI: sh START-VAULT-LOCAL-RUNTIME.sh. With a graphical session, run sh START-VAULT-LOCAL-RUNTIME.sh --qualify for full selected qualification. Run ./vault-qualify for backend only. The bundled local Debian 13 Python/Tk candidate still requires compatible system libraries and is not an authenticated portable runtime.

macOS Intel/Apple Silicon: sh INSTALL-UNIX.sh Applications. Run sh START-VAULT.sh for GUI (requires Python 3.12+ with Tk), ./vault-qualify for backend or sh QUALIFY-MACOS.sh for GUI plus backend qualification. No native macOS or Windows pass is implied by cross-compilation.

The installers are unsigned per-user scripts, not MSI/PKG/DMG or standalone setup executables. They do not download dependencies or overwrite an existing destination. No admin privileges required. Use only a trusted, locally controlled extraction location. The application cannot be licensed into production use before independent approval. Return qualification ZIPs even on failure. Default output is external to the platform package; pass an explicit fresh external path if that parent is not writable. Do not copy evidence into the package directory.
