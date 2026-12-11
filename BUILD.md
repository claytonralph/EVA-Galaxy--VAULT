# Build VAULT 2.0

Use Go 1.27.4 and Python 3.13 with Tk. `go mod verify` checks pinned modules. Internal paths and tags are retained for compatibility.

```sh
CGO_ENABLED=0 go build -tags nx2portable,finalis_lab -trimpath -buildvcs=false -o research/finalis/finalis-lab ./research/finalis
python3 -B research/finalis/desktop.py
```

On Windows set `$env:CGO_ENABLED='0'` and use `-o research/finalis/finalis-lab.exe`. Set GOOS and GOARCH to cross-compile. Do not enable `finalis_public_fixtures` for consumer builds. Run `go test -tags nx2portable,finalis_lab ./...` and examine skips. Set FINALIS_BIN to the native engine for GUI tests. SDKs intentionally accept only pinned release engine hashes. Use the distributed engine for SDK acceptance. The developer kit includes an offline Go module proxy and build helper. Historical research instructions are not current release instructions.

Native Windows installer: see `packaging/windows-native-setup/README.md` and `build-installer.py`. The consumer Windows distribution uses Setup.exe and VAULT.exe; historical script launchers are not included.

Native Linux/macOS launchers: see `packaging/native-unix-launcher/README.md` and `build-launcher.py`. The older sibling-dependent shell wrappers are historical references only.
