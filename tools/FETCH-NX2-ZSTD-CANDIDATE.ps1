# Fetch only a research candidate into a new isolated cache. No repo edits.
# Run with the supplied Go 1.27.4 toolchain and a working internet connection.
param([string]$Go = 'go', [string]$Output = (Join-Path $PWD 'NX2-ZSTD-CANDIDATE'))
$ErrorActionPreference = 'Stop'
$Go = (Get-Command $Go -ErrorAction Stop).Source
if (Test-Path -LiteralPath $Output) { throw 'Output already exists; choose a fresh directory.' }
New-Item -ItemType Directory -Path $Output | Out-Null
$Output = (Resolve-Path -LiteralPath $Output).Path
$env:GOTOOLCHAIN = 'local'; $env:GOENV = 'off'; $env:GOWORK = 'off'; $env:GOFLAGS = ''
$env:GOPATH = Join-Path $Output 'gopath'; $env:GOMODCACHE = Join-Path $Output 'modcache'
$env:GOPROXY = 'https://proxy.golang.org'; $env:GOSUMDB = 'sum.golang.org'
$env:GOPRIVATE = ''; $env:GONOSUMDB = ''; $env:GONOPROXY = 'none'; $env:GOTELEMETRY = 'off'
Push-Location -LiteralPath $Output
try {
    & $Go version | Set-Content -Encoding UTF8 'go-version.txt'
    if ($LASTEXITCODE -ne 0 -or (Get-Content 'go-version.txt' -Raw) -notmatch 'go1\.27\.4 ') { throw 'Expected Go 1.27.4.' }
    & $Go mod download -json github.com/klauspost/compress@v1.20.2 | Set-Content -Encoding UTF8 'download.json'
    if ($LASTEXITCODE -ne 0) { throw 'Authenticated module acquisition failed.' }
    $r = Get-Content 'download.json' -Raw | ConvertFrom-Json
    if ($r.Error -or $r.Version -ne 'v1.20.2' -or $r.Sum -notmatch '^h1:' -or $r.GoModSum -notmatch '^h1:') { throw 'Incomplete module evidence.' }
    $record = Join-Path $env:GOMODCACHE 'cache\download\sumdb\sum.golang.org\lookup\github.com\klauspost\compress@v1.20.2'
    if (-not (Test-Path -LiteralPath $record)) { throw 'Checksum database lookup record missing.' }
    Copy-Item -LiteralPath $record -Destination 'sumdb-lookup.txt'
    $files = @(Get-ChildItem -LiteralPath $Output -Recurse -File | Sort-Object FullName)
    $files | ForEach-Object { '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.FullName.Substring($Output.Length+1).Replace('\','/') } | Set-Content -Encoding UTF8 'SHA256SUMS.txt'
    Write-Output 'Candidate acquisition complete. Archive this directory and provide it for dependency, licence, advisory and decoder review. This is not dependency approval.'
} finally { Pop-Location }
