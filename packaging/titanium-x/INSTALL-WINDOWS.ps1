param([Parameter(Mandatory=$true)][string]$Applications,[string]$Destination=(Join-Path $env:LOCALAPPDATA 'EVA-GALAXY-VAULT-Prototype17-TitaniumX'))
$ErrorActionPreference='Stop'
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Windows x64 host required.' }
$src=(Resolve-Path -LiteralPath (Join-Path $Applications 'Windows-x64')).Path
$dst=[IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $dst) { throw 'Destination exists. Choose a new directory.' }
function Verify-Package([string]$root) {
  $manifest=Join-Path $root 'SHA256SUMS.txt'
  $expected=@{}
  foreach($line in Get-Content -LiteralPath $manifest) {
    if($line -cnotmatch '^([a-f0-9]{64})  (.+)$') { throw 'Malformed manifest' }
    $hash=$Matches[1]; $rel=$Matches[2]
    if($rel -match '(^/|\\|:|(^|/)\.\.?(/|$))' -or $expected.ContainsKey($rel)) { throw 'Unsafe or duplicate path' }
    $expected[$rel]=$hash
  }
  $all=@(Get-ChildItem -LiteralPath $root -Force -Recurse)
  if(@($all | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) { throw 'Reparse point refused' }
  $files=@($all | Where-Object { -not $_.PSIsContainer -and $_.FullName -ne $manifest })
  if($files.Count -ne $expected.Count) { throw 'Manifest coverage mismatch' }
  foreach($file in $files) {
    $rel=$file.FullName.Substring($root.Length+1).Replace('\','/')
    if(-not $expected.ContainsKey($rel) -or (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected[$rel]) { throw "Integrity mismatch: $rel" }
  }
}
Verify-Package $src
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dst)) | Out-Null
New-Item -ItemType Directory -Path $dst -ErrorAction Stop | Out-Null
Get-ChildItem -LiteralPath $src -Force | Copy-Item -Destination $dst -Recurse -Force
Verify-Package $dst
Write-Host "Installed laboratory application: $dst"
Write-Host "Backend: $dst\vault-qualify.exe"
Write-Host "GUI (requires Python/Tk): $dst\START-VAULT.cmd"
