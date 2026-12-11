param([switch]$VerifyOnly)
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
function Verify-Kit {
$expected=@{}
foreach($line in Get-Content -LiteralPath (Join-Path $root 'SHA256SUMS.txt')) {
 if($line -cnotmatch '^([a-f0-9]{64})  (.+)$'){throw 'Invalid manifest'}
 $h=$Matches[1];$r=$Matches[2]
 if($r -match '(^/|\\|:|(^|/)\.\.?(\/|$)|//|[. ](/|$)|[\x00-\x1f])' -or $expected.ContainsKey($r)){throw 'Invalid path'}
 $expected[$r]=$h
}
$all=@(Get-ChildItem -LiteralPath $root -Force -Recurse)
if(@($all | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count){throw 'Reparse point refused'}
$files=@($all|Where-Object{-not $_.PSIsContainer -and $_.FullName -ne (Join-Path $root 'SHA256SUMS.txt')})
if($files.Count -ne $expected.Count){throw 'Manifest coverage mismatch'}
foreach($f in $files){$r=$f.FullName.Substring($root.Length+1).Replace('\','/');if(-not $expected.ContainsKey($r) -or (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected[$r]){throw "Hash mismatch $r"}}
Write-Host "Verified $($files.Count) package files."
}
Verify-Kit
if($VerifyOnly){return}
foreach($n in @('PYTHONHOME','PYTHONPATH','PYTHONSTARTUP','TCLLIBPATH','TCL_LIBRARY','TK_LIBRARY')){Remove-Item "Env:$n" -ErrorAction SilentlyContinue}
$python=Join-Path $root 'Runtime\python.exe'
& $python -I -S -B (Join-Path $root 'desktop.py')
exit $LASTEXITCODE
