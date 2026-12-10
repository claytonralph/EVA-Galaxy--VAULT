param([ValidateSet('Start','Qualify')][string]$Action='Qualify')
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
Write-Host "Verified $($files.Count) candidate package files."
}
Verify-Kit
foreach($n in @('PYTHONHOME','PYTHONPATH','PYTHONSTARTUP','TCLLIBPATH','TCL_LIBRARY','TK_LIBRARY')){Remove-Item "Env:$n" -ErrorAction SilentlyContinue}
$python=Join-Path $root 'Runtime\python.exe'
$app=Join-Path $root 'Application'
if($Action -eq 'Start'){ & $python -I -S -B (Join-Path $app 'desktop.py');exit $LASTEXITCODE }
$out=Join-Path (Split-Path -Parent $root) ('VAULT-WINDOWS-PORTABLE-RESULTS-'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+[Guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -ItemType Directory -Path $out|Out-Null
function Run-Logged([string]$program,[string[]]$arguments,[string]$name) {
 $quoted=(@($arguments | ForEach-Object { '"'+$_+'"' }) -join ' ')
 $proc=Start-Process -FilePath $program -ArgumentList $quoted -NoNewWindow -Wait -PassThru -RedirectStandardOutput (Join-Path $out ($name+'.log')) -RedirectStandardError (Join-Path $out ($name+'.stderr'))
 return $proc.ExitCode
}
$runtimeExit=Run-Logged $python @('-I','-S','-B',(Join-Path $root 'runtime_probe.py')) 'runtime'
Write-Host "Runtime probe exit: $runtimeExit"
$appExit=Run-Logged $python @('-I','-S','-B',(Join-Path $app 'native_qualification.py'),'--expect-os','Windows','--output',(Join-Path $out 'application')) 'application-console'
Write-Host "Application qualification exit: $appExit"
$env:NX2_REPLAY_VECTORS_DIR=Join-Path $root 'Vectors'
$codecExit=Run-Logged (Join-Path $root 'Codec\nx2-portable.test.exe') @('-test.v','-test.count=1','-test.run=^(TestZstd.*|TestNX2ZstdSingleFramePreflight|TestReplayArchiveVectors)$') 'portable-codec'
Remove-Item Env:NX2_REPLAY_VECTORS_DIR -ErrorAction SilentlyContinue
Write-Host "Portable codec qualification exit: $codecExit"
# XI.V optional, manifest-bound Windows inspector qualification. Preserve old kits.
$inspectorPresent=Test-Path -LiteralPath (Join-Path $root 'Inspector\inspection.test.exe') -PathType Leaf
if($inspectorPresent){
 # Strip inherited Go test and lab selectors for this explicit synthetic stage.
 Get-ChildItem Env: | Where-Object { $_.Name -match '^(VAULT_|EVA_|NX2_|GO_TEST|GODEBUG|GOFLAGS)' } | ForEach-Object { Remove-Item -LiteralPath ('Env:'+$_.Name) }
 $inspectorExit=Run-Logged (Join-Path $root 'Inspector\inspection.test.exe') @('-test.v','-test.count=1','-test.timeout=120s','-test.run=^(TestWindowsInspection.*|TestInspectStableFile|TestInspectionClosedHandleIdentity)$') 'inspector'
 $inspectorLogExit=Run-Logged $python @('-I','-S','-B',(Join-Path $root 'Inspector\verify_windows_inspection_log.py'),(Join-Path $out 'inspector.log'),'--exit',([string]$inspectorExit)) 'inspector-review'
 Write-Host "Windows inspection qualification exit: $inspectorExit; exact log review: $inspectorLogExit"
}
# Preserve a failed postflight as an unqualified result, not a lost report.
$postflightExit=0
try { Verify-Kit *> (Join-Path $out 'postflight.log') } catch { $postflightExit=1; $_ | Out-File -LiteralPath (Join-Path $out 'postflight.log') -Encoding UTF8 }
$summary=@{runtime_exit=$runtimeExit;application_exit=$appExit;codec_exit=$codecExit;postflight_exit=$postflightExit;production_approval=$false;synthetic_only=$true;kit_manifest=(Get-FileHash -LiteralPath (Join-Path $root 'SHA256SUMS.txt') -Algorithm SHA256).Hash.ToLowerInvariant()}
if($inspectorPresent){$summary['inspector_exit']=$inspectorExit;$summary['inspector_log_exit']=$inspectorLogExit}
$summary|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $out 'summary.json') -Encoding UTF8
Compress-Archive -Path (Join-Path $out '*') -DestinationPath ($out+'.zip') -ErrorAction Stop
Write-Host "Upload this ZIP: $out.zip"
if($runtimeExit -or $appExit -or $codecExit -or $postflightExit -or ($inspectorPresent -and ($inspectorExit -or $inspectorLogExit))){exit 1};exit 0
