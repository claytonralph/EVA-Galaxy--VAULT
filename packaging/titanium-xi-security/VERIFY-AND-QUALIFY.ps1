$ErrorActionPreference='Stop'
$root=$PSScriptRoot
function Verify-Kit {
 $expected=@{}
 foreach($line in Get-Content -LiteralPath (Join-Path $root 'SHA256SUMS.txt')) {
  if($line -cnotmatch '^([a-f0-9]{64})  (.+)$'){throw 'Invalid manifest'}
  $h=$Matches[1];$r=$Matches[2]
  if($r -match '(^/|\\|:|(^|/)\.\.?(\/|$)|//|[. ](/|$)|[\x00-\x1f])' -or $r -eq 'SHA256SUMS.txt' -or $expected.ContainsKey($r)){throw 'Invalid or duplicate path'}
  $expected[$r]=$h
 }
 if(!$expected.Count){throw 'Empty manifest'}
 $all=@(Get-ChildItem -LiteralPath $root -Force -Recurse)
 if(@($all | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count){throw 'Reparse point refused'}
 $files=@($all|Where-Object{-not $_.PSIsContainer -and $_.FullName -ne (Join-Path $root 'SHA256SUMS.txt')})
 if($files.Count -ne $expected.Count){throw 'Manifest coverage mismatch'}
 foreach($f in $files){$r=$f.FullName.Substring($root.Length+1).Replace('\','/');if(-not $expected.ContainsKey($r) -or (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected[$r]){throw "Hash mismatch $r"}}
 Write-Output "Verified $($files.Count) kit files."
}
$out=Join-Path (Split-Path -Parent $root) ('VAULT-XI-VII-WINDOWS-RESULTS-'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+[Guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -ItemType Directory -Path $out|Out-Null
$pre=0;$rc=125;$post=125
try {
 $cpu=@(Get-CimInstance Win32_Processor)
 if(!$cpu.Count -or @($cpu|Where-Object {$_.Architecture -ne 9}).Count -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or ($env:PROCESSOR_ARCHITEW6432 -and $env:PROCESSOR_ARCHITEW6432 -ne 'AMD64')){throw 'Native Windows x64 host required'}
 Verify-Kit *> (Join-Path $out 'preflight.log')
} catch { $pre=1; $_ | Out-File -LiteralPath (Join-Path $out 'preflight.log') -Encoding UTF8 }
if($pre -eq 0){
 $env:NX2_REPLAY_VECTORS_DIR=Join-Path $root 'Vectors'
 Remove-Item Env:NX2_RECOVERY_MATRIX_DIR,Env:NX2_VECTORS_DIR -ErrorAction SilentlyContinue
 try {
  $argsList=@('-test.count=1','-test.v','-test.run=^(TestNX2PlanMutationAdmission|TestNX2PlanCallbackIsolation|TestNX2PlanCallbackTransaction|TestNX2AdmissionCatalogueIsolation|TestNX2InspectionMutationAdmission|TestNX2RecoveryFactorMatrix|TestSenderTrustBoundary|TestReplayArchiveVectors|TestZstdPortableResourceAndConcurrency|TestZstdFrameProfile|TestNX2ZstdSingleFramePreflight|TestZstdRoundTripAllModes|TestZstdIncompressibleStaysRaw|TestZstdForgedBlocksRejected)$')
  $proc=Start-Process -FilePath (Join-Path $root 'nx2-security-windows-amd64.test.exe') -ArgumentList $argsList -NoNewWindow -Wait -PassThru -RedirectStandardOutput (Join-Path $out 'qualification.log') -RedirectStandardError (Join-Path $out 'qualification.stderr')
  $rc=$proc.ExitCode
 } catch { $rc=126; $_ | Out-File -LiteralPath (Join-Path $out 'qualification.log') -Encoding UTF8 }
 if($rc -eq 0){
  try {
   $expected=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
   foreach($n in Get-Content -LiteralPath (Join-Path $root 'EXPECTED-TESTS.txt')){if(!$n -or !$expected.Add($n)){throw 'Invalid expected tests'}}
   $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$terminal=0
   foreach($line in Get-Content -LiteralPath (Join-Path $out 'qualification.log')){
    if($line -cmatch '^\s*--- (PASS|FAIL|SKIP): (Test[^\s]+) \('){if($Matches[1] -cne 'PASS' -or !$expected.Contains($Matches[2]) -or !$seen.Add($Matches[2])){throw 'Unexpected or nonpassing test'}}
    elseif($line -cmatch '^PASS\s*$'){$terminal++}
    elseif($line -cmatch '^FAIL\s*$'){throw 'Failed terminal result'}
   }
   if($terminal -ne 1 -or !$seen.SetEquals($expected)){throw 'Incomplete or duplicate results'}
  } catch {$rc=124; $_ | Out-File -LiteralPath (Join-Path $out 'qualification.stderr') -Encoding UTF8 -Append}
 }
 $post=0;try { Verify-Kit *> (Join-Path $out 'postflight.log') } catch { $post=1; $_ | Out-File -LiteralPath (Join-Path $out 'postflight.log') -Encoding UTF8 }
}else{
 'Not executed: preflight failed'|Set-Content (Join-Path $out 'qualification.log')
 'Not executed: preflight failed'|Set-Content (Join-Path $out 'postflight.log')
}
$rc|Set-Content (Join-Path $out 'exit.txt')
'windows-amd64'|Set-Content (Join-Path $out 'target.txt')
@("preflight=$pre","tests=$rc","postflight=$post")|Set-Content (Join-Path $out 'status.txt')
try { (Get-FileHash -LiteralPath (Join-Path $root 'SHA256SUMS.txt') -Algorithm SHA256).Hash.ToLowerInvariant()|Set-Content (Join-Path $out 'manifest-hash.txt') } catch { 'Unavailable'|Set-Content (Join-Path $out 'manifest-hash.txt') }
Compress-Archive -Path (Join-Path $out '*') -DestinationPath ($out+'.zip') -ErrorAction Stop
Write-Host "Preflight=$pre Tests=$rc Postflight=$post"
Write-Host "Upload this ZIP: $out.zip"
if($pre -or $rc -or $post){exit 1};exit 0
