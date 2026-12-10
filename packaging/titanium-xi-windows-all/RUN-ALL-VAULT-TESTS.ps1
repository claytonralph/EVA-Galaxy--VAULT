# Public synthetic tests only; no install, administrator or network required.
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
$expected=@{
 'EVA-VAULT-TITANIUM-XI-V-Windows-x64-PORTABLE.zip'='d2df11619f0ef60f3f144208c0b98c932d05473b9a479590c9156ff6fec303ad'
 'EVA-VAULT-TITANIUM-XI-VII-SECURITY-QUALIFICATION.zip'='2471ad17c6fb6a0481e655ea30c1e9b75ae9418302af57cb93a4dcc651de982f'
}
$work=Join-Path $root ('VAULT-TEST-RUN-'+[Guid]::NewGuid().ToString('N').Substring(0,12))
New-Item -ItemType Directory -Path $work | Out-Null
$results=Join-Path $work 'Results'
New-Item -ItemType Directory -Path $results | Out-Null
$summary=[ordered]@{production_approval=$false;synthetic_only=$true;input_hashes=$expected;preflight_exit=1;application_exit=125;security_exit=125;application_evidence_count=0;security_evidence_count=0;error=$null}
try {
 foreach($name in $expected.Keys){
  $file=Join-Path $root $name
  if((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected[$name]){throw "Input ZIP hash mismatch: $name"}
 }
 $summary.preflight_exit=0
 $app=Join-Path $work 'ApplicationKit'; $sec=Join-Path $work 'SecurityKit'
 Expand-Archive -LiteralPath (Join-Path $root 'EVA-VAULT-TITANIUM-XI-V-Windows-x64-PORTABLE.zip') -DestinationPath $app
 Expand-Archive -LiteralPath (Join-Path $root 'EVA-VAULT-TITANIUM-XI-VII-SECURITY-QUALIFICATION.zip') -DestinationPath $sec
 $exe=Join-Path $PSHOME 'powershell.exe'
 Write-Host '=== 1 of 2: Windows portable application ==='
 & $exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $app 'VERIFY-AND-RUN.ps1') -Action Qualify *> (Join-Path $results 'application-console.log')
 $summary.application_exit=$LASTEXITCODE
 Write-Host "Application exit: $($summary.application_exit)"
 Write-Host '=== 2 of 2: consolidated security qualification ==='
 & $exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $sec 'VERIFY-AND-QUALIFY.ps1') *> (Join-Path $results 'security-console.log')
 $summary.security_exit=$LASTEXITCODE
 Write-Host "Security exit: $($summary.security_exit)"
} catch {$summary.error=$_.Exception.Message;Write-Host $summary.error}
finally {
 $appZips=@(Get-ChildItem -LiteralPath $work -File -Filter 'VAULT-WINDOWS-PORTABLE-RESULTS-*.zip')
 $secZips=@(Get-ChildItem -LiteralPath $work -File -Filter 'VAULT-XI-VII-WINDOWS-RESULTS-*.zip')
 $summary.application_evidence_count=$appZips.Count;$summary.security_evidence_count=$secZips.Count
 foreach($f in @($appZips)+@($secZips)){Copy-Item -LiteralPath $f.FullName -Destination $results}
 $summary|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $results 'summary.json') -Encoding UTF8
 $dest=Join-Path $root ('VAULT-ALL-WINDOWS-RESULTS-'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+[Guid]::NewGuid().ToString('N').Substring(0,8)+'.zip')
 Compress-Archive -Path (Join-Path $results '*') -DestinationPath $dest
 Write-Host "UPLOAD THIS ZIP: $dest"
}
if($summary.preflight_exit -or $summary.application_exit -or $summary.security_exit -or $summary.application_evidence_count -ne 1 -or $summary.security_evidence_count -ne 1 -or $summary.error){exit 1};exit 0
