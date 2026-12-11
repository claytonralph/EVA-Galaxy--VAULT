# Historical script installer; the public distribution now uses the native Setup.exe.
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.Application]::EnableVisualStyles()
try {
 & (Join-Path $PSScriptRoot 'VERIFY-AND-RUN.ps1') -VerifyOnly
 $installHome=[Environment]::GetFolderPath('LocalApplicationData')
 if(-not $installHome){throw 'Local application data unavailable'}
 $target=Join-Path $installHome 'VTM Labs\EVA-GALAXY VAULT 2.0'
 $choice=[System.Windows.Forms.MessageBox]::Show("Install EVA-GALAXY VAULT 2.0 for your Windows account?`n`n$target`n`nExisting installations will not be overwritten.",'EVA-GALAXY VAULT 2.0 Setup','OKCancel','Information')
 if($choice -ne 'OK'){return}
 if(Test-Path -LiteralPath $target){throw 'Destination already exists. Existing files were not changed.'}
 $parent=Split-Path -Parent $target
 if(-not (Test-Path -LiteralPath $parent)){New-Item -ItemType Directory -Path $parent | Out-Null}
 $d=Get-Item -LiteralPath $parent -Force
 if($d.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Installation parent is a reparse point'}
 $dest=New-Item -ItemType Directory -Path $target
 Get-ChildItem -LiteralPath $PSScriptRoot -Force | ForEach-Object {Copy-Item -LiteralPath $_.FullName -Destination $dest.FullName -Recurse -ErrorAction Stop}
 & (Join-Path $target 'VERIFY-AND-RUN.ps1') -VerifyOnly
 $desktop=[Environment]::GetFolderPath('DesktopDirectory')
 if($desktop -and (Test-Path -LiteralPath $desktop -PathType Container)) {
   $shortcut=Join-Path $desktop 'EVA-GALAXY VAULT 2.0.lnk'
   if(-not (Test-Path -LiteralPath $shortcut)) {
     $shell=New-Object -ComObject WScript.Shell
     $link=$shell.CreateShortcut($shortcut)
     $link.TargetPath=Join-Path $target 'START-VAULT.cmd'
     $link.WorkingDirectory=$target
     $link.IconLocation=(Join-Path $target 'branding\vault.ico')+',0'
     $link.Description='EVA-GALAXY VAULT 2.0'
     $link.Save()
   }
 }
 [void][System.Windows.Forms.MessageBox]::Show("Installation completed.`n$target",'EVA-GALAXY VAULT 2.0 Setup','OK','Information')
} catch { [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'Setup stopped','OK','Error');exit 1 }
