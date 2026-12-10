#!/usr/bin/env python3
"""Apply the 1.0 experimental presentation revision to an already verified RC4 desktop package.
No backend build, native runner, trust, gate or runtime change. Supply a trusted original archive.
"""
import argparse, hashlib, io, json, plistlib, stat, tarfile, zipfile
from pathlib import Path, PurePosixPath

ROOT=Path(__file__).resolve().parents[1]/'research'/'finalis'

def digest(data):return hashlib.sha256(data).hexdigest()

def read_archive(path):
    files={};modes={};seen=set()
    def add(name,data,mode):
        p=PurePosixPath(name)
        if p.is_absolute() or any(x in ('','.','..') for x in name.split('/')) or '\\' in name or ':' in name or name.casefold() in seen:raise ValueError('unsafe/duplicate member: '+name)
        seen.add(name.casefold());files[name]=data;modes[name]=mode or 0o644
    if path.name.endswith('.zip'):
        with zipfile.ZipFile(path) as z:
            for i in z.infolist():
                if i.is_dir():continue
                mode=i.external_attr>>16
                if stat.S_ISLNK(mode):raise ValueError('symlink refused')
                add(i.filename,z.read(i),stat.S_IMODE(mode))
    else:
        with tarfile.open(path,'r:gz') as t:
            for i in t:
                if i.isdir():continue
                if not i.isfile():raise ValueError('nonregular member')
                add(i.name,t.extractfile(i).read(),i.mode)
    verify(files)
    return files,modes

def verify(files):
    expected={}
    for line in files['SHA256SUMS.txt'].decode().splitlines():
        h,n=line.split('  ',1)
        if n in expected:raise ValueError('duplicate manifest entry')
        expected[n]=h
    actual={n:digest(b) for n,b in files.items() if n!='SHA256SUMS.txt'}
    if expected!=actual:raise ValueError('manifest mismatch')
    return len(actual)

def write_archive(path,files,modes):
    if path.exists():raise FileExistsError(path)
    if path.name.endswith('.zip'):
        with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED,compresslevel=5) as z:
            for name,data in sorted(files.items()):
                i=zipfile.ZipInfo(name,date_time=(2026,12,10,0,0,0));i.create_system=3;i.external_attr=(stat.S_IFREG|modes.get(name,0o644))<<16;i.compress_type=zipfile.ZIP_DEFLATED
                z.writestr(i,data)
    else:
        with tarfile.open(path,'w:gz',compresslevel=5) as t:
            for name,data in sorted(files.items()):
                i=tarfile.TarInfo(name);i.size=len(data);i.mode=modes.get(name,0o644);t.addfile(i,io.BytesIO(data))

def brand(original,output,revision):
    f,m=read_archive(original);old=dict(f)
    engine='finalis-lab.exe' if 'finalis-lab.exe' in f else 'finalis-lab'
    def put(name,data,mode=0o644):f[name]=data.encode() if isinstance(data,str) else data;m[name]=mode
    put('desktop.py',(ROOT/'desktop.py').read_bytes())
    put('test_branding.py',(ROOT/'test_branding.py').read_bytes())
    for p in sorted((ROOT/'branding').glob('*')):
        if p.is_file():put('branding/'+p.name,p.read_bytes())
    win=engine.endswith('.exe');mac='Darwin' in f['TARGET.txt'].decode()
    if win:
        put('CREATE-DESKTOP-SHORTCUT.cmd','@echo off\r\nsetlocal\r\npowershell.exe -NoProfile -File "%~dp0CREATE-DESKTOP-SHORTCUT.ps1"\r\npause\r\n')
        put('CREATE-DESKTOP-SHORTCUT.ps1',r'''$ErrorActionPreference='Stop'
$desktop=[Environment]::GetFolderPath('DesktopDirectory')
if(-not (Test-Path -LiteralPath $desktop -PathType Container)){throw 'Desktop not available'}
$path=Join-Path $desktop 'EVA-GALAXY VAULT 1.0.lnk'
if(Test-Path -LiteralPath $path){throw 'Existing shortcut preserved. Remove it manually if you want a replacement.'}
$shell=New-Object -ComObject WScript.Shell
$link=$shell.CreateShortcut($path)
$link.TargetPath=Join-Path $PSScriptRoot 'START-VAULT.cmd'
$link.WorkingDirectory=$PSScriptRoot
$link.IconLocation=(Join-Path $PSScriptRoot 'branding\vault.ico')+',0'
$link.Description='EVA-GALAXY VAULT 1.0 Experimental - PUBLIC DATA ONLY'
$link.Save()
Write-Host "Created $path"
''')
    if mac:
        base='EVA-GALAXY VAULT.app/Contents/'
        put(base+'Info.plist',plistlib.dumps({'CFBundleName':'EVA-GALAXY VAULT','CFBundleDisplayName':'EVA-GALAXY VAULT 1.0 Experimental','CFBundleIdentifier':'labs.vtm.evagalaxyvault.experimental','CFBundleVersion':'1.0.0','CFBundleShortVersionString':'1.0','CFBundleExecutable':'vault-launcher','CFBundlePackageType':'APPL','CFBundleIconFile':'vault.icns','NSHighResolutionCapable':True}))
        put(base+'Resources/vault.icns',f['branding/vault.icns'])
        put(base+'MacOS/vault-launcher','#!/bin/sh\nset -eu\nbase=$(cd "$(dirname "$0")/../../.." && pwd -P)\nexec "$base/START-VAULT.command"\n',0o755)
    put('UI-REVISION.txt',f'''EVA-GALAXY VAULT 1.0 Experimental\nPresentation revision: {revision}\nBackend: original RC4, unchanged SHA-256 {digest(f[engine])}\nThe user-supplied artwork is used as the window icon and package branding.\nWindows shortcut creation is optional; macOS app wrapper must stay inside this folder.\nNative Windows/macOS UI and wrapper execution still require qualification.\nAll existing public-data-only and security gates remain.\n''')
    f['BUILD-PROVENANCE.txt']+=f'\nPresentation source revision: {revision}\nBackend provenance above is unchanged.\n'.encode()
    f['README.md']=('''# EVA-GALAXY VAULT 1.0 Experimental | Updated desktop appearance\n\nThe new navy, cyan and violet interface uses the supplied application artwork. The backend remains the exact RC4 executable. All public-data-only warnings and mandatory approvals remain in force. On Windows run START-VAULT.cmd; CREATE-DESKTOP-SHORTCUT.cmd is optional. On macOS keep the .app wrapper inside the extracted package; START-VAULT.command remains available. Unsigned and not notarised. On Linux run START-VAULT.command.\n\n''').encode()+f['README.md']
    inv=json.loads(f['COMPONENT-INVENTORY.json']);inv['presentation_revision']=revision;inv['presentation_files']=[{'path':n,'sha256':digest(b),'bytes':len(b)} for n,b in sorted(f.items()) if n in ('desktop.py','test_branding.py') or n.startswith(('branding/','EVA-GALAXY VAULT.app/','CREATE-DESKTOP-SHORTCUT'))]
    put('COMPONENT-INVENTORY.json',json.dumps(inv,indent=2)+'\n')
    put('SHA256SUMS.txt',''.join(digest(b)+'  '+n+'\n' for n,b in sorted(f.items()) if n!='SHA256SUMS.txt'))
    assert f[engine]==old[engine]
    changes=sorted(n for n in old if old[n]!=f[n]);assert set(changes)=={'desktop.py','BUILD-PROVENANCE.txt','README.md','COMPONENT-INVENTORY.json','SHA256SUMS.txt'}
    write_archive(output,f,m);check,_=read_archive(output);assert check==f
    return {'output':output.name,'manifest_entries':verify(check),'backend_sha256':digest(f[engine]),'backend_unchanged':True,'original_files_changed':changes,'added_files':sorted(set(f)-set(old))}

if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('original',type=Path);a.add_argument('output',type=Path);a.add_argument('--revision',required=True);args=a.parse_args()
    print(json.dumps(brand(args.original,args.output,args.revision),indent=2))
