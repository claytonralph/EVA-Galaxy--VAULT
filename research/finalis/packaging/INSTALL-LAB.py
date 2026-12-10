#!/usr/bin/env python3
"""Offline per-user installer for the public-data-only portable lab package.
Use Python 3.9+ with a trusted, separately verified source package. No elevation,
network, source deletion, overwrite, activation or confidential-use permission.
"""
import argparse, hashlib, os, pathlib, re, shutil, sys

def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for block in iter(lambda:f.read(1<<20),b''): h.update(block)
    return h.hexdigest()

def verify(root, installing=False):
    if not root.is_dir() or root.is_symlink(): raise ValueError('not a trusted directory')
    expected={}; seen=set()
    manifest=root/'SHA256SUMS.txt'
    if manifest.is_symlink() or not manifest.is_file(): raise ValueError('manifest refused')
    for line in manifest.read_text(encoding='utf-8').splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  ([^\\:\x00-\x1f]+)',line)
        if not m: raise ValueError('invalid manifest')
        name=m[2]; parts=name.split('/')
        if any(not part or part in ('.','..') or part.endswith(('.', ' ')) for part in parts) or name.casefold() in seen or name=='SHA256SUMS.txt': raise ValueError('unsafe manifest entry')
        seen.add(name.casefold()); expected[name]=m[1]
    if not expected: raise ValueError('empty manifest')
    actual=set()
    for p in root.rglob('*'):
        if p.is_symlink() or getattr(p.lstat(),'st_file_attributes',0)&0x400: raise ValueError('alias refused')
        if p.is_dir(): continue
        if not p.is_file(): raise ValueError('nonregular package entry')
        name=p.relative_to(root).as_posix()
        if name=='SHA256SUMS.txt': continue
        if installing and name=='.INSTALL-INCOMPLETE': continue
        if name not in expected or digest(p)!=expected[name]: raise ValueError('hash mismatch: '+name)
        actual.add(name)
    if actual!=set(expected): raise ValueError('manifest coverage mismatch')
    return expected

def install(source,destination):
    expected=verify(source)
    if not destination.is_absolute() or destination.exists() or destination.is_symlink() or not destination.parent.is_dir() or destination.parent.is_symlink(): raise ValueError('choose a NEW absolute folder under an existing private parent')
    if source==destination or source in destination.parents: raise ValueError('destination must be outside source')
    destination.mkdir(mode=0o700) # exclusive reservation; never replace an existing path
    marker=destination/'.INSTALL-INCOMPLETE'
    marker.write_text('Incomplete public-data-only lab installation. Do not launch.\n',encoding='utf-8')
    for name in sorted(expected):
        src=source/name; dst=destination/name; dst.parent.mkdir(parents=True,exist_ok=True)
        with src.open('rb') as inp,dst.open('xb') as out: shutil.copyfileobj(inp,out,1<<20)
        shutil.copymode(src,dst)
    with (source/'SHA256SUMS.txt').open('rb') as inp,(destination/'SHA256SUMS.txt').open('xb') as out: shutil.copyfileobj(inp,out)
    verify(destination,installing=True)
    marker.unlink()
    print('Installed PUBLIC DATA ONLY laboratory application:',destination)
    print('Launch START-VAULT.cmd (Windows) or START-VAULT.command (Linux/macOS).')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('destination',type=pathlib.Path);a=p.parse_args()
    try: install(pathlib.Path(__file__).resolve().parent,a.destination)
    except (OSError,ValueError) as e: print('Installation refused or incomplete:',e,file=sys.stderr);sys.exit(1)
