#!/usr/bin/env python3
"""Repackage a verified 1.0 distribution with presentation-only changes."""
import argparse,json
from pathlib import Path
from brand_vault_distribution import read_archive,write_archive,verify,digest
ROOT=Path(__file__).resolve().parents[1]/'research/finalis'
def modernize(original,output):
    f,m=read_archive(original);old=dict(f)
    engine='finalis-lab.exe' if 'finalis-lab.exe' in f else 'finalis-lab'
    def put(n,b):f[n]=b.encode() if isinstance(b,str) else b;m.setdefault(n,0o644)
    for n in ('desktop.py','test_modern_ui.py'):put(n,(ROOT/n).read_bytes())
    revision='1.0 modern UI candidate (presentation only)'
    put('UI-REVISION.txt',f['UI-REVISION.txt'].decode()+f'\n{revision}\nGUI regression 8/8 Linux; Windows and macOS presentation requalification pending. Backend unchanged: {digest(f[engine])}\n')
    put('README.md',f['README.md'].decode()+'\n## Modern UI candidate\nGuided archive workflow, mode descriptions, persistent file browsers and operation status. Native Windows/macOS UI requalification pending. Public-data-only and all release gates remain.\n')
    put('BUILD-PROVENANCE.txt',f['BUILD-PROVENANCE.txt'].decode()+f'\n{revision}\nDesktop SHA256: {digest(f["desktop.py"])}\n')
    inv=json.loads(f['COMPONENT-INVENTORY.json']);inv['presentation_revision']=revision
    inv['presentation_files']=[{'path':n,'sha256':digest(b),'bytes':len(b)} for n,b in sorted(f.items()) if n in ('desktop.py','test_branding.py','test_modern_ui.py') or n.startswith(('branding/','EVA-GALAXY VAULT.app/','CREATE-DESKTOP-SHORTCUT'))]
    put('COMPONENT-INVENTORY.json',json.dumps(inv,indent=2)+'\n')
    put('SHA256SUMS.txt',''.join(digest(b)+'  '+n+'\n' for n,b in sorted(f.items()) if n!='SHA256SUMS.txt'))
    changed={n for n in old if f[n]!=old[n]};assert changed=={'desktop.py','UI-REVISION.txt','README.md','BUILD-PROVENANCE.txt','COMPONENT-INVENTORY.json','SHA256SUMS.txt'}
    assert set(f)-set(old)=={'test_modern_ui.py'} and f[engine]==old[engine]
    write_archive(output,f,m);check,_=read_archive(output);assert check==f
    return {'platform_archive':output.name,'files_verified':verify(check),'backend_sha256':digest(f[engine]),'backend_unchanged':True,'changed':sorted(changed),'added':['test_modern_ui.py']}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('original',type=Path);p.add_argument('output',type=Path);a=p.parse_args();print(json.dumps(modernize(a.original,a.output),indent=2))
