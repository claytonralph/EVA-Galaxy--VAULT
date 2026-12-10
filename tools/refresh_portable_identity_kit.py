#!/usr/bin/env python3
"""Refresh an authenticated portable lab kit with the public identity UI.
No runtime/codec/vector changes, no production approval. A trusted old digest
is required separately; only a small fixed application overlay is permitted.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile
from review_native_evidence import file_digest, manifest, zip_entries, require

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {'Windows-x64':'windows-amd64.exe','Linux-x64':'linux-amd64',
           'macOS-x64':'darwin-amd64','macOS-arm64':'darwin-arm64'}

def inventory(root):
    return {f.relative_to(root).as_posix():file_digest(f) for f in root.rglob('*') if f.is_file()}

def verify_tree(root):
    rows=manifest((root/'SHA256SUMS.txt').read_bytes())
    files=inventory(root)
    require(rows=={n:h for n,h in files.items() if n!='SHA256SUMS.txt'},'manifest coverage/hash mismatch')
    return files

def write_manifest(root):
    (root/'SHA256SUMS.txt').write_text(''.join(f'{h}  {n}\n' for n,h in sorted(inventory(root).items()) if n!='SHA256SUMS.txt'))

def extract_checked(src,dest,is_zip):
    if is_zip:
        with zipfile.ZipFile(src) as z:
            entries=zip_entries(z,6000)
            require(sum(i.file_size for i in entries.values())<=2<<30,'expanded size')
            for n,i in entries.items():
                f=dest/n;f.parent.mkdir(parents=True,exist_ok=True)
                with z.open(i) as r,f.open('xb') as w:shutil.copyfileobj(r,w)
                f.chmod((i.external_attr>>16)&0o777 or 0o644)
    else:
        with tarfile.open(src,'r:gz') as t:
            seen=set();total=0
            for i in t:
                n=i.name;parts=n.split('/');total+=i.size
                require(i.isfile() and all(p not in ('','.','..') and ':' not in p and '\\' not in p and not p.endswith((' ','.')) for p in parts) and n.casefold() not in seen and len(seen)<6000 and total<=2<<30,'unsafe tar member')
                seen.add(n.casefold());f=dest/n;f.parent.mkdir(parents=True,exist_ok=True)
                with t.extractfile(i) as r,f.open('xb') as w:shutil.copyfileobj(r,w)
                f.chmod(i.mode&0o777)

def build(src,expected,target,binpath,out):
    require(file_digest(src)==expected,'old package digest mismatch')
    head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    require(not subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True).strip(),'clean source required')
    win=target.startswith('Windows');suffix='.exe' if win else ''
    with tempfile.TemporaryDirectory(prefix='vault-identity-kit-') as name:
        d=Path(name);extract_checked(src,d,win);before=verify_tree(d);app=d/'Application';verify_tree(app)
        md=json.loads((app/'VERIFICATION.json').read_text());prov=json.loads((d/'SOURCE-PROVENANCE.json').read_text())
        require(md['platform']==target and md['synthetic_only'] is True and md['production_ready'] is False and md['nx2_operational_route_enabled'] is False,'baseline gate mismatch')
        require(prov['application_manifest']==before['Application/SHA256SUMS.txt'],'baseline app provenance mismatch')
        require(prov['application_source']==md['commit'],'baseline source mismatch')
        changed={'SHA256SUMS.txt','SOURCE-PROVENANCE.json','README.md','Application/SHA256SUMS.txt','Application/README.md','Application/VERIFICATION.json','Application/vault'+suffix}
        shutil.copyfile(binpath,app/('vault'+suffix))
        for n in ('desktop.py','test_desktop.py','native_qualification.py'):
            shutil.copyfile(ROOT/'prototype'/n,app/n);changed.add('Application/'+n)
        for n in (('VERIFY-AND-RUN.ps1','runtime_probe.py') if win else ('PORTABLE.sh',)):
            shutil.copyfile(ROOT/'packaging'/('portable-candidate' if win else 'unix-portable')/n,d/n);changed.add(n)
        md.update(package='1.0-prototype.17-titanium-xi-identity-lab',commit=head,desktop_revision='public-identity-planning',desktop_test_count=26,desktop_qualified=False,public_identity_lab=True,operational_identity_management=False,inspector_rebuilt=True,unchanged_go_executables=6)
        (app/'VERIFICATION.json').write_text(json.dumps(md,indent=2)+'\n')
        with (app/'README.md').open('a') as f:f.write('\nPublic synthetic identity laboratory: recipient/sender fingerprint rehearsal only. No private-key or password input. No archive authority.\n')
        with (d/'README.md').open('a') as f:f.write('\nTITANIUM XI preparation: public identity laboratory and strengthened manifest verification. Native qualification required for this exact package. No production approval.\n')
        write_manifest(app);prov.update(previous_kit_sha256=expected,application_manifest=file_digest(app/'SHA256SUMS.txt'),application_source=head,identity_lab=True,production_approval=False)
        (d/'SOURCE-PROVENANCE.json').write_text(json.dumps(prov,indent=2)+'\n');write_manifest(d);after=verify_tree(d);verify_tree(app)
        require(set(before)==set(after),'kit membership changed');actual={n for n in before if before[n]!=after[n]};require(actual<=changed,'unexpected modified files: '+str(actual-changed))
        if win:
            with zipfile.ZipFile(out,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=5) as z:
                for n in sorted(after):z.write(d/n,n)
        else:
            with tarfile.open(out,'x:gz',compresslevel=5) as t:
                for n in sorted(after):t.add(d/n,arcname=n,recursive=False)
        # Read back the entire output as a distinct tree, including nested manifest.
        with tempfile.TemporaryDirectory(prefix='vault-identity-verify-') as v:
            v=Path(v);extract_checked(out,v,win);require(verify_tree(v)==after,'output mismatch');verify_tree(v/'Application')
        return {'target':target,'sha256':file_digest(out),'entries':len(after)-1,'changed':sorted(actual),'unchanged':len(before)-len(actual),'source':head,'application_manifest':prov['application_manifest']}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('source',type=Path);p.add_argument('--trusted-sha256',required=True);p.add_argument('--target',choices=TARGETS,required=True);p.add_argument('--binary',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();print(json.dumps(build(a.source,a.trusted_sha256,a.target,a.binary,a.output),indent=2))
