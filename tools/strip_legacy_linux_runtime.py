#!/usr/bin/env python3
"""Remove redundant local-host Python from a trusted Linux lab kit, preserving upstream candidate and binaries."""
import argparse,json,shutil,tarfile,tempfile
from pathlib import Path
from refresh_portable_identity_kit import extract_checked,verify_tree,write_manifest
from review_native_evidence import file_digest,require,json_read

LEGACY='Application/runtime/'
LAUNCHER='Application/START-VAULT-LOCAL-RUNTIME.sh'
CHANGED={'SHA256SUMS.txt','Application/SHA256SUMS.txt','Application/VERIFICATION.json','Application/README.md','Application/START-VAULT.sh','SOURCE-PROVENANCE.json','README.md'}
REDIRECT='#!/bin/sh\n# Use only the outer private runtime; no system Python fallback.\nset -eu\ncd "$(dirname "$0")/.."\nexec sh ./PORTABLE.sh start\n'

def strip(root):
    before=verify_tree(root);app=root/'Application';verify_tree(app)
    md=json_read((app/'VERIFICATION.json').read_bytes());prov=json_read((root/'SOURCE-PROVENANCE.json').read_bytes())
    require(md['platform']=='Linux-x64' and md['synthetic_only'] is True and md['production_ready'] is False and md['nx2_operational_route_enabled'] is False and md['public_identity_lab'] is True,'wrong laboratory scope')
    require((root/'TARGET.txt').read_text().strip()=='Linux/x86_64','wrong native target')
    require(prov['production_approval'] is False and prov['application_manifest']==before['Application/SHA256SUMS.txt'] and prov['application_source']==md['commit'] and prov['runtime_sha256']==before['Runtime.tar.gz'] and prov['codec_sha256']==before['Codec/nx2-portable.test'],'provenance mismatch')
    removed={n for n in before if n.startswith(LEGACY)}|{LAUNCHER}
    require(LEGACY+'bin/python3.13' in removed and LAUNCHER in before and md['qualification_uses_bundled_runtime'] is True,'missing legacy runtime')
    size=sum((root/n).stat().st_size for n in removed)
    shutil.rmtree(app/'runtime');(root/LAUNCHER).unlink()
    (app/'START-VAULT.sh').write_text(REDIRECT)
    md.update(package='1.0-prototype.17-titanium-xi-single-runtime',qualification_uses_bundled_runtime=False,legacy_local_runtime_removed=True,desktop_qualified=False)
    (app/'VERIFICATION.json').write_text(json.dumps(md,indent=2)+'\n')
    for p in (app/'README.md',root/'README.md'):
        with p.open('a') as f:f.write('\nXI.X: redundant local-host runtime removed. Use the outer PORTABLE.sh launcher and its unchanged acquired private Python runtime. Native requalification required; no production approval.\n')
    write_manifest(app)
    prov.update(application_manifest=file_digest(app/'SHA256SUMS.txt'),legacy_local_runtime_removed=True,previous_kit_manifest=before['SHA256SUMS.txt'],production_approval=False)
    (root/'SOURCE-PROVENANCE.json').write_text(json.dumps(prov,indent=2)+'\n');write_manifest(root)
    after=verify_tree(root);verify_tree(app)
    require(set(before)-set(after)==removed and not set(after)-set(before),'unexpected membership change')
    changed={n for n in after if after[n]!=before[n]};require(changed<=CHANGED,'unexpected content change')
    return {'removed_files':len(removed),'removed_bytes':size,'removed_sha256':{n:before[n] for n in sorted(removed)},'changed':sorted(changed),'unchanged_files':len(after)-len(changed),'entries':len(after)-1,'runtime_sha256':after['Runtime.tar.gz'],'application_manifest':after['Application/SHA256SUMS.txt']}

def build(source,expected,output):
    require(file_digest(source)==expected,'untrusted input digest')
    with tempfile.TemporaryDirectory(prefix='vault-strip-') as name:
        root=Path(name);extract_checked(source,root,False);result=strip(root);after=verify_tree(root)
        with tarfile.open(output,'x:gz',compresslevel=5) as t:
            for n in sorted(after):t.add(root/n,arcname=n,recursive=False)
        with tempfile.TemporaryDirectory(prefix='vault-strip-check-') as verify:
            dest=Path(verify);extract_checked(output,dest,False);require(verify_tree(dest)==after,'output mismatch');verify_tree(dest/'Application')
        return dict(result,source_sha256=expected,sha256=file_digest(output),bytes=output.stat().st_size,production_approval=False)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('source',type=Path);p.add_argument('--trusted-sha256',required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();print(json.dumps(build(a.source,a.trusted_sha256,a.output),indent=2))
