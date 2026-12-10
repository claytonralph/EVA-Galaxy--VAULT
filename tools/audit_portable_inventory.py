#!/usr/bin/env python3
"""Inventory digest-pinned lab distributions without executing their binaries."""
import argparse, json, hashlib, subprocess, tarfile, tempfile
from pathlib import Path
from email.parser import BytesParser
from audit_titanium_distribution import COMMANDS,parse_info
from build_unix_portable_candidate import validate_runtime
from refresh_portable_identity_kit import extract_checked,verify_tree
from review_native_evidence import TARGETS,file_digest,json_read,require

EXTRA={'nx2-portable.test':'research/nexus2.test','inspection.test':'internal/application.test'}

def inventory(kit,expected,target,go,assets,metadata):
    require(file_digest(kit)==expected,'wrong kit digest')
    win=target.startswith('Windows');suffix='.exe' if win else ''
    pinned={tuple(l.split()[:2]):l.split()[2] for l in (Path(__file__).resolve().parents[1]/'go.sum').read_text().splitlines() if l}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);extract_checked(kit,d,win);outer=verify_tree(d);app=verify_tree(d/'Application')
        prov=json_read((d/'SOURCE-PROVENANCE.json').read_bytes());md=json_read((d/'Application/VERIFICATION.json').read_bytes())
        require(md['platform']==target and md['production_ready'] is False and md['synthetic_only'] is True and prov['production_approval'] is False and prov['application_manifest']==app['SHA256SUMS.txt'] and prov['application_source']==md['commit'],'wrong laboratory provenance')
        require(prov['codec_sha256']==outer['Codec/nx2-portable.test'+suffix] and prov['inspector_sha256']==outer['Application/vault'+suffix],'binary provenance mismatch')
        if win:require(prov['inspector_test_sha256']==outer['Inspector/inspection.test.exe'],'inspector test provenance mismatch')
        require(all('Application/LICENSES/'+n in outer for n in ('VAULT-LICENSE.txt','GO-LICENSE.txt','GO-PATENTS.txt')),'missing base notices')
        assetname=prov['runtime_asset'];require(Path(assetname).name==assetname,'invalid asset name')
        candidates=[x for x in metadata['assets'].values() if x['name']==assetname];require(len(candidates)==1,'runtime release metadata missing')
        asset=assets/assetname;require(file_digest(asset)==prov['runtime_sha256']==candidates[0]['digest'].removeprefix('sha256:'),'runtime hash mismatch')
        if not win:
            require(outer['Runtime.tar.gz']==prov['runtime_sha256'],'embedded runtime differs');validate_runtime(asset,target=='Linux-x64')
        files={};notices={};native=[];python={};links=0
        with tarfile.open(asset,'r:gz') as t:
            members=t.getmembers();require(len(members)<10000 and sum(m.size for m in members)<512<<20,'runtime capacity')
            for m in members:
                n=m.name;require(n.startswith('python/') or n=='python','invalid runtime root')
                require('..' not in n.split('/') and n not in files,'invalid runtime member')
                if m.isdir():continue
                if m.issym():require(not win,'unexpected Windows link');links+=1;continue
                require(m.isfile() and not m.issparse(),'unsupported runtime member')
                with t.extractfile(m) as f:h=hashlib.file_digest(f,'sha256').hexdigest()
                files[n]=h
                if Path(n).name.upper().startswith(('LICENSE','LICENCE','COPYING','NOTICE','PATENTS','AUTHORS')):notices[n]=h
                if n.lower().endswith(('.dll','.pyd','.so','.dylib','.exe')) or '.so.' in n or n.startswith('python/bin/'):native.append(n)
                if n.endswith('.dist-info/METADATA'):
                    require(m.size<2<<20,'metadata capacity');obj=BytesParser().parsebytes(t.extractfile(m).read());require(obj['Name'] and obj['Version'],'missing metadata');python[n]={'name':obj['Name'],'version':obj['Version'],'licence_expression':obj['License-Expression']}
        if win:require({'Runtime/'+n.removeprefix('python/'):h for n,h in files.items()}=={n:h for n,h in outer.items() if n.startswith('Runtime/')},'Windows runtime files differ')
        require(any(n.endswith('/LICENSE.txt') for n in notices),'missing runtime licence')
        paths={f'Application/{n}{suffix}':n for n in COMMANDS if n not in EXTRA};paths['Codec/nx2-portable.test'+suffix]='nx2-portable.test'
        if win:paths['Inspector/inspection.test.exe']='inspection.test'
        binaries={}
        for path,name in paths.items():
            info=parse_info(subprocess.run([str(go),'version','-m',str(d/path)],capture_output=True,text=True,check=True,timeout=30).stdout,name,target,pinned,expected_path=EXTRA.get(name))
            for dep,v in info['dependencies'].items():
                sub=f'{dep.rsplit("/",1)[-1]}@{v["version"]}/LICENSE';require(any(prefix+sub in outer for prefix in ('Application/LICENSES/','Codec/LICENSES/')),'missing module notice: '+dep)
            info.update(sha256=outer[path],bytes=(d/path).stat().st_size);binaries[path]=info
        return dict(schema=1,target=target,kit_sha256=expected,manifest_entries=len(outer)-1,application_entries=len(app)-1,source=md['commit'],go_binaries=binaries,runtime_asset=assetname,runtime_sha256=prov['runtime_sha256'],runtime_files=len(files),runtime_links=links,runtime_notices=notices,python_distributions=python,native_file_candidates=sorted(native),windows_expanded_runtime_exact_match=win,outer_notice_files={n:h for n,h in outer.items() if 'LICENSE' in n.upper() or 'PATENTS' in n.upper()},production_approval=False,advisory_scan_performed=False,full_sbom_approved=False)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('kit',type=Path);p.add_argument('--trusted-sha256',required=True);p.add_argument('--target',choices=TARGETS,required=True);p.add_argument('--go',required=True,type=Path);p.add_argument('--assets',required=True,type=Path);p.add_argument('--metadata',required=True,type=Path);p.add_argument('--output',required=True,type=Path);a=p.parse_args()
    r=inventory(a.kit,a.trusted_sha256,a.target,a.go,a.assets,json.loads(a.metadata.read_text(encoding='utf-8-sig')))
    with a.output.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print(a.target,len(r['go_binaries']),'Go binaries;',r['runtime_files'],'runtime files')
if __name__=='__main__':main()
