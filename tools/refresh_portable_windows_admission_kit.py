#!/usr/bin/env python3
"""Refresh only the Windows inspector and add native admission qualification.
Requires a separately trusted XI.IV kit digest; no release approval.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile
from refresh_portable_identity_kit import extract_checked, verify_tree, write_manifest
from review_native_evidence import file_digest, require

ROOT=Path(__file__).resolve().parents[1]

def build(src,expected,binary,test,out):
    require(file_digest(src)==expected,'baseline package digest mismatch')
    head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    require(not subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True).strip(),'clean source required')
    with tempfile.TemporaryDirectory(prefix='vault-win-admission-') as tmp:
        d=Path(tmp);extract_checked(src,d,True);before=verify_tree(d);app=d/'Application';verify_tree(app)
        md=json.loads((app/'VERIFICATION.json').read_text());prov=json.loads((d/'SOURCE-PROVENANCE.json').read_text())
        require(md['platform']=='Windows-x64' and md['synthetic_only'] is True and md['production_ready'] is False and md['nx2_operational_route_enabled'] is False and md['public_identity_lab'] is True and md['inspector_stability']=='legacy-windows','wrong baseline')
        require(prov['application_manifest']==before['Application/SHA256SUMS.txt'] and prov['application_source']==md['commit'],'baseline provenance mismatch')
        old=md['commit'];shutil.copyfile(binary,app/'vault.exe')
        # Do not place the extra executable inside the application manifest: the
        # old backend qualification scope remains unchanged and independently tracked.
        extra=d/'Inspector';extra.mkdir();shutil.copyfile(test,extra/'inspection.test.exe');shutil.copyfile(ROOT/'tools/verify_windows_inspection_log.py',extra/'verify_windows_inspection_log.py')
        shutil.copyfile(ROOT/'packaging/portable-candidate/VERIFY-AND-RUN.ps1',d/'VERIFY-AND-RUN.ps1')
        md.update(package='1.0-prototype.17-titanium-xi-windows-admission',commit=head,desktop_qualified=False,inspector_rebuilt=True,unchanged_go_executables=6,retained_application_source=old,inspector_stability='windows-fixed-ntfs-handle-candidate',inspector_native_qualified=False)
        (app/'VERIFICATION.json').write_text(json.dumps(md,indent=2)+'\n')
        with (app/'README.md').open('a') as f:f.write('\nXI.V Windows local fixed NTFS handle admission candidate. Native acceptance pending. Ordinary non-reparse, single-link file only; named stream paths refused. Trust path ancestors. No confidential operation.\n')
        with (d/'README.md').open('a') as f:f.write('\nXI.V: extract to a local NTFS drive, then double-click QUALIFY-WINDOWS-PORTABLE.cmd. The existing qualification now also runs 21 exact named Windows inspector checks. If symlink creation is unavailable the result is incomplete, not a full pass. Upload the generated ZIP even on a failed or incomplete qualification. No production approval.\n')
        write_manifest(app)
        prov.update(previous_kit_sha256=expected,application_manifest=file_digest(app/'SHA256SUMS.txt'),application_source=head,retained_application_source=old,inspector_sha256=file_digest(app/'vault.exe'),inspector_test_sha256=file_digest(extra/'inspection.test.exe'),inspector_log_verifier_sha256=file_digest(extra/'verify_windows_inspection_log.py'),production_approval=False)
        (d/'SOURCE-PROVENANCE.json').write_text(json.dumps(prov,indent=2)+'\n');write_manifest(d);after=verify_tree(d);verify_tree(app)
        added={'Inspector/inspection.test.exe','Inspector/verify_windows_inspection_log.py'}
        allowed={'SHA256SUMS.txt','SOURCE-PROVENANCE.json','README.md','Application/SHA256SUMS.txt','Application/README.md','Application/VERIFICATION.json','Application/vault.exe','VERIFY-AND-RUN.ps1'}
        require(set(after)==set(before)|added,'unexpected package membership')
        changed={n for n in before if before[n]!=after[n]};require(changed<=allowed,'unexpected modified files')
        with zipfile.ZipFile(out,'x',zipfile.ZIP_DEFLATED,compresslevel=5) as z:
            for n in sorted(after):z.write(d/n,n)
        with tempfile.TemporaryDirectory(prefix='vault-win-admission-verify-') as v:
            v=Path(v);extract_checked(out,v,True);require(verify_tree(v)==after,'output mismatch');verify_tree(v/'Application')
        return {'target':'Windows-x64','sha256':file_digest(out),'entries':len(after)-1,'changed':sorted(changed),'added':sorted(added),'unchanged':len(before)-len(changed),'source':head,'application_manifest':prov['application_manifest']}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('source',type=Path);p.add_argument('--trusted-sha256',required=True);p.add_argument('--binary',type=Path,required=True);p.add_argument('--test',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();print(json.dumps(build(a.source,a.trusted_sha256,a.binary,a.test,a.output),indent=2))
