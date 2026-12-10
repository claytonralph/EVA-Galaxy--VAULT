#!/usr/bin/env python3
"""Offline review of the two-child Windows qualification; never executes evidence."""
import argparse
import json
from pathlib import Path
import re
import tempfile
import zipfile
from review_native_evidence import HEX, file_digest, json_read, read_member, require, zip_entries
import review_portable_evidence as portable
import review_security_evidence as security

APP = 'EVA-VAULT-TITANIUM-XI-V-Windows-x64-PORTABLE.zip'
SEC = 'EVA-VAULT-TITANIUM-XI-VII-SECURITY-QUALIFICATION.zip'
APP_PATTERN = re.compile(r'VAULT-WINDOWS-PORTABLE-RESULTS-[A-Za-z0-9._-]+\.zip')
SEC_PATTERN = re.compile(r'VAULT-XI-VII-WINDOWS-RESULTS-[A-Za-z0-9._-]+\.zip')
FIXED = {'summary.json', 'application-console.log', 'security-console.log'}
EXITS = ('preflight_exit', 'application_exit', 'security_exit')
COUNTS = ('application_evidence_count', 'security_evidence_count')
MAX_OUTER = 96 << 20


def reference(kit, trusted, app_sha, sec_sha):
    require(all(HEX.fullmatch(h) for h in (trusted, app_sha, sec_sha)), 'invalid trusted digest')
    require(file_digest(kit) == trusted, 'combined input digest mismatch')
    with zipfile.ZipFile(kit) as z, tempfile.TemporaryDirectory() as tmp:
        members = zip_entries(z, 5)
        require(set(members) == {APP, SEC, 'README.txt', 'RUN-ALL-VAULT-TESTS.cmd', 'RUN-ALL-VAULT-TESTS.ps1'}, 'incorrect input membership')
        paths = []
        for name, h in ((APP, app_sha), (SEC, sec_sha)):
            path = Path(tmp)/name
            path.write_bytes(read_member(z, members, name, 160 << 20))
            require(file_digest(path) == h, 'child input digest mismatch')
            paths.append(path)
        return dict(schema=1, combined_sha256=trusted, input_hashes={APP:app_sha, SEC:sec_sha}, application=portable.reference(paths[0], app_sha, 'Windows-x64'), security=security.reference(paths[1], sec_sha), production_approval=False)


def evaluate(path, ref):
    require(type(ref['schema']) is int and ref['schema']==1 and ref['production_approval'] is False, 'invalid reference scope')
    require(HEX.fullmatch(ref['combined_sha256']) and set(ref['input_hashes'])=={APP,SEC}, 'invalid reference identity')
    require(ref['application']['target']=='Windows-x64' and ref['application']['schema']==2 and ref['application']['kit_sha256']==ref['input_hashes'][APP] and ref['security']['kit_sha256']==ref['input_hashes'][SEC], 'child reference mismatch')
    require(Path(path).stat().st_size <= MAX_OUTER, 'outer evidence too large')
    with zipfile.ZipFile(path) as z, tempfile.TemporaryDirectory() as tmp:
        entries=zip_entries(z, 12)
        apps=[n for n in entries if APP_PATTERN.fullmatch(n)]
        secs=[n for n in entries if SEC_PATTERN.fullmatch(n)]
        require(set(entries)<=FIXED|set(apps)|set(secs),'unexpected evidence member')
        require(sum(m.file_size for m in entries.values())<=MAX_OUTER,'expanded evidence too large')
        summary=json_read(read_member(z,entries,'summary.json',1<<20).decode('utf-8-sig').encode('utf-8'))
        require(set(summary)==set(EXITS+COUNTS)|{'production_approval','synthetic_only','input_hashes','error'},'invalid summary schema')
        require(summary['production_approval'] is False and summary['synthetic_only'] is True and summary['input_hashes']==ref['input_hashes'],'summary scope or input mismatch')
        require(all(type(summary[k]) is int and summary[k]>=0 for k in EXITS+COUNTS),'invalid counts or exits')
        require(summary['error'] is None or isinstance(summary['error'],str),'invalid error field')
        require([summary[k] for k in COUNTS]==[len(apps),len(secs)],'child count mismatch')
        result=dict(combined_sha256=ref['combined_sha256'],evidence_sha256=file_digest(path),production_approval=False,native_attestation=False)
        if any(summary[k] for k in EXITS) or summary['error'] is not None or len(apps)!=1 or len(secs)!=1:
            return dict(result,status='REPORTED_FAILURE_UNQUALIFIED',exits={k:summary[k] for k in EXITS},counts={k:summary[k] for k in COUNTS},error=summary['error'])
        require(FIXED<=set(entries),'missing success log')
        for n in FIXED-{'summary.json'}:read_member(z,entries,n,4<<20)
        a=Path(tmp)/'application.zip';s=Path(tmp)/'security.zip'
        a.write_bytes(read_member(z,entries,apps[0],64<<20));s.write_bytes(read_member(z,entries,secs[0],16<<20))
        ar=portable.evaluate(a,ref['application']);sr=security.evaluate(s,ref['security'],'windows-amd64')
        require(ar['status']=='CONSISTENT_PORTABLE_PASS' and sr['status']=='CONSISTENT_SECURITY_PASS','child result contradicts wrapper success')
        return dict(result,status='CONSISTENT_COMBINED_WINDOWS_PASS',application=ar,security=sr)


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    r=sub.add_parser('reference');r.add_argument('kit',type=Path);r.add_argument('--trusted-sha256',required=True);r.add_argument('--app-sha256',required=True);r.add_argument('--security-sha256',required=True);r.add_argument('--output',type=Path,required=True)
    v=sub.add_parser('review');v.add_argument('reference',type=Path);v.add_argument('evidence',type=Path);a=p.parse_args()
    try:
        if a.command=='reference':
            result=reference(a.kit,a.trusted_sha256,a.app_sha256,a.security_sha256)
            with a.output.open('x') as f:json.dump(result,f,indent=2);f.write('\n')
            return 0
        result=evaluate(a.evidence,json_read(a.reference.read_bytes()));print(json.dumps(result,indent=2));return 0 if result['status']=='CONSISTENT_COMBINED_WINDOWS_PASS' else 2
    except (ValueError,TypeError,KeyError,AttributeError,OSError,EOFError,zipfile.BadZipFile,RuntimeError) as e:
        print(json.dumps(dict(status='REJECTED',production_approval=False,reason=str(e)),indent=2));return 1
if __name__=='__main__':raise SystemExit(main())
