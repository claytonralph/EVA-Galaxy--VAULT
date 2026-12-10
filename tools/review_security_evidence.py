#!/usr/bin/env python3
"""Review a consolidated synthetic security kit and returned evidence offline.
Consistency only, not host attestation or production approval. Never extract or
execute evidence. The kit SHA-256 must come from an independent trusted channel.
"""
import argparse
import gzip
import io
import json
from pathlib import Path
import re
import tarfile
import zipfile
from review_native_evidence import (require, HEX, digest, file_digest, manifest,
                                    zip_entries, read_member, json_read)

TARGETS = ('linux-amd64', 'darwin-amd64', 'darwin-arm64', 'windows-amd64')
BASE = {'preflight.log', 'qualification.log', 'postflight.log', 'exit.txt',
        'target.txt', 'status.txt', 'manifest-hash.txt'}
MAX_MEMBER = 4 << 20
MAX_RAW = 32 << 20
NAME = re.compile(r'Test[A-Za-z0-9_]+(?:/[A-Za-z0-9_.-]+)*')


def expected_plan(raw):
    rows = raw.decode('ascii').splitlines()
    require(len(rows) == 146 and rows == sorted(set(rows)), 'invalid exact test inventory')
    require(all(NAME.fullmatch(n) and all('/'.join(n.split('/')[:i]) in rows
                for i in range(1, len(n.split('/')))) for n in rows), 'invalid test name or orphan')
    return rows


def reference(kit, trusted):
    require(HEX.fullmatch(trusted) is not None and file_digest(kit) == trusted, 'untrusted kit digest')
    with zipfile.ZipFile(kit) as z:
        members = zip_entries(z, 256)
        raw = read_member(z, members, 'SHA256SUMS.txt', 1 << 20)
        rows = manifest(raw)
        require(set(rows) | {'SHA256SUMS.txt'} == set(members), 'manifest coverage mismatch')
        require(sum(m.file_size for m in members.values()) <= 256 << 20, 'kit too large')
        for name, h in rows.items():
            require(digest(read_member(z, members, name, 32 << 20)) == h, 'kit hash mismatch: '+name)
        expected = expected_plan(read_member(z, members, 'EXPECTED-TESTS.txt', 1 << 20))
        require(all('nx2-security-'+t+'.test'+('.exe' if t.startswith('windows') else '') in rows for t in TARGETS), 'missing target binary')
    return dict(schema=1, kit_sha256=trusted, manifest_sha256=digest(raw), files=sorted(rows), expected=expected, production_approval=False)


def decode(raw):
    return raw.decode('utf-16' if raw.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig').replace('\r\n','\n')


def read_evidence(path):
    require(path.stat().st_size <= 16 << 20, 'evidence archive too large')
    allowed = BASE | {'qualification.stderr'}
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            entries = zip_entries(z, len(allowed))
            require(set(entries) <= allowed, 'unexpected evidence entry')
            result = {n: read_member(z, entries, n, MAX_MEMBER) for n in entries}
    else:
        with gzip.open(path, 'rb') as f:
            raw = f.read(MAX_RAW+1)
        require(len(raw) <= MAX_RAW, 'expanded evidence too large')
        result = {}
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as t:
            for m in t:
                require(m.name in allowed and m.name not in result and m.isfile() and not m.issparse(), 'invalid or duplicate tar member')
                require(0 <= m.size <= MAX_MEMBER, 'tar member exceeds limit')
                f = t.extractfile(m)
                require(f is not None, 'missing tar member')
                with f: data = f.read(MAX_MEMBER+1)
                require(len(data) == m.size, 'tar member length mismatch')
                result[m.name] = data
    require(BASE <= set(result), 'missing evidence member')
    return {n:decode(v) for n,v in result.items()}


def evaluate(path, ref, target):
    require(target in TARGETS and type(ref['schema']) is int and ref['schema']==1 and ref['production_approval'] is False, 'invalid reference scope')
    require(HEX.fullmatch(ref['kit_sha256']) and HEX.fullmatch(ref['manifest_sha256']), 'invalid reference digest')
    expected = expected_plan(('\n'.join(ref['expected'])+'\n').encode('ascii'))
    files = ref['files']; require(files and files == sorted(set(files)), 'invalid reference files')
    e = read_evidence(path)
    require(e['target.txt'].strip()==target, 'native target mismatch')
    status = re.fullmatch(r'preflight=(\d+)\ntests=(\d+)\npostflight=(\d+)\s*', e['status.txt'])
    require(status is not None, 'invalid qualification status')
    pre, tests, post = map(int,status.groups())
    require(e['exit.txt'].strip()==str(tests), 'exit mismatch')
    response = dict(target=target, kit_sha256=ref['kit_sha256'], evidence_sha256=file_digest(path), production_approval=False, native_attestation=False)
    if pre or tests or post:
        return dict(response, status='REPORTED_FAILURE_UNQUALIFIED', exits=[pre,tests,post])
    expected_hash = ref['manifest_sha256']+('' if target.startswith('windows') else '  SHA256SUMS.txt')
    require(e['manifest-hash.txt'].strip()==expected_hash, 'manifest digest mismatch')
    for key in ('preflight.log','postflight.log'):
        lines=e[key].splitlines()
        require(lines==[f'Verified {len(files)} kit files.'] if target.startswith('windows') else sorted(lines)==sorted(n+': OK' for n in files), 'integrity log mismatch: '+key)
    require(not e.get('qualification.stderr','').strip(), 'nonempty qualification stderr')
    log=e['qualification.log']; events=re.findall(r'^\s*--- (PASS|FAIL|SKIP): (Test[^\s]+) \(', log,re.M)
    require(sorted(n for s,n in events if s=='PASS')==expected and len(events)==len(expected), 'test inventory mismatch')
    require(re.findall(r'^(PASS|FAIL)\s*$',log,re.M)==['PASS'], 'invalid terminal result')
    return dict(response,status='CONSISTENT_SECURITY_PASS',named_passes=len(expected),manifest_entries=len(files))


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='command',required=True)
    r=sub.add_parser('reference');r.add_argument('kit',type=Path);r.add_argument('--trusted-sha256',required=True);r.add_argument('--output',type=Path,required=True)
    v=sub.add_parser('review');v.add_argument('reference',type=Path);v.add_argument('evidence',type=Path);v.add_argument('--target',choices=TARGETS,required=True)
    a=p.parse_args()
    try:
        if a.command=='reference':
            result=reference(a.kit,a.trusted_sha256)
            with a.output.open('x') as f:json.dump(result,f,indent=2);f.write('\n')
            return 0
        result=evaluate(a.evidence,json_read(a.reference.read_bytes()),a.target);print(json.dumps(result,indent=2));return 0 if result['status']=='CONSISTENT_SECURITY_PASS' else 2
    except (ValueError,TypeError,KeyError,AttributeError,OSError,EOFError,zipfile.BadZipFile,tarfile.TarError,RuntimeError) as e:
        print(json.dumps(dict(status='REJECTED',production_approval=False,reason=str(e)),indent=2));return 1
if __name__=='__main__':raise SystemExit(main())
