#!/usr/bin/env python3
"""Acquire the existing D-1 research candidate on connected native compute.
Never edits the project or approves the dependency. Requires Go 1.27.4.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

MODULE = 'github.com/klauspost/compress'
VERSION = 'v1.20.2'  # same research candidate as the existing PowerShell tool


def acquire(go, out):
    out.mkdir(parents=False, exist_ok=False)
    go = Path(shutil.which(go) or go).resolve(strict=True)
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith(('GO', 'GIT_'))}
    env.update(GOTOOLCHAIN='local',GOENV='off',GOWORK='off',GOFLAGS='',GOTELEMETRY='off',
               GOPATH=str(out/'gopath'),GOMODCACHE=str(out/'modcache'),GOPROXY='https://proxy.golang.org',
               GOSUMDB='sum.golang.org',GOPRIVATE='',GONOSUMDB='',GONOPROXY='none',GOINSECURE='',GOVCS='*:off')
    def run(args, name, timeout):
        try:
            p=subprocess.run([str(go),*args],cwd=out,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
        except subprocess.TimeoutExpired as e:
            (out/(name+'.stdout')).write_bytes(e.stdout or b'')
            (out/(name+'.stderr')).write_bytes((e.stderr or b'')+b'\nACQUISITION TIMEOUT\n')
            raise RuntimeError(name+' timed out') from e
        (out/(name+'.stdout')).write_bytes(p.stdout);(out/(name+'.stderr')).write_bytes(p.stderr)
        if p.returncode: raise RuntimeError(name+' failed; retained output')
        return p.stdout
    version=run(['version'],'go-version',15).decode('utf-8')
    if ' go1.27.4 ' not in version: raise RuntimeError('Expected exact Go 1.27.4 toolchain')
    raw=run(['mod','download','-json',MODULE+'@'+VERSION],'download',90)
    r=json.loads(raw)
    if r.get('Error') or r.get('Path')!=MODULE or r.get('Version')!=VERSION or not all(isinstance(r.get(k),str) and r[k].startswith('h1:') for k in ('Sum','GoModSum')):
        raise RuntimeError('Incomplete module evidence')
    lookup=out/'modcache/cache/download/sumdb/sum.golang.org/lookup'/f'{MODULE}@{VERSION}'
    record=lookup.read_text(encoding='utf-8')
    lines=record.splitlines()
    if f'{MODULE} {VERSION} {r["Sum"]}' not in lines or f'{MODULE} {VERSION}/go.mod {r["GoModSum"]}' not in lines:
        raise RuntimeError('Checksum database record does not match downloaded module')
    (out/'sumdb-lookup.txt').write_text(record,encoding='utf-8')
    # The fresh Go cache and signed lookup are retained. The candidate is not pinned in the project.
    (out/'ACQUISITION.json').write_text(json.dumps({'module':MODULE,'version':VERSION,'go':version.strip(),'sum':r['Sum'],'go_mod_sum':r['GoModSum'],'production_approval':False,'dependency_approval':False},indent=2)+'\n',encoding='utf-8')
    with (out/'SHA256SUMS.txt').open('x',encoding='utf-8',newline='\n') as f:
        for path in sorted(out.rglob('*')):
            if path.name=='SHA256SUMS.txt' and path.parent==out: continue
            if path.is_symlink(): raise RuntimeError('Unexpected linked candidate path')
            if path.is_file():
                with path.open('rb') as src: h=hashlib.file_digest(src,'sha256').hexdigest()
                f.write(f'{h}  {path.relative_to(out).as_posix()}\n')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--go',default='go');p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    try:
        acquire(a.go,a.output.resolve());print('Candidate acquired. Supply the entire directory for independent D-1 review. Not approved.');return 0
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as e:
        print('ACQUISITION NOT COMPLETED:',e,file=sys.stderr);return 1

if __name__=='__main__': sys.exit(main())
