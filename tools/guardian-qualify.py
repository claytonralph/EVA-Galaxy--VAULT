#!/usr/bin/env python3
"""Private laboratory qualification; no publication or operational credential route."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]

def run(cmd, cwd, env, log):
    print('>', ' '.join(map(str, cmd)), flush=True)
    with log.open('wb') as out:
        result = subprocess.run(cmd, cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT)
    if result.returncode:
        raise RuntimeError(f'Exit {result.returncode}: {log}')

def sums(path):
    out = {}
    for line in path.read_text().splitlines():
        mod, ver, digest = line.split()
        if (mod, ver) in out or not digest.startswith('h1:'):
            raise ValueError(f'Invalid checksum row: {line}')
        out[mod, ver] = digest
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--go', default='go')
    ap.add_argument('--out', required=True, type=Path)
    ap.add_argument('--fuzz', default=None, choices=['credential', 'container'])
    args = ap.parse_args()
    go = shutil.which(args.go)
    if not go:
        raise RuntimeError('Go 1.27.4 not found')
    go = str(Path(go).resolve())
    out = args.out.resolve(); out.mkdir(parents=True, exist_ok=False)
    status = {'qualification': 'laboratory only', 'started_unix': time.time(), 'steps': [], 'passed': False}
    env = os.environ.copy()
    for key in ('GOFLAGS','GONOSUMCHECK','GOPRIVATE','GONOSUMDB','GONOPROXY','GOINSECURE','GOEXPERIMENT','GOOS','GOARCH','GOCACHE','GOPATH','GOPROXY','GOSUMDB','GOWORK','GOENV','GOTOOLCHAIN','GOMODCACHE'):
        env.pop(key, None)
    env.update(GOENV='off', GOWORK='off', GOTOOLCHAIN='local', GOPROXY='https://proxy.golang.org', GOSUMDB='sum.golang.org', GOPRIVATE='', GONOSUMDB='', GONOPROXY='', GOINSECURE='')
    original_mod = (ROOT/'go.mod').read_bytes(); original_sum = (ROOT/'go.sum').read_bytes()
    def step(name, cmd, cwd=ROOT):
        run(cmd, cwd, env, out/(name+'.log'))
        status['steps'].append(name)
    try:
        with tempfile.TemporaryDirectory(prefix='guardian-') as tmp:
            lab = Path(tmp)/'verification'; lab.mkdir()
            env['GOMODCACHE'] = str(Path(tmp)/'modcache')
            env['GOCACHE'] = str(Path(tmp)/'buildcache')
            step('01-go-version', [go,'version'])
            version = (out/'01-go-version.log').read_text().split()
            if len(version)<4 or version[2]!='go1.27.4':
                raise RuntimeError('Expected exact Go 1.27.4')
            step('02-go-env', [go,'env','GOOS','GOARCH','GOPROXY','GOSUMDB','GONOSUMDB','GOPRIVATE','GOMODCACHE'])
            # No pre-existing go.sum in this module: force the Go client to
            # obtain signed transparency-log evidence for the fresh downloads.
            (lab/'go.mod').write_bytes(original_mod)
            step('03-authenticated-download', [go,'mod','download','-json','all'], lab)
            expected = sums(ROOT/'go.sum'); actual = sums(lab/'go.sum')
            if any(actual.get(key)!=value for key,value in expected.items()):
                raise RuntimeError('Pinned checksum mismatch or missing authenticated sum')
            shutil.copyfile(lab/'go.sum', out/'authenticated-go.sum')
            step('04-module-verify', [go,'mod','verify'], lab)
            # Keep candidate unchanged. No network or unpinned dependency
            # resolution during testing; reuse authenticated isolated cache.
            env.update(GOPROXY='off', GOFLAGS='-mod=readonly')
            step('05-module-verify-candidate', [go,'mod','verify'])
            if args.fuzz:
                package, target = {'credential':('./internal/credential','FuzzDecode'), 'container':('./internal/labarchive','FuzzInspect')}[args.fuzz]
                step('06-fuzz-'+args.fuzz,[go,'test','-run','^$','-fuzz','^'+target+'$','-fuzztime','24h',package])
            else:
                step('06-native-tests',[go,'test','-count=1','-json','./...'])
                step('07-vet',[go,'vet','./...'])
                step('08-build',[go,'build','-trimpath','-buildvcs=false','./cmd/...'])
                step('09-selftest',[go,'run','./cmd/vault','selftest'])
            if (ROOT/'go.mod').read_bytes()!=original_mod or (ROOT/'go.sum').read_bytes()!=original_sum:
                raise RuntimeError('Candidate module manifests changed')
            status['passed']=True
    except Exception as exc:
        status['error']=str(exc)
        raise
    finally:
        status['finished_unix']=time.time()
        (out/'status.json').write_text(json.dumps(status,indent=2)+'\n')

if __name__=='__main__':
    main()
