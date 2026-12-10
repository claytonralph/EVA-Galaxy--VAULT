#!/usr/bin/env python3
"""Offline dependency-graph guard for the four shipped laboratory commands.
Checks default and portable-tag builds on every desktop target. This checks
source build graphs, not arbitrary supplied binaries or independent approval.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess

MODULE = 'github.com/claytonralph/Eva-Galaxy-Vault'
COMMANDS = ('vault', 'vault-prototype', 'vault-qualify', 'vault-recovery-lab')
TARGETS = (('linux','amd64'), ('windows','amd64'), ('darwin','amd64'), ('darwin','arm64'))
RESEARCH = MODULE+'/research/'


def violations(command, deps):
    if command not in COMMANDS:
        return ['unrecognised command']
    allowed = {RESEARCH+'monolith'} if command == 'vault-recovery-lab' else set()
    return sorted(d for d in deps if (d.startswith(RESEARCH) and d not in allowed)
                  or d == 'github.com/klauspost/compress' or d.startswith('github.com/klauspost/compress/'))


def audit(root, go):
    actual = {p.name for p in (root/'cmd').iterdir() if p.is_dir()}
    if actual != set(COMMANDS):
        raise ValueError(f'command inventory changed: {sorted(actual)}')
    out = []
    for goos, goarch in TARGETS:
        for tags in ('', 'nx2portable'):
            env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED='0', GOTOOLCHAIN='local', GOPROXY='off', GOFLAGS='')
            for command in COMMANDS:
                args = [go, 'list', '-mod=readonly', '-deps', '-f', '{{.ImportPath}}']
                if tags:
                    args += ['-tags', tags]
                args += ['./cmd/'+command]
                run = subprocess.run(args,cwd=root,env=env,check=True,capture_output=True,text=True,timeout=60)
                deps = set(run.stdout.splitlines())
                if MODULE+'/cmd/'+command not in deps:
                    raise ValueError('incomplete dependency graph')
                bad = violations(command,deps)
                out.append(dict(target=goos+'/'+goarch,tags=tags or 'default',command=command,
                                dependencies=len(deps),violations=bad,status='FAIL' if bad else 'PASS'))
    return out


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1]);p.add_argument('--go',default='go')
    a=p.parse_args();rows=audit(a.root,a.go);bad=[r for r in rows if r['violations']]
    print(json.dumps(dict(checks=rows,total=len(rows),passed=len(rows)-len(bad),production_approval=False),indent=2))
    return int(bool(bad))

if __name__=='__main__':
    raise SystemExit(main())
