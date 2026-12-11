#!/usr/bin/env python3
"""Rebuild an exact native launcher from the payload in a release archive."""
import argparse, hashlib, os, pathlib, subprocess
p=argparse.ArgumentParser();p.add_argument('payload',type=pathlib.Path);p.add_argument('output',type=pathlib.Path);p.add_argument('--target',choices=['linux/amd64','darwin/amd64','darwin/arm64'],required=True);a=p.parse_args()
root=a.payload.resolve();out=a.output.resolve();m=(root/'SHA256SUMS.txt').read_bytes();listed={}
for line in m.decode().splitlines():
 h,n=line.split('  ',1);name=pathlib.PurePosixPath(n)
 if name.is_absolute() or '..' in name.parts or n in listed or '\\' in n or ':' in n:raise RuntimeError('Invalid manifest entry: '+n)
 listed[n]=h
actual={f.relative_to(root).as_posix() for f in root.rglob('*') if f.is_file() and f!=root/'SHA256SUMS.txt'}
assert set(listed)==actual
for n,h in listed.items():
 with (root/n).open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==h,n
osname,arch=a.target.split('/');env=dict(os.environ,GOOS=osname,GOARCH=arch,CGO_ENABLED='0',GOTOOLCHAIN='local',GOFLAGS='',GOWORK='off');version=subprocess.check_output(['go','version'],env=env,text=True);assert 'go1.27.4 ' in version,version
subprocess.run(['go','build','-trimpath','-ldflags','-s -w -X main.manifestDigest='+hashlib.sha256(m).hexdigest(),'-o',str(out),'.'],cwd=pathlib.Path(__file__).resolve().parent,env=env,check=True)
