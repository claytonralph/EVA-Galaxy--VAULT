#!/usr/bin/env python3
"""Rebuild native Windows GUI setup from the released portable ZIP.
Use Go 1.27.4 and Python 3.11+. Standard library only, no network or PowerShell.
"""
import argparse, hashlib, os, pathlib, shutil, subprocess, tempfile, zipfile

def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('portable_zip',type=pathlib.Path);p.add_argument('output',type=pathlib.Path);a=p.parse_args();a.output=a.output.resolve()
    payload=a.portable_zip.read_bytes();here=pathlib.Path(__file__).resolve().parent
    with zipfile.ZipFile(a.portable_zip) as z:
        m=z.read('SHA256SUMS.txt');launcher=z.read('VAULT.exe');engine=z.read('finalis-lab.exe')
        expected=dict((n,h) for h,n in (line.split('  ',1) for line in m.decode().splitlines()))
        assert len(expected)==len(z.namelist())-2 and set(z.namelist())==set(expected)|{'VAULT.exe','SHA256SUMS.txt'}
        for n,h in expected.items():
            if sha(z.read(n))!=h:raise RuntimeError('Payload hash mismatch: '+n)
    if sha(engine)!='c9cd26167743f96ca49358b279ab7aba2f25411721ede21d77e4d1c8d01c3aab':raise RuntimeError('Qualified Windows engine hash changed')
    env=os.environ.copy();env.update(GOOS='windows',GOARCH='amd64',CGO_ENABLED='0',GOTOOLCHAIN='local',GOFLAGS='',GOWORK='off');go=shutil.which('go');assert go,'Go executable not found'
    with tempfile.TemporaryDirectory() as d:
        w=pathlib.Path(d)
        for f in here.glob('*.go'):shutil.copy2(f,w/f.name)
        shutil.copy2(here/'go.mod',w/'go.mod');(w/'payload.zip').write_bytes(payload)
        version=subprocess.check_output([go,'version'],text=True,env=env)
        if 'go1.27.4 ' not in version:raise RuntimeError('Use Go 1.27.4 for exact launcher reproduction: '+version)
        flags='-s -w -H windowsgui -X main.manifestDigest='+sha(m)
        subprocess.run([go,'build','-trimpath','-ldflags',flags,'-o',str(w/'VAULT.exe'),'.'],cwd=w,env=env,check=True)
        if sha((w/'VAULT.exe').read_bytes())!=sha(launcher):raise RuntimeError('Native launcher did not reproduce')
        subprocess.run([go,'build','-tags','setup','-trimpath','-ldflags',flags+' -X main.payloadDigest='+sha(payload)+' -X main.launcherDigest='+sha(launcher),'-o',str(a.output),'.'],cwd=w,env=env,check=True)
    print('Setup SHA-256:',sha(a.output.read_bytes()))
if __name__=='__main__':main()
