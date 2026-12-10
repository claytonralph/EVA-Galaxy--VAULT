#!/usr/bin/env python3
"""Build a Windows x64 synthetic test kit from the independently pinned X.III tree.
Keep runtime, laboratory codec and original application as separate directories.
This is not a production distribution, nor a native Windows qualification.
"""
import argparse,hashlib,json,pathlib,shutil,stat,tarfile,tempfile,zipfile

ROOT=pathlib.Path(__file__).resolve().parents[1]

def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def regular_tree(p):
    files={};seen=set()
    for f in p.rglob('*'):
        mode=f.lstat().st_mode
        if stat.S_ISDIR(mode): continue
        if not stat.S_ISREG(mode): raise ValueError(f'nonregular entry {f}')
        n=f.relative_to(p).as_posix()
        if n.casefold() in seen or any(x.endswith((' ','.')) or ':' in x or '\\' in x for x in n.split('/')): raise ValueError(f'unsafe/duplicate entry {n}')
        seen.add(n.casefold());files[n]=f
    return files

def main():
    a=argparse.ArgumentParser(description=__doc__)
    for x in ('application','reference','runtime','runtime-metadata','codec','vectors','module-source','output'):a.add_argument('--'+x,type=pathlib.Path,required=True)
    a=a.parse_args()
    ref=json.loads(a.reference.read_text())['targets']['Windows-x64']; assert ref['metadata']['commit']=='ce18a9491304471357d62d324e2fdb9e9b7052f3'
    manifest=a.application/'SHA256SUMS.txt'; assert sha(manifest)==ref['manifest_sha256']
    rows=dict((n,h) for h,n in (line.split('  ',1) for line in manifest.read_text().splitlines()))
    files=regular_tree(a.application);assert set(files)==set(rows)|{'SHA256SUMS.txt'};assert all(sha(files[n])==h for n,h in rows.items())
    meta=json.loads(a.runtime_metadata.read_text(encoding='utf-8-sig'))['assets']['x86_64-pc-windows-msvc']; assert a.runtime.name==meta['name'] and sha(a.runtime)==meta['digest'].removeprefix('sha256:')
    with tempfile.TemporaryDirectory(prefix='vault-win-candidate-') as name:
        d=pathlib.Path(name);shutil.copytree(a.application,d/'Application');(d/'Codec').mkdir();shutil.copy2(a.codec,d/'Codec/nx2-portable.test.exe');shutil.copytree(a.vectors,d/'Vectors')
        with tarfile.open(a.runtime) as t:
            members=t.getmembers();assert len(members)<10000 and sum(m.size for m in members)<512<<20
            assert all((m.isfile() or m.isdir()) and pathlib.PurePosixPath(m.name).parts[0]=='python' and not any(x=='..' for x in pathlib.PurePosixPath(m.name).parts) for m in members)
            t.extractall(d,filter='data')
        (d/'python').rename(d/'Runtime'); assert (d/'Runtime/python.exe').is_file()
        for f in a.module_source.rglob('*'):
            if f.is_file() and (f.name.upper().startswith(('LICENSE','NOTICE','COPYING'))):
                dest=d/'Codec'/'LICENSES'/'compress@v1.20.2'/f.relative_to(a.module_source);dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(f,dest)
        assert (d/'Codec/LICENSES/compress@v1.20.2/LICENSE').is_file()
        for f in (ROOT/'packaging/portable-candidate').iterdir():
            if f.is_file():shutil.copy2(f,d/f.name)
        (d/'SOURCE-PROVENANCE.json').write_text(json.dumps({'application_manifest':ref['manifest_sha256'],'application_source':ref['metadata']['commit'],'runtime_asset':meta['name'],'runtime_sha256':sha(a.runtime),'codec_sha256':sha(a.codec),'synthetic_only':True,'production_approval':False},indent=2)+'\n')
        files=regular_tree(d);(d/'SHA256SUMS.txt').write_text(''.join(f'{sha(f)}  {n}\n' for n,f in sorted(files.items())),encoding='utf-8')
        with zipfile.ZipFile(a.output,'x',zipfile.ZIP_DEFLATED,compresslevel=5) as z:
            for n,f in sorted(regular_tree(d).items()):z.write(f,n)
        with zipfile.ZipFile(a.output) as z:
            assert z.testzip() is None
            for n,h in (line.split('  ',1)[::-1] for line in z.read('SHA256SUMS.txt').decode().splitlines()):assert hashlib.sha256(z.read(n)).hexdigest()==h,n
        print(json.dumps({'files':len(files),'sha256':sha(a.output),'bytes':a.output.stat().st_size},indent=2))
if __name__=='__main__':main()
