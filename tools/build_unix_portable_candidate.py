#!/usr/bin/env python3
"""Assemble pinned Unix public-fixture kit with untouched upstream runtime tarball."""
import argparse,hashlib,json,pathlib,posixpath,shutil,tarfile,tempfile
from build_windows_portable_candidate import regular_tree,sha
ROOT=pathlib.Path(__file__).resolve().parents[1]
TARGETS={'Linux-x64':('x86_64-unknown-linux-gnu','Linux/x86_64'), 'macOS-x64':('x86_64-apple-darwin','Darwin/x86_64'), 'macOS-arm64':('aarch64-apple-darwin','Darwin/arm64')}

def validate_runtime(path,case_sensitive):
    with tarfile.open(path,'r:gz') as t:
        members=t.getmembers()
        if len(members)>10000 or sum(m.size for m in members)>512<<20: raise ValueError('runtime capacity')
        seen=set(); names={}; links=[]
        for m in members:
            p=pathlib.PurePosixPath(m.name); n=p.as_posix()
            if p.is_absolute() or not p.parts or p.parts[0]!='python' or '..' in p.parts or n!=m.name.rstrip('/') or '\\' in n or ':' in n: raise ValueError('runtime path: '+m.name)
            k=n if case_sensitive else n.casefold()
            if k in seen: raise ValueError('duplicate runtime path: '+n)
            seen.add(k);names[n]=m
            if m.issym():
                target=posixpath.normpath(posixpath.join(posixpath.dirname(n),m.linkname))
                if not target.startswith('python/') or m.linkname.startswith('/') or '\\' in m.linkname: raise ValueError('escaping symlink')
                links.append((n,target))
            elif not (m.isfile() or m.isdir()): raise ValueError('unsupported member')
        for n,target in links:
            if target not in names or not names[target].isfile(): raise ValueError('nonregular link destination: '+n)
        for n in names:
            for parent in pathlib.PurePosixPath(n).parents:
                if str(parent) in names and not names[str(parent)].isdir(): raise ValueError('non-directory parent')
        if not names['python/bin/python3.13'].isfile(): raise ValueError('missing interpreter')
        return {'members':len(members),'links':len(links),'logical_bytes':sum(m.size for m in members)}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--target',choices=TARGETS,required=True)
    for key in ('application','reference','runtime','runtime-metadata','codec','vectors','module-source','output'): p.add_argument('--'+key,type=pathlib.Path,required=True)
    a=p.parse_args();asset,target=TARGETS[a.target]
    ref=json.loads(a.reference.read_text())['targets'][a.target]
    if ref['metadata']['commit']!='ce18a9491304471357d62d324e2fdb9e9b7052f3': raise ValueError('unexpected source')
    manifest=a.application/'SHA256SUMS.txt'; rows={n:h for h,n in (line.split('  ',1) for line in manifest.read_text().splitlines())};files=regular_tree(a.application)
    if sha(manifest)!=ref['manifest_sha256'] or set(files)!=set(rows)|{'SHA256SUMS.txt'} or any(sha(files[n])!=h for n,h in rows.items()):raise ValueError('app manifest mismatch')
    meta=json.loads(a.runtime_metadata.read_text(encoding='utf-8-sig'))['assets'][asset]
    if a.runtime.name!=meta['name'] or sha(a.runtime)!=meta['digest'].removeprefix('sha256:'): raise ValueError('runtime digest mismatch')
    info=validate_runtime(a.runtime,a.target=='Linux-x64')
    with tempfile.TemporaryDirectory(prefix='vault-unix-kit-') as name:
        d=pathlib.Path(name);shutil.copytree(a.application,d/'Application');shutil.copy2(a.runtime,d/'Runtime.tar.gz');shutil.copytree(a.vectors,d/'Vectors');(d/'Codec').mkdir();shutil.copy2(a.codec,d/'Codec/nx2-portable.test')
        for f in a.module_source.rglob('*'):
            if f.is_file() and f.name.upper().startswith(('LICENSE','NOTICE','COPYING')):
                dest=d/'Codec'/'LICENSES'/'compress@v1.20.2'/f.relative_to(a.module_source);dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(f,dest)
        if not (d/'Codec/LICENSES/compress@v1.20.2/LICENSE').is_file(): raise ValueError('missing module license')
        for f in (ROOT/'packaging/unix-portable').iterdir():
            if f.is_file():shutil.copy2(f,d/f.name)
        (d/'TARGET.txt').write_text(target+'\n');(d/'SOURCE-PROVENANCE.json').write_text(json.dumps({'application_manifest':ref['manifest_sha256'],'application_source':ref['metadata']['commit'],'runtime_asset':meta['name'],'runtime_sha256':sha(a.runtime),'codec_sha256':sha(a.codec),'runtime_inventory':info,'synthetic_only':True,'production_approval':False},indent=2)+'\n')
        files=regular_tree(d);(d/'SHA256SUMS.txt').write_text(''.join(f'{sha(f)}  {n}\n' for n,f in sorted(files.items())))
        with tarfile.open(a.output,'x:gz',compresslevel=5) as t:
            for n,f in sorted(regular_tree(d).items()):t.add(f,arcname=n,recursive=False)
        with tarfile.open(a.output,'r:gz') as t:
            members=t.getmembers();expected=regular_tree(d)
            if set(m.name for m in members)!=set(expected) or len(members)!=len(expected):raise ValueError('outer coverage')
            for m in members:
                if not m.isfile() or hashlib.file_digest(t.extractfile(m),'sha256').hexdigest()!=sha(expected[m.name]):raise ValueError('outer hash: '+m.name)
        print(json.dumps({'target':a.target,'files':len(files),'sha256':sha(a.output),'runtime':info,'bytes':a.output.stat().st_size},indent=2))
if __name__=='__main__':main()
