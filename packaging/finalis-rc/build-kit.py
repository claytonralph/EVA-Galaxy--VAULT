#!/usr/bin/env python3
"""Assemble a native test kit from the frozen application and compiled test binaries."""
import argparse, hashlib, json, pathlib, shutil, tarfile, uuid, re
P=pathlib.Path
HERE=P(__file__).resolve().parent

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def manifest(p):
    lines=[sha(f)+'  '+f.relative_to(p).as_posix() for f in sorted(p.rglob('*')) if f.is_file() and f!=p/'SHA256SUMS.txt']
    (p/'SHA256SUMS.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')

def sbom(app,out):
    inv=json.loads((app/'COMPONENT-INVENTORY.json').read_text());name=inv['platform'];components=[]
    def component(typ,n,ref,hashes=None,version=None,properties=None,licenses=None):
        row={'type':typ,'name':n,'bom-ref':ref}
        if hashes:row['hashes']=[{'alg':'SHA-256','content':hashes}]
        if version:row['version']=version
        if properties:row['properties']=[{'name':k,'value':v} for k,v in properties.items()]
        if licenses:row['licenses']=[{'license':{'id':licenses}}]
        components.append(row)
    for m in inv['go_modules']:
        component('library',m['name'],'go:'+m['name'],version=m['version'],properties={'vtm:go-module-checksum':m['go_module_checksum']})
        components[-1]['purl']='pkg:golang/'+m['name']+'@'+m['version']
    component('framework','Go toolchain / standard library','go:stdlib',version=inv['binary']['go_version'])
    for f in sorted(app.rglob('*')):
        if f.is_file():
            n=f.relative_to(app).as_posix();component('file',n,'app:'+n,sha(f),properties={'vtm:size':str(f.stat().st_size)})
    runtime=app/'Runtime.tar.gz'
    if runtime.exists():
        with tarfile.open(runtime) as t:
            seen=set()
            for m in t:
                if not m.isfile():continue
                if m.name in seen:raise RuntimeError('duplicate runtime member')
                seen.add(m.name)
                with t.extractfile(m) as f:h=hashlib.file_digest(f,'sha256').hexdigest()
                component('file',m.name,'runtime:'+m.name,h,properties={'vtm:size':str(m.size)})
    bom={'bomFormat':'CycloneDX','specVersion':'1.6','serialNumber':'urn:uuid:'+str(uuid.uuid4()),'version':1,'metadata':{'component':{'type':'application','name':'EVA-GALAXY VAULT FINALIS public-data candidate','version':inv['source_commit'],'bom-ref':'vault:app','licenses':[{'license':{'id':'Apache-2.0'}}]},'properties':[{'name':'vtm:scope','value':'Go linked modules plus every shipped application file and regular bundled runtime member; external OS libraries, runtime dependency relationships and transitive licences are not completely resolved.'},{'name':'vtm:target','value':name}]},'components':components,'compositions':[{'aggregate':'incomplete','assemblies':['vault:app']}]}
    out.write_text(json.dumps(bom,indent=2)+'\n');return len(components)

def main():
    p=argparse.ArgumentParser();p.add_argument('--app',type=P,required=True);p.add_argument('--tests',type=P,required=True);p.add_argument('--source',type=P,required=True);p.add_argument('--upstream',type=P,required=True);p.add_argument('--corpus',type=P,required=True);p.add_argument('--out',type=P,required=True);a=p.parse_args();a.out.mkdir()
    shutil.copytree(a.app,a.out/'App');shutil.copytree(a.tests,a.out/'GoTests');shutil.copytree(a.source,a.out/'Source',ignore=shutil.ignore_patterns('.git','__pycache__'))
    for f in HERE.iterdir():
        if f.is_file() and f.name!='build-kit.py':shutil.copy2(f,a.out/f.name)
    # Keep platform-only scripts with the corresponding target.
    windows=(a.app/'finalis-lab.exe').exists()
    for f in a.out.iterdir():
        if f.suffix==('.command' if windows else '.cmd'):f.unlink()
    data=a.out/'PublicCorpus';data.mkdir();shutil.copy2(a.upstream,data/'upstream-go.tar.gz');shutil.copytree(a.corpus,data/'files')
    n=sbom(a.out/'App',a.out/'SBOM.cdx.json');manifest(a.out);print(a.out,'SBOM components',n,flush=True)
if __name__=='__main__':main()
