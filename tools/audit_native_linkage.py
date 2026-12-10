#!/usr/bin/env python3
"""Static native linkage inventory of exact, digest-pinned portable lab kits.
Never executes kit files. Basename matches are candidates, not loader resolution.
Does not identify statically linked libraries or provide advisory clearance.
"""
import argparse
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile
from collections import defaultdict
from refresh_portable_identity_kit import extract_checked, verify_tree
from build_unix_portable_candidate import validate_runtime
from review_native_evidence import TARGETS, HEX, file_digest, json_read, require

FORMATS = {'Windows-x64': ('PE', 'coff-x86-64'), 'Linux-x64': ('ELF', 'elf64-x86-64'),
           'macOS-x64': ('Mach-O', 'mach-o 64-bit x86-64'), 'macOS-arm64': ('Mach-O', 'mach-o arm64')}
MAX_NATIVE = 128 << 20


def kind(magic):
    if magic.startswith(b'MZ'): return 'PE'
    if magic.startswith(b'\x7fELF'): return 'ELF'
    if magic[:4] in (b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xce'): return 'Mach-O'
    if magic[:4] in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca', b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca'): return 'fat-or-other'
    if magic.startswith(b'!<arch>\n'): return 'static-archive'
    return None


def parse_headers(output, target, template_arch=None):
    fmt, expected = ('PE',template_arch) if template_arch else FORMATS[target]
    actual = re.findall(r'(?m)^.*?:\s*file format ([^\r\n]+)$', output)
    require(actual == [expected], 'unexpected native format/architecture: '+str(actual))
    dependencies, loader_paths, identities = [], [], []
    other = {}
    if fmt == 'PE':
        dependencies = re.findall(r'(?m)^\s*DLL Name:\s*(\S[^\r\n]*)$', output)
        delay = re.findall(r'(?mi)^Entry d\s+([0-9a-f]+)\s+([0-9a-f]+)\s+Delay Import Directory', output)
        require(len(delay) == 1, 'missing PE delay-import metadata')
        other['delay_import_directory_present'] = any(int(x,16) for x in delay[0])
        # Nonzero delay imports are recorded as unresolved even if the tool lists them.
    elif fmt == 'ELF':
        dependencies = re.findall(r'(?m)^\s*NEEDED\s+(\S[^\r\n]*)$', output)
        loader_paths = re.findall(r'(?m)^\s*(?:RPATH|RUNPATH)\s+(\S[^\r\n]*)$', output)
        identities = re.findall(r'(?m)^\s*SONAME\s+(\S[^\r\n]*)$', output)
        other['interpreter_segment_present'] = bool(re.search(r'(?m)^\s*INTERP\s+off',output))
    else:
        for block in re.split(r'(?m)^Load command \d+\s*$', output)[1:]:
            cmd = re.search(r'(?m)^\s*cmd (LC_\S+)', block)
            if not cmd: continue
            cmd = cmd.group(1)
            if cmd in ('LC_LOAD_DYLIB','LC_LOAD_WEAK_DYLIB','LC_REEXPORT_DYLIB','LC_LOAD_UPWARD_DYLIB','LC_LAZY_LOAD_DYLIB','LC_ID_DYLIB','LC_RPATH'):
                m = re.search(r'(?m)^\s*(?:name|path) (.+?) \(offset \d+\)\s*$', block)
                require(m is not None, 'missing Mach-O load command path: '+cmd)
                (loader_paths if cmd=='LC_RPATH' else identities if cmd=='LC_ID_DYLIB' else dependencies).append(m.group(1))
    return dict(format=fmt,architecture=actual[0],imports=sorted(set(x.strip() for x in dependencies)),loader_paths=sorted(set(loader_paths)),identities=sorted(set(identities)),**other)


def inspect_file(path, logical, target, tool):
    with path.open('rb') as f: fmt = kind(f.read(8))
    if not fmt: return None
    require(path.stat().st_size <= MAX_NATIVE, 'native file capacity')
    item = dict(path=logical,sha256=file_digest(path),bytes=path.stat().st_size,format=fmt)
    if fmt in ('static-archive','fat-or-other'):
        item.update(status='not-inspected',reason='static archive or ambiguous/universal magic; manual review required')
        return item
    template = re.fullmatch(r'Runtime/(?:Lib|lib/python3\.13)/site-packages/pip/_vendor/distlib/[tw](32|64|64-arm)\.exe',logical) if fmt == 'PE' else None
    template_arch = {'32':'coff-i386','64':'coff-x86-64','64-arm':'coff-arm64'}[template.group(1)] if template else None
    require(template or fmt == FORMATS[target][0], 'foreign native image: '+logical)
    p = subprocess.run([str(tool),'-p',str(path)],capture_output=True,text=True,encoding='utf-8',errors='strict',timeout=30,env={'LC_ALL':'C'})
    require(p.returncode == 0 and not p.stderr.strip() and len(p.stdout) < 16<<20,'native header tool failed: '+logical+' '+p.stderr[:500])
    item.update(parse_headers(p.stdout,target,template_arch),status='inspected',scope='vendored-template' if template else 'target-image')
    return item


def classify_imports(items, aliases, target):
    # Match within the same distribution subtree only. Do not equate a basename
    # match to resolution, version equivalence, provenance, or correct search order.
    def group(p):
        return 'legacy' if p.startswith('Application/runtime/') else 'runtime' if p.startswith('Runtime/') else 'application'
    norm = str.casefold if target.startswith('Windows') else lambda x:x
    by_name = defaultdict(set)
    for i in items:
        if i['status']!='inspected' or i.get('scope')=='vendored-template':continue
        for name in [i['path'],*i['identities']]:
            by_name[(group(i['path']),norm(PurePosixPath(name).name))].add(i['path'])
    for alias, destination in aliases.items():
        if any(i['path']==destination and i['status']=='inspected' and i.get('scope')!='vendored-template' for i in items):
            by_name[(group(alias),norm(PurePosixPath(alias).name))].add(destination)
    unresolved=set()
    for i in items:
        if i['status']!='inspected' or i.get('scope')=='vendored-template':continue
        records=[]
        for name in i['imports']:
            candidates=sorted(by_name.get((group(i['path']),norm(PurePosixPath(name).name)),set()))
            if name.startswith(('/System/Library/','/usr/lib/')) and target.startswith('macOS'):
                candidates=[] # absolute host references are not bundled resolution
            if not candidates: unresolved.add(name)
            records.append(dict(name=name,bundled_basename_candidates=candidates))
        i['import_candidates']=records
    return sorted(unresolved)


def audit(kit,expected,target,tool):
    require(HEX.fullmatch(expected) and file_digest(kit)==expected,'wrong trusted kit hash')
    with tempfile.TemporaryDirectory(prefix='vault-native-inventory-') as tmp:
        d=Path(tmp); tree=d/'kit';tree.mkdir();extract_checked(kit,tree,target.startswith('Windows'))
        outer=verify_tree(tree);verify_tree(tree/'Application')
        prov=json_read((tree/'SOURCE-PROVENANCE.json').read_bytes())
        require(prov['production_approval'] is False,'unexpected production flag')
        items=[];aliases={}; scanned=0
        legacy=None
        if target=='Linux-x64':
            lp=tree/'Application/runtime/RUNTIME-SBOM.json'
            if lp.is_file():
                require(lp.stat().st_size<=65536,'legacy metadata capacity')
                legacy=json_read(lp.read_bytes())
                require(legacy.get('production_approved') is False,'unexpected legacy approval')
                legacy={'sha256':file_digest(lp),'packaged_declarations':legacy,'independently_attested':False}
        for path in sorted(tree.rglob('*')):
            if not path.is_file():continue
            scanned+=1
            i=inspect_file(path,path.relative_to(tree).as_posix(),target,tool)
            if i:items.append(i)
        if not target.startswith('Windows'):
            runtime=tree/'Runtime.tar.gz'
            require(file_digest(runtime)==prov['runtime_sha256'],'runtime hash mismatch')
            validate_runtime(runtime,target=='Linux-x64')
            with tarfile.open(runtime,'r:gz') as t:
                for m in t:
                    logical='Runtime/'+m.name.removeprefix('python/')
                    if m.issym():
                        import posixpath
                        aliases[logical]=posixpath.normpath(posixpath.join(posixpath.dirname(logical),m.linkname))
                    if not m.isfile():continue
                    scanned+=1
                    with t.extractfile(m) as f:
                        magic=f.read(8)
                        if not kind(magic):continue
                        require(m.size<=MAX_NATIVE,'runtime native file capacity')
                        p=d/'image';p.write_bytes(magic+f.read())
                    i=inspect_file(p,logical,target,tool)
                    if i:items.append(i)
                    p.unlink()
        require(items,'no native files detected')
        unresolved=classify_imports(items,aliases,target)
        return dict(schema=1,target=target,kit_sha256=expected,manifest_entries=len(outer)-1,regular_files_examined=scanned,native_images=items,unmatched_import_names=unresolved,legacy_runtime_metadata=legacy,static_and_dynamic_loading_coverage_complete=False,host_resolution_performed=False,advisory_scan_performed=False,production_approval=False,tool_version=subprocess.check_output([str(tool),'--version'],text=True,timeout=10).splitlines()[0])


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('kit',type=Path);p.add_argument('--trusted-sha256',required=True);p.add_argument('--target',choices=TARGETS,required=True);p.add_argument('--objdump',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    r=audit(a.kit,a.trusted_sha256,a.target,a.objdump.resolve())
    with a.output.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print(a.target,len(r['native_images']),'native candidates;',sum(i['status']=='inspected' for i in r['native_images']),'headers inspected;',len(r['unmatched_import_names']),'unmatched import names')
if __name__=='__main__':main()
