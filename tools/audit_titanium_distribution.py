#!/usr/bin/env python3
"""Offline binary inventory and reproducibility comparison for TITANIUM ZIPs.

Reads only a digest-pinned distribution. Uses a separately trusted Go tool to
inspect executable metadata; packaged executables are never launched. Output is
an inventory for SBOM preparation, not a vulnerability scan or production approval.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

from review_native_evidence import (ROOT, TARGETS, generate_reference, file_digest,
                                    json_read, manifest, read_member, require, zip_entries)

COMMANDS = {'vault':'cmd/vault','vault-prototype':'cmd/vault-prototype',
            'vault-recovery-lab':'cmd/vault-recovery-lab','vault-qualify':'cmd/vault-qualify',
            'vault-trinity-lab.test':'internal/labarchive.test',
            'guardian-native.test':'research/monolith.test','nx2-native.test':'research/nexus2.test'}
MODULE = 'github.com/claytonralph/Eva-Galaxy-Vault'


def parse_info(text, binary, target, pinned, *, expected_path=None):
    lines = text.splitlines()
    require(bool(lines) and lines[0].endswith(': go1.27.4'), 'incorrect or missing Go version')
    paths, modules, dependencies, settings = [], [], {}, {}
    for line in lines[1:]:
        fields = line.strip().split('\t')
        if fields[0] == 'path':
            require(len(fields) == 2, 'invalid path metadata'); paths.append(fields[1])
        elif fields[0] == 'mod':
            require(len(fields) >= 3, 'invalid module metadata'); modules.append(fields[1])
        elif fields[0] == 'dep':
            require(len(fields) == 4, 'invalid dependency metadata')
            _, name, version, checksum = fields
            require(name not in dependencies and pinned.get((name,version)) == checksum,
                    'dependency not pinned: '+name)
            dependencies[name] = {'version':version,'go_h1':checksum}
        elif fields[0] == 'build':
            require(len(fields)==2 and '=' in fields[1], 'invalid build setting')
            key,val = fields[1].split('=',1)
            require(key not in settings, 'duplicate build setting'); settings[key]=val
        else:
            raise ValueError('unsupported metadata: '+line)
    host,goos,goarch = TARGETS[target]
    require(paths == [MODULE+'/'+(expected_path if expected_path is not None else COMMANDS[binary])], 'unexpected package path')
    require(modules == [MODULE], 'unexpected main module')
    require(settings.get('GOOS') == goos and settings.get('GOARCH') == goarch and
            settings.get('CGO_ENABLED') == '0' and settings.get('-trimpath') == 'true', 'unexpected build target or flags')
    return {'go':'go1.27.4','package':paths[0],'dependencies':dependencies,'build_settings':settings}


def inventory(distribution, trusted_sha, go, rebuilt=None):
    ref=generate_reference(distribution,trusted_sha)
    pinned={tuple(line.split()[:2]):line.split()[2] for line in (ROOT/'go.sum').read_text().splitlines() if line}
    version=subprocess.run([str(go),'version'],capture_output=True,text=True,check=True,timeout=15).stdout.strip()
    require(version.startswith('go version go1.27.4 '),'expected pinned SDK')
    result={'schema':'vtm-lab-binary-inventory-1','distribution_sha256':trusted_sha,
            'production_approval':False,'advisory_scan_performed':False,'full_sbom_approved':False,
            'toolchain':version,'targets':{},'packaged_executable_count':0,'rebuild_matches':0}
    with zipfile.ZipFile(distribution) as z, tempfile.TemporaryDirectory(prefix='vault-binary-audit-') as tmp:
        entries=zip_entries(z,5000)
        for target, (host,goos,goarch) in TARGETS.items():
            prefix=f'Applications/{target}/'; suffix='.exe' if host=='Windows' else ''
            rows=manifest(read_member(z,entries,prefix+'SHA256SUMS.txt',8<<20))
            data={'metadata':ref['targets'][target]['metadata'],'files':len(rows),'executables':{},
                  'licence_notices':{n:h for n,h in rows.items() if n.startswith(('LICENSES/','runtime/licenses/'))}}
            require(all(n in rows for n in ('LICENSES/VAULT-LICENSE.txt','LICENSES/GO-LICENSE.txt','LICENSES/GO-PATENTS.txt')),'missing licence notices')
            if target=='Linux-x64':
                data['bundled_runtime_inventory']=json_read(read_member(z,entries,prefix+'runtime/RUNTIME-SBOM.json',1<<20))
                require(data['bundled_runtime_inventory']['production_approved'] is False,'unexpected runtime approval')
            else:
                data['external_runtime']='Python/Tk required; not included or qualified'
            for name in COMMANDS:
                fname=name+suffix
                raw=read_member(z,entries,prefix+fname,64<<20)
                binary=Path(tmp)/fname; binary.write_bytes(raw)
                info=subprocess.run([str(go),'version','-m',str(binary)],capture_output=True,text=True,check=True,timeout=30)
                md=parse_info(info.stdout,name,target,pinned)
                for dep,d in md['dependencies'].items():
                    licence=f'LICENSES/{dep.rsplit("/",1)[-1]}@{d["version"]}/LICENSE'
                    require(licence in rows,'dependency licence missing: '+dep)
                md['sha256']=hashlib.sha256(raw).hexdigest(); md['bytes']=len(raw)
                require(md['sha256']==rows[fname],'binary digest mismatch')
                if rebuilt is not None:
                    candidate=rebuilt/f'{goos}-{goarch}'/fname
                    md['rebuilt_sha256']=file_digest(candidate)
                    md['rebuild_matches_package']=md['rebuilt_sha256']==md['sha256']
                    result['rebuild_matches']+=int(md['rebuild_matches_package'])
                data['executables'][fname]=md
                result['packaged_executable_count']+=1
            result['targets'][target]=data
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('distribution',type=Path); p.add_argument('--trusted-sha256',required=True)
    p.add_argument('--go',required=True,type=Path); p.add_argument('--rebuilt',type=Path)
    p.add_argument('--output',required=True,type=Path); a=p.parse_args()
    result=inventory(a.distribution,a.trusted_sha256,a.go.resolve(strict=True),a.rebuilt)
    with a.output.open('x',encoding='utf-8') as f: json.dump(result,f,indent=2,sort_keys=True); f.write('\n')
    print('Inventoried',result['packaged_executable_count'],'executables; package matches:',result['rebuild_matches'])
    return int(a.rebuilt is not None and result['rebuild_matches'] != result['packaged_executable_count'])


if __name__=='__main__':
    raise SystemExit(main())
