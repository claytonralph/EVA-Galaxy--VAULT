#!/usr/bin/env python3
"""Build versioned advisory lookup inputs from verified inventory and runtime assets.
These are queries, not advisory results, package provenance, or a full SBOM.
Vendored versions are upstream declarations; pip may carry local patches.
"""
import argparse
import json
from pathlib import Path
import re
import tarfile
from review_native_evidence import TARGETS, file_digest, json_read, require


def vendor_versions(raw):
    require(len(raw)<=65536,'vendor manifest capacity')
    versions={}
    for line in raw.decode('utf-8').splitlines():
        if not line.strip() or line.lstrip().startswith('#'):continue
        m=re.fullmatch(r'\s*([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*',line)
        require(m is not None,'unrecognised vendor declaration: '+line)
        name=re.sub(r'[-_.]+','-',m[1]).lower();require(name not in versions,'duplicate vendored project: '+name)
        versions[name]=m[2]
    require(versions,'empty vendor manifest')
    return versions


def build(inventories,linkage,assets):
    inputs={};queries={};runtime_unresolved={}
    def add(ecosystem,name,version,target,evidence,scope):
        require(name and version and target in TARGETS,'invalid versioned record')
        k=(ecosystem,name,version)
        queries.setdefault(k,[]).append(dict(target=target,evidence=evidence,scope=scope))
    for target in TARGETS:
        d=json_read((inventories/f'inventory-{target}.json').read_bytes())
        l=json_read((linkage/f'linkage-{target}.json').read_bytes())
        require(d['target']==l['target']==target and d['kit_sha256']==l['kit_sha256'] and d['manifest_entries']==l['manifest_entries'],'inventory mismatch')
        require(d['production_approval'] is False and l['production_approval'] is False,'unexpected approval flag')
        inputs[target]=dict(kit_sha256=d['kit_sha256'],runtime_sha256=d['runtime_sha256'])
        seen=set()
        for p,b in d['go_binaries'].items():
            v=b['go'];require(v.startswith('go'),'unknown Go toolchain')
            if ('stdlib',v) not in seen:
                add('Go','stdlib',v.removeprefix('go'),target,p,'embedded Go standard library')
                seen.add(('stdlib',v))
            for name,dep in b['dependencies'].items():
                version=dep['version'];key=(name,version)
                if key not in seen:add('Go',name,version,target,p,'embedded Go module');seen.add(key)
        for p,dist in d['python_distributions'].items():
            add('PyPI',dist['name'].lower(),dist['version'],target,p,'installed Python distribution')
        asset=assets/d['runtime_asset'];require(asset.name==d['runtime_asset'] and file_digest(asset)==d['runtime_sha256'],'runtime asset mismatch')
        m=re.fullmatch(r'cpython-([0-9]+\.[0-9]+\.[0-9]+)\+.+\.tar\.gz',asset.name);require(m is not None,'runtime version unavailable')
        with tarfile.open(asset,'r:gz') as t:
            members=[i for i in t if i.isfile() and i.name.endswith('/pip/_vendor/vendor.txt')]
            require(len(members)==1 and members[0].size<=65536,'missing or ambiguous vendor manifest')
            member=members[0];versions=vendor_versions(t.extractfile(member).read())
        for name,version in versions.items():add('PyPI',name,version,target,member.name,'vendored upstream declaration; patch status unknown')
        runtime_unresolved[target]=dict(cpython_version=m[1],cpython_version_evidence=asset.name,unmatched_import_names=l['unmatched_import_names'],delay_import_images=[i['path'] for i in l['native_images'] if i.get('delay_import_directory_present')],uninspected_native_members=[i['path'] for i in l['native_images'] if i['status']!='inspected'],native_and_static_versions_unresolved=True,legacy_runtime_metadata=l.get('legacy_runtime_metadata'))
    records=[dict(ecosystem=e,name=n,version=v,occurrences=queries[(e,n,v)]) for e,n,v in sorted(queries)]
    return dict(schema=1,inputs=inputs,records=records,osv_querybatch={'queries':[dict(package=dict(ecosystem=r['ecosystem'],name=r['name']),version=r['version']) for r in records]},other_review=runtime_unresolved,advisory_scan_performed=False,production_approval=False,limitations=['CPython and native dependencies need separate upstream and host-specific advisory review.','Legacy Linux Debian packages require Debian-version-aware review.','Vendored package versions are declarations, not proof of unmodified upstream code or applicability.','No network results or vulnerability clearance are implied.'])


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--inventories',type=Path,required=True);p.add_argument('--linkage',type=Path,required=True);p.add_argument('--assets',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();d=build(a.inventories,a.linkage,a.assets)
    with a.output.open('x') as f:json.dump(d,f,indent=2,sort_keys=True);f.write('\n')
    print(len(d['records']),'distinct versioned advisory lookup inputs; no scan performed')
if __name__=='__main__':main()
