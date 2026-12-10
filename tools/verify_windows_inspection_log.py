#!/usr/bin/env python3
"""Exact public-fixture Windows inspection evidence, not host attestation."""
import argparse
import json
from pathlib import Path
import re

TOP = ('TestInspectStableFile','TestInspectionClosedHandleIdentity',
       'TestWindowsInspectionSharing','TestWindowsInspectionExistingWriter',
       'TestWindowsInspectionRefusesAliases','TestWindowsInspectionMetadataChange',
       'TestWindowsInspectionReparseLeaf')
EXACT = tuple(sorted((*TOP, 'TestInspectionClosedHandleIdentity/replacement',
    *('TestInspectStableFile/'+n for n in ('complete','exact-limit','partial','oversize','empty','directory','missing','symlink','cancel','cancel-during','inspect-error','replacement','changed-size')))))
MAX_LOG = 4 << 20

def assess(log, code):
    if type(code) is not int:
        raise ValueError('invalid native exit code')
    found = {}
    duplicates = []
    for status,name in re.findall(r'^\s*--- (PASS|FAIL|SKIP): (Test[^\s]+) \(', log, re.M):
        if name in found: duplicates.append(name)
        found[name] = status
    missing = sorted(set(EXACT)-found.keys())
    unexpected = sorted(found.keys()-set(EXACT))
    passed = sorted(n for n,v in found.items() if v=='PASS')
    skipped = sorted(n for n,v in found.items() if v=='SKIP')
    failed = sorted(n for n,v in found.items() if v=='FAIL')
    terminal = re.findall(r'^(PASS|FAIL)\s*$', log, re.M)
    status = ('FAIL' if code or duplicates or missing or unexpected or failed or terminal!=['PASS']
              else 'INCOMPLETE' if skipped else 'PASS')
    return dict(status=status, native_exit=code, passed=passed, skipped=skipped, failed=failed,
                missing=missing, unexpected=unexpected, duplicates=sorted(duplicates), production_approval=False)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('log',type=Path);p.add_argument('--exit',type=int,required=True);a=p.parse_args()
    if a.log.stat().st_size>MAX_LOG: raise ValueError('native log too large')
    result=assess(a.log.read_text(encoding='utf-8'),a.exit)
    print(json.dumps(result,indent=2))
    return {'PASS':0,'FAIL':1,'INCOMPLETE':2}[result['status']]

if __name__=='__main__': raise SystemExit(main())
