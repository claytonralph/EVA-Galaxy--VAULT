#!/usr/bin/env python3
"""Independent replay of public-only NX2 three-slot FORTRESS matrix.
Requires the pinned offline Python review dependencies, never real secrets.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nx2_independent as nx
import vault_independent as vi


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('fixture', type=Path)
    a = p.parse_args()
    v = json.loads((a.fixture/'matrix.json').read_text())
    data = (a.fixture/'public-recovery.egvx').read_bytes()
    if v['synthetic_only'] is not True or hashlib.sha256(data).hexdigest() != v['archive_sha256']:
        raise ValueError('fixture scope or hash mismatch')
    passwords = v['passwords']
    if passwords != ['public everyday A', 'public recovery B', 'public recovery C', 'public unrelated D']:
        raise ValueError('not the public password fixtures')
    seeds = [hashlib.sha256(f'VTM PUBLIC NX2 RECOVERY MATRIX / {i}'.encode()).hexdigest() for i in range(4)]
    if v['recipient_seeds'] != seeds:
        raise ValueError('not the public recipient fixtures')
    expected = {(i,j): 'admission' if min(i,j)<0 else 'ok' if i==j and i<3 else 'credential'
                for i in range(-1,4) for j in range(-1,4)}
    cases = {(c['password_index'],c['key_index']):c['expect'] for c in v['cases']}
    if len(v['cases']) != 25 or cases != expected:
        raise ValueError('unexpected or incomplete matrix')
    pin = bytes.fromhex(v['signer_public'])
    _, header, _ = nx.inspect(data, pin)
    if header['mode'] != vi.FORTRESS or len(header['slots']) != 3 or any(s['type'] != vi.FORTRESS for s in header['slots']):
        raise ValueError('unexpected slot policy')
    policy = dict(mode=vi.FORTRESS, max_slots=8, max_memory_kib=262144, max_work=vi.L['max_operation_work_kib_passes'])
    keys = [vi.XWingKey(bytes.fromhex(s)) for s in seeds]
    pw = [vi.prepare_password(s.encode()) for s in passwords]
    counts = {}
    def run(i, j, pol):
        try:
            cat, files = nx.extract(data, pin, pol, None if i<0 else pw[i], None if j<0 else keys[j])
            if nx.listing_digest(cat,files) != v['listing_digest']:
                raise ValueError('restored content mismatch')
            return 'ok'
        except vi.Admission:
            return 'admission'
        except vi.Credential:
            return 'credential'
    for (i,j), want in expected.items():
        got = run(i,j,policy)
        if got != want:
            raise AssertionError(f'{i}/{j}: expected {want}, got {got}')
        counts[got] = counts.get(got,0)+1
        print(f'PASS password{i}/key{j}: {got}', flush=True)
    for label, pol in [('slot-quota',dict(policy,max_slots=2)),('aggregate-work-quota',dict(policy,max_work=2*65536*3))]:
        if run(0,0,pol) != 'admission':
            raise AssertionError(label)
        print(f'PASS {label}: admission', flush=True)
    print(json.dumps({'matrix':counts,'quota_admission':2,'total':27,'production_approval':False},sort_keys=True))

if __name__ == '__main__':
    main()
