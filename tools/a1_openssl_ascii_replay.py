#!/usr/bin/env python3
"""Limited A1 format-4 public vector replay through independent Python + OpenSSL.
This is not the full original TRINITY III interoperability runner: Unicode,
exhaustive PRECIS, pyca HPKE triangulation and filesystem restore are excluded.
Use only the original public lab04-vectors.json or equivalent public fixtures.
"""
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import nx2_openssl_fixture_backend as backend


def main(path):
    print('PUBLIC SYNTHETIC FIXTURES ONLY; limited ASCII A1 vector replay', flush=True)
    print(backend.enable(), flush=True)
    import vault_independent as v
    vec = json.loads(Path(path).read_text(encoding='utf-8'))
    counts = {'core': [0,0,0], 'raw_decode': [0,0,0], 'password_ascii': [0,0,0], 'hpke': [0,0,0]}
    def record(group, ok, name):
        counts[group][0 if ok else 1] += 1
        print('PASS' if ok else 'FAIL', group, name)
    def skip(group, name):
        counts[group][2] += 1
        print('SKIP',group,name,'(non-ASCII password, full PRECIS required)')
    s = vec['hpke_single_shot']
    k = v.XWingKey(bytes.fromhex(s['seed']))
    record('hpke', v.hpke_open_single_shot(k, bytes.fromhex(s['info']), bytes.fromhex(s['ciphertext'])) == bytes.fromhex(s['plaintext']), 'Go HPKE seal -> independent Python RFC 9180 schedule and OpenSSL ML-KEM')
    for c in vec['cases']:
        raw = bytes.fromhex(c.get('password_raw',''))
        if not raw.isascii() and raw:
            skip('core',c['name']); continue
        try:
            pw = v.prepare_password(raw) if raw else None
            rk = v.XWingKey(bytes.fromhex(c['recipient_seed'])) if c.get('recipient_seed') else None
            p = c['policy']
            pol = {k:p[k] for k in ('mode','max_slots','max_memory_kib','max_work')}
            key,h = v.open_core(bytes.fromhex(c['header']),pol,pw,rk)
            got='open'
            keys_match = key.hex()==c.get('file_key') and [k.hex() for k in v.capsule_keys(key,h)]==c.get('capsule_keys')
        except v.Admission:
            got='admission'; keys_match=True
        except v.Credential:
            got='credential'; keys_match=True
        record('core',got==c['expect'] and keys_match,c['name'])
    for c in vec['raw_decode_cases']:
        try:
            v.decode_core(bytes.fromhex(c['Header'])); got=False
        except v.Admission:
            got=True
        record('raw_decode',got,c['Name'])
    for i,c in enumerate(vec['password_cases']):
        raw=bytes.fromhex(c['Raw'])
        if not raw.isascii() and raw:
            skip('password_ascii',str(i)); continue
        try:
            got=v.prepare_password(raw).hex()
        except v.Admission:
            got='reject'
        record('password_ascii',got==c['Prepared'],str(i))
    print('COUNTS (pass, fail, skip):',json.dumps(counts,sort_keys=True))
    print('Exhaustive password repertoire, pyca HPKE triangulation and archive restoration: NOT RUN')
    print('RESULT:', 'PASS (limited subset)' if not any(v[1] for v in counts.values()) else 'FAIL')
    return int(any(v[1] for v in counts.values()))

if __name__=='__main__':
    if len(sys.argv)!=2:
        raise SystemExit(__doc__)
    raise SystemExit(main(sys.argv[1]))
