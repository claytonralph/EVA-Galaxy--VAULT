#!/usr/bin/env python3
"""Independent A1 archive replay on known public laboratory fixtures only.

Uses the existing independent Python reader, host OpenSSL PQ adapter and a
narrow, explicit Unicode preparation for the published fixture passphrase.
Never processes real credentials and does not implement full PRECIS.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unicodedata

import nx2_openssl_fixture_backend as backend

FIXTURE_RAW = 'Cafe\u0301\u00a0laboratory passphrase'.encode()
FIXTURE_PREPARED = 'Café laboratory passphrase'.encode()


def fixture_password(raw):
    if raw != FIXTURE_RAW:
        raise ValueError('Not the exact published Unicode fixture password')
    if unicodedata.unidata_version != '15.1.0':
        raise RuntimeError('Expected Unicode 15.1.0 for this fixture replay')
    prepared = unicodedata.normalize('NFC', raw.decode().replace('\u00a0', ' ')).encode()
    if prepared != FIXTURE_PREPARED:
        raise RuntimeError('Unexpected fixture preparation')
    return prepared


def signer_pin(seed):
    if len(seed) != 32:
        raise ValueError('Unexpected public fixture signer seed length')
    with tempfile.TemporaryDirectory(prefix='a1-public-signer-') as d:
        path = Path(d)/'key.der'
        backend._run(['genpkey','-algorithm','ML-DSA-65','-pkeyopt','hexseed:'+seed.hex(),
                      '-outform','DER','-out',str(path)])
        der = backend._run(['pkey','-in',str(path),'-inform','DER','-pubout','-outform','DER']).stdout
        if len(der) != len(backend._DSA_SPKI)+1952 or not der.startswith(backend._DSA_SPKI):
            raise RuntimeError('Unexpected ML-DSA fixture key encoding')
        return hashlib.sha256(der[len(backend._DSA_SPKI):]).digest()


def tree_digest(root):
    result = {'./':'dir'}
    for p in sorted(Path(root).rglob('*')):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            raise RuntimeError('Unexpected restored link')
        if p.is_dir():
            result[rel+'/'] = 'dir'
        elif p.is_file():
            with p.open('rb') as f:
                result[rel] = hashlib.file_digest(f,'sha256').hexdigest()
        else:
            raise RuntimeError('Unexpected restored entry')
    return result


def replay(root):
    print('PUBLIC SYNTHETIC FIXTURES ONLY; full archive replay, not full PRECIS', flush=True)
    print(backend.enable(), flush=True)
    import vault_independent as v
    checks = []
    def record(name, ok):
        checks.append(bool(ok))
        print('PASS' if ok else 'FAIL', name, flush=True)
    for mode in (1, 2, 3):
        directory = root/f'mode{mode}'
        fx = json.loads((directory/'fixture.json').read_text())
        mat = fx['material']
        if mat['Mode'] != mode:
            raise ValueError('Fixture mode mismatch')
        archive = directory/'archive.egv'
        if archive.stat().st_size > 100 << 20:
            raise ValueError('Public fixture exceeds laboratory bound')
        data = archive.read_bytes()
        raw = bytes.fromhex(mat['Password'])
        if bool(raw) != (mode in (1,3)) or bool(mat['Recipient']) != (mode in (2,3)):
            raise ValueError('Fixture factors mismatch')
        pw = fixture_password(raw) if raw else None
        rk = v.XWingKey(bytes.fromhex(mat['Recipient'])) if mat['Recipient'] else None
        wrong_rk = v.XWingKey(bytes.fromhex(mat['OtherSeed'])) if rk else None
        pin = signer_pin(bytes.fromhex(mat['Signer']))
        wrong_pin = bytes([pin[0]^1])+pin[1:]
        pol = {'mode':mode,'max_slots':8,'max_memory_kib':262144,'max_work':v.L['max_operation_work_kib_passes']}
        with tempfile.TemporaryDirectory(prefix='a1-public-replay-') as d:
            out = v.restore_archive(data,pin,pol,pw,rk,d,'restored')
            record(f'mode{mode} complete restored tree SHA-256',tree_digest(out)==fx['tree'])
            altered = data[:len(data)//2]+bytes([data[len(data)//2]^1])+data[len(data)//2+1:]
            negs = [('wrong sender pin',data,wrong_pin,pw,rk,v.Public),
                    ('modified ciphertext',altered,pin,pw,rk,v.Public),
                    ('trailing byte',data+b'\0',pin,pw,rk,v.Public),
                    ('truncated archive',data[:-1],pin,pw,rk,v.Public)]
            if pw is not None:
                negs.extend([('wrong password',data,pin,pw+b'!',rk,v.Credential),
                             ('missing password',data,pin,None,rk,v.Admission)])
            if rk is not None:
                negs.extend([('wrong recipient',data,pin,pw,wrong_rk,v.Credential),
                             ('missing recipient',data,pin,pw,None,v.Admission)])
            if mode == 3:
                negs.append(('both missing',data,pin,None,None,v.Admission))
                negs.append(('both wrong',data,pin,pw+b'!',wrong_rk,v.Credential))
            for i,(name,wire,p,pwx,rkx,expected) in enumerate(negs):
                target=f'negative-{i}'
                got=None
                try:
                    v.restore_archive(wire,p,pol,pwx,rkx,d,target)
                except (v.Public,v.Credential,v.Admission,v.Restore) as e:
                    got=type(e)
                record(f'mode{mode} {name} (expected {expected.__name__}, got {getattr(got,"__name__",None)})',
                       got is expected and not (Path(d)/target).exists() and not (Path(d)/('.'+target+'.staging')).exists())
            record(f'mode{mode} existing restored tree preserved',tree_digest(out)==fx['tree'])
    print(f'{sum(checks)}/{len(checks)} checks passed; no full PRECIS or third HPKE implementation claimed')
    return 0 if all(checks) else 1


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture_root',type=Path)
    sys.exit(replay(parser.parse_args().fixture_root))
