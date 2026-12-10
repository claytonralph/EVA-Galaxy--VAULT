"""Explicit public-fixture-only primitive adapter for OpenSSL 3.5+.

Not a credential implementation or a replacement for PRECIS. Never pass private
seeds or passwords: fixture seeds appear on the OpenSSL command line. The
ordinary independent reader retains its original dependencies by default.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
from cryptography.exceptions import InvalidSignature

ENABLED = False
_OPENSSL = None


def enable():
    global ENABLED, _OPENSSL
    executable = shutil.which('openssl')
    if not executable:
        raise RuntimeError('OpenSSL executable not found')
    _OPENSSL = str(Path(executable).resolve(strict=True))
    result = _run(['version'])
    fields = result.stdout.decode('ascii').split()
    if len(fields) < 2 or fields[0] != 'OpenSSL' or tuple(map(int, fields[1].split('.')[:2])) < (3, 5):
        raise RuntimeError('OpenSSL 3.5 or newer required for fixture replay')
    ENABLED = True
    return result.stdout.decode('ascii').strip()


def _run(args, *, check=True):
    if not _OPENSSL:
        raise RuntimeError('Explicit fixture adapter activation required')
    # Do not inherit provider/config overrides. Use the host default provider.
    env = {k:v for k,v in os.environ.items() if not k.startswith('OPENSSL_')}
    p = subprocess.run([_OPENSSL, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=env, timeout=30, check=False)
    if check and p.returncode:
        raise RuntimeError('OpenSSL fixture operation failed: ' + p.stderr.decode('utf-8', 'replace'))
    return p


# DER SubjectPublicKeyInfo prefixes for the two fixed raw public key sizes.
_DSA_SPKI = bytes.fromhex('308207b2300b0609608648016503040312038207a100')
_KEM_SPKI = bytes.fromhex('308204b2300b0609608648016503040402038204a100')


class MLDSA65PublicKey:
    def __init__(self, raw):
        if len(raw) != 1952:
            raise ValueError('ML-DSA-65 public key length')
        self.raw = bytes(raw)

    @classmethod
    def from_public_bytes(cls, raw):
        return cls(raw)

    def verify(self, signature, message, context=b''):
        if len(signature) != 3309 or len(context) > 255:
            raise InvalidSignature()
        with tempfile.TemporaryDirectory(prefix='nx2-public-dsa-') as d:
            d = Path(d)
            (d/'pk').write_bytes(_DSA_SPKI + self.raw)
            (d/'msg').write_bytes(message)
            (d/'sig').write_bytes(signature)
            args = ['pkeyutl','-verify','-pubin','-inkey',str(d/'pk'),'-keyform','DER','-rawin',
                    '-in',str(d/'msg'),'-sigfile',str(d/'sig'),'-pkeyopt','hexcontext-string:'+context.hex()]
            p = _run(args, check=False)
            if p.returncode:
                # Reject actual verification failures. Tool/provider errors must
                # abort the replay rather than look like expected bad vectors.
                if p.returncode == 1 and b'Signature Verification Failure' in p.stdout:
                    raise InvalidSignature()
                raise RuntimeError('OpenSSL verification infrastructure failure: '+p.stderr.decode('utf-8','replace'))
            if b'Signature Verified Successfully' not in p.stdout:
                raise RuntimeError('Missing OpenSSL verification completion marker')


class MLKEM768PrivateKey:
    def __init__(self, seed):
        if len(seed) != 64:
            raise ValueError('ML-KEM-768 seed length')
        self.seed = bytes(seed)

    @classmethod
    def from_seed_bytes(cls, seed):
        return cls(seed)

    def _key(self, directory):
        path = directory/'key.der'
        _run(['genpkey','-algorithm','ML-KEM-768','-pkeyopt','hexseed:'+self.seed.hex(),
              '-outform','DER','-out',str(path)])
        return path

    def public_key(self):
        with tempfile.TemporaryDirectory(prefix='nx2-public-kem-') as d:
            key = self._key(Path(d))
            der = _run(['pkey','-in',str(key),'-inform','DER','-pubout','-outform','DER']).stdout
            if len(der) != len(_KEM_SPKI)+1184 or not der.startswith(_KEM_SPKI):
                raise RuntimeError('Unexpected ML-KEM public key encoding')
            raw = der[len(_KEM_SPKI):]
            return SimpleNamespace(public_bytes_raw=lambda: raw)

    def decapsulate(self, ciphertext):
        if len(ciphertext) != 1088:
            raise ValueError('ML-KEM-768 ciphertext length')
        with tempfile.TemporaryDirectory(prefix='nx2-public-kem-') as d:
            d = Path(d)
            key = self._key(d)
            (d/'ct').write_bytes(ciphertext)
            secret = _run(['pkeyutl','-decap','-inkey',str(key),'-keyform','DER','-in',str(d/'ct')]).stdout
            if len(secret) != 32:
                raise RuntimeError('Unexpected ML-KEM shared secret length')
            return secret


class PrintableASCIIOnly:
    def enforce(self, text):
        # Identity only for this known subset; intentionally refuses Unicode,
        # controls and empty input instead of pretending to implement PRECIS.
        if not text or any(not 0x20 <= ord(c) <= 0x7e for c in text):
            raise ValueError('Only printable ASCII public fixtures are supported')
        return text


mldsa = SimpleNamespace(MLDSA65PublicKey=MLDSA65PublicKey)
mlkem = SimpleNamespace(MLKEM768PrivateKey=MLKEM768PrivateKey)
