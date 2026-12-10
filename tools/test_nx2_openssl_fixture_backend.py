#!/usr/bin/env python3
"""Adversarial checks for the explicit public-fixture adapter, not production crypto."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.exceptions import InvalidSignature
sys.path.insert(0, str(Path(__file__).resolve().parent))
import nx2_openssl_fixture_backend as b


class BackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        b.enable()
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            b._run(['genpkey','-algorithm','ML-DSA-65','-pkeyopt','hexseed:'+'12'*32,
                    '-outform','DER','-out',str(d/'key')])
            der = b._run(['pkey','-in',str(d/'key'),'-inform','DER','-pubout','-outform','DER']).stdout
            if not der.startswith(b._DSA_SPKI):
                raise RuntimeError('Unexpected public-key encoding')
            cls.pk = b.MLDSA65PublicKey.from_public_bytes(der[len(b._DSA_SPKI):])
            cls.message, cls.context = b'public fixture message', b'public fixture context'
            (d/'msg').write_bytes(cls.message)
            cls.signature = b._run(['pkeyutl','-sign','-inkey',str(d/'key'),'-keyform','DER',
                                    '-rawin','-in',str(d/'msg'),'-pkeyopt',
                                    'hexcontext-string:'+cls.context.hex()]).stdout

    def test_correct_signature(self):
        self.pk.verify(self.signature,self.message,self.context)

    def test_wrong_context(self):
        with self.assertRaises(InvalidSignature):
            self.pk.verify(self.signature,self.message,self.context+b'!')

    def test_wrong_message(self):
        with self.assertRaises(InvalidSignature):
            self.pk.verify(self.signature,self.message+b'!',self.context)

    def test_corrupted_signature(self):
        sig = bytes([self.signature[0]^1])+self.signature[1:]
        with self.assertRaises(InvalidSignature):
            self.pk.verify(sig,self.message,self.context)

    def test_bad_lengths(self):
        with self.assertRaises(ValueError):
            b.MLDSA65PublicKey.from_public_bytes(bytes(1951))
        with self.assertRaises(InvalidSignature):
            self.pk.verify(self.signature[:-1],self.message,self.context)
        with self.assertRaises(ValueError):
            b.MLKEM768PrivateKey.from_seed_bytes(bytes(63))
        with self.assertRaises(ValueError):
            b.MLKEM768PrivateKey.from_seed_bytes(bytes(64)).decapsulate(bytes(1087))

    def test_tool_error_not_signature_rejection(self):
        failure = subprocess.CompletedProcess([],1,b'',b'provider unavailable')
        with patch.object(b,'_run',return_value=failure):
            with self.assertRaises(RuntimeError):
                self.pk.verify(self.signature,self.message,self.context)

    def test_exit_zero_without_marker_rejected(self):
        failure = subprocess.CompletedProcess([],0,b'',b'')
        with patch.object(b,'_run',return_value=failure):
            with self.assertRaises(RuntimeError):
                self.pk.verify(self.signature,self.message,self.context)

    def test_explicit_activation_required(self):
        with patch.object(b,'_OPENSSL',None):
            with self.assertRaises(RuntimeError):
                b._run(['version'])

    def test_ascii_only_not_precis(self):
        profile = b.PrintableASCIIOnly()
        self.assertEqual(profile.enforce('public nx2 fortress!'),'public nx2 fortress!')
        for value in ('','é','\u00a0','\t','\n','\x00','\x7f'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                profile.enforce(value)

    def test_kem_roundtrip_and_implicit_rejection(self):
        key = b.MLKEM768PrivateKey.from_seed_bytes(bytes(range(64)))
        pub = key.public_key().public_bytes_raw()
        self.assertEqual(len(pub),1184)
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d/'pub').write_bytes(b._KEM_SPKI+pub)
            b._run(['pkeyutl','-encap','-pubin','-inkey',str(d/'pub'),'-keyform','DER',
                    '-out',str(d/'ct'),'-secret',str(d/'ss')])
            ct,ss=(d/'ct').read_bytes(),(d/'ss').read_bytes()
            self.assertEqual(key.decapsulate(ct),ss)
            self.assertNotEqual(key.decapsulate(bytes([ct[0]^1])+ct[1:]),ss)
            self.assertNotEqual(b.MLKEM768PrivateKey.from_seed_bytes(bytes(64)).decapsulate(ct),ss)

if __name__ == '__main__':
    unittest.main(verbosity=2)
