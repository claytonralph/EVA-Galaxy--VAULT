"""Public synthetic HKDF reference vectors; no archive or user data."""
import hashlib
import hmac
import struct

key = bytes(range(32))
salt = bytes(range(32, 64))
context = hashlib.sha256(b"AEGIS laboratory fixture").digest()
for role, index in ((1, 0), (2, 0), (3, 0), (4, 0), (4, 1), (4, 65535)):
    info = (b"EVA-GALAXY VAULT/lab-key-schedule/v1\x00" + context
            + bytes([role]) + struct.pack(">I", index))
    prk = hmac.digest(salt, key, "sha256")
    print(role, index, hmac.digest(prk, info + b"\x01", "sha256").hex())
