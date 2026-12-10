#!/usr/bin/env python3
"""Replay public NX2 vectors only using independent Python + host OpenSSL.
No confidential inputs, no production approval, no general PRECIS substitute.
Usage: python -I tools/nx2_openssl_replay.py VECTOR_DIRECTORY
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import nx2_openssl_fixture_backend as backend

if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print('PUBLIC SYNTHETIC FIXTURES ONLY; printable ASCII password subset; no gate closure', flush=True)
    print(backend.enable(), flush=True)
    import nx2_independent
    raise SystemExit(nx2_independent.verify(sys.argv[1]))
