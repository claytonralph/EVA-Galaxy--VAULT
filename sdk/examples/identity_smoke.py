"""Create and verify a disposable identity against the pinned engine."""
import argparse, secrets, tempfile
from pathlib import Path
from eva_vault import Client

p=argparse.ArgumentParser(); p.add_argument("engine"); args=p.parse_args()
c=Client(args.engine)
with tempfile.TemporaryDirectory(prefix="vault-sdk-example-") as tmp:
    path=Path(tmp)/"example.egvi"
    pw=secrets.token_urlsafe(32)
    req=dict(identity_file=path, unlock=pw)
    created=c.run("identity-create", **req)["identity"]
    opened=c.run("identity-open", **req)["identity"]
    assert created == opened
    print("Disposable identity round trip: PASS")
