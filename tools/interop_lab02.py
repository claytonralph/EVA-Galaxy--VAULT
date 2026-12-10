#!/usr/bin/env python3
"""Check Go-generated EGV-CORE lab-02 vectors against the independent Python
implementation, and triangulate X-Wing/HPKE with pyca/cryptography's HPKE
(a third, Rust/OpenSSL-backed implementation). Laboratory evidence only.

Usage: python3 tools/interop_lab02.py VECTORS.json
"""
import json
import sys
import unicodedata

sys.path.insert(0, __import__("os").path.dirname(__file__))
import vault_independent as v  # noqa: E402
from cryptography.hazmat.primitives import hpke  # noqa: E402


def classify(case):
    pw = rk = None
    raw = bytes.fromhex(case.get("password_raw", ""))
    if raw:
        pw = v.prepare_password(raw)
    if case.get("recipient_seed"):
        rk = v.XWingKey(bytes.fromhex(case["recipient_seed"]))
    p = case["policy"]
    pol = {"mode": p["mode"], "max_slots": p["max_slots"], "max_memory_kib": p["max_memory_kib"], "max_work": p["max_work"]}
    try:
        key, h, base = v.open_core(bytes.fromhex(case["header"]), pol, pw, rk)
        return "open", key, v.schedule(key, h, base)
    except v.Admission:
        return "admission", None, None
    except v.Credential:
        return "credential", None, None


def main(path):
    vec = json.load(open(path))
    fails, lines = 0, []

    def check(ok, msg):
        nonlocal fails
        fails += 0 if ok else 1
        lines.append(("PASS " if ok else "FAIL ") + msg)

    # 1. Triangulation: Go hpke.Seal -> pyca HPKE (Rust) open, key rebuilt from Go seed by this file's
    #    X-Wing expansion; and pyca encrypt -> this file's own HPKE schedule.
    s = vec["hpke_single_shot"]
    xk = v.XWingKey(bytes.fromhex(s["seed"]))
    suite = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    pyca_key = hpke.MLKEM768X25519PrivateKey(xk.pq, xk.t)
    pt = suite.decrypt(bytes.fromhex(s["ciphertext"]), pyca_key, bytes.fromhex(s["info"]))
    check(pt == bytes.fromhex(s["plaintext"]), "Go HPKE Seal opened by pyca/cryptography (Rust) using Python-expanded X-Wing seed")
    check(v.hpke_open_single_shot(xk, bytes.fromhex(s["info"]), bytes.fromhex(s["ciphertext"])) == pt,
          "Go HPKE Seal opened by this file's own HPKE key schedule")
    ct = suite.encrypt(b"reverse direction", pyca_key.public_key(), b"pyca info")
    check(v.hpke_open_single_shot(xk, b"pyca info", ct) == b"reverse direction",
          "pyca/cryptography (Rust) HPKE encrypt opened by this file's own HPKE key schedule")

    # 2. Core vectors: outcome class, file key and every schedule key must match.
    for c in vec["cases"]:
        got, key, sched = classify(c)
        ok = got == c["expect"]
        if ok and got == "open":
            ok = key.hex() == c["file_key"] and all(sched[k].hex() == c["schedule"][k] for k in c["schedule"])
        check(ok, f"core  {c['name']}: Go={c['expect']} Python={got}")
    for c in vec["raw_decode_cases"]:
        try:
            v.decode(bytes.fromhex(c["Header"]))
            got = "decoded"
        except v.Admission:
            got = "admission"
        check(got == c["Expect"], f"decode {c['Name']}: Go={c['Expect']} Python={got}")

    # 3. Password preparation: Go x/text PRECIS vs Python precis-i18n.
    divergent = []
    for c in vec["password_cases"]:
        raw = bytes.fromhex(c["Raw"])
        try:
            got = v.prepare_password(raw).hex()
        except v.Admission:
            got = "reject"
        if got == c["Prepared"]:
            check(True, f"pw    {raw[:24]!r}: {got if got == 'reject' else 'same bytes'}")
        else:
            divergent.append((raw, c["Prepared"], got))
    for raw, g, p in divergent:
        cps = [ord(ch) for ch in raw.decode("utf-8", "replace")]
        unassigned_py = [hex(cp) for cp in cps if unicodedata.category(chr(cp)) == "Cn"]
        explained = bool(unassigned_py) and p == "reject"
        lines.append(f"DIVERGENT pw {raw!r}: Go={'accept' if g != 'reject' else 'reject'} Python={'accept' if p != 'reject' else 'reject'}"
                     f"; unassigned in Python Unicode {unicodedata.unidata_version}: {unassigned_py}"
                     f" -> {'explained by Unicode version gap (AC-16 OPEN)' if explained else 'UNEXPLAINED'}")
        fails += 0 if explained else 1

    print("\n".join(lines))
    total = sum(1 for x in lines if x.startswith(("PASS", "FAIL")))
    print(f"\n{total - fails if fails <= total else 0} of {total} agreement checks passed; "
          f"{len(divergent)} password divergences ({'all explained' if not fails else 'see FAIL/UNEXPLAINED'})")
    print(f"Python {sys.version.split()[0]}, unicodedata {unicodedata.unidata_version}; vectors from {vec['generator']}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
