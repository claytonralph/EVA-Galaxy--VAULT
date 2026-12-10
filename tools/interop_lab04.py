#!/usr/bin/env python3
"""TRINITY III interoperability qualification (format 4, candidate A1): Go-generated vectors and archives
checked by the independent Python implementation, with X-Wing/HPKE triangulated
against pyca/cryptography (Rust/OpenSSL). Laboratory evidence only.

Usage: python3 tools/interop_lab03.py VECTORS.json ARCHIVES_DIR
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unicodedata

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vault_independent as v  # noqa: E402
from cryptography.hazmat.primitives import hpke  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402

results = []


def check(ok, msg):
    results.append((bool(ok), msg))


def classify(case):
    raw = bytes.fromhex(case.get("password_raw", ""))
    pw = v.prepare_password(raw) if raw else None
    rk = v.XWingKey(bytes.fromhex(case["recipient_seed"])) if case.get("recipient_seed") else None
    p = case["policy"]
    pol = {"mode": p["mode"], "max_slots": p["max_slots"], "max_memory_kib": p["max_memory_kib"], "max_work": p["max_work"]}
    try:
        key, h = v.open_core(bytes.fromhex(case["header"]), pol, pw, rk)
        return "open", key, v.capsule_keys(key, h)
    except v.Admission:
        return "admission", None, None
    except v.Credential:
        return "credential", None, None


def tree_digest(root):
    out = {}
    for d, dirs, files in os.walk(root):
        rel = os.path.relpath(d, root).replace(os.sep, "/")
        out[("./" if rel == "." else rel + "/")] = "dir"
        for f in files:
            p = os.path.join(d, f)
            out[os.path.relpath(p, root).replace(os.sep, "/")] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    return out


def main(vec_path, arch_dir):
    vec = json.load(open(vec_path))

    # 1. HPKE triangulation (three implementations).
    s = vec["hpke_single_shot"]
    xk = v.XWingKey(bytes.fromhex(s["seed"]))
    suite = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    pyca = hpke.MLKEM768X25519PrivateKey(xk.pq, xk.t)
    pt = suite.decrypt(bytes.fromhex(s["ciphertext"]), pyca, bytes.fromhex(s["info"]))
    check(pt == bytes.fromhex(s["plaintext"]), "hpke: Go Seal -> pyca (Rust) open with Python-expanded X-Wing seed")
    check(v.hpke_open_single_shot(xk, bytes.fromhex(s["info"]), bytes.fromhex(s["ciphertext"])) == pt, "hpke: Go Seal -> independent Python RFC 9180 schedule")
    ct = suite.encrypt(b"reverse", pyca.public_key(), b"pyca info")
    check(v.hpke_open_single_shot(xk, b"pyca info", ct) == b"reverse", "hpke: pyca (Rust) encrypt -> independent Python schedule")

    # 2. Core vectors, all modes, including the fail-closed reproductions.
    for c in vec["cases"]:
        got, key, keys = classify(c)
        ok = got == c["expect"]
        if ok and got == "open":
            ok = key.hex() == c["file_key"] and [k.hex() for k in keys] == c["capsule_keys"]
        check(ok, f"core: {c['name']}: Go={c['expect']} Python={got}")
    for c in vec["raw_decode_cases"]:
        try:
            v.decode_core(bytes.fromhex(c["Header"]))
            got = "decoded"
        except v.Admission:
            got = "rejected"
        check(got == "rejected", f"decode: {c['Name']}: Go=rejected Python={got}")

    # 3. Curated password vectors.
    for c in vec["password_cases"]:
        raw = bytes.fromhex(c["Raw"])
        try:
            got = v.prepare_password(raw).hex()
        except v.Admission:
            got = "reject"
        check(got == c["Prepared"], f"password: {raw[:20]!r}: Go={'reject' if c['Prepared']=='reject' else 'accept'} Python={'reject' if got=='reject' else 'accept'}{'' if got==c['Prepared'] else ' MISMATCH'}")

    # 4. Exhaustive VAULT-PW-1 behaviour on every repertoire code point.
    ex = vec["repertoire_exhaustive"]
    rejected, mapped, total = [], {}, 0
    for a, b in v._REP["ranges"]:
        for cp in range(a, b + 1):
            total += 1
            raw = chr(cp).encode("utf-8")
            try:
                out = v.prepare_password(raw)
            except v.Admission:
                if rejected and rejected[-1][1] == cp - 1:
                    rejected[-1][1] = cp
                else:
                    rejected.append([cp, cp])
                continue
            if out != raw:
                mapped[raw.hex()] = out.hex()
    go_rej = [list(r) for r in ex["rejected_ranges"]]
    rej_diff = set(map(tuple, rejected)) ^ set(map(tuple, go_rej))
    map_diff = {k for k in set(mapped) | set(ex["mapped"]) if mapped.get(k) != ex["mapped"].get(k)}
    check(total == ex["code_points"] and not rej_diff and not map_diff,
          f"password exhaustive: {total} code points; rejected ranges Go {len(go_rej)} / Python {len(rejected)}; "
          f"mapped Go {len(ex['mapped'])} / Python {len(mapped)}; range differences {len(rej_diff)}; mapping differences {len(map_diff)}")
    if rej_diff or map_diff:
        print("range diffs:", sorted(rej_diff)[:20], "mapping diffs:", sorted(map_diff)[:20])

    # 5. Persistent archives written by the Go end-to-end test: independent restore.
    for mode_dir in sorted(os.listdir(arch_dir)):
        fx = json.load(open(os.path.join(arch_dir, mode_dir, "fixture.json")))
        mat, want = fx["material"], fx["tree"]
        data = open(os.path.join(arch_dir, mode_dir, "archive.egv"), "rb").read()
        signer = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(mat["Signer"]))
        pin = hashlib.sha256(signer.public_key().public_bytes_raw()).digest()
        mode = mat["Mode"]
        pol = {"mode": mode, "max_slots": 8, "max_memory_kib": 262144, "max_work": v.L["max_operation_work_kib_passes"]}
        pw = v.prepare_password(bytes.fromhex(mat["Password"])) if mat["Password"] else None
        rk = v.XWingKey(bytes.fromhex(mat["Recipient"])) if mat["Recipient"] else None
        tmp = tempfile.mkdtemp()
        try:
            out = v.restore_archive(data, pin, pol, pw, rk, tmp, "restored")
            got = tree_digest(out)
            want_norm = {k: val for k, val in want.items()}
            check(got == want_norm, f"archive {mode_dir}: Python independently inspected, opened and restored {len([k for k in got if got[k] != 'dir'])} files; all SHA-256 equal to the Go fixture")
        except Exception as e:  # noqa: BLE001
            check(False, f"archive {mode_dir}: restore failed: {type(e).__name__} {e}")
        # Negative cases, each must publish nothing.
        other = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(mat["OtherSeed"]))
        negs = [("wrong pin", data, hashlib.sha256(other.public_key().public_bytes_raw()).digest(), pw, rk, v.Public),
                ("tampered capsule byte", data[:len(data) // 2] + bytes([data[len(data) // 2] ^ 1]) + data[len(data) // 2 + 1:], pin, pw, rk, v.Public),
                ("trailing byte", data + b"\0", pin, pw, rk, v.Public)]
        if pw is not None:
            negs.append(("wrong password", data, pin, v.prepare_password(bytes.fromhex(mat["Password"]) + b"!"), rk, v.Credential))
        if rk is not None:
            negs.append(("wrong recipient", data, pin, pw, v.XWingKey(bytes.fromhex(mat["OtherSeed"])), v.Credential))
        for name, d, p, pwx, rkx, exc in negs:
            try:
                v.restore_archive(d, p, pol, pwx, rkx, tmp, "neg")
                got = "restored"
            except (v.Public, v.Credential, v.Admission, v.Restore) as e:
                got = type(e).__name__
            check(got == exc.__name__ and not os.path.exists(os.path.join(tmp, "neg")),
                  f"archive {mode_dir}: {name}: expected {exc.__name__}, Python {got}; nothing published")
        shutil.rmtree(tmp)

    for ok, msg in results:
        print(("PASS " if ok else "FAIL ") + msg)
    fails = sum(1 for ok, _ in results if not ok)
    print(f"\n{len(results) - fails} of {len(results)} interoperability checks passed")
    print(f"Python {sys.version.split()[0]} (unicodedata {unicodedata.unidata_version}); vectors: {vec['generator']}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
