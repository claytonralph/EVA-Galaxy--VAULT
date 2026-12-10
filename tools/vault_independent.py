#!/usr/bin/env python3
"""Independent second implementation of the EVA-GALAXY VAULT laboratory
credential subsystem (TRINITY III, ABSOLUTE III candidate A1). Written from
specification/CREDENTIAL-CORE-LAB-04.md and the NEXUS VLC1/NMX2/AEGIS framing,
never by calling Go code.

Covers: VAULT-PW-1 password preparation (frozen Unicode 15.1 repertoire +
PRECIS OpaqueString); EGV-CORE format 4 (candidate A1) for PERSONAL, QUANTUM and FORTRESS;
an RFC 9180 base-mode HPKE export over X-Wing (MLKEM768-X25519) built from
ML-KEM-768 and X25519 primitives; the committing unwrap with fail-closed
decapsulation; the archive commitment; the unified file-key schedule; and the
EGVARC01 signed container with the NEXUS VLC1 capsule, NMX2 manifest and
AEGIS-LAB-01 transcript, including complete authenticated restoration.

Wire limits come from internal/credential/limits-lab-04.json and the frozen
repertoire from internal/credential/vault-pw-1-unicode-15.1.json: the same
files the Go code embeds. Laboratory use only; not a reviewed tool and not an
operational credential route.

Requires: pip install cryptography argon2-cffi precis-i18n
"""
import bisect
import hashlib
import hmac
import json
import os
import struct
import sys

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import x25519
# The dedicated public-fixture launchers explicitly activate this module
# before importing the reader. Ordinary entry points retain pyca + PRECIS.
_fixture_backend = sys.modules.get("nx2_openssl_fixture_backend")
_fixture_mode = _fixture_backend is not None and _fixture_backend.ENABLED
if _fixture_mode:
    from nx2_openssl_fixture_backend import mldsa, mlkem
else:
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
if not _fixture_mode:
    import precis_i18n

HERE = os.path.dirname(os.path.abspath(__file__))
CRED = os.path.join(HERE, "..", "internal", "credential")
L = json.load(open(os.path.join(CRED, "limits-lab-04.json")))
_REP = json.load(open(os.path.join(CRED, L["password_repertoire_file"])))


class Admission(Exception):
    """Rejected on public inputs only (header bytes, local policy, input form)."""


class Credential(Exception):
    """The single credential-dependent rejection."""


class Public(Exception):
    """Archive rejected before credential processing (structure, sender, binding)."""


class Restore(Exception):
    """Credentials accepted but authenticated restoration failed."""


# ---- primitives -------------------------------------------------------------------
def sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def hkdf_extract(salt, ikm):
    return hmac.digest(salt, ikm, "sha256")


def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.digest(prk, t + info + bytes([i]), "sha256")
        out += t
        i += 1
    return out[:n]


def hkdf(ikm, salt, info, n=32):
    return hkdf_expand(hkdf_extract(salt, ikm), info, n)


ct_eq = hmac.compare_digest


# ---- VAULT-PW-1 ---------------------------------------------------------------------
assert _REP["policy"] == "VAULT-PW-1" and _REP["unicode_version"] == "15.1.0"
_STARTS = [r[0] for r in _REP["ranges"]]
_ENDS = [r[1] for r in _REP["ranges"]]
assert sum(b - a + 1 for a, b in _REP["ranges"]) == _REP["code_points"]
_OPAQUE = _fixture_backend.PrintableASCIIOnly() if _fixture_mode else precis_i18n.get_profile("OpaqueString")


def in_repertoire(cp):
    i = bisect.bisect_right(_STARTS, cp) - 1
    return i >= 0 and cp <= _ENDS[i]


def prepare_password(raw: bytes) -> bytes:
    if not raw or len(raw) > L["password_input_max_bytes"]:
        raise Admission("password input")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError:
        raise Admission("password input")
    if not all(in_repertoire(ord(c)) for c in text):
        raise Admission("password input outside frozen repertoire")
    try:
        out = _OPAQUE.enforce(text).encode("utf-8")
    except (UnicodeError, ValueError):
        raise Admission("password input")
    if not out or len(out) > L["password_max_bytes"]:
        raise Admission("password input")
    return out


# ---- X-Wing + HPKE base-mode export --------------------------------------------------
XWING_LABEL = b"\\.//^\\"
SUITE_ID = b"HPKE" + struct.pack(">HHH", 0x647A, 0x0001, 0x0002)


class XWingKey:
    def __init__(self, seed: bytes):
        if len(seed) != L["xwing_seed_bytes"]:
            raise Admission("recipient key")
        shake = hashlib.shake_256(seed).digest(96)
        self.pq = mlkem.MLKEM768PrivateKey.from_seed_bytes(shake[:64])
        self.t = x25519.X25519PrivateKey.from_private_bytes(shake[64:96])
        self.pk_t = self.t.public_key().public_bytes_raw()

    def public_bytes(self):
        return self.pq.public_key().public_bytes_raw() + self.pk_t

    def decap(self, enc: bytes) -> bytes:
        if len(enc) != L["xwing_enc_bytes"]:
            raise ValueError("enc length")
        ct_pq, ct_t = enc[:1088], enc[1088:]
        ss_pq = self.pq.decapsulate(ct_pq)
        ss_t = self.t.exchange(x25519.X25519PublicKey.from_public_bytes(ct_t))  # ValueError on low-order point
        return hashlib.sha3_256(ss_pq + ss_t + ct_t + self.pk_t + XWING_LABEL).digest()


def _lx(salt, label, ikm):
    return hkdf_extract(salt, b"HPKE-v1" + SUITE_ID + label + ikm)


def _le(prk, label, info, n):
    return hkdf_expand(prk, struct.pack(">H", n) + b"HPKE-v1" + SUITE_ID + label + info, n)


def hpke_context(ss, info):
    ksc = b"\x00" + _lx(b"", b"psk_id_hash", b"") + _lx(b"", b"info_hash", info)
    secret = _lx(ss, b"secret", b"")
    return _le(secret, b"key", ksc, 32), _le(secret, b"base_nonce", ksc, 12), _le(secret, b"exp", ksc, 32)


def hpke_export(sk, enc, info, ctx, n=32):
    return _le(hpke_context(sk.decap(enc), info)[2], b"sec", ctx, n)


def hpke_open_single_shot(sk, info, ct):
    key, nonce, _ = hpke_context(sk.decap(ct[:1120]), info)
    return AESGCM(key).decrypt(nonce, ct[1120:], b"")


# ---- EGV-CORE format 4: ABSOLUTE III candidate A1 -----------------------------------
MAGIC = L["format_magic"].encode()
PERSONAL, QUANTUM, FORTRESS = (L["modes"][k] for k in ("PERSONAL", "QUANTUM", "FORTRESS"))
NAMES = {PERSONAL: "PERSONAL", QUANTUM: "QUANTUM", FORTRESS: "FORTRESS"}
SUITE = L["suite_string"]
LB = L["labels"]


def u32(v):
    return struct.pack(">I", v)


def expand32(prk, label, ctx):
    if len(prk) != 32:
        raise ValueError("non-32-byte HKDF key")
    return hkdf_expand(prk, label.encode() + ctx, 32)


PROFILES = {"aegis": L["format_version"], "nx2": L["nx2_lab_format_version"]}


def decode_core(b: bytes, profile: str = "aegis"):
    """Decode exactly one canonical Core of ONE profile (no version negotiation).
    "aegis" = format 4; "nx2" = NEXUS II laboratory profile (0xE5, unallocated)."""
    pre, com = L["prefix_bytes"], L["commitment_bytes"]
    if profile not in PROFILES or not pre + com <= len(b) <= L["max_header_bytes"] or b[:8] != MAGIC \
            or b[8] != PROFILES[profile] or b[9] != L["suite"]:
        raise Admission("decode")
    mode, n = b[10], b[72]
    size = L["slot_bytes"].get(str(mode), 0)
    if size == 0 or not L["min_slots"] <= n <= L["max_slots"] or len(b) != pre + n * size + com:
        raise Admission("decode")
    h = {"mode": mode, "pw_policy": b[11], "archive_id": b[12:28], "revision": struct.unpack(">I", b[28:32])[0],
         "prev": b[32:64], "chunk_bytes": struct.unpack(">I", b[64:68])[0], "chunk_count": struct.unpack(">I", b[68:72])[0],
         "slots": [], "core": b[:-com], "commitment": b[-com:], "profile": profile}
    off = pre
    for _ in range(n):
        s = {"type": b[off]}
        off += 1
        if s["type"] != mode:
            raise Admission("decode")
        s["mem"] = s["passes"] = s["lanes"] = 0
        s["salt"] = s["fp"] = s["enc"] = b""
        if mode in (PERSONAL, FORTRESS):
            s["mem"], s["passes"] = struct.unpack(">II", b[off:off + 8])
            s["lanes"], s["salt"] = b[off + 8], b[off + 9:off + 25]
            off += 25
        if mode in (QUANTUM, FORTRESS):
            s["fp"] = b[off:off + 32]
            s["enc"] = b[off + 32:off + 32 + L["xwing_enc_bytes"]]
            off += 32 + L["xwing_enc_bytes"]
        s["tcom"], s["wrapped"] = b[off:off + 32], b[off + 32:off + 80]
        off += 80
        h["slots"].append(s)
    return h


def admit(h, policy):
    if policy["mode"] != h["mode"] or not L["min_slots"] <= policy["max_slots"] <= L["max_slots"] \
            or len(h["slots"]) > policy["max_slots"] \
            or not 0 < policy["max_work"] <= L["max_operation_work_kib_passes"]:
        raise Admission("policy")
    want_policy = L["password_policy_id"] if h["mode"] in (PERSONAL, FORTRESS) else 0
    if h["pw_policy"] != want_policy:
        raise Admission("password policy")
    if h.get("profile", "aegis") == "nx2":
        chunk_ok = h["chunk_bytes"] == L["nx2_chunk_bytes"] and \
            L["nx2_min_chunk_count"] <= h["chunk_count"] <= L["nx2_lab_max_chunk_count"]
    else:
        chunk_ok = h["chunk_bytes"] == L["chunk_bytes"] and h["chunk_count"] <= L["max_chunk_count"]
    if h["revision"] == 0 or (h["revision"] == 1) != (h["prev"] == bytes(32)) or not chunk_ok:
        raise Admission("core fields")
    work = 0
    for s in h["slots"]:
        mem, passes = L["quantum_slot_nominal_memory_kib"], 1
        if h["mode"] in (PERSONAL, FORTRESS):
            if s["mem"] not in L["argon2id_memory_kib"] or s["passes"] != L["argon2id_passes"] \
                    or s["lanes"] != L["argon2id_lanes"] or s["mem"] > policy["max_memory_kib"]:
                raise Admission("argon2id profile")
            mem, passes = s["mem"], s["passes"]
        work += mem * passes
    if work > policy["max_work"]:
        raise Admission("aggregate work")
    return work


def content_ctx(h):
    return sha256(LB["content_ctx"].encode() + SUITE.encode() + b"|", h["archive_id"], u32(h["chunk_bytes"]), u32(h["chunk_count"]))


def slot_info(h, i):
    s = h["slots"][i]
    head = (LB["slot_info"] + SUITE + "|" + NAMES[h["mode"]] + "|" + NAMES[s["type"]] + "|").encode()
    return sha256(head, h["archive_id"], u32(i), s["salt"], u32(s["passes"]), u32(s["mem"]), bytes([s["lanes"]]), s["fp"])


def slot_ctx(h, i):
    return sha256(LB["slot_ctx"].encode(), slot_info(h, i), h["slots"][i]["enc"])


def prk_fk(fk):
    if len(fk) != 32:
        raise ValueError("FK length")
    return hkdf_extract(LB["fk_salt"].encode(), fk)


def commit_of(h, fk):
    return expand32(prk_fk(fk), LB["commit"], sha256(LB["core_full"].encode(), h["core"]))


def open_core(core: bytes, policy, password=None, recipient: XWingKey = None, profile: str = "aegis"):
    """Returns (FK, header). Raises Admission (class P) or Credential (class C)."""
    h = decode_core(core, profile)
    admit(h, policy)
    check_encapsulations(h)
    need_pw, need_q = h["mode"] in (PERSONAL, FORTRESS), h["mode"] in (QUANTUM, FORTRESS)
    if (password is not None) != need_pw or (recipient is not None) != need_q:
        raise Admission("factors do not match declared mode")
    found = None
    for i, s in enumerate(h["slots"]):  # every slot, no early exit
        pw_key = e = None
        if need_pw:
            pw_key = hash_secret_raw(password, s["salt"], time_cost=s["passes"], memory_cost=s["mem"],
                                     parallelism=s["lanes"], hash_len=32, type=Type.ID)
        quantum_ok = not need_q
        if need_q:
            try:  # FAIL-CLOSED: a failed decapsulation is never eligible for unwrap
                e = hpke_export(recipient, s["enc"], slot_info(h, i), LB["export_context"].encode())
                quantum_ok = len(e) == 32
            except ValueError:
                quantum_ok = False
            if not quantum_ok:
                e = bytes(32)
        ks = pw_key if h["mode"] == PERSONAL else e if h["mode"] == QUANTUM else hkdf_extract(e, pw_key)
        ctx = slot_ctx(h, i)
        kenc, tcom = expand32(ks, LB["enc"], ctx), expand32(ks, LB["com"], ctx)
        if ct_eq(tcom, s["tcom"]) and quantum_ok and found is None:  # Tcom BEFORE unwrap
            try:
                cand = AESGCM(kenc).decrypt(bytes(12), s["wrapped"], ctx)
            except InvalidTag:
                continue
            if len(cand) == 32 and ct_eq(commit_of(h, cand), h["commitment"]):
                found = cand
    if found is None:
        raise Credential()
    return found, h


_PUBLIC_SCALAR = bytes(9) + b"\x01" + bytes(21) + b"\x40"


def check_encapsulations(h):
    """Class P: a small-order X25519 point in an encapsulation fails for every key."""
    k = x25519.X25519PrivateKey.from_private_bytes(_PUBLIC_SCALAR)
    for s in h["slots"]:
        if s["enc"]:
            try:
                k.exchange(x25519.X25519PublicKey.from_public_bytes(s["enc"][-32:]))
            except ValueError:
                raise Admission("small-order X25519 point in encapsulation")


def capsule_keys(fk, h):
    prk, cc = prk_fk(fk), content_ctx(h)
    return expand32(prk, LB["chunk"], cc), expand32(prk, LB["meta"], cc)


# ---- EGVARC01 container, VLC1 capsule, NMX2 manifest, AEGIS-LAB-01 ---------------------
ARC_MAGIC, PK_BYTES, SIG_BYTES = b"EGVARC01", 1952, 3309
ARCHIVE_CTX = b"EVA-GALAXY VAULT ARCHIVE LAB 03"
STATEMENT_LABEL = b"EVA-GALAXY VAULT/archive-statement/v1\x00"
VLC1_CTX = b"EVA-GALAXY VAULT SEAL LAB 01"
AEGIS_HEADER = b"VAULT-AEGIS-LAB-01"
MAX_CAPSULE = 100 << 20


def parse_capsule(c: bytes):
    if len(c) < 8 or c[:4] != b"VLC1":
        raise Public("capsule")
    n = struct.unpack(">I", c[4:8])[0]
    if not 8 + 28 <= n <= (1 << 20) + 28 or len(c) < 8 + 32 + PK_BYTES + SIG_BYTES + n:
        raise Public("capsule")
    off = 8
    commitment = c[off:off + 32]; off += 32
    pk = c[off:off + PK_BYTES]; off += PK_BYTES
    sig = c[off:off + SIG_BYTES]; off += SIG_BYTES
    env = c[off:off + n]; off += n
    return commitment, pk, sig, env, c[off:]


def private_statement(env, commitment):
    return b"VAULT SEAL PRIVATE LAB 01\x00" + struct.pack(">Q", len(env)) + sha256(env) + commitment


def inspect_archive(data: bytes, pin: bytes):
    """Credential-free public verification. Returns (core_bytes, capsule_bytes)."""
    if len(data) < 12 or data[:8] != ARC_MAGIC:
        raise Public("magic")
    core_len = struct.unpack(">I", data[8:12])[0]
    if not L["prefix_bytes"] <= core_len <= L["max_header_bytes"] or len(data) < 12 + core_len + 8:
        raise Public("core length")
    core = data[12:12 + core_len]
    try:
        h = decode_core(core)
    except Admission:
        raise Public("core")
    cap_len = struct.unpack(">Q", data[12 + core_len:20 + core_len])[0]
    off = 20 + core_len
    if not 0 < cap_len <= MAX_CAPSULE or len(data) != off + cap_len + PK_BYTES + SIG_BYTES:
        raise Public("lengths or trailing data")
    capsule = data[off:off + cap_len]
    pub, sig = data[off + cap_len:off + cap_len + PK_BYTES], data[off + cap_len + PK_BYTES:]
    digest = sha256(capsule)
    if not ct_eq(sha256(pub), pin):
        raise Public("sender pin")
    statement = STATEMENT_LABEL + struct.pack(">I", core_len) + core + struct.pack(">Q", cap_len) + digest
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, statement, ARCHIVE_CTX)
        commitment, cpk, csig, env, _ = parse_capsule(capsule)
        if not ct_eq(sha256(cpk), pin):
            raise Public("capsule signer")
        mldsa.MLDSA65PublicKey.from_public_bytes(cpk).verify(csig, private_statement(env, commitment), VLC1_CTX)
    except (InvalidSignature, ValueError):
        raise Public("signature")
    _, _, _, _, transcript = parse_capsule(capsule)
    if aegis_count(transcript) != h["chunk_count"]:
        raise Public("capsule record count differs from Core chunk count")
    return core, capsule


def aegis_count(wire):
    """Public framing only: count kind-1 records."""
    if wire[:len(AEGIS_HEADER)] != AEGIS_HEADER:
        raise Public("aegis header")
    off, n = len(AEGIS_HEADER), 0
    while off < len(wire):
        if off + 5 > len(wire):
            raise Public("framing")
        kind, size = wire[off], struct.unpack(">I", wire[off + 1:off + 5])[0]
        if kind not in (1, 2):
            raise Public("framing")
        n += kind == 1
        off += 5 + size
    if off != len(wire):
        raise Public("framing")
    return n


def aegis_records(wire, key):
    if wire[:len(AEGIS_HEADER)] != AEGIS_HEADER:
        raise Restore("aegis header")
    hh = sha256(AEGIS_HEADER)
    aead, off, index, out = AESGCM(key), len(AEGIS_HEADER), 0, []
    while True:
        if off + 5 > len(wire):
            raise Restore("missing terminal")
        kind, n = wire[off], struct.unpack(">I", wire[off + 1:off + 5])[0]
        if kind not in (1, 2) or not 28 <= n <= (1 << 20) + 28 or off + 5 + n > len(wire):
            raise Restore("record framing")
        rec = wire[off + 5:off + 5 + n]
        try:
            plain = aead.decrypt(rec[:12], rec[12:], bytes([kind]) + hh + struct.pack(">I", index))
        except InvalidTag:
            raise Restore("record authentication")
        off += 5 + n
        if kind == 1:
            if not plain or index >= 128:
                raise Restore("record")
            out.append(plain)
            index += 1
            continue
        data = b"".join(out)
        if not ct_eq(plain, struct.pack(">IQ", index, len(data)) + sha256(data)) or off != len(wire):
            raise Restore("terminal or trailing")
        return data


def parse_nmx2(m):
    if m[:4] != b"NMX2":
        raise Restore("manifest")
    count, off, entries, empty = struct.unpack(">I", m[4:8])[0], 8, [], sha256(b"")
    for _ in range(count):
        kind, n, size = m[off], struct.unpack(">H", m[off + 1:off + 3])[0], struct.unpack(">Q", m[off + 3:off + 11])[0]
        digest, path = m[off + 11:off + 43], m[off + 43:off + 43 + n].decode("ascii")
        off += 43 + n
        if kind > 1 or n == 0 or (kind == 1 and (size or digest != bytes(32))) or (kind == 0 and size == 0 and digest != empty):
            raise Restore("manifest entry")
        if path.startswith("/") or ".." in path.split("/") or "\\" in path:
            raise Restore("manifest path")
        entries.append((kind == 1, path, size, digest))
    if off != len(m):
        raise Restore("manifest trailing")
    return entries


def restore_archive(data: bytes, pin: bytes, policy, password, recipient, dest_parent, name):
    """Inspect, open credentials, authenticate the COMPLETE capsule, then publish
    the tree exclusively (new directory; never replaces). Returns the path."""
    core, capsule = inspect_archive(data, pin)
    file_key, h = open_core(core, policy, password, recipient)
    data_key, meta_key = capsule_keys(file_key, h)
    commitment, _, _, env, transcript = parse_capsule(capsule)
    if not ct_eq(sha256(transcript), commitment):
        raise Restore("transcript digest")
    try:
        manifest = AESGCM(meta_key).decrypt(env[:12], env[12:], b"VAULT PRIVATE METADATA LAB 01\x00" + commitment)
    except InvalidTag:
        raise Restore("metadata authentication")
    entries = parse_nmx2(manifest)
    payload = aegis_records(transcript, data_key)
    if len(payload) != sum(e[2] for e in entries):
        raise Restore("payload length")
    files, off = [], 0
    for is_dir, path, size, digest in entries:  # verify EVERYTHING before writing anything
        if not is_dir:
            body = payload[off:off + size]
            off += size
            if not ct_eq(sha256(body), digest):
                raise Restore("file digest")
            files.append((path, body))
    staging = os.path.join(dest_parent, "." + name + ".staging")
    final = os.path.join(dest_parent, name)
    if os.path.lexists(final):
        raise Restore("destination exists")
    os.mkdir(staging, 0o700)
    for is_dir, path, _, _ in entries:
        if is_dir:
            os.makedirs(os.path.join(staging, path), 0o700, exist_ok=True)
    for path, body in files:
        p = os.path.join(staging, path)
        os.makedirs(os.path.dirname(p), 0o700, exist_ok=True)
        with open(p, "xb") as f:
            f.write(body)
    os.rename(staging, final)  # same parent; destination checked absent
    return final


def main(argv):
    """restore ARCHIVE PIN_HEX MODE PARENT NAME [--password-file F] [--recipient-seed-file F]"""
    if len(argv) < 6 or argv[0] != "restore":
        print(main.__doc__, file=sys.stderr)
        return 2
    args = dict(zip(argv[6::2], argv[7::2]))
    mode = L["modes"][argv[3]]
    pol = {"mode": mode, "max_slots": L["max_slots"], "max_memory_kib": 262144, "max_work": L["max_operation_work_kib_passes"]}
    try:
        pw = prepare_password(open(args["--password-file"], "rb").read()) if "--password-file" in args else None
        rk = XWingKey(open(args["--recipient-seed-file"], "rb").read()) if "--recipient-seed-file" in args else None
        print(restore_archive(open(argv[1], "rb").read(), bytes.fromhex(argv[2]), pol, pw, rk, argv[4], argv[5]))
        return 0
    except Public:
        print("archive rejected before credential processing", file=sys.stderr); return 10
    except Admission:
        print("not admitted", file=sys.stderr); return 11
    except Credential:
        print("credential rejected", file=sys.stderr); return 12
    except Restore:
        print("restoration failed", file=sys.stderr); return 13


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
