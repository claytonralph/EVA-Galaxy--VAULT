#!/usr/bin/env python3
"""NEXUS II / MONOLITH (NX2 laboratory profile) independent reader.

Written from specification/NEXUS-II-MONOLITH-CONTENT.md, not from the Go code.
Reuses only the independent Python A1 implementation (tools/vault_independent.py,
TRINITY III) for the credential Core, and the shared constant table
internal/credential/limits-lab-04.json. Zstandard decoding uses the system
libzstd through ctypes; the RFC 8878 frame-profile checks are implemented here.

Usage:
  nx2_independent.py verify <vectors-dir>     check every vector and KAT

Laboratory research code over public synthetic fixtures. No format is
allocated; no review gate is closed. Run with python3 -I.
"""
import bisect, ctypes, ctypes.util, hashlib, json, os, struct, sys, unicodedata

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vault_independent as vi  # noqa: E402  (A1, independent Python, TRINITY III)
from cryptography.exceptions import InvalidSignature, InvalidTag  # noqa: E402
mldsa = vi.mldsa  # exact same explicitly selected primitive backend
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

L = vi.L
HERE = os.path.dirname(os.path.abspath(__file__))

# ---- §4 constants (specification) ----------------------------------------------------
MAGIC = b"EGVXNX02"
CHUNK = L["nx2_chunk_bytes"]            # 65536
TAG = 16
WIRE = CHUNK + TAG
SEGMENT = 1 << 16
BLOCK = 1 << 20
BLOCK_HEADER = 9
MAX_META = 256
MAX_ENTRIES = 16384
MAX_PATH, MAX_COMPONENT, MAX_DEPTH = 1024, 255, 64
PK, SIG = 1952, 3309
TRAILER = PK + SIG
SIGN_CTX = b"EVA-GALAXY VAULT NX2 LAB 01"
STATEMENT = b"EVA-GALAXY VAULT/nx2-statement/lab1\x00"
STREAM = b"EGV-NX2-LAB stream|"
AAD_LABEL = b"EGV-NX2-LAB chunk|"
KEY_LABEL = b"EGV-NX2-LAB key|"
CAT_MAGIC = b"EGVNX2CT"
CAT_FIXED = 40
ROLE_META, ROLE_DATA = b"M", b"D"
DIR, FILE = 1, 2
CODEC_RAW, CODEC_ZSTD = 0, 1
WINDOW_MAX = 1 << 20


class Public(Exception): pass        # class P: before credential work
class Content(Exception): pass       # authenticated content invalid
class Codec(Exception): pass         # required codec unavailable


# ---- §8 EGV-NAME-1 --------------------------------------------------------------------
_NT = json.load(open(os.path.join(HERE, "..", "research", "nexus2", "egv-name-1-unicode-15.1.json")))
assert _NT["policy"] == "EGV-NAME-1" and _NT["unicode_version"] == "15.1.0"
_STARTS = [r[0] for r in _NT["ranges"]]
_ENDS = [r[1] for r in _NT["ranges"]]
DEVICES = {"con", "prn", "aux", "nul", "conin$", "conout$", "clock$"}
DEVICE_DIGITS = set("0123456789¹²³")


def allowed(cp):
    i = bisect.bisect_right(_STARTS, cp) - 1
    return i >= 0 and cp <= _ENDS[i]


def collision_key(s):
    # NFD(toCasefold(NFD(s))): Unicode §3.13 D145; str.casefold() is the C+F
    # mapping of CaseFolding.txt.
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", s).casefold())


def valid_component(c):
    if c in ("", ".", "..") or len(c.encode()) > MAX_COMPONENT:
        return False
    if c[0] == " " or c[-1] in " .":
        return False
    for i, ch in enumerate(c):
        if not allowed(ord(ch)):
            return False
        if ch == "~" and i + 1 < len(c) and c[i + 1] in "0123456789":
            return False
    base = collision_key(c).split(".", 1)[0].rstrip(" ")
    if base in DEVICES:
        return False
    if len(base) >= 4 and base[:3] in ("com", "lpt") and base[3:] in DEVICE_DIGITS:
        return False
    return True


def valid_path_bytes(b):
    try:
        s = b.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return False
    return valid_path(s)


def valid_path(s):
    if s == "" or len(s.encode("utf-8", "surrogatepass")) > MAX_PATH:
        return False
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in s) or not unicodedata.is_normalized("NFC", s):
        return False
    parts = s.split("/")
    return len(parts) <= MAX_DEPTH and all(valid_component(p) for p in parts)


def name_table_digests():
    fold, nfc = hashlib.sha256(), hashlib.sha256()
    for a, b in _NT["ranges"]:
        for cp in range(a, b + 1):
            c = chr(cp)
            fold.update(c.encode() + b"\0" + collision_key(c).encode() + b"\1")
            nfc.update(c.encode() + b"\0" + unicodedata.normalize("NFC", c).encode() + b"\1")
    return fold.hexdigest(), nfc.hexdigest()


# ---- §6.4 Padmé and the chunk-count equation ----------------------------------------
def padme(l):
    if l < 2:
        return l
    e = l.bit_length() - 1
    s = e.bit_length()
    mask = (1 << (e - s)) - 1
    return (l + mask) & ~mask


def chunk_count(m, d, pad):
    data = max(1, (d + CHUNK - 1) // CHUNK)
    n = m + data
    if pad == 0:
        return n
    if pad == 1:
        return padme(n)
    raise Content("pad policy")


# ---- §5 keys, nonce, AAD -------------------------------------------------------------
def segment_key(role_key, role, seg):
    return vi.hkdf_expand(role_key, KEY_LABEL + role + struct.pack(">I", seg), 32)


def nonce(i):
    return b"\0\0\0\0" + struct.pack(">Q", i)


def aad(hh, i, n, role, final):
    return AAD_LABEL + hh + struct.pack(">QI", i, n) + role + (b"\1" if final else b"\0")


# ---- §9 Zstandard ---------------------------------------------------------------------
def check_zstd_frame(b, logical):
    if len(b) < 6 or b[:4] != b"\x28\xb5\x2f\xfd":
        return False
    fhd = b[4]
    fcs_flag, single = fhd >> 6, (fhd >> 5) & 1
    if fhd & 0x1F:            # unused, reserved, checksum, dictionary-ID bits
        return False
    off, window = 5, None
    if not single:
        wd = b[off]; off += 1
        base = 1 << (10 + (wd >> 3))
        window = base + (base // 8) * (wd & 7)
    sizes = {0: 1 if single else 0, 1: 2, 2: 4, 3: 8}[fcs_flag]
    if sizes == 0 or len(b) < off + sizes:
        return False
    raw = b[off:off + sizes]; off += sizes
    fcs = int.from_bytes(raw, "little") + (256 if fcs_flag == 1 else 0)
    if single:
        window = fcs
    return fcs == logical and window <= WINDOW_MAX and len(b) > off


class _Zstd:
    def __init__(self):
        name = ctypes.util.find_library("zstd") or "libzstd.so.1"
        z = ctypes.CDLL(name)
        z.ZSTD_findFrameCompressedSize.restype = ctypes.c_size_t
        z.ZSTD_findFrameCompressedSize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        z.ZSTD_isError.restype = ctypes.c_uint
        z.ZSTD_isError.argtypes = [ctypes.c_size_t]
        z.ZSTD_createDCtx.restype = ctypes.c_void_p
        z.ZSTD_freeDCtx.argtypes = [ctypes.c_void_p]
        z.ZSTD_DCtx_setParameter.restype = ctypes.c_size_t
        z.ZSTD_DCtx_setParameter.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
        z.ZSTD_decompressDCtx.restype = ctypes.c_size_t
        z.ZSTD_decompressDCtx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
        z.ZSTD_versionString.restype = ctypes.c_char_p
        z.ZSTD_compressBound.restype = ctypes.c_size_t
        z.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
        z.ZSTD_compress.restype = ctypes.c_size_t
        z.ZSTD_compress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.z, self.version = z, z.ZSTD_versionString().decode()

    def compress(self, src, level=3):
        z = self.z
        cap = z.ZSTD_compressBound(len(src))
        out = ctypes.create_string_buffer(cap)
        r = z.ZSTD_compress(out, cap, src, len(src), level)
        if z.ZSTD_isError(r):
            return None
        return out.raw[:r]

    def decode(self, frame, logical):
        z = self.z
        r = z.ZSTD_findFrameCompressedSize(frame, len(frame))
        if z.ZSTD_isError(r) or r != len(frame):
            return None
        d = z.ZSTD_createDCtx()
        try:
            if z.ZSTD_isError(z.ZSTD_DCtx_setParameter(d, 100, 20)):   # ZSTD_d_windowLogMax
                return None
            out = ctypes.create_string_buffer(logical)
            r = z.ZSTD_decompressDCtx(d, out, logical, frame, len(frame))
            if z.ZSTD_isError(r) or r != logical:
                return None
            return out.raw
        finally:
            z.ZSTD_freeDCtx(d)


try:
    ZSTD = _Zstd()
except OSError:
    ZSTD = None


# ---- §7 catalogue -------------------------------------------------------------------
def parse_catalogue(sec):
    if len(sec) < CAT_FIXED or sec[:8] != CAT_MAGIC or sec[8] != 1:
        raise Content("catalogue magic/version")
    name_pol, pad, comp = sec[9], sec[10], sec[11]
    m, e_count = struct.unpack(">II", sec[12:20])
    logical, data = struct.unpack(">QQ", sec[20:36])
    length = struct.unpack(">I", sec[36:40])[0]
    if not (1 <= m <= MAX_META) or e_count > MAX_ENTRIES or length < CAT_FIXED \
            or not ((m - 1) * CHUNK < length <= m * CHUNK) or len(sec) != m * CHUNK:
        raise Content("catalogue head")
    if any(sec[length:]):
        raise Content("metadata padding")
    if name_pol != 1 or pad not in (0, 1) or comp not in (0, 1):
        raise Content("catalogue policy")
    b, off, entries = sec[:length], CAT_FIXED, []
    for _ in range(e_count):
        if len(b) - off < 4:
            raise Content("entry")
        kind, flags, n = b[off], b[off + 1], struct.unpack(">H", b[off + 2:off + 4])[0]
        off += 4
        if flags or n == 0 or n > MAX_PATH or len(b) - off < n:
            raise Content("entry")
        path = b[off:off + n]; off += n
        e = {"kind": kind, "path": path, "size": 0, "encoded": 0, "digest": bytes(32)}
        if kind == FILE:
            if len(b) - off < 48:
                raise Content("entry")
            e["size"], e["encoded"] = struct.unpack(">QQ", b[off:off + 16])
            e["digest"] = b[off + 16:off + 48]; off += 48
        elif kind != DIR:
            raise Content("kind")
        entries.append(e)
    if off != len(b):
        raise Content("catalogue length")
    # Entry rules (§7.3).
    exact, keys, tot_l, tot_d, prev = {}, set(), 0, 0, None
    for e in entries:
        p = e["path"]
        if not valid_path_bytes(p) or (prev is not None and p <= prev):
            raise Content("name or order")
        prev = p
        s = p.decode()
        k = collision_key(s)
        if k in keys:
            raise Content("collision")
        keys.add(k)
        if "/" in s:
            parent = s.rsplit("/", 1)[0]
            if exact.get(parent) is not True:
                raise Content("parent")
        exact[s] = e["kind"] == DIR
        if e["kind"] == DIR:
            if e["size"] or e["encoded"] or any(e["digest"]):
                raise Content("dir fields")
            continue
        k_blocks = (e["size"] + BLOCK - 1) // BLOCK
        lo = k_blocks * (BLOCK_HEADER + 1) if comp == 1 else k_blocks * BLOCK_HEADER + e["size"]
        hi = k_blocks * BLOCK_HEADER + e["size"]
        if e["size"] > 1 << 62 or not lo <= e["encoded"] <= hi:
            raise Content("encoded bounds")
        tot_l += e["size"]; tot_d += e["encoded"]
    if tot_l != logical or tot_d != data:
        raise Content("totals")
    return {"pad": pad, "compress": comp, "m": m, "entries": entries, "logical": logical, "data": data}


# ---- §10.1 public pass ----------------------------------------------------------------
def inspect(data, pin):
    if len(data) < 12 or data[:8] != MAGIC:
        raise Public("magic")
    core_len = struct.unpack(">I", data[8:12])[0]
    if not L["prefix_bytes"] + L["commitment_bytes"] <= core_len <= L["max_header_bytes"] or len(data) < 12 + core_len:
        raise Public("core length")
    core = data[12:12 + core_len]
    try:
        h = vi.decode_core(core, "nx2")
    except vi.Admission:
        raise Public("core")
    n = h["chunk_count"]
    if h["chunk_bytes"] != CHUNK or not L["nx2_min_chunk_count"] <= n <= L["nx2_lab_max_chunk_count"]:
        raise Public("chunk parameters")
    if len(data) != 12 + core_len + n * WIRE + TRAILER:
        raise Public("exact length")
    off = 12 + core_len
    stream = data[off:off + n * WIRE]
    trailer = data[off + n * WIRE:]
    if trailer[:PK] != pin:
        raise Public("sender pin")
    sd = hashlib.sha256(STREAM + stream).digest()
    st = STATEMENT + struct.pack(">I", core_len) + core + struct.pack(">I", n) + sd
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(trailer[:PK]).verify(trailer[PK:], st, SIGN_CTX)
    except (InvalidSignature, ValueError):
        raise Public("signature")
    return core, h, stream


# ---- §10.3 decrypt pass ---------------------------------------------------------------
def extract(data, pin, policy, password=None, recipient=None):
    """Returns (catalogue, {path: bytes}). Raises Public, vi.Admission, vi.Credential, Content, Codec."""
    core, h, stream = inspect(data, pin)
    fk, h = vi.open_core(core, policy, password, recipient, "nx2")
    k_chunk, k_meta = vi.capsule_keys(fk, h)
    hh = hashlib.sha256(core).digest()
    n = h["chunk_count"]
    aeads = {}

    def open_chunk(i, m):
        role = ROLE_META if i == 0 or i < m else ROLE_DATA
        seg = i // SEGMENT
        if (role, seg) not in aeads:
            aeads[(role, seg)] = AESGCM(segment_key(k_meta if role == ROLE_META else k_chunk, role, seg))
        try:
            return aeads[(role, seg)].decrypt(nonce(i), stream[i * WIRE:(i + 1) * WIRE], aad(hh, i, n, role, i == n - 1))
        except InvalidTag:
            raise Content("chunk %d" % i)

    first = open_chunk(0, 0)
    if len(first) < CAT_FIXED:
        raise Content("chunk 0")
    m = struct.unpack(">I", first[12:16])[0]
    if not 1 <= m < n or m > MAX_META:
        raise Content("M")
    sec = first + b"".join(open_chunk(i, m) for i in range(1, m))
    cat = parse_catalogue(sec)
    if chunk_count(cat["m"], cat["data"], cat["pad"]) != n:
        raise Content("chunk count not canonical")
    if cat["compress"] == 1 and ZSTD is None:
        raise Codec()
    data_sec = b"".join(open_chunk(i, m) for i in range(m, n))
    pos, files = 0, {}
    for e in cat["entries"]:
        if e["kind"] == DIR:
            continue
        left, enc_used, out = e["size"], 0, []
        while left:
            if pos + BLOCK_HEADER > len(data_sec):
                raise Content("data truncated")
            codec, logical, enc = data_sec[pos], *struct.unpack(">II", data_sec[pos + 1:pos + 9])
            pos += BLOCK_HEADER
            if logical != min(left, BLOCK):
                raise Content("block split")
            enc_used += BLOCK_HEADER + enc
            if enc_used > e["encoded"] or pos + enc > len(data_sec):
                raise Content("block bounds")
            body = data_sec[pos:pos + enc]; pos += enc
            if codec == CODEC_RAW:
                if enc != logical:
                    raise Content("raw length")
                plain = body
            elif codec == CODEC_ZSTD:
                if cat["compress"] != 1 or not 0 < enc < logical or not check_zstd_frame(body, logical):
                    raise Content("zstd profile")
                plain = ZSTD.decode(body, logical)
                if plain is None:
                    raise Content("zstd decode")
            else:
                raise Content("codec id")
            out.append(plain)
            left -= logical
        content = b"".join(out)
        if enc_used != e["encoded"] or hashlib.sha256(content).digest() != e["digest"]:
            raise Content("file digest")
        files[e["path"].decode()] = content
    if any(data_sec[pos:]):
        raise Content("data padding")
    return cat, files


# ---- §6 independent encoder (writer-side interoperability) ----------------------------
def encode_catalogue(entries, pad, comp, m, logical, data):
    b = bytearray(CAT_MAGIC + bytes([1, 1, pad, comp]) + struct.pack(">II", m, len(entries)) + struct.pack(">QQ", logical, data) + bytes(4))
    for e in entries:
        b += bytes([e["kind"], 0]) + struct.pack(">H", len(e["path"])) + e["path"]
        if e["kind"] == FILE:
            b += struct.pack(">QQ", e["size"], e["encoded"]) + e["digest"]
    b[36:40] = struct.pack(">I", len(b))
    return bytes(b)


def encode_stream(tree_dirs, files, pad, compress):
    """Independently encodes the complete plaintext stream (catalogue, canonical
    blocks, zero padding) from a file tree. Returns (plaintext, M, N)."""
    items = [(p.encode(), DIR, None) for p in tree_dirs] + [(p.encode(), FILE, b) for p, b in files.items()]
    items.sort(key=lambda x: x[0])
    entries, data = [], bytearray()
    for path, kind, content in items:
        e = {"kind": kind, "path": path, "size": 0, "encoded": 0, "digest": bytes(32)}
        if kind == FILE:
            start = len(data)
            for o in range(0, len(content), BLOCK):
                blk = content[o:o + BLOCK]
                body, codec = blk, CODEC_RAW
                if compress:
                    f = ZSTD.compress(blk)
                    if f is not None and len(f) < len(blk) and check_zstd_frame(f, len(blk)):
                        body, codec = f, CODEC_ZSTD
                data += bytes([codec]) + struct.pack(">II", len(blk), len(body)) + body
            e.update(size=len(content), encoded=len(data) - start, digest=hashlib.sha256(content).digest())
        entries.append(e)
    logical = sum(e["size"] for e in entries)
    cat = encode_catalogue(entries, pad, 1 if compress else 0, 0, logical, len(data))
    m = (len(cat) + CHUNK - 1) // CHUNK
    cat = encode_catalogue(entries, pad, 1 if compress else 0, m, logical, len(data))
    n = chunk_count(m, len(data), pad)
    plain = cat + bytes(m * CHUNK - len(cat)) + bytes(data)
    return plain + bytes(n * CHUNK - len(plain)), m, n


def seal_stream(plain, m, n, hh, k_meta, k_chunk):
    out, aeads = bytearray(), {}
    for i in range(n):
        role = ROLE_META if i < m else ROLE_DATA
        seg = i // SEGMENT
        if (role, seg) not in aeads:
            aeads[(role, seg)] = AESGCM(segment_key(k_meta if role == ROLE_META else k_chunk, role, seg))
        out += aeads[(role, seg)].encrypt(nonce(i), plain[i * CHUNK:(i + 1) * CHUNK], aad(hh, i, n, role, i == n - 1))
    return bytes(out)


def reencode_matches(data, pin, policy, password, recipient):
    """Decrypt with the independent reader, re-encode the tree independently,
    re-encrypt with independently derived keys, and compare the ciphertext
    stream byte for byte with the archive produced by Go."""
    cat, files = extract(data, pin, policy, password, recipient)
    core, h, stream = inspect(data, pin)
    fk, h = vi.open_core(core, policy, password, recipient, "nx2")
    k_chunk, k_meta = vi.capsule_keys(fk, h)
    dirs = [e["path"].decode() for e in cat["entries"] if e["kind"] == DIR]
    plain, m, n = encode_stream(dirs, files, cat["pad"], cat["compress"] == 1)
    if n != h["chunk_count"]:
        return False
    return seal_stream(plain, m, n, hashlib.sha256(core).digest(), k_meta, k_chunk) == stream


def listing_digest(cat, files):
    h = hashlib.sha256()
    for e in cat["entries"]:
        h.update(bytes([e["kind"]]) + struct.pack(">H", len(e["path"])) + e["path"])
        if e["kind"] == FILE:
            h.update(struct.pack(">Q", e["size"]) + hashlib.sha256(files[e["path"].decode()]).digest())
    return h.hexdigest()


# ---- vector verification ----------------------------------------------------------------
def verify(vdir):
    v = json.load(open(os.path.join(vdir, "vectors.json")))
    pin = bytes.fromhex(v["signer_public"])
    fails, counts = [], {}
    fold, nfc = name_table_digests()
    if fold != _NT["fold_digest"] or nfc != _NT["nfc_digest"]:
        fails.append("EGV-NAME-1 table digests (Python) disagree with the frozen table")
    k = v["kat"]
    rk = {"M": bytes.fromhex(k["role_keys"]["meta"]), "D": bytes.fromhex(k["role_keys"]["data"])}
    for s in k["segment_keys"]:
        got = segment_key(rk[s["role"]], s["role"].encode(), int(s["segment"], 16)).hex()
        if got != s["key"]:
            fails.append("segment key %s/%s" % (s["role"], s["segment"]))
    a = k["aad"]
    if aad(bytes.fromhex(a["hh"]), 5, 10, b"D", False).hex() != a["value"] or aad(bytes.fromhex(a["hh"]), 9, 10, b"D", True).hex() != k["aad_final"]:
        fails.append("AAD")
    if nonce(int(k["nonce"]["index"], 16)).hex() != k["nonce"]["value"]:
        fails.append("nonce")
    for d in k["names"]:
        if valid_path(d["path"]) != d["valid"] or collision_key(d["path"]).encode().hex() != d["key"]:
            fails.append("name %r" % d["path"])
    for l, want in k["padme"].items():
        if padme(int(l, 16)) != want:
            fails.append("padme %s" % l)
    cb = bytes.fromhex(k["fixture_catalogue"])
    m = (len(cb) + CHUNK - 1) // CHUNK
    try:
        parse_catalogue(cb + bytes(m * CHUNK - len(cb)))
    except Content as e:
        fails.append("fixture catalogue: %s" % e)
    policy = lambda mode: {"mode": mode, "max_slots": L["max_slots"], "max_memory_kib": 262144, "max_work": L["max_operation_work_kib_passes"]}
    for c in v["cases"]:
        data = open(os.path.join(vdir, c["file"]), "rb").read()
        pw = vi.prepare_password(c["password"].encode()) if c.get("password") else None
        rc = vi.XWingKey(bytes.fromhex(c["recipient_seed"])) if c.get("recipient_seed") else None
        try:
            cat, files = extract(data, pin, policy(c["mode"]), pw, rc)
            got = "ok"
            if c.get("listing_digest") and listing_digest(cat, files) != c["listing_digest"]:
                got = "ok-but-listing-differs"
        except Public:
            got = "public"
        except vi.Admission:
            got = "admission"
        except vi.Credential:
            got = "credential"
        except Content:
            got = "content"
        except Codec:
            got = "codec"
        counts[got] = counts.get(got, 0) + 1
        if got == "ok" and c["expect"] == "ok":
            if reencode_matches(data, pin, policy(c["mode"]), pw, rc):
                counts["writer-byte-exact"] = counts.get("writer-byte-exact", 0) + 1
            else:
                fails.append("%s: independent re-encoding differs from the Go archive" % c["file"])
        if got != c["expect"]:
            fails.append("%s: expected %s, got %s" % (c["file"], c["expect"], got))
    print("Python %s (unicodedata %s); libzstd %s; vectors from %s" % (sys.version.split()[0], unicodedata.unidata_version,
          ZSTD.version if ZSTD else "absent", v["generator"]))
    print("archive vectors: %d  outcomes: %s" % (len(v["cases"]), json.dumps(counts, sort_keys=True)))
    print("KAT: segment keys %d, names %d, padme %d, AAD, nonce, fixture catalogue; EGV-NAME-1 exhaustive digests"
          % (len(k["segment_keys"]), len(k["names"]), len(k["padme"])))
    for f in fails:
        print("FAIL", f)
    print("RESULT:", "PASS" if not fails else "FAIL (%d)" % len(fails))
    return 0 if not fails else 1


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "verify":
        sys.exit(verify(sys.argv[2]))
    print(__doc__)
    sys.exit(2)
