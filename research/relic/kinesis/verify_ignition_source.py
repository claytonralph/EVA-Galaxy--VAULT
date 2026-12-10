"""Identify the original FK-1 test baseline inside the checksum-pinned review packet.
Only materialise the Go module's fk1 directory, go.mod and optional go.sum.
No archived scripts or workflows are executed. This is not a general archive extractor.
"""
import hashlib
import io
from pathlib import Path, PurePosixPath
import sys
import zipfile

EXPECTED_PACKET = "198078c450f2fceaef10c563996e5649dea521115dae5ee5477243b35f5667ee"
EXPECTED = {
    "go.mod": "fb39f011371c5a34ac8c330e104cd18491e183bf",
    "fk1/fk1.go": "ceb585e984aff049d9f700adbef079b1d66993cb",
    "fk1/harness_test.go": "026dd55b73c798221cbb6e0747fe2eb5be6914f7",
    "fk1/fk1_test.go": "6a6706654a0b3dfa903dbbb64e11dce0b885ba71",
    "fk1/lock_confirmation_test.go": "109b751637c340f0ba562ac5a56b272dc23ae583",
}
CAP = 64 * 1024 * 1024

def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()

def candidates(data, label, depth=0):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) > 20000 or sum(i.file_size for i in entries) > CAP:
            raise ValueError("archive exceeds review budget")
        names = {i.filename for i in entries if not i.is_dir()}
        if len(names) != sum(not i.is_dir() for i in entries):
            raise ValueError("duplicate archive member")
        for name in sorted(names):
            if not name.endswith("fk1/fk1.go"):
                continue
            prefix = name[:-len("fk1/fk1.go")]
            if not all(prefix + p in names and blob(archive.read(prefix + p)) == sha
                       for p, sha in EXPECTED.items()):
                continue
            files = {}
            for n in sorted(names):
                if not n.startswith(prefix):
                    continue
                relative = n[len(prefix):]
                if relative in ("go.mod", "go.sum") or relative.startswith("fk1/"):
                    path = PurePosixPath(relative)
                    if path.is_absolute() or ".." in path.parts or "\\" in relative:
                        raise ValueError("unsafe review member")
                    files[relative] = archive.read(n)
            yield label + ":" + prefix, files
        if depth < 2:
            for name in sorted(names):
                if name.lower().endswith(".zip"):
                    yield from candidates(archive.read(name), label + "/" + name, depth+1)

def main():
    source, dest = map(Path, sys.argv[1:])
    packet = source.read_bytes()
    if hashlib.sha256(packet).hexdigest() != EXPECTED_PACKET:
        raise ValueError("source packet hash mismatch")
    found = list(candidates(packet, source.name))
    print("Matching source candidates:", [label for label, _ in found])
    if not found:
        raise ValueError("no exact matching core and test baseline in packet")
    canonical = [item for item in found if "canonical" in item[0].lower()]
    pool = canonical or found
    if len(pool) > 1 and any(files != pool[0][1] for _, files in pool[1:]):
        raise ValueError("ambiguous non-identical matching source candidates")
    label, files = pool[0]
    dest.mkdir(parents=True, exist_ok=False)
    for name, content in files.items():
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    print("Selected source:", label)
    print("Verified anchor blobs:", len(EXPECTED))
    print("Extracted core module files:", len(files))

if __name__ == "__main__":
    main()
