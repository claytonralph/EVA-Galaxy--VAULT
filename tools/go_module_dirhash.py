#!/usr/bin/env python3
"""Go module h1 (dirhash) of a module source tree: usage go_module_dirhash.py DIR module@version.
Used in TRINITY III to rebuild and check module hashes offline; not a substitute for sum.golang.org."""
import hashlib, base64, os, sys
root, prefix = sys.argv[1], sys.argv[2]
def submodule(d):  # nested modules are excluded from the module zip
    return d != root and os.path.exists(os.path.join(d, "go.mod"))
files = []
for d, dirs, fs in os.walk(root):
    dirs[:] = [x for x in dirs if x not in (".git", ".hg", ".svn", ".bzr") and not submodule(os.path.join(d, x)) and x != "vendor"]
    for f in fs:
        p = os.path.join(d, f)
        if os.path.islink(p) or not os.path.isfile(p): continue
        files.append(os.path.relpath(p, root).replace(os.sep, "/"))
lines = "".join(f"{hashlib.sha256(open(os.path.join(root,f),'rb').read()).hexdigest()}  {prefix}/{f}\n" for f in sorted(files, key=lambda f: prefix + "/" + f))
print("h1:" + base64.b64encode(hashlib.sha256(lines.encode()).digest()).decode())
gm = open(os.path.join(root, "go.mod"), "rb").read()
print("go.mod h1:" + base64.b64encode(hashlib.sha256(f"{hashlib.sha256(gm).hexdigest()}  go.mod\n".encode()).digest()).decode())
