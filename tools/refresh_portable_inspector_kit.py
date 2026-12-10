#!/usr/bin/env python3
"""Replace only the read-only inspector in an existing XI public-fixture kit.
The trusted old digest is supplied separately. No production approval.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from refresh_portable_identity_kit import extract_checked, verify_tree, write_manifest, TARGETS
from review_native_evidence import file_digest, require

ROOT = Path(__file__).resolve().parents[1]

def build(src, expected, target, binary, out):
    require(file_digest(src) == expected, 'baseline package digest mismatch')
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    require(not subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, text=True).strip(), 'clean source required')
    win = target.startswith('Windows'); suffix = '.exe' if win else ''
    with tempfile.TemporaryDirectory(prefix='vault-inspector-kit-') as tmp:
        root = Path(tmp); extract_checked(src, root, win); before = verify_tree(root)
        app = root / 'Application'; verify_tree(app)
        md = json.loads((app / 'VERIFICATION.json').read_text()); prov = json.loads((root / 'SOURCE-PROVENANCE.json').read_text())
        require(md['platform'] == target and md['synthetic_only'] is True and md['production_ready'] is False and md['nx2_operational_route_enabled'] is False and md['public_identity_lab'] is True, 'baseline gate mismatch')
        require(prov['application_manifest'] == before['Application/SHA256SUMS.txt'] and prov['application_source'] == md['commit'], 'baseline provenance mismatch')
        old_source = md['commit']; name = 'vault' + suffix
        shutil.copyfile(binary, app / name)
        md.update(package='1.0-prototype.17-titanium-xi-inspector-stability', commit=head, desktop_qualified=False, inspector_rebuilt=True, unchanged_go_executables=6, retained_application_source=old_source, inspector_stability=('legacy-windows' if win else 'unix-change-stamp'))
        (app / 'VERIFICATION.json').write_text(json.dumps(md, indent=2) + '\n')
        with (app / 'README.md').open('a') as f: f.write('\nXI.IV: read-only inspector rebuilt; Unix change-stamp checks and safe leaf admission. Windows stable-path contract unchanged. Other application executables retained. Laboratory only.\n')
        with (root / 'README.md').open('a') as f: f.write('\nXI.IV inspector stability refresh. Native qualification required for this exact package. No production approval.\n')
        write_manifest(app)
        prov.update(previous_kit_sha256=expected, application_manifest=file_digest(app / 'SHA256SUMS.txt'), application_source=head, retained_application_source=old_source, inspector_sha256=file_digest(app / name), production_approval=False)
        (root / 'SOURCE-PROVENANCE.json').write_text(json.dumps(prov, indent=2) + '\n')
        write_manifest(root); after = verify_tree(root); verify_tree(app)
        allowed = {'SHA256SUMS.txt', 'SOURCE-PROVENANCE.json', 'README.md', 'Application/SHA256SUMS.txt', 'Application/README.md', 'Application/VERIFICATION.json', 'Application/' + name}
        require(set(before) == set(after), 'package membership changed')
        changed = {n for n in before if before[n] != after[n]}; require(changed <= allowed, 'unexpected modified files: ' + str(changed - allowed))
        if win:
            with zipfile.ZipFile(out, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=5) as z:
                for n in sorted(after): z.write(root/n, n)
        else:
            with tarfile.open(out, 'x:gz', compresslevel=5) as t:
                for n in sorted(after): t.add(root/n, arcname=n, recursive=False)
        with tempfile.TemporaryDirectory(prefix='vault-inspector-verify-') as tmp2:
            verify = Path(tmp2); extract_checked(out, verify, win)
            require(verify_tree(verify) == after, 'output mismatch'); verify_tree(verify/'Application')
        return {'target':target, 'sha256':file_digest(out), 'entries':len(after)-1, 'changed':sorted(changed), 'unchanged':len(before)-len(changed), 'source':head, 'application_manifest':prov['application_manifest']}

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('source',type=Path); p.add_argument('--trusted-sha256',required=True); p.add_argument('--target',choices=TARGETS,required=True); p.add_argument('--binary',type=Path,required=True); p.add_argument('--output',type=Path,required=True); a=p.parse_args()
    print(json.dumps(build(a.source,a.trusted_sha256,a.target,a.binary,a.output), indent=2))
