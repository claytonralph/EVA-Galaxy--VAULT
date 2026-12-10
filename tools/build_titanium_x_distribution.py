#!/usr/bin/env python3
"""Repackage verified Prototype.17, replacing only qualification/launcher components.
Pass a separately trusted baseline distribution digest. Never enables operational NX2.
The four qualifier binaries must be produced from this clean source checkpoint with the pinned SDK.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import zipfile
from review_native_evidence import generate_reference, file_digest

ROOT = Path(__file__).resolve().parents[1]
BASELINE = 'df7fc9cebaba6b4fec851633131039bef05038a5'
TARGETS = {'Linux-x64':'linux-amd64', 'Windows-x64':'windows-amd64', 'macOS-x64':'darwin-amd64', 'macOS-arm64':'darwin-arm64'}
SCRIPTS = ('native_qualification.py','test_native_qualification.py','test_desktop.py','START-VAULT.sh','START-VAULT.cmd','START-VAULT-LOCAL-RUNTIME.sh','QUALIFY-MACOS.sh','QUALIFY-WINDOWS.cmd','TEST-DESKTOP.cmd')


def manifest(base):
    p = base/'SHA256SUMS.txt'
    p.write_text(''.join(f'{file_digest(f)}  {f.relative_to(base).as_posix()}\n' for f in sorted(base.rglob('*')) if f.is_file() and f != p), encoding='utf-8', newline='\n')


def build(baseline, trusted, binaries, output):
    old = generate_reference(baseline, trusted)
    if any(t['metadata']['commit'] != BASELINE for t in old['targets'].values()):
        raise ValueError('Not the preserved Prototype.17 application checkpoint')
    head = subprocess.check_output(['git','rev-parse','HEAD'], cwd=ROOT, text=True).strip()
    if subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True).strip():
        raise ValueError('Clean source checkpoint required')
    with tempfile.TemporaryDirectory(prefix='titanium-x-') as tmp:
        d = Path(tmp)
        with zipfile.ZipFile(baseline) as z:
            # generate_reference already checked all paths, duplicates, coverage and hashes.
            for i in z.infolist():
                f = Path(z.extract(i,d)); f.chmod((i.external_attr>>16)&0o777 or 0o644)
        for target, binary in TARGETS.items():
            base = d/'Applications'/target
            suffix = '.exe' if target == 'Windows-x64' else ''
            before = {n:file_digest(base/(n+suffix)) for n in ('vault','vault-prototype','vault-recovery-lab','guardian-native.test','nx2-native.test','vault-trinity-lab.test')}
            new = binaries/binary
            shutil.copyfile(new,base/('vault-qualify'+suffix)); (base/('vault-qualify'+suffix)).chmod(0o755)
            for n in SCRIPTS:
                shutil.copyfile(ROOT/'prototype'/n,base/n)
                if n.endswith('.sh'): (base/n).chmod(0o755)
            md = json.loads((base/'VERIFICATION.json').read_text())
            md.update(package='1.0-prototype.17-nx2-titanium-x',commit=head,application_core_commit=BASELINE,
                      unchanged_backend_binaries=6,qualification_runner_rebuilt=True,packaging_only_revision=False,
                      evidence_output_external=True,exact_local_manifest_coverage=True)
            (base/'VERIFICATION.json').write_text(json.dumps(md,indent=2)+'\n')
            (base/'README.md').write_text(f'# EVA-GALAXY VAULT Prototype.17 | TITANIUM X | {target}\n\nLaboratory only; no confidential inputs. Distribution source: {head}. Preserved core: {BASELINE}. See the distribution root README for installation and qualification. Default evidence output is outside this platform directory. No production approval.\n')
            assert before == {n:file_digest(base/(n+suffix)) for n in before}
            manifest(base)
        for f in (ROOT/'packaging/titanium-x').iterdir():
            if f.is_file(): shutil.copy2(f,d/f.name)
        (d/'00_START_HERE.md').write_text((d/'README.md').read_text()+f'\nDistribution source checkpoint: {head}.\n')
        manifest(d)
        # Deterministic ordering and timestamps, preserve executable permissions.
        with zipfile.ZipFile(output,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
            for f in sorted(d.rglob('*')):
                if not f.is_file(): continue
                info=zipfile.ZipInfo(f.relative_to(d).as_posix(),(2026,12,8,0,0,0));info.create_system=3
                info.external_attr=(stat.S_IFREG | (f.stat().st_mode & 0o777))<<16
                info.compress_type=zipfile.ZIP_DEFLATED
                with f.open('rb') as src,z.open(info,'w') as dst: shutil.copyfileobj(src,dst)
    return generate_reference(output,file_digest(output))


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=Path);p.add_argument('--trusted-sha256',required=True);p.add_argument('--binaries',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--reference',type=Path,required=True);a=p.parse_args()
    r=build(a.baseline,a.trusted_sha256,a.binaries,a.output)
    with a.reference.open('x') as f: json.dump(r,f,indent=2);f.write('\n')
    print('Verified distribution:',a.output,file_digest(a.output))
