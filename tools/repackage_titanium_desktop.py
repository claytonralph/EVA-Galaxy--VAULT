#!/usr/bin/env python3
"""Repackage the trusted TITANIUM X distribution with desktop-only changes.
All backend executables, installers, runtime and licence files are preserved.
No format allocation or operational route is enabled. Requires a clean Git tree.
"""
import argparse
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import zipfile

from build_titanium_x_distribution import manifest
from review_native_evidence import ROOT, TARGETS, file_digest, generate_reference, require

SCRIPTS = ('desktop.py', 'test_desktop.py', 'native_qualification.py', 'test_native_qualification.py')
BASELINE = '354c05a466a7a998aa40a5a2777d2f441423e9ea'
CLOSURE = 'e0a0b423f068853547cafc56bab7f1d0cc260b70'
LABEL = '1.0-prototype.17-nx2-titanium-x-desktop'


def files(root):
    return {p.relative_to(root).as_posix(): file_digest(p) for p in root.rglob('*') if p.is_file()}


def build(baseline, trusted, baseline_source, output):
    old = generate_reference(baseline, trusted, root=baseline_source)
    require(all(t['metadata']['commit'] == BASELINE for t in old['targets'].values()), 'wrong baseline distribution checkpoint')
    head = subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    require(not subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True).strip(), 'clean source required')
    # The source gate protects every backend and format file; a desktop-only
    # repackage must never silently omit engine changes made after the baseline.
    delta = subprocess.check_output(['git','diff','--name-only',CLOSURE,head],cwd=ROOT,text=True).splitlines()
    require(subprocess.run(['git','merge-base','--is-ancestor',CLOSURE,head],cwd=ROOT).returncode == 0,'closure checkpoint must be an ancestor')
    require(not any(n.startswith(('cmd/','internal/','research/','specification/')) or n in ('go.mod','go.sum','CONSTITUTION.md') for n in delta),'backend or specification changed; desktop-only repackage refused')
    with tempfile.TemporaryDirectory(prefix='vault-desktop-') as name:
        d = Path(name)
        with zipfile.ZipFile(baseline) as z:
            # generate_reference has checked ZIP paths, regularity, coverage and hashes.
            for i in z.infolist():
                f = Path(z.extract(i,d)); f.chmod((i.external_attr>>16)&0o777 or 0o644)
        before = files(d)
        allowed = {'README.md','00_START_HERE.md','SHA256SUMS.txt'}
        for target in TARGETS:
            prefix = f'Applications/{target}/'
            base = d/'Applications'/target
            for n in SCRIPTS:
                shutil.copyfile(ROOT/'prototype'/n,base/n)
                allowed.add(prefix+n)
            md = json.loads((base/'VERIFICATION.json').read_text())
            md.update(package=LABEL,commit=head,backend_distribution_commit=BASELINE,
                      desktop_revision='archive-browser-and-report-admission',
                      desktop_test_count=23,desktop_qualified=False,
                      unchanged_go_executables=7,qualification_runner_rebuilt=False)
            (base/'VERIFICATION.json').write_text(json.dumps(md,indent=2)+'\n')
            (base/'README.md').write_text(f'# EVA-GALAXY VAULT Prototype.17 | TITANIUM X desktop readiness | {target}\n\nLaboratory only; no confidential inputs. Distribution source: {head}. All Go executables retained from {BASELINE}. See the distribution root README. Archive-browser filters and sorting are display-only; restoration always uses the complete digest-bound public vault. No production approval.\n')
            allowed.update(prefix+n for n in ('VERIFICATION.json','README.md','SHA256SUMS.txt'))
            manifest(base)
        readme = (d/'README.md').read_text()
        (d/'README.md').write_text(readme + '\nDesktop readiness update: verified listing filtering and sorting, gated version metadata, strict native completion and JSON report validation. All 28 Go executables, all installers and runtime files unchanged. The GUI has 23 named integration tests; no new native Windows/macOS acceptance is implied.\n')
        (d/'00_START_HERE.md').write_text((d/'README.md').read_text()+f'\nDesktop distribution checkpoint: {head}.\n')
        manifest(d)
        after = files(d)
        require(set(before)==set(after),'distribution file set changed')
        changed = {n for n in before if before[n]!=after[n]}
        require(changed <= allowed, 'unexpected modified file: '+str(sorted(changed-allowed)))
        require(all(f'Applications/{target}/{n}' in changed for target in TARGETS for n in SCRIPTS),'required desktop update absent')
        with zipfile.ZipFile(output,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
            for f in sorted(d.rglob('*')):
                if not f.is_file(): continue
                info=zipfile.ZipInfo(f.relative_to(d).as_posix(),(2026,12,8,0,0,0));info.create_system=3
                info.external_attr=(stat.S_IFREG | (f.stat().st_mode & 0o777))<<16
                info.compress_type=zipfile.ZIP_DEFLATED
                with f.open('rb') as src,z.open(info,'w') as dst: shutil.copyfileobj(src,dst)
    return generate_reference(output,file_digest(output)), sorted(changed), len(before)-len(changed)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=Path);p.add_argument('--trusted-sha256',required=True);p.add_argument('--baseline-source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--reference',type=Path,required=True);a=p.parse_args()
    ref,changed,unchanged=build(a.baseline,a.trusted_sha256,a.baseline_source,a.output)
    with a.reference.open('x') as f: json.dump(ref,f,indent=2);f.write('\n')
    print(json.dumps({'sha256':file_digest(a.output),'changed':changed,'unchanged':unchanged},indent=2))
