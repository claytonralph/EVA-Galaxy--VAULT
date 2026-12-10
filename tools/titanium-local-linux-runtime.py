#!/usr/bin/env python3
"""Build a relocatable *local laboratory* Python/Tk runtime from Debian 13.
This is not upstream authentication, a production redistributable or a Linux
portability guarantee. The exact local files and package verification output
are retained for review. Never substitute this for an approved runtime export.
"""
import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

P = pathlib.Path
PACKAGES = ('python3.13-minimal', 'libpython3.13-minimal', 'libpython3.13-stdlib', 'python3.13-tk', 'libtcl8.6', 'libtk8.6')

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--application', required=True, type=P)
    p.add_argument('--local-lab-only', required=True, action='store_true')
    a = p.parse_args(); app = a.application.resolve(strict=True)
    if sys.platform != 'linux' or subprocess.check_output(['uname','-m'],text=True).strip() != 'x86_64':
        raise SystemExit('Debian x86-64 build host required')
    if 'VERSION_ID="13"' not in P('/etc/os-release').read_text():
        raise SystemExit('Debian 13 build host required')
    runtime = app/'runtime'; runtime.mkdir(exist_ok=False)
    (runtime/'bin').mkdir(); (runtime/'lib').mkdir(); (runtime/'licenses').mkdir()
    shutil.copy2('/usr/bin/python3.13', runtime/'bin/python3.13')
    shutil.copytree('/usr/lib/python3.13', runtime/'lib/python3.13', ignore=shutil.ignore_patterns('__pycache__','*.pyc','config-*','test','site-packages','dist-packages','ensurepip','idlelib','tkinter/test'))
    shutil.copytree('/usr/share/tcltk', runtime/'share/tcltk')
    for name in ('libtcl8.6.so','libtk8.6.so'):
        shutil.copy2(P('/usr/lib/x86_64-linux-gnu')/name, runtime/'lib'/name)
    for package in PACKAGES:
        shutil.copy2(P('/usr/share/doc')/package/'copyright', runtime/'licenses'/(package+'.txt'))
    dpkg = subprocess.run(['dpkg','-V',*PACKAGES], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (runtime/'LOCAL-DPKG-VERIFY.txt').write_text(f'Exit {dpkg.returncode}\n'+dpkg.stdout)
    versions = subprocess.check_output(['dpkg-query','-W','-f=${Package}\t${Version}\n',*PACKAGES], text=True)
    runtime_info = {'provenance':'local host files; NOT an authenticated upstream runtime export','production_approved':False,'platform':'Debian 13 x86-64', 'host_abi':subprocess.check_output(['ldd','--version'],text=True).splitlines()[0], 'package_database_versions':versions.splitlines(), 'dpkg_verify_has_output':bool(dpkg.stdout.strip()), 'dpkg_verify_exit':dpkg.returncode, 'host_requirements':'Compatible glibc and system graphics/X11, fontconfig and native extension shared libraries; not portable to every Linux distribution.'}
    (runtime/'RUNTIME-SBOM.json').write_text(json.dumps(runtime_info,indent=2)+'\n')
    ldd = []
    for binary in [runtime/'bin/python3.13', *sorted((runtime/'lib/python3.13/lib-dynload').glob('*.so')), *sorted((runtime/'lib').glob('*.so'))]:
        result = subprocess.run(['ldd',str(binary)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        ldd.append(f'{binary.relative_to(runtime)}\n{result.stdout}')
    (runtime/'HOST-LINKAGE.txt').write_text('\n'.join(ldd))
    assert all(not x.is_symlink() for x in runtime.rglob('*'))
    def digest(x):
        with x.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
    (runtime/'SHA256SUMS.txt').write_text(''.join(f'{digest(x)}  {x.relative_to(runtime).as_posix()}\n' for x in sorted(runtime.rglob('*')) if x.is_file()))
    print('Local runtime candidate assembled; upstream authenticity and distribution review OPEN.')

if __name__ == '__main__': main()
