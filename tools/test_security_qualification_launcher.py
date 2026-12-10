#!/usr/bin/env python3
"""Exercise the Linux launcher with a synthetic no-crypto test executable."""
import hashlib
import pathlib
import shutil
import subprocess
import tempfile
import unittest
import platform

LAUNCHER = pathlib.Path(__file__).resolve().parents[1] / 'packaging/titanium-xi-security/QUALIFY-UNIX.sh'

@unittest.skipUnless(platform.system() == 'Linux' and platform.machine() == 'x86_64', 'native Linux x64 required')
class SecurityQualificationLauncher(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='vault security launcher ')
        self.addCleanup(self.tmp.cleanup)
        self.parent = pathlib.Path(self.tmp.name)
        self.kit = self.parent / 'kit with spaces'
        self.kit.mkdir()
        shutil.copyfile(LAUNCHER, self.kit / LAUNCHER.name)
        self.manifest = self.kit / 'SHA256SUMS.txt'
        self.bin = self.kit / 'nx2-security-linux-amd64.test'
        (self.kit/'EXPECTED-TESTS.txt').write_text('TestFixture\n')
        self.bin.write_text("#!/bin/sh\nprintf '%s\\n' '--- PASS: TestFixture (0.00s)' PASS\n")
        self.bin.chmod(0o700)
        (self.kit / 'README.md').write_text('synthetic runner fixture\n')
        self.write_manifest()

    def write_manifest(self):
        self.manifest.write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in sorted(self.kit.iterdir()) if p.is_file() and p != self.manifest))

    def run_kit(self, pre, tests, post):
        run = subprocess.run(['sh', str(self.kit / LAUNCHER.name)], capture_output=True, text=True, timeout=30)
        dirs = [p for p in self.parent.glob('VAULT-*-RESULTS.*') if p.is_dir()]
        self.assertEqual(len(dirs), 1, run.stdout+run.stderr)
        status = (dirs[0] / 'status.txt').read_text()
        self.assertEqual(status, f'preflight={pre}\ntests={tests}\npostflight={post}\n')
        self.assertEqual(run.returncode, int(bool(pre or tests or post)))
        self.assertTrue(pathlib.Path(str(dirs[0])+'.tar.gz').is_file())

    def test_valid(self): self.run_kit(0,0,0)
    def test_unlisted(self):
        (self.kit/'unlisted').touch(); self.run_kit(1,125,125)
    def test_hash_mismatch(self):
        (self.kit/'README.md').write_text('changed'); self.run_kit(1,125,125)
    def test_duplicate(self):
        t=self.manifest.read_text(); self.manifest.write_text(t+t.splitlines()[0]+'\n'); self.run_kit(1,125,125)
    def test_traversal(self):
        with self.manifest.open('a') as f: f.write('0'*64+'  ../outside\n')
        self.run_kit(1,125,125)
    def test_symlink(self):
        (self.kit/'link').symlink_to('README.md'); self.run_kit(1,125,125)
    def test_postflight_mutation(self):
        self.bin.write_text("#!/bin/sh\nprintf changed > README.md\nprintf '%s\\n' '--- PASS: TestFixture (0.00s)' PASS\n"); self.write_manifest(); self.run_kit(0,0,1)
    def test_empty_success(self):
        self.bin.write_text('#!/bin/sh\nexit 0\n'); self.write_manifest(); self.run_kit(0,124,0)
    def test_duplicate_success(self):
        self.bin.write_text("#!/bin/sh\nprintf '%s\\n' '--- PASS: TestFixture (0.00s)' '--- PASS: TestFixture (0.00s)' PASS\n"); self.write_manifest(); self.run_kit(0,124,0)
    def test_unexpected_success(self):
        self.bin.write_text("#!/bin/sh\nprintf '%s\\n' '--- PASS: TestFixture (0.00s)' '--- PASS: TestExtra (0.00s)' PASS\n"); self.write_manifest(); self.run_kit(0,124,0)
    def test_skipped_test(self):
        self.bin.write_text("#!/bin/sh\nprintf '%s\\n' '--- SKIP: TestFixture (0.00s)' PASS\n"); self.write_manifest(); self.run_kit(0,124,0)
    def test_test_failure(self):
        self.bin.write_text('#!/bin/sh\nexit 7\n'); self.write_manifest(); self.run_kit(0,7,0)

if __name__ == '__main__': unittest.main(verbosity=2)
