import os, pathlib, tempfile, unittest, subprocess, shutil, secrets
from unittest.mock import patch
from eva_vault import Client, VaultError
class Staging(unittest.TestCase):
    def test_original_path_replacement_after_verification(self):
        source=pathlib.Path(os.environ['VAULT_ENGINE'])
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td); original=root/source.name; shutil.copy2(source,original)
            c=Client(original,acknowledge_experimental=True)
            real_run=subprocess.run
            def replace(args,*a,**kw):
                self.assertNotEqual(pathlib.Path(args[0]),original)
                original.write_bytes(b'synthetic invalid engine replacement')
                return real_run(args,*a,**kw)
            with patch('eva_vault.subprocess.run',side_effect=replace):
                report=c.run('identity-create',identity_file=root/'private.egvi',unlock=secrets.token_urlsafe(24))
            self.assertTrue((root/'private.egvi').is_file())
            self.assertIn('identity',report)
            with self.assertRaises(VaultError):c.run('identity-open',identity_file=root/'private.egvi',unlock=secrets.token_urlsafe(24))
