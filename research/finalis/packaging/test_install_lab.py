import hashlib,importlib.util,pathlib,tempfile,unittest
s=importlib.util.spec_from_file_location('installer',pathlib.Path(__file__).with_name('INSTALL-LAB.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class Installer(unittest.TestCase):
 def test_no_overwrite_and_manifest(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);src=p/'source';src.mkdir();f=src/'sample';f.write_bytes(b'public sample');(src/'SHA256SUMS.txt').write_text(hashlib.sha256(f.read_bytes()).hexdigest()+'  sample\n');out=p/'install';m.install(src,out);self.assertEqual((out/'sample').read_bytes(),f.read_bytes())
   with self.assertRaises(ValueError):m.install(src,out)
   f.write_bytes(b'tampered');other=p/'bad'
   with self.assertRaises(ValueError):m.install(src,other)
   self.assertFalse(other.exists());self.assertEqual((out/'sample').read_bytes(),b'public sample')
if __name__=='__main__':unittest.main()
