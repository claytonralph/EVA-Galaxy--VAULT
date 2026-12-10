import json,tempfile,unittest,tarfile
from pathlib import Path
from strip_legacy_linux_runtime import strip,build,REDIRECT
from refresh_portable_identity_kit import write_manifest,verify_tree
from review_native_evidence import file_digest

class LegacyRemoval(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)/'kit';self.root.mkdir()
        for n in ('Application/runtime/bin/python3.13','Application/runtime/lib/libtk8.6.so','Application/START-VAULT-LOCAL-RUNTIME.sh','Application/START-VAULT.sh','Application/README.md','Application/vault','Codec/nx2-portable.test','Runtime.tar.gz','README.md','PORTABLE.sh'):
            p=self.root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(n)
        (self.root/'TARGET.txt').write_text('Linux/x86_64\n');self.app=self.root/'Application';self.md={'platform':'Linux-x64','synthetic_only':True,'production_ready':False,'nx2_operational_route_enabled':False,'public_identity_lab':True,'qualification_uses_bundled_runtime':True,'commit':'a'*40};self.prov={'application_source':'a'*40,'runtime_sha256':file_digest(self.root/'Runtime.tar.gz'),'codec_sha256':file_digest(self.root/'Codec/nx2-portable.test'),'production_approval':False};self.seal()
    def seal(self):
        (self.app/'VERIFICATION.json').write_text(json.dumps(self.md));write_manifest(self.app);self.prov['application_manifest']=file_digest(self.app/'SHA256SUMS.txt');(self.root/'SOURCE-PROVENANCE.json').write_text(json.dumps(self.prov));write_manifest(self.root)
    def test_strip(self):
        before=verify_tree(self.root);r=strip(self.root);after=verify_tree(self.root);self.assertEqual(r['removed_files'],3);self.assertFalse((self.app/'runtime').exists());self.assertEqual((self.app/'START-VAULT.sh').read_text(),REDIRECT);self.assertEqual(before['Runtime.tar.gz'],after['Runtime.tar.gz']);self.assertEqual(before['Application/vault'],after['Application/vault']);self.assertEqual(before['Codec/nx2-portable.test'],after['Codec/nx2-portable.test']);self.assertFalse(json.loads((self.app/'VERIFICATION.json').read_text())['qualification_uses_bundled_runtime']);verify_tree(self.app)
    def test_tampered(self):
        (self.app/'vault').write_text('changed')
        with self.assertRaises(ValueError):strip(self.root)
    def test_production_gate(self):
        self.md['production_ready']=True;self.seal()
        with self.assertRaises(ValueError):strip(self.root)
        self.assertTrue((self.app/'runtime').exists())
    def test_wrong_runtime_provenance(self):
        self.prov['runtime_sha256']='0'*64;self.seal()
        with self.assertRaises(ValueError):strip(self.root)
    def test_wrong_target(self):
        (self.root/'TARGET.txt').write_text('Darwin/arm64');write_manifest(self.root)
        with self.assertRaises(ValueError):strip(self.root)
    def test_repeat_refused(self):
        strip(self.root)
        with self.assertRaises(ValueError):strip(self.root)
    def test_untrusted_outer(self):
        p=Path(self.tmp.name)/'input.tar.gz';p.write_bytes(b'fake');out=Path(self.tmp.name)/'out.tar.gz'
        with self.assertRaises(ValueError):build(p,'0'*64,out)
        self.assertFalse(out.exists())
    def test_archive_roundtrip(self):
        p=Path(self.tmp.name)/'input.tar.gz';out=Path(self.tmp.name)/'out.tar.gz'
        with tarfile.open(p,'w:gz') as t:
            for n in verify_tree(self.root):t.add(self.root/n,arcname=n,recursive=False)
        r=build(p,file_digest(p),out);self.assertEqual(r['removed_files'],3);self.assertEqual(r['sha256'],file_digest(out));self.assertFalse(r['production_approval'])
if __name__=='__main__':unittest.main()
