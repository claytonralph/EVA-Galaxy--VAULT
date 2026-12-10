#!/usr/bin/env python3
import gzip, io, pathlib, tarfile, tempfile, unittest, zipfile
from review_security_evidence import evaluate, expected_plan, reference
from review_native_evidence import digest, file_digest

ROOT=pathlib.Path(__file__).resolve().parents[1]
PLAN=(ROOT/'packaging/titanium-xi-security/EXPECTED-TESTS.txt').read_bytes()

class ReviewSecurityEvidence(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.files=['a','b']; self.plan=expected_plan(PLAN)
        self.ref=dict(schema=1,kit_sha256='1'*64,manifest_sha256='2'*64,files=self.files,expected=self.plan,production_approval=False)
        self.e={'preflight.log':'a: OK\nb: OK\n','postflight.log':'a: OK\nb: OK\n','qualification.log':''.join('--- PASS: '+n+' (0.00s)\n' for n in self.plan)+'PASS\n','exit.txt':'0\n','target.txt':'linux-amd64\n','status.txt':'preflight=0\ntests=0\npostflight=0\n','manifest-hash.txt':'2'*64+'  SHA256SUMS.txt\n'}
    def zip(self):
        p=self.root/'e.zip'
        with zipfile.ZipFile(p,'w') as z:
            for k,v in self.e.items():z.writestr(k,v)
        return p
    def reject(self):
        with self.assertRaises((ValueError, KeyError)):evaluate(self.zip(),self.ref,'linux-amd64')
    def test_exact(self):self.assertEqual(evaluate(self.zip(),self.ref,'linux-amd64')['named_passes'],146)
    def test_missing(self):self.e['qualification.log']='PASS\n';self.reject()
    def test_duplicate(self):self.e['qualification.log']=self.e['qualification.log'].splitlines()[0]+'\n'+self.e['qualification.log'];self.reject()
    def test_unexpected(self):self.e['qualification.log']=self.e['qualification.log'].replace('PASS\n','--- PASS: TestOther (0.00s)\nPASS\n');self.reject()
    def test_skip(self):self.e['qualification.log']=self.e['qualification.log'].replace('--- PASS:','--- SKIP:',1);self.reject()
    def test_terminal(self):self.e['qualification.log']+='PASS\n';self.reject()
    def test_manifest(self):self.e['manifest-hash.txt']='3'*64+'  SHA256SUMS.txt\n';self.reject()
    def test_postflight(self):self.e['postflight.log']='a: OK\n';self.reject()
    def test_target(self):self.e['target.txt']='darwin-amd64\n';self.reject()
    def test_exit_mismatch(self):self.e['exit.txt']='7\n';self.reject()
    def test_nonzero(self):
        self.e['status.txt']='preflight=0\ntests=124\npostflight=0\n';self.e['exit.txt']='124\n';self.assertEqual(evaluate(self.zip(),self.ref,'linux-amd64')['status'],'REPORTED_FAILURE_UNQUALIFIED')
    def test_unknown_member(self):self.e['unexpected.txt']='x';self.reject()
    def test_windows_utf16(self):
        self.e.update({'target.txt':'windows-amd64\r\n','manifest-hash.txt':'2'*64+'\r\n','preflight.log':'Verified 2 kit files.\r\n','postflight.log':'Verified 2 kit files.\r\n'})
        p=self.root/'windows.zip'
        with zipfile.ZipFile(p,'w') as z:
            for k,v in self.e.items():z.writestr(k,v.encode('utf-16') if 'flight' in k else v)
        self.assertEqual(evaluate(p,self.ref,'windows-amd64')['status'],'CONSISTENT_SECURITY_PASS')
    def test_tar(self):
        p=self.root/'e.tar.gz'
        with tarfile.open(p,'w:gz') as t:
            for k,v in self.e.items():
                b=v.encode();i=tarfile.TarInfo(k);i.size=len(b);t.addfile(i,io.BytesIO(b))
        self.assertEqual(evaluate(p,self.ref,'linux-amd64')['status'],'CONSISTENT_SECURITY_PASS')
    def test_tar_duplicate(self):
        p=self.root/'e.tar.gz'
        with tarfile.open(p,'w:gz') as t:
            for k,v in list(self.e.items())+[('exit.txt','0\n')]:
                b=v.encode();i=tarfile.TarInfo(k);i.size=len(b);t.addfile(i,io.BytesIO(b))
        with self.assertRaises(ValueError):evaluate(p,self.ref,'linux-amd64')
    def test_tar_symlink(self):
        p=self.root/'e.tar.gz'
        with tarfile.open(p,'w:gz') as t:
            i=tarfile.TarInfo('exit.txt');i.type=tarfile.SYMTYPE;i.linkname='/etc/passwd';t.addfile(i)
        with self.assertRaises(ValueError):evaluate(p,self.ref,'linux-amd64')
    def test_reference(self):
        p=self.root/'kit.zip';files={'EXPECTED-TESTS.txt':PLAN,**{'nx2-security-'+t+'.test'+('.exe' if t.startswith('windows') else ''):b'fixture' for t in ('linux-amd64','darwin-amd64','darwin-arm64','windows-amd64')}}
        with zipfile.ZipFile(p,'w') as z:
            for k,v in files.items():z.writestr(k,v)
            z.writestr('SHA256SUMS.txt',''.join(digest(v)+'  '+k+'\n' for k,v in sorted(files.items())))
        self.assertEqual(reference(p,file_digest(p))['expected'],self.plan)
        with self.assertRaises(ValueError):reference(p,'0'*64)

if __name__=='__main__':unittest.main(verbosity=2)
