"""Synthetic wrapper evidence and actual child reviewers, never native claims."""
import copy,json,tempfile,unittest,zipfile
from pathlib import Path
from review_combined_windows_evidence import APP,SEC,evaluate
import test_review_portable_evidence as p
import test_review_security_evidence as s

class CombinedTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.path=Path(t.name)/'combined.zip'
        self.a=p.WindowsInspectorReviewTests();self.a.setUp();self.addCleanup(self.a.doCleanups);self.a.make()
        self.s=s.ReviewSecurityEvidence();self.s.setUp();self.addCleanup(self.s.doCleanups)
        self.s.e.update({'target.txt':'windows-amd64\n','manifest-hash.txt':'2'*64+'\n','preflight.log':'Verified 2 kit files.\n','postflight.log':'Verified 2 kit files.\n'})
        self.ref=dict(schema=1,combined_sha256='f'*64,input_hashes={APP:self.a.ref['kit_sha256'],SEC:self.s.ref['kit_sha256']},application=self.a.ref,security=self.s.ref,production_approval=False)
        self.summary=dict(production_approval=False,synthetic_only=True,input_hashes=copy.deepcopy(self.ref['input_hashes']),preflight_exit=0,application_exit=0,security_exit=0,application_evidence_count=1,security_evidence_count=1,error=None)
        self.an='VAULT-WINDOWS-PORTABLE-RESULTS-example.zip';self.sn='VAULT-XI-VII-WINDOWS-RESULTS-example.zip'
    def make(self,omit=(),extra=None):
        d={'summary.json':json.dumps(self.summary),'application-console.log':'','security-console.log':'',self.an:self.a.path.read_bytes(),self.sn:self.s.zip().read_bytes()}
        for n in omit:d.pop(n)
        d.update(extra or {})
        with zipfile.ZipFile(self.path,'w') as z:
            for k,v in d.items():z.writestr(k,v)
    def reject(self):
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_exact(self):
        self.make();r=evaluate(self.path,self.ref);self.assertEqual(r['status'],'CONSISTENT_COMBINED_WINDOWS_PASS');self.assertEqual(r['security']['named_passes'],146);self.assertFalse(r['native_attestation'])
    def test_missing_child(self):self.make(omit=(self.an,));self.reject()
    def test_stale_input(self):self.summary['input_hashes'][APP]='0'*64;self.make();self.reject()
    def test_duplicate_child(self):self.make(extra={'VAULT-WINDOWS-PORTABLE-RESULTS-second.zip':self.a.path.read_bytes()});self.reject()
    def test_approval_claim(self):self.summary['production_approval']=True;self.make();self.reject()
    def test_boolean_exit(self):self.summary['security_exit']=False;self.make();self.reject()
    def test_unexpected_path(self):self.make(extra={'../bad':'x'});self.reject()
    def test_failure_retained(self):
        self.summary.update(application_exit=1,application_evidence_count=0,error='failed');self.make(omit=(self.an,));self.assertEqual(evaluate(self.path,self.ref)['status'],'REPORTED_FAILURE_UNQUALIFIED')
    def test_failed_inner(self):self.s.e['exit.txt']='1\n';self.s.e['status.txt']='preflight=0\ntests=1\npostflight=0\n';self.make();self.reject()
    def test_forged_test_output(self):self.s.e['qualification.log']='PASS\n';self.make();self.reject()
    def test_missing_console(self):self.make(omit=('security-console.log',));self.reject()
    def test_wrong_child_reference(self):self.ref['application']['target']='Linux-x64';self.make();self.reject()
if __name__=='__main__':unittest.main(verbosity=2)
