import copy
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
import warnings
from review_native_evidence import review, replay, json_read, zip_entries, manifest, generate_reference

class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'evidence.zip'
        self.logs={'guardian.log':'--- PASS: TestA (0.01s)\nPASS\n','nx2.log':'--- PASS: TestB (0.01s)\nPASS\n'}
        self.target={'metadata':{'commit':'a'*40},'manifest_sha256':'b'*64,'entries':5,'goos':'linux','goarch':'amd64','host':'Linux','backend':{'vault-qualify':'c'*64},'plans':{'guardian':['TestA'],'nx2':['TestB'],'desktop':['test_x']},'full':{'desktop.py':'d'*64},'bundled':{}}
        self.ref={'targets':{'Linux-x64':self.target}}
        self.report={'schema':1,'scope':'selected-native-backend-only','desktop_qualified':False,'production_approval':False,'synthetic_only':True,'native_target':'Linux-x64','goos':'linux','goarch':'amd64','metadata':self.target['metadata'],'manifest_sha256':self.target['manifest_sha256'],'manifest_entries':5,'execution_sha256':self.target['backend'],'status':'PASS','tests':{n:replay(self.logs[n+'.log'],self.target['plans'][n],0) for n in ('guardian','nx2')}}
    def make(self, report=None, logs=None, extra=None):
        with zipfile.ZipFile(self.path,'w') as z:
            z.writestr('report.json',json.dumps(self.report if report is None else report))
            for k,v in (self.logs if logs is None else logs).items(): z.writestr(k,v)
            if extra: z.writestr(*extra)
    def check(self): return review(self.path,self.ref,'Linux-x64')
    def test_pass_is_consistency_not_approval(self):
        self.make(); r=self.check(); self.assertEqual(r['status'],'CONSISTENT_SELECTED_PASS'); self.assertFalse(r['production_approval']); self.assertFalse(r['native_attestation'])
    def test_changed_log(self):
        self.make(logs={**self.logs,'guardian.log':'PASS\n'})
        with self.assertRaises(ValueError): self.check()
    def test_stale_commit(self):
        r=copy.deepcopy(self.report);r['metadata']['commit']='e'*40;self.make(r)
        with self.assertRaises(ValueError): self.check()
    def test_changed_manifest_or_hash(self):
        for field,value in [('manifest_sha256','x'*64),('execution_sha256',{}),('manifest_entries',6)]:
            with self.subTest(field=field):
                self.make({**self.report,field:value})
                with self.assertRaises(ValueError): self.check()
    def test_wrong_target_or_arch(self):
        for field,value in [('native_target','Windows-x64'),('goarch','arm64'),('goos','windows')]:
            with self.subTest(field=field):
                self.make({**self.report,field:value})
                with self.assertRaises(ValueError): self.check()
    def test_gate_claim(self):
        for field,value in [('production_approval',True),('synthetic_only',False),('desktop_qualified',True)]:
            with self.subTest(field=field):
                self.make({**self.report,field:value})
                with self.assertRaises(ValueError): self.check()
    def test_missing_and_unexpected_member(self):
        self.make(logs={'guardian.log':self.logs['guardian.log']})
        with self.assertRaises(ValueError): self.check()
        for n in ('../outside','extra.log','REPORT.JSON'):
            self.make(extra=(n,'x'))
            with self.assertRaises(ValueError): self.check()
    def test_duplicate_json_and_manifest(self):
        with self.assertRaises(ValueError): json_read(b'{"status":"FAIL","status":"PASS"}')
        with self.assertRaises(ValueError): manifest(('a'*64+'  x\n'+'b'*64+'  X\n').encode())
    def test_symlink_zip(self):
        zi=zipfile.ZipInfo('link');zi.create_system=3;zi.external_attr=0o120777<<16
        with zipfile.ZipFile(self.path,'w') as z: z.writestr(zi,'outside')
        with self.assertRaises(ValueError): self.check()
    def test_unexpected_and_orphan_tests(self):
        for log in ('--- PASS: TestA (0s)\n--- PASS: TestOther (0s)\nPASS\n','--- PASS: TestA/sub (0s)\nPASS\n'):
            with self.assertRaises(ValueError): replay(log,['TestA'],0)
    def test_duplicate_terminal_and_test(self):
        log=self.logs['guardian.log'];self.assertEqual(replay(log+'PASS\n',['TestA'],0)['status'],'FAIL');self.assertEqual(replay(log+log,['TestA'],0)['status'],'FAIL')
    def test_skipped_and_failed_unqualified(self):
        for state,terminal,code,want in [('SKIP','PASS',0,'INCOMPLETE'),('FAIL','FAIL',1,'FAIL')]:
            log=f'--- {state}: TestA (0s)\n{terminal}\n';r=copy.deepcopy(self.report);r['tests']['guardian']=replay(log,['TestA'],code);r['status']=want
            self.make(r,{**self.logs,'guardian.log':log});self.assertEqual(self.check()['status'],'CONSISTENT_UNQUALIFIED_'+want)
    def test_preflight_failure_is_not_qualification(self):
        self.make({**self.report,'error':'wrong system','status':'FAIL'},{});self.assertEqual(self.check()['status'],'PREFLIGHT_OR_RUN_FAILURE_UNQUALIFIED')
    def test_gui_count(self):
        log='test_x (__main__.Test.test_x) ... ok\nRan 1 test in 0.1s\nOK\n';self.assertEqual(replay(log,['test_x'],0,True)['status'],'PASS');self.assertEqual(replay(log.replace('Ran 1','Ran 2'),['test_x'],0,True)['status'],'FAIL')
    def test_gui_skip_summary_consistency(self):
        log='test_x (__main__.Test.test_x) ... ok\nRan 1 test in 0.1s\nOK\n'
        self.assertEqual(replay(log.replace('OK','OK (skipped=1)'),['test_x'],0,True)['status'],'FAIL')
        skip=log.replace('... ok',"... skipped 'not supported'")
        self.assertEqual(replay(skip,['test_x'],0,True)['status'],'FAIL')
        self.assertEqual(replay(skip.replace('OK','OK (skipped=2)'),['test_x'],0,True)['status'],'FAIL')
        self.assertEqual(replay(skip.replace('OK','OK (skipped=1)'),['test_x'],0,True)['status'],'INCOMPLETE')
    def test_reference_rejects_wrong_digest(self):
        self.make()
        with self.assertRaisesRegex(ValueError,'distribution digest'): generate_reference(self.path,'a'*64)
    def test_bound_report_size(self):
        with zipfile.ZipFile(self.path,'w',compression=zipfile.ZIP_DEFLATED) as z: z.writestr('report.json',b'x'*(1024*1024+1))
        with self.assertRaisesRegex(ValueError,'exceeds limit'): self.check()

if __name__=='__main__': unittest.main()
