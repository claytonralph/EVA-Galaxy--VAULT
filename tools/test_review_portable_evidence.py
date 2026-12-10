"""Bounded synthetic evidence replay, plus independent log and scope mutations."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
from review_native_evidence import replay
from review_portable_evidence import CODEC, evaluate, runtime_check
from verify_windows_inspection_log import EXACT, assess

class PortableReviewTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.path=Path(temp.name)/'evidence.zip'
        self.target='Linux-x64';self.metadata={'commit':'a'*40};self.hashes={'desktop.py':'b'*64}
        self.logs={'guardian':'--- PASS: TestA (0s)\nPASS\n','nx2':'--- PASS: TestB (0s)\nPASS\n','desktop':'test_x (__main__.Test.test_x) ... ok\nRan 1 test in 0.1s\nOK\n'}
        plans={'guardian':['TestA'],'nx2':['TestB'],'desktop':['test_x']}
        app={'metadata':self.metadata,'manifest_sha256':'c'*64,'entries':5,'goos':'linux','goarch':'amd64','host':'Linux','full':self.hashes,'bundled':{},'plans':plans}
        self.ref={'schema':1,'target':self.target,'kit_sha256':'d'*64,'kit_manifest':'e'*64,'application':{'targets':{self.target:app}},'codec_exact':sorted([*CODEC,'TestReplayArchiveVectors/demo.egvx']),'production_approval':False}
        self.report={'schema':2,'production_approval':False,'synthetic_only':True,'native_target':self.target,'machine':'x86_64','platform':'Linux-test','python':'3.13.18 (test)','sha256':self.hashes,'package_integrity':{'metadata':self.metadata,'manifest_sha256':'c'*64,'entries':5,'execution_sha256':self.hashes},'status':'PASS','tests':{k:replay(v,plans[k],0,k=='desktop') for k,v in self.logs.items()}}
        self.runtime={'python':self.report['python'],'machine':'x86_64','tk':'9.0.4','ssl':'OpenSSL 3.5.10','paths':['/tmp/python/lib/tkinter/__init__.py','/tmp/python/lib/tcl9.0','/tmp/python/lib/tk9.0']}
        self.summary={'runtime_exit':0,'application_exit':0,'codec_exit':0,'postflight_exit':0,'synthetic_only':True,'production_approval':False,'kit_manifest':'e'*64}
        self.codec=''.join('--- PASS: '+n+' (0s)\n' for n in self.ref['codec_exact'])+'PASS\n'
    def make(self, replace=None, omit=(), extra=None):
        data={'summary.json':json.dumps(self.summary),'runtime.log':json.dumps(self.runtime),'application-console.log':'','postflight.log':'','portable-codec.log':self.codec,'application/report.json':json.dumps(self.report),**{'application/'+k+'.log':v for k,v in self.logs.items()}}
        data.update(replace or {})
        for n in omit:data.pop(n,None)
        if extra:data.update(extra)
        with zipfile.ZipFile(self.path,'w') as z:
            for k,v in data.items():z.writestr(k,v)
    def test_pass_is_not_approval(self):
        self.make();r=evaluate(self.path,self.ref);self.assertEqual(r['status'],'CONSISTENT_PORTABLE_PASS');self.assertFalse(r['native_attestation']);self.assertFalse(r['production_approval'])
    def test_stale_kit(self):
        self.summary['kit_manifest']='f'*64;self.make()
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_nonzero_stage(self):
        self.summary['postflight_exit']=1;self.make();self.assertEqual(evaluate(self.path,self.ref)['status'],'REPORTED_FAILURE_UNQUALIFIED')
    def test_boolean_exit_refused(self):
        self.summary['codec_exit']=False;self.make()
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_missing_evidence(self):
        self.make(omit=('postflight.log',))
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_unexpected_member(self):
        self.make(extra={'../bad':'x'})
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_missing_vector(self):
        self.make({'portable-codec.log':self.codec.replace('--- PASS: TestReplayArchiveVectors/demo.egvx (0s)\n','')})
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_duplicate_codec_pass(self):
        self.make({'portable-codec.log':self.codec+'PASS\n'})
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_wrong_runtime_path(self):
        self.runtime['paths'][1]='/usr/lib/tcl9.0';self.make()
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_wrong_runtime_machine(self):
        self.runtime['machine']='aarch64';self.make()
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_gate_claim_refused(self):
        self.summary['production_approval']=True;self.make()
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_application_log_mutation(self):
        self.make({'application/desktop.log':'OK\n'})
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_windows_tk86_runtime(self):
        r=copy.deepcopy(self.runtime);r.update(machine='AMD64',tk='8.6.17',paths=[r'C:\Vault\Runtime\Lib\tkinter\__init__.py',r'C:\Vault\Runtime\tcl\tcl8.6',r'C:\Vault\Runtime\tcl\tk8.6']);report=dict(self.report,machine='AMD64')
        self.assertEqual(runtime_check(json.dumps(r).encode(),'Windows-x64',report)['tk'],'8.6.17')
        r['tk']='9.0.4'
        with self.assertRaises(ValueError):runtime_check(json.dumps(r).encode(),'Windows-x64',report)

class WindowsInspectorReviewTests(unittest.TestCase):
    # Reuse the small evidence fixture, not a purported native run.
    def setUp(self):
        PortableReviewTests.setUp(self)
        old=self.target;self.target='Windows-x64';app=self.ref['application']['targets'].pop(old)
        app['goos']='windows';app['host']='Windows';self.ref['application']['targets'][self.target]=app
        self.ref.update(target=self.target,schema=2,inspector_exact=list(EXACT),inspector_sha256='1'*64,outer_manifest_entries=3481)
        self.report.update(native_target=self.target,machine='AMD64',platform='Windows-test')
        self.runtime.update(machine='AMD64',tk='8.6.17',paths=[r'C:\Vault\Runtime\Lib\tkinter\__init__.py',r'C:\Vault\Runtime\tcl\tcl8.6',r'C:\Vault\Runtime\tcl\tk8.6'])
        self.summary.update(inspector_exit=0,inspector_log_exit=0)
        self.inspector=''.join('--- PASS: '+n+' (0.00s)\n' for n in EXACT)+'PASS\n'
    def make(self, replace=None, omit=(), extra=None):
        data={'inspector.log':self.inspector,'inspector-review.log':json.dumps(assess(self.inspector,0)), 'postflight.log':'Verified 3481 candidate package files.\r\n'.encode('utf-16')}
        data.update(replace or {})
        PortableReviewTests.make(self,data,omit,extra)
    def test_inspector_pass(self):
        self.make();r=evaluate(self.path,self.ref);self.assertEqual(r['inspector_named_passes'],len(EXACT));self.assertFalse(r['production_approval'])
    def test_inspector_missing_log(self):
        self.make(omit=('inspector.log',))
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_inspector_forged_review(self):
        self.make({'inspector-review.log':json.dumps({'status':'PASS'})})
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_inspector_missing_result(self):
        self.inspector=self.inspector.replace('--- PASS: '+EXACT[0]+' (0.00s)\n','');self.make()
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_inspector_skip_not_success(self):
        self.inspector=self.inspector.replace('PASS: TestWindowsInspectionReparseLeaf','SKIP: TestWindowsInspectionReparseLeaf');self.make()
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
        self.summary['inspector_log_exit']=2;self.make();self.assertEqual(evaluate(self.path,self.ref)['status'],'REPORTED_FAILURE_UNQUALIFIED')
    def test_inspector_wrong_postflight_count(self):
        self.make({'postflight.log':'Verified 1 candidate package files.'})
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_inspector_missing_postflight_count(self):
        self.make({'postflight.log':''})
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)
    def test_inspector_legacy_summary_refused(self):
        self.summary.pop('inspector_exit');self.summary.pop('inspector_log_exit');self.make()
        with self.assertRaises(ValueError):evaluate(self.path,self.ref)

if __name__=='__main__':unittest.main()
