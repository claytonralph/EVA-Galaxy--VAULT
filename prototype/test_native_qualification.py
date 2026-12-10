import unittest
import os
from unittest.mock import patch
import pathlib
import tempfile
import json
import zipfile
from native_qualification import assess_go, assess_gui, verify_package, digest, finish_report, expected_platform, qualification_env

class EvidenceTests(unittest.TestCase):
    def test_backend_plan_matches_full_runner(self):
        import native_qualification as q
        plan = pathlib.Path(__file__).resolve().parents[1] / 'cmd' / 'vault-qualify' / 'test-plan.json'
        if not plan.is_file():
            plan = pathlib.Path(__file__).resolve().parent / 'backend-test-plan.json'
        actual = json.loads(plan.read_text(encoding='utf-8'))
        expected = {host: {'guardian': q.GUARDIAN_COMMON + (['TestWindowsRenameCandidate'] if host == 'Windows' else q.GUARDIAN_PUBLICATION), 'nx2': q.COMMON + cases} for host, cases in q.OS_TESTS.items()}
        self.assertEqual(actual, expected)

    def test_qualification_environment(self):
        with patch.dict(os.environ, {"EVA_RECOVERY_CHILD":"1", "VAULT_E2E_PHASE":"open", "nx2_vectors_dir":"export", "DISPLAY":":99"}, clear=True):
            self.assertEqual(qualification_env(), {"DISPLAY":":99"})

    def test_exact_go_outcomes(self):
        good='=== RUN   TestA\n--- PASS: TestA (0.01s)\nPASS\n'
        self.assertEqual(assess_go(good,['TestA'],0)['status'],'PASS')
        for log,required,code in [('PASS\n',['TestA'],0),(good,['TestB'],0),(good,['TestA'],1),(good+good,['TestA'],0),(good+'PASS\n',['TestA'],0),('--- PASS: TestB (0s)\n'+good,['TestA'],0),('--- PASS: TestA/sub (0s)\nPASS\n',['TestA'],0)]:
            self.assertEqual(assess_go(log,required,code)['status'],'FAIL')
        skip='--- PASS: TestA (0s)\n    --- SKIP: TestA/sub (0s)\nPASS\n'
        self.assertEqual(assess_go(skip,['TestA'],0)['status'],'INCOMPLETE')
    def test_exact_gui_outcomes(self):
        good='test_x (__main__.DesktopIntegration.test_x) ... ok\n\nRan 1 test in 0.1s\n\nOK\n'
        self.assertEqual(assess_gui(good,['test_x'],0)['status'],'PASS')
        self.assertEqual(assess_gui('Ran 0 tests\nOK\n',['test_x'],0)['status'],'FAIL')
        self.assertEqual(assess_gui(good,['test_x','test_y'],0)['status'],'FAIL')
        self.assertEqual(assess_gui(good.replace('... ok',"... skipped 'not supported'").replace('OK','OK (skipped=1)'),['test_x'],0)['status'],'INCOMPLETE')
        self.assertEqual(assess_gui(good.replace('OK','OK (skipped=1)'),['test_x'],0)['status'],'FAIL')
        skip=good.replace('... ok',"... skipped 'not supported'")
        self.assertEqual(assess_gui(skip,['test_x'],0)['status'],'FAIL')
        self.assertEqual(assess_gui(skip.replace('OK','OK (skipped=2)'),['test_x'],0)['status'],'FAIL')
        self.assertEqual(assess_gui(good,['test_x'],1)['status'],'FAIL')
        self.assertEqual(assess_gui(good.replace('Ran 1','Ran 2'),['test_x'],0)['status'],'FAIL')
        self.assertEqual(assess_gui(good.replace('Ran 1','test_y (__main__.DesktopIntegration.test_y) ... ok\nRan 2'),['test_x'],0)['status'],'FAIL')
    def test_package_preflight(self):
        with tempfile.TemporaryDirectory() as d:
            base=pathlib.Path(d)
            names=['desktop.py','test_desktop.py','native_qualification.py','guardian-native.test','nx2-native.test','vault','vault-prototype','vault-recovery-lab','vault-trinity-lab.test','VERIFICATION.json']
            for name in names: (base/name).write_text('fixture')
            (base/'VERIFICATION.json').write_text(json.dumps({'synthetic_only':True,'production_ready':False,'nx2_operational_route_enabled':False,'commit':'a'*40}))
            manifest=base/'SHA256SUMS.txt'
            original=''.join(digest(base/n)+'  '+n+'\n' for n in names)
            manifest.write_text(original)
            self.assertEqual(verify_package(base,'')['entries'],len(names))
            for bad in [original+'a'*64+'  ../outside\n',original+original.splitlines()[0]+'\n',original.replace('  vault\n','  missing\n')]:
                manifest.write_text(bad)
                with self.assertRaises(ValueError): verify_package(base,'')
            manifest.write_text(original)
            extra=base/'unlisted.py';extra.write_text('fixture')
            with self.assertRaises(ValueError): verify_package(base,'')
            extra.unlink()
            (base/'vault').write_text('tampered')
            with self.assertRaises(ValueError): verify_package(base,'')
    def test_evidence_zip_and_platform(self):
        self.assertEqual(expected_platform('Linux','x86_64'),'Linux-x64')
        with self.assertRaises(ValueError): expected_platform('Linux','unknown')
        with tempfile.TemporaryDirectory() as d:
            out=pathlib.Path(d)/'evidence';out.mkdir();(out/'test.log').write_text('failed evidence')
            self.assertEqual(finish_report(out,{'status':'FAIL'},True),1)
            with zipfile.ZipFile(out.with_suffix('.zip')) as z:
                self.assertEqual(set(z.namelist()),{'report.json','test.log'})
                self.assertEqual(json.loads(z.read('report.json'))['status'],'FAIL')
if __name__ == '__main__': unittest.main()
