import unittest
from verify_windows_inspection_log import EXACT, assess

class InspectorLogTests(unittest.TestCase):
    def setUp(self):
        self.log=''.join('--- PASS: '+n+' (0.00s)\n' for n in EXACT)+'PASS\n'
    def test_exact(self):
        r=assess(self.log,0);self.assertEqual(r['status'],'PASS');self.assertEqual(r['passed'],list(EXACT));self.assertFalse(r['production_approval'])
    def test_missing_subtest(self):
        self.assertEqual(assess(self.log.replace('--- PASS: TestInspectStableFile/complete (0.00s)\n',''),0)['status'],'FAIL')
    def test_skipped(self):
        self.assertEqual(assess(self.log.replace('PASS: TestWindowsInspectionReparseLeaf','SKIP: TestWindowsInspectionReparseLeaf'),0)['status'],'INCOMPLETE')
    def test_duplicate(self):
        self.assertEqual(assess(self.log+'--- PASS: '+EXACT[0]+' (0.00s)\n',0)['status'],'FAIL')
    def test_unexpected(self):
        self.assertEqual(assess(self.log+'--- PASS: TestOther (0.00s)\n',0)['status'],'FAIL')
    def test_exit_and_terminal(self):
        self.assertEqual(assess(self.log,1)['status'],'FAIL');self.assertEqual(assess(self.log+'PASS\n',0)['status'],'FAIL');self.assertEqual(assess(self.log+'FAIL\n',0)['status'],'FAIL')
    def test_no_tests(self):
        self.assertEqual(assess('PASS\n',0)['status'],'FAIL')
    def test_failed(self):
        self.assertEqual(assess(self.log.replace('PASS: TestWindowsInspectionSharing','FAIL: TestWindowsInspectionSharing'),0)['status'],'FAIL')

if __name__=='__main__':unittest.main()
