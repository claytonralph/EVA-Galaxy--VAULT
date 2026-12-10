import unittest
from audit_release_isolation import violations, MODULE

class IsolationTests(unittest.TestCase):
    def test_allowed_standard(self):
        self.assertEqual(violations('vault',{'crypto/aes',MODULE+'/internal/credential'}),[])
    def test_direct_nx2(self):
        p=MODULE+'/research/nexus2'; self.assertEqual(violations('vault',{p}),[p])
    def test_indirect_codec(self):
        p='github.com/klauspost/compress/zstd'; self.assertEqual(violations('vault-prototype',{p}),[p])
    def test_recovery_monolith_exception(self):
        p=MODULE+'/research/monolith'; self.assertEqual(violations('vault-recovery-lab',{p}),[])
        self.assertEqual(violations('vault',{p}),[p])
    def test_recovery_cannot_import_nx2(self):
        p=MODULE+'/research/nexus2';self.assertEqual(violations('vault-recovery-lab',{p}),[p])
    def test_unknown_command(self):
        self.assertTrue(violations('new-command',set()))
    def test_research_subpackage(self):
        p=MODULE+'/research/monolith/extra';self.assertEqual(violations('vault-recovery-lab',{p}),[p])

if __name__=='__main__':unittest.main()
