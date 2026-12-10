import unittest
from audit_titanium_distribution import parse_info, MODULE

class InfoTests(unittest.TestCase):
    def setUp(self):
        self.valid=f'vault: go1.27.4\n\tpath\t{MODULE}/cmd/vault\n\tmod\t{MODULE}\t(devel)\n\tbuild\t-trimpath=true\n\tbuild\tCGO_ENABLED=0\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=amd64\n'
    def test_correct(self):
        self.assertEqual(parse_info(self.valid,'vault','Linux-x64',{})['package'],MODULE+'/cmd/vault')
    def test_wrong_version(self):
        with self.assertRaises(ValueError): parse_info(self.valid.replace('go1.27.4','go1.27.3'),'vault','Linux-x64',{})
    def test_wrong_architecture(self):
        with self.assertRaises(ValueError): parse_info(self.valid.replace('GOARCH=amd64','GOARCH=arm64'),'vault','Linux-x64',{})
    def test_wrong_dependency(self):
        with self.assertRaises(ValueError): parse_info(self.valid+'\tdep\tx/y\tv1.0.0\th1:bad\n','vault','Linux-x64',{})
    def test_duplicate_build_setting(self):
        with self.assertRaises(ValueError): parse_info(self.valid+'\tbuild\tGOOS=linux\n','vault','Linux-x64',{})
    def test_wrong_entrypoint(self):
        with self.assertRaises(ValueError): parse_info(self.valid,'vault-prototype','Linux-x64',{})
    def test_correct_pinned_dep(self):
        self.assertEqual(parse_info(self.valid+'\tdep\tx/y\tv1.0.0\th1:ok\n','vault','Linux-x64',{('x/y','v1.0.0'):'h1:ok'})['dependencies']['x/y']['version'],'v1.0.0')
if __name__=='__main__':unittest.main(verbosity=2)
