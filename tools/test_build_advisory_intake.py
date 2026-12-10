import unittest
from build_advisory_intake import vendor_versions
class VendorTests(unittest.TestCase):
    def test_exact_versions(self):
        self.assertEqual(vendor_versions(b'CacheControl==0.14.4\n    pyproject-hooks==1.3.3\n# comment\n'),{'cachecontrol':'0.14.4','pyproject-hooks':'1.3.3'})
    def test_duplicate_normalised(self):
        with self.assertRaises(ValueError):vendor_versions(b'foo_bar==1\nfoo-bar==2\n')
    def test_non_exact(self):
        for raw in [b'foo>=1',b'foo==1 ; x',b'foo @ https://example.com',b'']:
            with self.subTest(raw=raw),self.assertRaises(ValueError):vendor_versions(raw)
    def test_capacity(self):
        with self.assertRaises(ValueError):vendor_versions(b' '*65537)
if __name__=='__main__':unittest.main()
