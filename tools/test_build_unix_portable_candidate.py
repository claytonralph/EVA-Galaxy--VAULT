import io,pathlib,tarfile,tempfile,unittest
from build_unix_portable_candidate import validate_runtime

class RuntimeValidation(unittest.TestCase):
    def fixture(self, extras, case_sensitive=True):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'runtime.tar.gz'
            with tarfile.open(path,'w:gz') as t:
                for name,kind,target in [('python/bin/python3.13','file',''),*extras]:
                    m=tarfile.TarInfo(name)
                    if kind=='file':m.size=1;t.addfile(m,io.BytesIO(b'x'))
                    elif kind=='link':m.type=tarfile.SYMTYPE;m.linkname=target;t.addfile(m)
                    else:m.type=tarfile.FIFOTYPE;t.addfile(m)
            return validate_runtime(path,case_sensitive)
    def test_valid(self):self.assertEqual(self.fixture([('python/bin/python','link','python3.13')])['links'],1)
    def test_absolute(self):
        with self.assertRaises(ValueError):self.fixture([('/python/escape','file','')])
    def test_traversal(self):
        with self.assertRaises(ValueError):self.fixture([('python/../escape','file','')])
    def test_escape_link(self):
        with self.assertRaises(ValueError):self.fixture([('python/bin/python','link','../../../escape')])
    def test_link_chain(self):
        with self.assertRaises(ValueError):self.fixture([('python/bin/one','link','python3.13'),('python/bin/two','link','one')])
    def test_duplicate(self):
        with self.assertRaises(ValueError):self.fixture([('python/bin/python3.13','file','')])
    def test_case_collision(self):
        with self.assertRaises(ValueError):self.fixture([('python/bin/Python3.13','file','')],False)
        self.assertEqual(self.fixture([('python/bin/Python3.13','file','')])['members'],2)
    def test_special_file(self):
        with self.assertRaises(ValueError):self.fixture([('python/fifo','fifo','')])
    def test_child_of_file(self):
        with self.assertRaises(ValueError):self.fixture([('python/bin/python3.13/file','file','')])
if __name__=='__main__':unittest.main()
