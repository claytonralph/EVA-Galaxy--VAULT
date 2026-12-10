import unittest
from audit_native_linkage import kind, parse_headers, classify_imports

class NativeLinkageTests(unittest.TestCase):
    def test_magic(self):
        for magic,expected in [(b'MZ123456','PE'),(b'\x7fELF0000','ELF'),(b'\xcf\xfa\xed\xfe0000','Mach-O'),(b'!<arch>\n','static-archive'),(b'\xca\xfe\xba\xbe0000','fat-or-other'),(b'#!/bin/s',None)]:
            self.assertEqual(kind(magic),expected)
    def test_elf(self):
        r=parse_headers('x:\tfile format elf64-x86-64\n  NEEDED libfoo.so.1\n  RPATH $ORIGIN\n  SONAME libbar.so\n','Linux-x64')
        self.assertEqual(r['imports'],['libfoo.so.1']);self.assertEqual(r['loader_paths'],['$ORIGIN']);self.assertEqual(r['identities'],['libbar.so'])
    def test_pe(self):
        r=parse_headers('x: file format coff-x86-64\nEntry d 00000000 00000000 Delay Import Directory\n DLL Name: FOO.dll\n','Windows-x64')
        self.assertFalse(r['delay_import_directory_present']);self.assertEqual(r['imports'],['FOO.dll'])
    def test_delay_import_explicit(self):
        r=parse_headers('x: file format coff-x86-64\nEntry d 00000001 00000010 Delay Import Directory\n','Windows-x64');self.assertTrue(r['delay_import_directory_present'])
    def test_wrong_architecture(self):
        with self.assertRaises(ValueError):parse_headers('x: file format mach-o arm64\n','macOS-x64')
    def test_pe_missing_metadata(self):
        with self.assertRaises(ValueError):parse_headers('x: file format coff-x86-64\n','Windows-x64')
    def test_mach_loads(self):
        r=parse_headers('x: file format mach-o arm64\nLoad command 1\n cmd LC_LOAD_WEAK_DYLIB\n name @rpath/foo.dylib (offset 24)\nLoad command 2\n cmd LC_RPATH\n path @loader_path (offset 12)\nLoad command 3\n cmd LC_ID_DYLIB\n name @rpath/self.dylib (offset 24)\n','macOS-arm64')
        self.assertEqual(r['imports'],['@rpath/foo.dylib']);self.assertEqual(r['loader_paths'],['@loader_path']);self.assertEqual(r['identities'],['@rpath/self.dylib'])
    def test_mach_missing_path(self):
        with self.assertRaises(ValueError):parse_headers('x: file format mach-o arm64\nLoad command 1\n cmd LC_LOAD_DYLIB\n','macOS-arm64')
    def test_group_scope_and_absolute_host(self):
        def item(p,imports=()):return dict(path=p,status='inspected',identities=[],imports=imports)
        items=[item('Runtime/bin/a',['@rpath/foo.dylib','/usr/lib/foo.dylib','bar.dylib']),item('Runtime/lib/foo.dylib'),item('Application/runtime/lib/bar.dylib')]
        self.assertEqual(classify_imports(items,{},'macOS-arm64'),['/usr/lib/foo.dylib','bar.dylib'])
        self.assertEqual(items[0]['import_candidates'][0]['bundled_basename_candidates'],['Runtime/lib/foo.dylib'])
    def test_alias(self):
        items=[dict(path='Runtime/lib/libfoo.so.1',status='inspected',identities=[],imports=[]),dict(path='Runtime/bin/a',status='inspected',identities=[],imports=['libfoo.so'])]
        self.assertEqual(classify_imports(items,{'Runtime/lib/libfoo.so':'Runtime/lib/libfoo.so.1'},'Linux-x64'),[])
    def test_vendored_template(self):
        r=parse_headers('x: file format coff-i386\nEntry d 00000000 00000000 Delay Import Directory\n DLL Name: FOO.dll\n','Linux-x64','coff-i386')
        self.assertEqual(r['architecture'],'coff-i386')
        items=[dict(path='Runtime/bin/a',status='inspected',identities=[],imports=['FOO.dll']),dict(path='Runtime/foo.dll',status='inspected',scope='vendored-template',identities=[],imports=['TEMPLATE.dll'])]
        self.assertEqual(classify_imports(items,{},'Linux-x64'),['FOO.dll'])
    def test_windows_case(self):
        items=[dict(path='Runtime/a.exe',status='inspected',identities=[],imports=['Foo.DLL']),dict(path='Runtime/foo.dll',status='inspected',identities=[],imports=[])]
        self.assertEqual(classify_imports(items,{},'Windows-x64'),[])
if __name__=='__main__':unittest.main()
