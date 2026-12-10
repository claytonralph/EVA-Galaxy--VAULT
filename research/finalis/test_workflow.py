"""Exercise the actual standalone FINALIS backend on native synthetic fixtures."""
import hashlib,json,os,pathlib,subprocess,tempfile,unittest
BIN=os.environ['FINALIS_BIN']
def run(*args,ok=True,selection=None):
    p=subprocess.run([BIN,*args],input=json.dumps(selection) if selection is not None else None,capture_output=True,encoding="utf-8",timeout=180)
    if (p.returncode==0)!=ok: raise AssertionError((p.returncode,p.stdout,p.stderr))
    return json.loads(p.stdout)
class Workflow(unittest.TestCase):
    def test_all_modes(self):
        ids={i['id']:i['fingerprint'] for i in run('-op','identities')['identities']}
        with tempfile.TemporaryDirectory() as parent:
            for mode in ('PERSONAL','QUANTUM','FORTRESS'):
                with self.subTest(mode=mode):
                    opts=['-mode',mode,'-sender','sender-alpha','-sender-pin',ids['sender-alpha']]
                    if mode!='PERSONAL':opts+=['-recipient','recipient-alpha','-recipient-pin',ids['recipient-alpha']]
                    c=run('-op','create','-workspace',parent,*opts);self.assertTrue(c['published'] and c['durable']);self.assertFalse(c['production_ready']);d=pathlib.Path(c['workspace']);a=d/'PUBLIC-NOT-CONFIDENTIAL.egvx';self.assertEqual(c['archive_file'],a.name);before=a.read_bytes();self.assertEqual(hashlib.sha256(before).hexdigest(),c['archive_sha256']);base=['-workspace',str(d),'-digest',c['archive_sha256'],*opts];ticket=run('-op','describe','-workspace',str(d))['ticket'];self.assertEqual(ticket['digest'],c['archive_sha256']);self.assertEqual(ticket['mode'],mode)
                    self.assertFalse((d/'restored-public-fixture').exists());v=run('-op','verify',*base);self.assertEqual(len(v['entries']),7);self.assertFalse(v['published']);self.assertFalse((d/'restored-public-fixture').exists())
                    run('-op','verify',*base,'-sender-pin','0'*64,ok=False)
                    wrong=['-op','verify',*base,'-sender','sender-beta','-sender-pin',ids['sender-beta']];run(*wrong,ok=False)
                    if mode!='PERSONAL':run('-op','verify',*base,'-recipient','recipient-beta','-recipient-pin',ids['recipient-beta'],ok=False)
                    corrupt=bytearray(before);corrupt[len(corrupt)//2]^=1;a.write_bytes(corrupt);run('-op','restore',*base,ok=False);self.assertFalse((d/'restored-public-fixture').exists());self.assertFalse((d/'restore.vj01').exists());a.write_bytes(before)
                    r=run('-op','restore',*base);self.assertTrue(r['published']);self.assertEqual(r['journal_pending'],0);self.assertEqual(r['journal_retained'],0);out=pathlib.Path(r['restored']);self.assertEqual(v['entries'],r['entries'])
                    for entry in v['entries']:
                        p=out/entry['path'];self.assertTrue(p.exists());
                        if entry['kind']=='file': self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(),entry['sha256'])
                    run('-op','restore',*base,ok=False);self.assertEqual(a.read_bytes(),before)
                    print(mode,'CREATE / VERIFY / WRONG PIN / TAMPER REFUSAL / RESTORE / NO OVERWRITE PASS',flush=True)
    def test_marked_archive_and_legacy_session(self):
        ids={i['id']:i['fingerprint'] for i in run('-op','identities')['identities']}
        with tempfile.TemporaryDirectory() as parent:
            opts=['-mode','PERSONAL','-sender','sender-alpha','-sender-pin',ids['sender-alpha']]
            c=run('-op','create','-workspace',parent,*opts);w=pathlib.Path(c['workspace']);marked=w/'PUBLIC-NOT-CONFIDENTIAL.egvx';legacy=w/'public-fixture.egvx'
            self.assertTrue(marked.is_file());self.assertEqual(c['archive_file'],marked.name)
            base=['-workspace',str(w),'-digest',c['archive_sha256'],*opts]
            marked.rename(legacy)
            self.assertEqual(run('-op','describe','-workspace',str(w))['archive_file'],legacy.name)
            self.assertEqual(run('-op','verify',*base)['archive_file'],legacy.name)
            marked.write_bytes(b'ambiguous');run('-op','verify',*base,ok=False);marked.unlink()
            self.assertTrue(run('-op','restore',*base)['published'])
    def test_raw_alternative_identities(self):
        ids={i['id']:i['fingerprint'] for i in run('-op','identities')['identities']}
        with tempfile.TemporaryDirectory() as parent:
            opts=['-mode','FORTRESS','-sender','sender-beta','-sender-pin',ids['sender-beta'],'-recipient','recipient-beta','-recipient-pin',ids['recipient-beta'],'-compress=false','-pad=false']
            c=run('-op','create','-workspace',parent,*opts);base=['-workspace',c['workspace'],'-digest',c['archive_sha256'],*opts]
            run('-op','verify',*base,'-compress=true',ok=False);run('-op','verify',*base,'-pad=true',ok=False)
            self.assertEqual(len(run('-op','verify',*base)['entries']),7);self.assertTrue(run('-op','restore',*base)['published'])
    def test_real_public_files(self):
        # Real upstream module documents, copied from the authenticated SDK module cache.
        sample=pathlib.Path(os.environ.get('FINALIS_PUBLIC_SAMPLES',pathlib.Path(__file__).with_name('PublicSamples'))).resolve()
        files=[sample/'LICENSE',sample/'README.md',sample/'go.mod']
        self.assertTrue(all(p.is_file() for p in files))
        ids={i['id']:i['fingerprint'] for i in run('-op','identities')['identities']}
        with tempfile.TemporaryDirectory() as parent:
            for mode in ('PERSONAL','QUANTUM','FORTRESS'):
                opts=['-mode',mode,'-sender','sender-alpha','-sender-pin',ids['sender-alpha']]
                if mode!='PERSONAL':opts+=['-recipient','recipient-alpha','-recipient-pin',ids['recipient-alpha']]
                source=[arg for p in files for arg in ('-public-file',str(p))]
                run('-op','create','-workspace',parent,*opts,*source,ok=False)
                c=run('-op','create','-workspace',parent,*opts,'-public-import',*source)
                self.assertTrue(c['lab_only'] and c['public_import'] and not c['production_ready'] and not c['synthetic_only'])
                t=run('-op','describe','-workspace',c['workspace'])['ticket'];self.assertTrue(t['public_import'])
                base=['-workspace',c['workspace'],'-digest',c['archive_sha256'],*opts]
                run('-op','verify',*base,ok=False)
                v=run('-op','verify',*base,'-public-import');self.assertEqual(len(v['entries']),len(files))
                r=run('-op','restore',*base,'-public-import');self.assertTrue(r['published'])
                for p in files:self.assertEqual((pathlib.Path(r['restored'])/p.name).read_bytes(),p.read_bytes())
                run('-op','restore',*base,'-public-import',ok=False)
                print(mode,'REAL PUBLIC UPSTREAM FILES: BYTE-EXACT ROUND TRIP',flush=True)
            opts=['-mode','PERSONAL','-sender','sender-alpha','-sender-pin',ids['sender-alpha'],'-public-import']
            run('-op','create','-workspace',parent,*opts,'-public-file',str(files[0]),'-public-file',str(files[0]),ok=False)
            run('-op','create','-workspace',parent,*opts,'-public-file',str(sample),ok=False)
            if os.name!='nt':
                link=pathlib.Path(parent)/'alias.txt';link.symlink_to(files[0]);run('-op','create','-workspace',parent,*opts,'-public-file',str(link),ok=False)
            run('-op','create','-workspace',parent,*opts,'-public-files-stdin',selection=[],ok=False)
            run('-op','create','-workspace',parent,*opts,'-public-files-stdin','-public-file',str(files[0]),selection=[str(files[1])],ok=False)
    def test_stream_real_corpus(self):
        corpus=os.environ.get('FINALIS_PUBLIC_CORPUS')
        if not corpus:self.skipTest('Set FINALIS_PUBLIC_CORPUS to authenticated public module tree')
        root=pathlib.Path(corpus).resolve()
        files=[];seen=set()
        for p in sorted(root.rglob('*')):
            if p.is_file() and p.suffix in ('.go','.md','.txt','.zip') and p.name.casefold() not in seen and p.name.isascii() and '~' not in p.name:
                files.append(p);seen.add(p.name.casefold())
                if len(files)>=48 and sum(q.stat().st_size for q in files)>8*1024*1024:break
        self.assertGreater(len(files),32);self.assertGreater(sum(p.stat().st_size for p in files),4*1024*1024)
        ids={i['id']:i['fingerprint'] for i in run('-op','identities')['identities']}
        def digest(p):
            with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
        original={p.name:digest(p) for p in files}
        with tempfile.TemporaryDirectory() as parent:
            for mode in ('PERSONAL','QUANTUM','FORTRESS'):
                opts=['-mode',mode,'-sender','sender-alpha','-sender-pin',ids['sender-alpha'],'-public-import','-compress=false','-pad=false']
                if mode!='PERSONAL':opts+=['-recipient','recipient-alpha','-recipient-pin',ids['recipient-alpha']]
                c=run('-op','create','-workspace',parent,*opts,'-public-files-stdin',selection=[str(p) for p in files]);self.assertGreater(c['archive_bytes'],8*1024*1024)
                base=['-workspace',c['workspace'],'-digest',c['archive_sha256'],*opts]
                v=run('-op','verify',*base);self.assertEqual({e['path']:e['sha256'] for e in v['entries']},original)
                r=run('-op','restore',*base);self.assertTrue(r['published']);self.assertEqual(r['journal_pending'],0);self.assertEqual(r['journal_retained'],0)
                self.assertEqual({p.name:digest(p) for p in pathlib.Path(r['restored']).iterdir()},original)
                self.assertEqual({p.name:digest(p) for p in files},original)
                print(mode,len(files),'real upstream files',sum(p.stat().st_size for p in files),'logical bytes,',c['archive_bytes'],'archive bytes: byte-exact',flush=True)
    def test_large_public_distribution(self):
        path=os.environ.get('FINALIS_PUBLIC_LARGE_FILE')
        if not path:self.skipTest('Set FINALIS_PUBLIC_LARGE_FILE to the authenticated Go SDK archive')
        p=pathlib.Path(path).resolve();size=p.stat().st_size
        self.assertGreater(size,64*1024*1024)
        def digest(q):
            with q.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
        original=digest(p);ids={i['id']:i['fingerprint'] for i in run('-op','identities')['identities']}
        with tempfile.TemporaryDirectory() as parent:
            for mode in ('PERSONAL','QUANTUM','FORTRESS'):
                opts=['-mode',mode,'-sender','sender-alpha','-sender-pin',ids['sender-alpha'],'-public-import','-compress=true','-pad=true']
                if mode!='PERSONAL':opts+=['-recipient','recipient-alpha','-recipient-pin',ids['recipient-alpha']]
                c=run('-op','create','-workspace',parent,*opts,'-public-files-stdin',selection=[str(p)])
                self.assertGreater(c['archive_bytes'],8*1024*1024)
                base=['-workspace',c['workspace'],'-digest',c['archive_sha256'],*opts]
                v=run('-op','verify',*base);self.assertEqual(v['entries'][0]['sha256'],original)
                r=run('-op','restore',*base);self.assertTrue(r['published']);self.assertEqual(r['journal_pending'],0);self.assertEqual(r['journal_retained'],0)
                self.assertEqual(digest(pathlib.Path(r['restored'])/p.name),original);self.assertEqual(digest(p),original)
                print(mode,'authenticated upstream distribution',size,'logical bytes,',c['archive_bytes'],'archive bytes: byte-exact',flush=True)
    def test_guardian_public_recovery(self):
        with tempfile.TemporaryDirectory() as parent:
            if os.name=='nt':
                r=run('-op','recovery-interrupt','-workspace',parent,ok=False)
                self.assertIn('native no-replace publication unavailable',r['error']);self.assertFalse(r['published']);self.assertEqual(list(pathlib.Path(parent).iterdir()),[])
                print('Legacy synthetic demonstration correctly unavailable; operational NX2 recovery qualified separately by native Go tests',flush=True)
                return
            r=run('-op','recovery-interrupt','-workspace',parent)['recovery'];self.assertEqual(r['state'],'published_pending_verification');w=r['workspace'];rid=r['id'];self.assertGreater(r['charge'],0);self.assertEqual(run('-op','recovery-inspect','-workspace',w)['recovery']['id'],rid)
            run('-op','recovery-reconcile','-workspace',w,'-recovery-id',rid,ok=False)
            run('-op','recovery-reconcile','-workspace',w,'-recovery-id','0'*32,'-owner-confirmed',ok=False)
            out=run('-op','recovery-reconcile','-workspace',w,'-recovery-id',rid,'-owner-confirmed')['recovery'];self.assertEqual(out['state'],'reconciled');self.assertEqual(out['charge'],0);self.assertTrue((pathlib.Path(w)/'restored-public').is_dir())
    def test_missing_factor_selection(self):
        with tempfile.TemporaryDirectory() as parent:
            r=run('-op','create','-workspace',parent,'-mode','FORTRESS',ok=False);self.assertFalse(r['published']);self.assertEqual(list(pathlib.Path(parent).iterdir()),[])
if __name__=='__main__':unittest.main(verbosity=2)
