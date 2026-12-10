"""Independent two-party public-data exchange. No shared private signing key."""
import pathlib, secrets, shutil, tempfile, unittest
from test_identity import run

class Exchange(unittest.TestCase):
    def test_two_party_exchange(self):
        sample=pathlib.Path(__file__).with_name('PublicSamples').resolve()/'LICENSE'
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            empty=dict(identity_file='',unlock='',password='',contact_file='',archive_file='')
            def identity(name):
                q=dict(empty,identity_file=str(root/(name+'.egvi')),unlock=secrets.token_urlsafe(24));i=run('identity-create',request=q)['identity']
                card=str(root/(name+'.egvc'));self.assertEqual(run('contact-export',request=dict(q,contact_file=card))['identity'],i)
                self.assertEqual(run('contact-inspect',request=dict(empty,contact_file=card))['identity'],i)
                run('contact-export',request=dict(q,contact_file=card),ok=False)
                return q,i,card
            alice,a,ac=identity('alice');bob,b,bc=identity('bob');eve,e,ec=identity('eve')
            bad=root/'bad.egvc';bad.write_bytes(pathlib.Path(ac).read_bytes()+b'\n');run('contact-inspect',request=dict(empty,contact_file=str(bad)),ok=False)
            bad.write_text('{"schema":"EVAF-PUBLIC-CONTACT-LAB-1","recipient_public":"","sender_public":""}');run('contact-inspect',request=dict(empty,contact_file=str(bad)),ok=False)
            for mode in ('PERSONAL','QUANTUM','FORTRESS'):
                with self.subTest(mode=mode):
                    password='' if mode=='QUANTUM' else secrets.token_urlsafe(24)
                    opts=['-public-import','-mode',mode,'-sender-pin',a['sender_pin']]
                    create_opts=opts+['-workspace',td]
                    q=dict(alice,password=password,files=[str(sample)])
                    if mode!='PERSONAL':create_opts+=['-recipient-pin',b['recipient_pin']];q['contact_file']=bc
                    run('exchange-create',[x if x!=a['sender_pin'] else e['sender_pin'] for x in create_opts],q,ok=False)
                    if mode!='PERSONAL':run('exchange-create',create_opts,dict(q,contact_file=ec),ok=False)
                    c=run('exchange-create',create_opts,q);self.assertTrue(c['published'] and c['durable'])
                    source=pathlib.Path(c['workspace'])/c['archive_file'];archive=root/(mode+'.egvx');shutil.copyfile(source,archive);shutil.rmtree(c['workspace'])
                    request=dict(bob if mode!='PERSONAL' else empty,contact_file=ac,archive_file=str(archive),password=password)
                    run('exchange-verify',opts,dict(request,contact_file=ec),ok=False)
                    run('exchange-verify',[x if x!=a['sender_pin'] else e['sender_pin'] for x in opts],request,ok=False)
                    run('exchange-verify',[x if x!=mode else ('PERSONAL' if mode!='PERSONAL' else 'QUANTUM') for x in opts],request,ok=False)
                    if mode!='PERSONAL':run('exchange-verify',opts,dict(request,identity_file=eve['identity_file'],unlock=eve['unlock']),ok=False)
                    if mode!='QUANTUM':run('exchange-restore',opts+['-workspace',td],dict(request,password=secrets.token_urlsafe(24)),ok=False)
                    if mode=='FORTRESS':
                        run('exchange-verify',opts,dict(request,identity_file='',unlock=''),ok=False)
                        run('exchange-verify',opts,dict(request,password=''),ok=False)
                    before=set(root.iterdir());v=run('exchange-verify',opts,request);self.assertEqual(set(root.iterdir()),before);self.assertFalse(v['published']);self.assertEqual(len(v['entries']),1)
                    r=run('exchange-restore',opts+['-workspace',td],request);self.assertTrue(r['published']);self.assertEqual((pathlib.Path(r['restored'])/sample.name).read_bytes(),sample.read_bytes());self.assertEqual(r['journal_pending'],0)
                    raw=archive.read_bytes();archive.write_bytes(raw[:-1]+bytes([raw[-1]^1]));run('exchange-verify',opts,request,ok=False);archive.write_bytes(raw)
                    print(mode,'independent sender, recipient and detached archive; exact restoration and negative tests PASS',flush=True)
if __name__=='__main__':unittest.main(verbosity=2)
