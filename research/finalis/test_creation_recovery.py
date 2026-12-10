"""Public-file independent archive creation recovery, no fixture credentials."""
import pathlib, secrets, tempfile, unittest
from test_identity import run

class CreationRecovery(unittest.TestCase):
    def test_complete_stage_and_published_archive(self):
        sample=pathlib.Path(__file__).with_name('PublicSamples').resolve()/'LICENSE'
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            empty=dict(identity_file='',unlock='',password='',contact_file='',archive_file='')
            def identity(name):
                q=dict(empty,identity_file=str(root/(name+'.egvi')),unlock=secrets.token_urlsafe(24))
                info=run('identity-create',request=q)['identity'];card=str(root/(name+'.egvc'))
                run('contact-export',request=dict(q,contact_file=card));return q,info,card
            alice,a,ac=identity('alice');bob,b,bc=identity('bob')
            for mode in ('PERSONAL','QUANTUM','FORTRESS'):
                with self.subTest(mode=mode):
                    password='' if mode=='QUANTUM' else secrets.token_urlsafe(24)
                    opts=['-public-import','-mode',mode,'-sender-pin',a['sender_pin']]
                    create=opts+['-workspace',td];req=dict(alice,password=password,files=[str(sample)])
                    if mode!='PERSONAL':create+=['-recipient-pin',b['recipient_pin']];req['contact_file']=bc
                    c=run('exchange-create',create,req)
                    w=pathlib.Path(c['workspace']);dest=w/c['archive_file'];stage=w/('.eva-nx2-write-'+'ab'*16)
                    dest.rename(stage);raw=stage.read_bytes();stage.write_bytes(raw[:len(raw)//2])
                    stat=run('exchange-creation-status',['-workspace',str(w)]);self.assertEqual(stat['creation_candidates'],[stage.name])
                    q=dict(empty if mode=='PERSONAL' else bob,password=password,contact_file=ac);args=opts+['-workspace',str(w),'-recovery-id',stage.name,'-owner-confirmed']
                    run('exchange-recover-create',args,q,ok=False);self.assertFalse(dest.exists());self.assertEqual(stage.read_bytes(),raw[:len(raw)//2]);stage.write_bytes(raw)
                    run('exchange-recover-create',args[:-1],q,ok=False)
                    if mode!='QUANTUM':run('exchange-recover-create',args,dict(q,password=secrets.token_urlsafe(24)),ok=False)
                    if mode!='PERSONAL':run('exchange-recover-create',args,dict(q,identity_file=alice['identity_file'],unlock=alice['unlock']),ok=False)
                    self.assertFalse(dest.exists());self.assertEqual(stage.read_bytes(),raw)
                    r=run('exchange-recover-create',args,q);self.assertTrue(r['published'] and r['durable']);self.assertFalse(stage.exists());self.assertEqual(dest.read_bytes(),raw)
                    r=run('exchange-recover-create',opts+['-workspace',str(w),'-recovery-id',dest.name,'-owner-confirmed'],q);self.assertTrue(r['durable'])
                    r=run('exchange-restore',opts+['-workspace',td],dict(q,archive_file=str(dest)));self.assertEqual((pathlib.Path(r['restored'])/sample.name).read_bytes(),sample.read_bytes())
                    print(mode,'complete-stage recovery, incomplete-stage refusal, re-sync and byte-exact restore PASS',flush=True)
if __name__=='__main__':unittest.main(verbosity=2)
