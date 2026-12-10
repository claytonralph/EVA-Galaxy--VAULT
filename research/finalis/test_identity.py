"""Private laboratory identities and real-file workflow, no confidential input."""
import json, os, pathlib, secrets, subprocess, tempfile, unittest
BIN=os.environ['FINALIS_BIN']
def run(op,args=(),request=None,ok=True):
    cmd=[BIN,'-op',op,*args]
    if request is not None:cmd+=['-private-lab','-private-stdin']
    p=subprocess.run(cmd,input=json.dumps(request) if request is not None else None,capture_output=True,encoding='utf-8',timeout=120)
    assert (p.returncode==0)==ok,(op,p.stdout,p.stderr)
    r=json.loads(p.stdout);assert r['production_ready'] is False
    if request:
        for v in (request['unlock'],request.get('password',''),request.get('new_unlock','')):
            if v:assert v not in p.stdout+p.stderr
    return r
class Identity(unittest.TestCase):
    def test_private_modes(self):
        sample=pathlib.Path(__file__).with_name('PublicSamples').resolve()/'LICENSE'
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td);path=root/'primary.egvi';req={'identity_file':str(path),'unlock':secrets.token_urlsafe(24),'password':''}
            i=run('identity-create',request=req)['identity'];original=path.read_bytes();self.assertEqual(len(original),116)
            self.assertEqual(run('identity-open',request=req)['identity'],i)
            run('identity-create',request=req,ok=False);self.assertEqual(path.read_bytes(),original)
            run('identity-open',request=dict(req,unlock=secrets.token_urlsafe(24)),ok=False)
            other=dict(req,identity_file=str(root/'other.egvi'));j=run('identity-create',request=other)['identity'];self.assertNotEqual(i,j)
            path.write_bytes(original[:-1]+bytes([original[-1]^1]));run('identity-open',request=req,ok=False);path.write_bytes(original)
            for mode in ('PERSONAL','QUANTUM','FORTRESS'):
                with self.subTest(mode=mode):
                    opts=['-mode',mode,'-sender','private-sender','-sender-pin',i['sender_pin'],'-public-import']
                    if mode!='PERSONAL':opts+=['-recipient','private-recipient','-recipient-pin',i['recipient_pin']]
                    cred=dict(req,password='' if mode=='QUANTUM' else secrets.token_urlsafe(24))
                    if mode!='QUANTUM':run('create',['-workspace',td,*opts],dict(req,password=req['unlock'],files=[str(sample)]),ok=False)
                    c=run('create',['-workspace',td,*opts],dict(cred,files=[str(sample)]));self.assertTrue(c['private_lab'] and c['durable'])
                    w=pathlib.Path(c['workspace']);t=run('describe',['-workspace',str(w)])['ticket'];self.assertTrue(t['private_lab']);self.assertNotIn(req['unlock'],(w/'public-session.json').read_text());self.assertNotIn(str(path),(w/'public-session.json').read_text())
                    base=['-workspace',str(w),'-digest',c['archive_sha256'],*opts]
                    run('verify',base,dict(cred,identity_file=other['identity_file']),ok=False)
                    run('verify',base,dict(cred,unlock=secrets.token_urlsafe(24)),ok=False)
                    if mode!='QUANTUM':run('restore',base,dict(cred,password=secrets.token_urlsafe(24)),ok=False)
                    self.assertFalse((w/'restored-public-fixture').exists());self.assertFalse((w/'restore.vj01').exists())
                    self.assertEqual(len(run('verify',base,cred)['entries']),1)
                    out=run('restore',base,cred);self.assertTrue(out['published']);self.assertEqual((pathlib.Path(out['restored'])/sample.name).read_bytes(),sample.read_bytes())
                    run('restore',base,cred,ok=False)
                    print(mode,'random identity, real public file, wrong factor refusal and exact restore PASS',flush=True)
if __name__=='__main__':unittest.main(verbosity=2)
