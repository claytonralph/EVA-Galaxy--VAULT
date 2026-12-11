"""NEMESIS II: run with FINALIS_BIN and FINALIS_LEGACY_BIN; synthetic files only."""
import json, os, pathlib, secrets, subprocess, tempfile, unittest
NEW=os.environ['FINALIS_BIN']
OLD=os.environ.get('FINALIS_LEGACY_BIN')
def invoke(engine,op,args=(),request=None,ok=True):
    cmd=[engine,'-op',op,*args]
    if request is not None:cmd+=['-private-lab','-private-stdin']
    p=subprocess.run(cmd,input=json.dumps(request) if request is not None else None,capture_output=True,encoding='utf-8',timeout=120)
    assert (p.returncode==0)==ok,(op,p.stdout,p.stderr)
    r=json.loads(p.stdout)
    if request:
        for key in ('unlock','password','new_unlock'):
            v=request.get(key,'')
            if v:assert v not in p.stdout+p.stderr
    return r
@unittest.skipUnless(OLD,'Set FINALIS_LEGACY_BIN to the verified 1.0 engine')
class Maintenance(unittest.TestCase):
    def test_public_fixture_disabled(self):
        ids={i['id']:i['fingerprint'] for i in invoke(OLD,'identities')['identities']}
        invoke(NEW,'identities',ok=False)
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td); f=root/'sample.txt';f.write_text('synthetic NEMESIS II test')
            for m in ('PERSONAL','QUANTUM','FORTRESS'):
                args=['-workspace',td,'-mode',m,'-sender','sender-alpha','-sender-pin',ids['sender-alpha'],'-public-import','-public-file',str(f)]
                if m!='PERSONAL':args+=['-recipient','recipient-alpha','-recipient-pin',ids['recipient-alpha']]
                old=invoke(OLD,'create',args);assert old['published']
                before=set(root.iterdir());invoke(NEW,'create',args,ok=False);assert set(root.iterdir())==before
                verify=['-workspace',old['workspace'],'-digest',old['archive_sha256'],'-mode',m,'-sender','sender-alpha','-sender-pin',ids['sender-alpha'],'-public-import']
                if m!='PERSONAL':verify+=['-recipient','recipient-alpha','-recipient-pin',ids['recipient-alpha']]
                invoke(NEW,'verify',verify,ok=False);invoke(NEW,'restore',verify,ok=False)
                print(m,'published public route reproduced; maintenance create/verify/restore refused',flush=True)
            invoke(NEW,'recovery-create',['-workspace',td],ok=False)
    def test_legacy_private_roundtrips_and_new_policy(self):
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td);f=root/'sample.bin';f.write_bytes(bytes(range(256))*17)
            q={'identity_file':str(root/'legacy.egvi'),'unlock':'legacy-unlock-12','password':''}
            assert len(q['unlock'])==16
            i=invoke(OLD,'identity-create',request=q)['identity']
            self.assertEqual(invoke(NEW,'identity-open',request=q)['identity'],i)
            for weak in ('legacy-unlock-12','x'*24,'abc'*8,'passwordpasswordpassword'):
                path=root/'weak.egvi';invoke(NEW,'identity-create',request=dict(q,identity_file=str(path),unlock=weak),ok=False);assert not path.exists()
            strong=secrets.token_urlsafe(24)
            rewrap=dict(q,new_identity_file=str(root/'rewrap.egvi'),new_unlock=strong)
            invoke(NEW,'identity-rewrap',request=dict(rewrap,new_unlock='x'*24),ok=False)
            self.assertEqual(invoke(NEW,'identity-rewrap',request=rewrap)['identity'],i)
            self.assertEqual(invoke(NEW,'identity-open',request=dict(q,identity_file=rewrap['new_identity_file'],unlock=strong))['identity'],i)
            # Test actual 1.0 archives and detached exchange archives in all modes.
            card=str(root/'legacy.egvc');invoke(OLD,'contact-export',request=dict(q,contact_file=card))
            for m in ('PERSONAL','QUANTUM','FORTRESS'):
                pw='' if m=='QUANTUM' else 'legacy-archive-1';assert not pw or len(pw)==16
                req=dict(q,password=pw,files=[str(f)])
                opts=['-mode',m,'-sender','private-sender','-sender-pin',i['sender_pin'],'-public-import']
                if m!='PERSONAL':opts+=['-recipient','private-recipient','-recipient-pin',i['recipient_pin']]
                old=invoke(OLD,'create',['-workspace',td,*opts],req)
                if m!='QUANTUM':
                    before=set(root.iterdir());invoke(NEW,'create',['-workspace',td,*opts],req,ok=False);assert set(root.iterdir())==before
                args=['-workspace',old['workspace'],'-digest',old['archive_sha256'],*opts]
                invoke(NEW,'describe',['-workspace',old['workspace']]);invoke(NEW,'verify',args,dict(q,password=pw))
                out=invoke(NEW,'restore',args,dict(q,password=pw));assert (pathlib.Path(out['restored'])/f.name).read_bytes()==f.read_bytes()
                exopts=['-mode',m,'-sender-pin',i['sender_pin'],'-public-import']
                create=['-workspace',td,*exopts];exreq=req.copy()
                if m!='PERSONAL':create+=['-recipient-pin',i['recipient_pin']];exreq['contact_file']=card
                oldex=invoke(OLD,'exchange-create',create,exreq)
                if m!='QUANTUM':invoke(NEW,'exchange-create',create,exreq,ok=False)
                opening=dict(q,password=pw,contact_file=card,archive_file=str(pathlib.Path(oldex['workspace'])/oldex['archive_file']))
                if m=="PERSONAL":opening.update(identity_file="",unlock="")
                invoke(NEW,'exchange-verify',exopts,opening)
                out=invoke(NEW,'exchange-restore',['-workspace',td,*exopts],opening);assert (pathlib.Path(out['restored'])/f.name).read_bytes()==f.read_bytes()
                print(m,'legacy private identity, local and detached archive restore PASS; new weak password refused where applicable',flush=True)
if __name__=='__main__':unittest.main(verbosity=2)
