"""Persistent, role-specific trust and revocation via independent processes."""
import pathlib, secrets, tempfile, unittest, os
from test_identity import run

class Trust(unittest.TestCase):
    def test_persistent_exchange_revocation(self):
        sample=pathlib.Path(__file__).with_name('PublicSamples').resolve()/'LICENSE'
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td); store=root/'trust';store.mkdir(mode=0o700)
            empty=dict(identity_file='',unlock='',password='',contact_file='',archive_file='')
            def identity(name):
                q=dict(empty,identity_file=str(root/(name+'.egvi')),unlock=secrets.token_urlsafe(24));i=run('identity-create',request=q)['identity']
                card=str(root/(name+'.egvc'));run('contact-export',request=dict(q,contact_file=card));return q,i,card
            a,ai,ac=identity('a');b,bi,bc=identity('b');_,ei,ec=identity('eve')
            old=pathlib.Path(b['identity_file']);original=old.read_bytes();new=str(root/'b-new.egvi');newpw=secrets.token_urlsafe(24)
            req=dict(b,new_identity_file=new,new_unlock=newpw)
            run('identity-rewrap',request=dict(req,unlock=secrets.token_urlsafe(24)),ok=False);self.assertFalse(pathlib.Path(new).exists())
            run('identity-rewrap',request=dict(req,new_unlock=b['unlock']),ok=False)
            run('identity-rewrap',request=dict(req,new_identity_file=b['identity_file']),ok=False)
            self.assertEqual(run('identity-rewrap',request=req)['identity'],bi)
            self.assertEqual(old.read_bytes(),original);self.assertNotEqual(pathlib.Path(new).read_bytes(),original)
            run('identity-rewrap',request=req,ok=False);run('identity-open',request=dict(b,identity_file=new),ok=False)
            b=dict(b,identity_file=new,unlock=newpw);self.assertEqual(run('identity-open',request=b)['identity'],bi)
            print('Identity rewrap preserves fingerprints, rejects wrong/same passphrase and no replacement',flush=True)
            def trust(role,pin,card=''):
                return dict(empty,trust_dir=str(store),trust_role=role,trust_pin=pin,contact_file=card)
            for role,pin,card in [('sender',ai['sender_pin'],ac),('recipient',bi['recipient_pin'],bc)]:
                run('contact-trust',request=trust(role,pin,ec),ok=False)
                run('contact-trust',request=trust(role,pin,card));run('contact-trusted',request=trust(role,pin))
                run('contact-trust',request=trust(role,pin,card),ok=False)
                run('contact-trusted',request=trust('recipient' if role=='sender' else 'sender',pin),ok=False)
            if os.name!='nt':
                store.chmod(0o755);run('contact-trusted',request=trust('sender',ai['sender_pin']),ok=False);store.chmod(0o700)
                alias=root/'alias';alias.symlink_to(store,target_is_directory=True);run('contact-trusted',request=dict(trust('sender',ai['sender_pin']),trust_dir=str(alias)),ok=False)
            pw=secrets.token_urlsafe(24);opts=['-public-import','-mode','FORTRESS','-sender-pin',ai['sender_pin']]
            c=run('exchange-create',opts+['-recipient-pin',bi['recipient_pin'],'-workspace',td],dict(a,password=pw,files=[str(sample)],trust_dir=str(store)))
            archive=str(pathlib.Path(c['workspace'])/c['archive_file']);q=dict(b,password=pw,archive_file=archive,trust_dir=str(store))
            run('exchange-verify',opts,dict(q,contact_file=ac),ok=False)
            run('exchange-verify',opts,dict(q,password=''),ok=False)
            run('exchange-verify',opts,dict(q,identity_file='',unlock=''),ok=False)
            run('exchange-verify',opts,q)
            r=run('exchange-restore',opts+['-workspace',td],q);self.assertEqual((pathlib.Path(r['restored'])/sample.name).read_bytes(),sample.read_bytes())
            run('contact-revoke',request=trust('sender',ai['sender_pin']))
            run('contact-trusted',request=trust('sender',ai['sender_pin']),ok=False)
            run('contact-trust',request=trust('sender',ai['sender_pin'],ac),ok=False)
            run('exchange-verify',opts,q,ok=False)
            run('contact-revoke',request=trust('recipient',bi['recipient_pin']))
            run('exchange-create',opts+['-recipient-pin',bi['recipient_pin'],'-workspace',td],dict(a,password=pw,files=[str(sample)],trust_dir=str(store)),ok=False)
            self.assertEqual(len(list(store.glob('*.revoked'))),2)
            print('Persistent trust, role separation, no fallback, FORTRESS, local revocation PASS',flush=True)
if __name__=='__main__':unittest.main(verbosity=2)
