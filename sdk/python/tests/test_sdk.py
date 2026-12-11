import os, tempfile, unittest, secrets
from pathlib import Path
from eva_vault import Client, VaultError

class SDK(unittest.TestCase):
    def test_roundtrip(self):
        engine=os.environ['VAULT_ENGINE']
        with self.assertRaises(VaultError): Client(engine,acknowledge_experimental=False)
        c=Client(engine)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            def identity(name):
                p=root/(name+'.egvi'); card=root/(name+'.egvc'); key=secrets.token_urlsafe(24)
                q=dict(identity_file=p,unlock=key)
                ident=c.run('identity-create',**q)['identity']
                self.assertEqual(c.run('identity-open',**q)['identity'],ident)
                c.run('contact-export',**q,contact_file=card)
                self.assertEqual(c.run('contact-inspect',contact_file=card)['identity'],ident)
                return q,card,ident
            a,ac,ai=identity('alice'); b,bc,bi=identity('bob')
            sample=root/'sample.txt'; sample.write_bytes(b'Public SDK test\n'*10000)
            for mode in ['PERSONAL','QUANTUM','FORTRESS']:
                pw='' if mode=='QUANTUM' else secrets.token_urlsafe(24)
                opts=dict(mode=mode,sender_pin=ai['sender_pin'],password=pw)
                create=c.run('exchange-create',**a,**opts,files=[sample],workspace=root,contact_file=bc if mode!='PERSONAL' else '',recipient_pin=bi['recipient_pin'] if mode!='PERSONAL' else '')
                self.assertTrue(create['published'])
                archive=Path(create['workspace'])/create['archive_file']
                req=dict(**(b if mode!='PERSONAL' else {}),**opts,archive_file=archive,contact_file=ac)
                c.run('exchange-verify',**req)
                restored=c.run('exchange-restore',**req,workspace=root)
                self.assertEqual((Path(restored['restored'])/sample.name).read_bytes(),sample.read_bytes())
                bad=dict(req,sender_pin='0'*64)
                with self.assertRaises(VaultError): c.run('exchange-verify',**bad)
                if mode!='QUANTUM':
                    with self.assertRaises(VaultError): c.run('exchange-verify',**dict(req,password=secrets.token_urlsafe(24)))
                print(mode,'PASS',flush=True)
            with self.assertRaises(VaultError):c.run('identities')
            bad=root/'fake';bad.write_bytes(b'invalid')
            with self.assertRaises(VaultError):Client(bad,acknowledge_experimental=True)
if __name__=='__main__':unittest.main()
