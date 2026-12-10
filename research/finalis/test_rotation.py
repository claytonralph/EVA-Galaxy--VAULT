"""Distinct replacement keys, with no silent migration of old archives."""
import pathlib,secrets,tempfile,unittest
from test_identity import run

class Rotation(unittest.TestCase):
    def test_rotation(self):
        sample=pathlib.Path(__file__).with_name('PublicSamples').resolve()/'LICENSE'
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td);old=root/'old.egvi';new=root/'new.egvi'
            q=dict(identity_file=str(old),unlock=secrets.token_urlsafe(24),password='')
            original=run('identity-create',request=q)['identity'];before=old.read_bytes()
            card=str(root/'old.egvc');run('contact-export',request=dict(q,contact_file=card))
            pw=secrets.token_urlsafe(24);opts=['-public-import','-mode','FORTRESS','-sender-pin',original['sender_pin']]
            c=run('exchange-create',opts+['-workspace',td,'-recipient-pin',original['recipient_pin']],dict(q,password=pw,contact_file=card,files=[str(sample)]))
            archive=str(pathlib.Path(c['workspace'])/c['archive_file'])
            rq=dict(q,new_identity_file=str(new),new_unlock=secrets.token_urlsafe(24))
            run('identity-rotate',request=dict(rq,unlock=secrets.token_urlsafe(24)),ok=False);self.assertFalse(new.exists())
            replacement=run('identity-rotate',request=rq)['identity'];self.assertNotEqual(original['recipient_pin'],replacement['recipient_pin']);self.assertNotEqual(original['sender_pin'],replacement['sender_pin']);self.assertEqual(before,old.read_bytes())
            run('identity-rotate',request=rq,ok=False)
            nq=dict(identity_file=str(new),unlock=rq['new_unlock'],password=pw,archive_file=archive,contact_file=card)
            run('exchange-verify',opts,nq,ok=False)
            oldreq=dict(q,password=pw,archive_file=archive,contact_file=card)
            r=run('exchange-restore',opts+['-workspace',td],oldreq);self.assertEqual((pathlib.Path(r['restored'])/sample.name).read_bytes(),sample.read_bytes())
            newcard=str(root/'new.egvc');run('contact-export',request=dict(identity_file=str(new),unlock=rq['new_unlock'],password='',contact_file=newcard))
            newopts=['-public-import','-mode','FORTRESS','-sender-pin',replacement['sender_pin']]
            newreq=dict(identity_file=str(new),unlock=rq['new_unlock'],password=pw,contact_file=newcard)
            c2=run('exchange-create',newopts+['-workspace',td,'-recipient-pin',replacement['recipient_pin']],dict(newreq,files=[str(sample)]))
            r2=run('exchange-restore',newopts+['-workspace',td],dict(newreq,archive_file=str(pathlib.Path(c2['workspace'])/c2['archive_file'])));self.assertEqual((pathlib.Path(r2['restored'])/sample.name).read_bytes(),sample.read_bytes())
if __name__=='__main__':unittest.main(verbosity=2)
