"""Native Tk integration exercising real backend operations (no mock crypto)."""
import importlib.util,os,pathlib,tempfile,time,tkinter as tk,unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('finalis_desktop',pathlib.Path(__file__).with_name('desktop.py'));mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
class Desktop(unittest.TestCase):
    def test_create_reopen_browse_restore(self):
        root=tk.Tk();root.withdraw();app=mod.FinalisApp(root,os.environ['FINALIS_BIN'],lab_fixtures=True)
        def wait():
            end=time.monotonic()+30
            while app.busy and time.monotonic()<end:root.update();time.sleep(.02)
            self.assertFalse(app.busy,app.state.get());self.assertNotIn('Refused / incomplete',app.state.get())
        try:
            with tempfile.TemporaryDirectory() as parent:
                self.assertEqual(str(app.create['state']),'disabled');app.confirm.set(True)
                with patch.object(mod.filedialog,'askdirectory',return_value=parent):app.create.invoke()
                wait();self.assertIsNotNone(app.session);workspace=app.session['workspace'];app.new_session();self.assertIsNone(app.session)
                with patch.object(mod.filedialog,'askdirectory',return_value=workspace),patch.object(mod.messagebox,'askyesno',return_value=True):app.reopen.invoke()
                self.assertIsNotNone(app.session);self.assertEqual(str(app.restore['state']),'disabled');app.verify.invoke();wait();self.assertEqual(len(app.tree.get_children()),7);self.assertEqual(str(app.restore['state']),'normal');app.restore.invoke();wait();self.assertTrue(pathlib.Path(app.session['restored']).is_dir());self.assertEqual(str(app.restore['state']),'disabled')
                if os.name=='nt':
                    self.assertFalse(app.legacy_recovery_supported)
                    for button in (app.rec_create,app.rec_interrupt,app.rec_inspect,app.rec_reconcile):self.assertEqual(str(button['state']),'disabled')
                    self.assertIn('unavailable on Windows',app.recovery_state.get())
                    self.assertEqual(str(app.exchange_buttons[5]['state']),'normal')
                    self.assertEqual(str(app.exchange_buttons[6]['state']),'normal')
                else:
                    with patch.object(mod.filedialog,'askdirectory',return_value=parent):app.rec_interrupt.invoke()
                    wait();self.assertIsNotNone(app.recovery,app.recovery_state.get());self.assertEqual(app.recovery['state'],'published_pending_verification')
                    with patch.object(mod.messagebox,'askyesno',return_value=True):app.rec_reconcile.invoke()
                    wait();self.assertIsNotNone(app.recovery,app.recovery_state.get());self.assertEqual(app.recovery['state'],'reconciled');self.assertEqual(app.recovery['charge'],0)
        finally:app.close()
    def test_real_file_picker(self):
        root=tk.Tk();root.withdraw();app=mod.FinalisApp(root,os.environ['FINALIS_BIN'],lab_fixtures=True)
        def wait():
            end=time.monotonic()+30
            while app.busy and time.monotonic()<end:root.update();time.sleep(.02)
            self.assertFalse(app.busy,app.state.get());self.assertNotIn('Refused / incomplete',app.state.get())
        try:
            sample=pathlib.Path(os.environ.get('FINALIS_PUBLIC_SAMPLES',pathlib.Path(__file__).with_name('PublicSamples'))).resolve()/'LICENSE'
            with tempfile.TemporaryDirectory() as parent:
                app.confirm.set(True)
                with patch.object(mod.messagebox,'askyesno',return_value=True),patch.object(mod.filedialog,'askopenfilenames',return_value=(str(sample),)),patch.object(mod.filedialog,'askdirectory',return_value=parent):app.import_files.invoke()
                wait();self.assertIsNotNone(app.session);self.assertIn('-public-import',app.session['args']);workspace=app.session['workspace'];app.new_session()
                with patch.object(mod.filedialog,'askdirectory',return_value=workspace),patch.object(mod.messagebox,'askyesno',return_value=True):app.reopen.invoke()
                app.verify.invoke();wait();self.assertEqual(len(app.tree.get_children()),1);app.restore.invoke();wait();self.assertEqual((pathlib.Path(app.session['restored'])/'LICENSE').read_bytes(),sample.read_bytes())
        finally:app.close()
    def test_private_identity_real_file(self):
        root=tk.Tk();root.withdraw();app=mod.FinalisApp(root,os.environ['FINALIS_BIN'])
        def wait():
            end=time.monotonic()+60
            while app.busy and time.monotonic()<end:root.update();time.sleep(.02)
            self.assertFalse(app.busy,app.state.get());self.assertNotIn('Refused / incomplete',app.state.get())
        try:
            sample=pathlib.Path(__file__).with_name('PublicSamples').resolve()/'LICENSE'
            with tempfile.TemporaryDirectory() as parent:
                import secrets
                unlock=secrets.token_urlsafe(24);password=secrets.token_urlsafe(24);identity=str(pathlib.Path(parent)/'owner.egvi')
                with patch.object(mod.filedialog,'asksaveasfilename',return_value=identity),patch.object(mod.simpledialog,'askstring',side_effect=[unlock,unlock]):app.key_create.invoke()
                self.assertIsNotNone(app.private_identity);self.assertEqual(app.sender.get(),'private-sender');app.confirm.set(True)
                with patch.object(mod.messagebox,'askyesno',return_value=True),patch.object(mod.filedialog,'askopenfilenames',return_value=(str(sample),)),patch.object(mod.filedialog,'askdirectory',return_value=parent),patch.object(mod.simpledialog,'askstring',side_effect=[unlock,password,password]):app.import_files.invoke()
                wait();self.assertIn('-private-lab',app.session['args']);workspace=app.session['workspace'];app.new_session();app.clear_identity()
                with patch.object(mod.filedialog,'askdirectory',return_value=workspace),patch.object(mod.messagebox,'askyesno',return_value=True):app.reopen.invoke()
                self.assertIsNone(app.session)
                with patch.object(mod.filedialog,'askopenfilename',return_value=identity),patch.object(mod.simpledialog,'askstring',return_value=unlock):app.key_open.invoke()
                with patch.object(mod.filedialog,'askdirectory',return_value=workspace),patch.object(mod.messagebox,'askyesno',return_value=True):app.reopen.invoke()
                self.assertIsNotNone(app.session)
                with patch.object(mod.simpledialog,'askstring',side_effect=[unlock,password]):app.verify.invoke()
                wait();self.assertEqual(len(app.tree.get_children()),1)
                with patch.object(mod.simpledialog,'askstring',side_effect=[unlock,password]):app.restore.invoke()
                wait();self.assertEqual((pathlib.Path(app.session['restored'])/'LICENSE').read_bytes(),sample.read_bytes())
        finally:app.close()
    def test_independent_exchange(self):
        import secrets
        root=tk.Tk();root.withdraw();app=mod.FinalisApp(root,os.environ['FINALIS_BIN'])
        def wait():
            end=time.monotonic()+60
            while app.busy and time.monotonic()<end:root.update();time.sleep(.02)
            self.assertFalse(app.busy,app.exchange_state.get());self.assertNotIn('Refused / incomplete',app.exchange_state.get())
        try:
            sample=pathlib.Path(__file__).with_name('PublicSamples').resolve()/'LICENSE'
            with tempfile.TemporaryDirectory() as parent:
                base=pathlib.Path(parent);u=secrets.token_urlsafe(24);v=secrets.token_urlsafe(24);pw=secrets.token_urlsafe(24);a=str(base/'a.egvi');b=str(base/'b.egvi');ac=str(base/'a.egvc');bc=str(base/'b.egvc')
                def identity(path,unlock):return app.call('identity-create',['-private-lab'],private={'identity_file':path,'unlock':unlock,'password':''})['identity']
                ai=identity(a,u);bi=identity(b,v)
                for path,unlock,card in [(a,u,ac),(b,v,bc)]:
                    with patch.object(mod.filedialog,'askopenfilename',return_value=path),patch.object(mod.filedialog,'asksaveasfilename',return_value=card),patch.object(mod.simpledialog,'askstring',return_value=unlock):app.exchange_buttons[0].invoke();wait()
                    self.assertTrue(pathlib.Path(card).is_file())
                with patch.object(mod.filedialog,'askopenfilename',return_value=bc):app.exchange_buttons[1].invoke();wait()
                self.assertIn(bi['recipient_pin'],app.exchange_state.get());app.exchange_mode.set('FORTRESS')
                with patch.object(mod.messagebox,'askyesno',return_value=True),patch.object(mod.filedialog,'askopenfilename',side_effect=[a,bc]),patch.object(mod.filedialog,'askopenfilenames',return_value=(str(sample),)),patch.object(mod.filedialog,'askdirectory',return_value=parent),patch.object(mod.simpledialog,'askstring',side_effect=[u,ai['sender_pin'],bi['recipient_pin'],pw,pw]):app.exchange_buttons[2].invoke();wait()
                archive=next(base.glob('VAULT-FINALIS-LAB-EXCHANGE-*/*.egvx'))
                for op in (3,4):
                    with patch.object(mod.messagebox,'askyesno',return_value=True),patch.object(mod.filedialog,'askopenfilename',side_effect=[b,ac,str(archive)]),patch.object(mod.filedialog,'askdirectory',return_value=parent),patch.object(mod.simpledialog,'askstring',side_effect=[v,ai['sender_pin'],pw]):app.exchange_buttons[op].invoke();wait()
                    self.assertEqual(len(app.exchange_tree.get_children()),1)
                restored=next(base.glob('VAULT-FINALIS-LAB-RESTORE-*/restored-public-fixture/LICENSE'));self.assertEqual(restored.read_bytes(),sample.read_bytes())
                with patch.object(mod.filedialog,'askdirectory',return_value=str(restored.parent.parent)):app.exchange_buttons[5].invoke();wait()
                self.assertIn('GUARDIAN VII: clear',app.exchange_state.get())
        finally:app.close()
    def test_saved_trust_and_rewrap(self):
        import secrets
        root=tk.Tk();root.withdraw();app=mod.FinalisApp(root,os.environ['FINALIS_BIN'])
        def wait():
            end=time.monotonic()+60
            while app.busy and time.monotonic()<end:root.update();time.sleep(.02)
            self.assertFalse(app.busy,app.exchange_state.get());self.assertNotIn('Refused / incomplete',app.exchange_state.get())
        try:
            with tempfile.TemporaryDirectory() as parent:
                base=pathlib.Path(parent);folder=base/'trust';folder.mkdir(mode=0o700);u=secrets.token_urlsafe(24);v=secrets.token_urlsafe(24);a=str(base/'a.egvi');card=str(base/'a.egvc');new=str(base/'rewrap.egvi')
                req={'identity_file':a,'unlock':u,'password':''};i=app.call('identity-create',['-private-lab'],private=req)['identity']
                app.call('contact-export',['-private-lab'],private=dict(req,contact_file=card))
                with patch.object(mod.filedialog,'askdirectory',return_value=str(folder)),patch.object(mod.filedialog,'askopenfilename',return_value=card),patch.object(mod.simpledialog,'askstring',side_effect=['sender',i['sender_pin']]),patch.object(mod.messagebox,'askyesno',return_value=True):app.exchange_buttons[8].invoke();wait()
                self.assertIn('trust enrolled',app.exchange_state.get())
                with patch.object(mod.filedialog,'askdirectory',return_value=str(folder)),patch.object(mod.simpledialog,'askstring',side_effect=['sender',i['sender_pin']]):app.exchange_buttons[9].invoke();wait()
                self.assertIn('trust active',app.exchange_state.get())
                with patch.object(mod.filedialog,'askopenfilename',return_value=a),patch.object(mod.filedialog,'asksaveasfilename',return_value=new),patch.object(mod.simpledialog,'askstring',side_effect=[u,v,v]):app.exchange_buttons[11].invoke();wait()
                self.assertIn('original remains valid',app.exchange_state.get());self.assertEqual(app.call('identity-open',['-private-lab'],private=dict(req,identity_file=new,unlock=v))['identity'],i)
                with patch.object(mod.filedialog,'askdirectory',return_value=str(folder)),patch.object(mod.simpledialog,'askstring',side_effect=['sender',i['sender_pin']]),patch.object(mod.messagebox,'askyesno',return_value=True):app.exchange_buttons[10].invoke();wait()
                self.assertIn('revoked locally',app.exchange_state.get())
                rotated=str(base/'rotated.egvi');w=secrets.token_urlsafe(24)
                with patch.object(mod.filedialog,'askopenfilename',return_value=a),patch.object(mod.filedialog,'asksaveasfilename',return_value=rotated),patch.object(mod.simpledialog,'askstring',side_effect=[u,w,w]),patch.object(mod.messagebox,'askyesno',return_value=True):app.exchange_buttons[-1].invoke();wait()
                self.assertIn('New identity keys created',app.exchange_state.get());self.assertNotEqual(app.call('identity-open',['-private-lab'],private=dict(req,identity_file=rotated,unlock=w))['identity'],i)
        finally:app.close()
    def test_creation_recovery(self):
        import secrets
        root=tk.Tk();root.withdraw();app=mod.FinalisApp(root,os.environ['FINALIS_BIN'])
        def wait():
            end=time.monotonic()+60
            while app.busy and time.monotonic()<end:root.update();time.sleep(.02)
            self.assertFalse(app.busy,app.exchange_state.get());self.assertNotIn('Refused / incomplete',app.exchange_state.get())
        try:
            sample=pathlib.Path(__file__).with_name('PublicSamples').resolve()/'LICENSE'
            with tempfile.TemporaryDirectory() as parent:
                base=pathlib.Path(parent);u=secrets.token_urlsafe(24);v=secrets.token_urlsafe(24);pw=secrets.token_urlsafe(24);a=str(base/'a.egvi');b=str(base/'b.egvi');ac=str(base/'a.egvc');bc=str(base/'b.egvc')
                def ident(path,unlock,card):
                    q={'identity_file':path,'unlock':unlock,'password':''};i=app.call('identity-create',['-private-lab'],private=q)['identity'];app.call('contact-export',['-private-lab'],private=dict(q,contact_file=card));return i
                ai=ident(a,u,ac);bi=ident(b,v,bc);app.exchange_mode.set('FORTRESS')
                with patch.object(mod.messagebox,'askyesno',return_value=True),patch.object(mod.filedialog,'askopenfilename',side_effect=[a,bc]),patch.object(mod.filedialog,'askopenfilenames',return_value=(str(sample),)),patch.object(mod.filedialog,'askdirectory',return_value=parent),patch.object(mod.simpledialog,'askstring',side_effect=[u,ai['sender_pin'],bi['recipient_pin'],pw,pw]):app.exchange_buttons[2].invoke();wait()
                archive=next(base.glob('VAULT-FINALIS-LAB-EXCHANGE-*/*.egvx'));raw=archive.read_bytes();stage=archive.parent/('.eva-nx2-write-'+'cd'*16);archive.rename(stage)
                with patch.object(mod.filedialog,'askdirectory',return_value=str(stage.parent)):app.exchange_buttons[12].invoke();wait()
                self.assertIn(stage.name,app.exchange_state.get())
                with patch.object(mod.messagebox,'askyesno',return_value=True),patch.object(mod.filedialog,'askopenfilename',side_effect=[b,ac]),patch.object(mod.filedialog,'askdirectory',return_value=str(stage.parent)),patch.object(mod.simpledialog,'askstring',side_effect=[v,ai['sender_pin'],pw,stage.name]):app.exchange_buttons[13].invoke();wait()
                self.assertIn('Verified and published archive',app.exchange_state.get());self.assertEqual(archive.read_bytes(),raw);self.assertFalse(stage.exists());self.assertEqual(len(app.exchange_tree.get_children()),1)
        finally:app.close()
if __name__=='__main__':unittest.main(verbosity=2)
