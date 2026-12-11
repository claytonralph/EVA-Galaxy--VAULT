"""Default GUI credential isolation and native round-trip regression."""
import os, pathlib, secrets, tempfile, time, tkinter as tk, unittest
from unittest.mock import patch
import desktop as mod
class PrivateDefault(unittest.TestCase):
    def test_private_default_all_modes(self):
        root=tk.Tk();app=mod.FinalisApp(root,os.environ['FINALIS_BIN']);root.withdraw()
        def wait():
            end=time.monotonic()+60
            while app.busy and time.monotonic()<end:root.update();time.sleep(.02)
            self.assertFalse(app.busy);self.assertNotIn('Refused / incomplete',app.state.get())
        try:
            self.assertEqual(app.identities,{})
            self.assertEqual((app.sender.get(),app.recipient.get()),('',''))
            self.assertEqual(str(app.import_files['state']),'disabled')
            self.assertEqual(str(app.confirmbox['state']),'disabled')
            self.assertFalse(app.legacy_recovery_supported)
            app.confirm.set(True);self.assertEqual(str(app.import_files['state']),'disabled')
            for op in ('identities','create','recovery-create'):
                with self.assertRaises(ValueError):app.call(op,[])
            with tempfile.TemporaryDirectory() as parent:
                base=pathlib.Path(parent);sample=base/'sample.txt';sample.write_bytes(b'VAULT regression input\n'*4096)
                identity=str(base/'owner.egvi');unlock=secrets.token_urlsafe(24)
                with patch.object(mod.filedialog,'asksaveasfilename',return_value=identity),patch.object(mod.simpledialog,'askstring',side_effect=[unlock,unlock]):app.key_create.invoke()
                self.assertIsNotNone(app.private_identity);self.assertEqual(set(app.identities),{'private-sender','private-recipient'})
                self.assertFalse(app.confirm.get());self.assertTrue(pathlib.Path(identity).is_file())
                for mode in ('PERSONAL','QUANTUM','FORTRESS'):
                    app.mode.set(mode);app.confirm.set(True);password=secrets.token_urlsafe(24)
                    create=[unlock] if mode=='QUANTUM' else [unlock,password,password];opening=[unlock] if mode=='QUANTUM' else [unlock,password]
                    with patch.object(mod.messagebox,'askyesno',return_value=True),patch.object(mod.filedialog,'askopenfilenames',return_value=(str(sample),)),patch.object(mod.filedialog,'askdirectory',return_value=parent),patch.object(mod.simpledialog,'askstring',side_effect=create):app.import_files.invoke()
                    wait();self.assertIsNotNone(app.session);self.assertIn('-private-lab',app.session['args']);workspace=app.session['workspace'];app.new_session();app.clear_identity();self.assertEqual(app.identities,{})
                    self.assertEqual(str(app.reopen['state']),'disabled')
                    with patch.object(mod.filedialog,'askopenfilename',return_value=identity),patch.object(mod.simpledialog,'askstring',return_value=unlock):app.key_open.invoke()
                    with patch.object(mod.filedialog,'askdirectory',return_value=workspace),patch.object(mod.messagebox,'askyesno',return_value=True):app.reopen.invoke()
                    self.assertIsNotNone(app.session)
                    with patch.object(mod.simpledialog,'askstring',side_effect=opening):app.verify.invoke()
                    wait();self.assertTrue(app.verified)
                    with patch.object(mod.simpledialog,'askstring',side_effect=opening):app.restore.invoke()
                    wait();self.assertEqual((pathlib.Path(app.session['restored'])/sample.name).read_bytes(),sample.read_bytes());app.new_session()
                    print(mode,'private identity / create / reopen / verify / extract PASS',flush=True)
                app.clear_identity();self.assertEqual(app.identities,{});self.assertEqual(str(app.import_files['state']),'disabled')
        finally:app.close()
if __name__=='__main__':unittest.main(verbosity=2)
