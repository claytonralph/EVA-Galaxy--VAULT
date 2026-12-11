"""Native presentation regression; use the actual RC4 backend, no mock crypto."""
import importlib.util, os, pathlib, tkinter as tk, unittest
from unittest.mock import patch
here=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('finalis_desktop',here/'desktop.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
class Branding(unittest.TestCase):
    def test_assets_navigation_and_safety_defaults(self):
        root=tk.Tk();app=mod.FinalisApp(root,os.environ['FINALIS_BIN'])
        try:
            root.geometry('940x700');root.update()
            self.assertEqual(app.window_icon.width(),512)
            self.assertEqual(root.title(),'EVA-GALAXY VAULT 2.0')
            self.assertEqual(len(app.tabs.tabs()),3)
            self.assertEqual(app.mode.get(),'FORTRESS');self.assertFalse(app.confirm.get())
            self.assertEqual(str(app.import_files['state']),'disabled');self.assertEqual(str(app.restore['state']),'disabled')
            for tab in app.tabs.tabs():
                app.tabs.select(tab);root.update();self.assertEqual(app.tabs.select(),tab)
            self.assertEqual(len(app.exchange_buttons),15)
            def labels(w):
                for child in w.winfo_children():
                    if isinstance(child,mod.ttk.Label):yield str(child.cget('text'))
                    yield from labels(child)
            self.assertFalse(any('Not approved for confidential information' in t or 'PUBLIC DATA ONLY | Fixture credentials' in t for t in labels(root)))
            with patch.object(mod.messagebox,'showinfo') as dialog:
                app.security_notice.invoke()
                self.assertIn('Open-source release',dialog.call_args.args[1])
                self.assertIn('SECURITY.md',dialog.call_args.args[1])
        finally:app.close()
if __name__=='__main__':unittest.main(verbosity=2)
