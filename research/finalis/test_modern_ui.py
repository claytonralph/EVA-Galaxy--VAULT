"""Presentation regression against the actual native backend."""
import os, tkinter as tk, unittest
from desktop import FinalisApp
class ModernUI(unittest.TestCase):
    def test_guidance_and_persistent_browsers(self):
        root=tk.Tk(); app=FinalisApp(root,os.environ['FINALIS_BIN'],lab_fixtures=True)
        try:
            root.geometry('940x700'); root.update()
            self.assertIn('Configure',app.step_text.get())
            app.confirm.set(True);self.assertIn('Create or open',app.step_text.get())
            app.mode.set('PERSONAL');self.assertFalse(app.confirm.get());self.assertIn('Password',app.mode_help.get())
            self.assertEqual(str(app.recipients['state']),'disabled')
            app.mode.set('QUANTUM');self.assertIn('ML-KEM',app.mode_help.get())
            app.mode.set('FORTRESS');self.assertIn('Both',app.mode_help.get())
            self.assertFalse(app.confirm.get());self.assertEqual(str(app.restore['state']),'disabled')
            for index,tree in [(0,app.tree),(1,app.exchange_tree)]:
                app.tabs.select(index);root.update();self.assertTrue(tree.winfo_ismapped());self.assertGreater(tree.winfo_height(),40)
            app.busy=True;app.refresh();self.assertIn('running',app.activity.get());self.assertEqual(str(app.exchange_buttons[0]['state']),'disabled')
            app.busy=False;app.refresh();self.assertIn('Ready',app.activity.get())
        finally:app.busy=False;app.close()
if __name__=='__main__':unittest.main()
