import os,re,tkinter as tk,unittest
from unittest.mock import patch
import desktop as mod
class PasswordGenerator(unittest.TestCase):
    def test_entropy_source_and_format(self):
        with patch.object(mod.secrets,'token_urlsafe',return_value='mock') as source:
            self.assertEqual(mod.generate_password(),'mock');source.assert_called_once_with(32)
        samples=[mod.generate_password() for _ in range(1000)]
        self.assertEqual(len(set(samples)),len(samples))
        self.assertTrue(all(re.fullmatch(r'[A-Za-z0-9_-]{43}',v) for v in samples))
    def test_dialog_controls(self):
        root=tk.Tk();app=mod.FINALISApp(root,os.environ['FINALIS_BIN']) if hasattr(mod,'FINALISApp') else mod.FinalisApp(root,os.environ['FINALIS_BIN'])
        try:
            root.update();dialog=app.password_generator();root.update()
            def walk(w):
                for c in w.winfo_children():yield c;yield from walk(c)
            controls=list(walk(dialog));entry=next(c for c in controls if isinstance(c,mod.ttk.Entry));before=entry.get();self.assertEqual(entry.cget('show'),'*')
            buttons={c.cget('text'):c for c in controls if isinstance(c,mod.ttk.Button)}
            check=next(c for c in controls if isinstance(c,mod.ttk.Checkbutton));check.invoke();self.assertEqual(entry.cget('show'),'')
            buttons['Generate new'].invoke();self.assertNotEqual(entry.get(),before);self.assertEqual(entry.cget('show'),'*')
            with patch.object(mod.messagebox,'askyesno',return_value=False),patch.object(root,'clipboard_append') as append:
                buttons['Copy password'].invoke();append.assert_not_called()
            with patch.object(mod.messagebox,'askyesno',return_value=True),patch.object(root,'clipboard_clear'),patch.object(root,'clipboard_append') as append:
                buttons['Copy password'].invoke();append.assert_called_once_with(entry.get())
            buttons['Close'].invoke();self.assertFalse(dialog.winfo_exists())
        finally:app.close()
