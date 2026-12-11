"""Local launch diagnostic: initialize the shipped GUI with its native runtime."""
import importlib.util, pathlib, tkinter as tk, subprocess
rootdir=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('vault_desktop',rootdir/'desktop.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
r=tk.Tk();r.withdraw();app=m.FinalisApp(r,rootdir/'finalis-lab');r.update_idletasks();r.update();r.destroy()
print('VAULT desktop startup OK; Tk',tk.TkVersion)
