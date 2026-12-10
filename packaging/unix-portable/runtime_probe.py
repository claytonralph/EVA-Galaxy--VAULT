"""Prove Python and Tk library paths resolve inside the private Unix runtime."""
import json,pathlib,ssl,sys,tkinter,platform
root=pathlib.Path(sys.executable).resolve().parent.parent
assert pathlib.Path(sys.prefix).resolve()==root
assert all(pathlib.Path(p).resolve().is_relative_to(root) for p in sys.path)
t=tkinter.Tk();t.update()
try:
    paths=[pathlib.Path(tkinter.__file__),pathlib.Path(t.tk.eval('info library')),pathlib.Path(t.tk.eval('set tk_library'))]
    if not all(p.resolve().is_relative_to(root) for p in paths):
        raise RuntimeError(f'Runtime path outside private bundle: {paths}')
    print(json.dumps({'python':sys.version,'machine':platform.machine(),'tk':t.tk.call('info','patchlevel'),'ssl':ssl.OPENSSL_VERSION,'paths':[str(p) for p in paths]}))
finally:
    t.destroy()
