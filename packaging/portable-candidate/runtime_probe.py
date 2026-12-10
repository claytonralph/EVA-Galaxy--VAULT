"""Probe only the bundled candidate; no confidential inputs."""
import json,pathlib,ssl,sys,tkinter,platform
root=pathlib.Path(sys.executable).parent.resolve()
if pathlib.Path(sys.prefix).resolve()!=root or not all(pathlib.Path(p).resolve().is_relative_to(root) for p in sys.path):
    raise RuntimeError('Python path outside private bundle')
t=tkinter.Tk(); t.update()
try:
    paths=[pathlib.Path(tkinter.__file__),pathlib.Path(t.tk.eval('info library')),pathlib.Path(t.tk.eval('set tk_library'))]
    if not all(p.resolve().is_relative_to(root) for p in paths):
        raise RuntimeError(f'Runtime path outside private bundle: {paths}')
    print(json.dumps({'python':sys.version,'machine':platform.machine(),'tk':t.tk.call('info','patchlevel'),'ssl':ssl.OPENSSL_VERSION,'paths':[str(p) for p in paths]}))
finally:
    t.destroy()
