"""Graphical Linux per-user installer. No root privileges or package manager."""
import hashlib, os, pathlib, shutil, subprocess, sys, tempfile, tkinter as tk
from tkinter import ttk, messagebox
P=pathlib.Path

def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def check_payload(root, expected_manifest):
    if digest(root/'SHA256SUMS.txt')!=expected_manifest:raise RuntimeError('Manifest mismatch')
    expected={n:h for h,n in (s.split('  ',1) for s in (root/'SHA256SUMS.txt').read_text().splitlines())}
    actual=set()
    for p in root.rglob('*'):
        if p.is_symlink():raise RuntimeError('Unexpected symbolic link: '+str(p))
        if p.is_file() and p!=root/'SHA256SUMS.txt':
            n=p.relative_to(root).as_posix();actual.add(n)
            if expected.get(n)!=digest(p):raise RuntimeError('Package hash mismatch: '+n)
    if actual!=set(expected):raise RuntimeError('Missing package files')

def entry_arg(s):
    # Desktop Entry Exec has both string escaping and command argument escaping.
    if any(c in s for c in '\n\r'):raise RuntimeError('Unsupported installation path')
    s=s.replace('%','%%').replace('\\','\\\\\\\\').replace('"','\\\\"').replace('`','\\\\`').replace('$','\\\\$')
    return '"'+s+'"'

def install(exe, payload, data, progress):
    data=data.resolve(); parent=data/'vtm-labs'; parent.mkdir(parents=True,exist_ok=True)
    dest=parent/'eva-galaxy-vault-2.0'; manifest=digest(payload/'SHA256SUMS.txt')
    if dest.exists() or dest.is_symlink():
        if dest.is_symlink() or not (dest/'VAULT').is_file() or digest(dest/'VAULT')!=digest(exe):raise RuntimeError('Existing installation not changed: '+str(dest))
        check_payload(dest/'payload',manifest)
    else:
        stage=P(tempfile.mkdtemp(prefix='.vault-install-',dir=parent))
        try:
            progress('Copying verified application files…',30)
            shutil.copy2(exe,stage/'VAULT');(stage/'VAULT').chmod(0o700)
            shutil.copytree(payload,stage/'payload')
            progress('Checking installed files…',70);check_payload(stage/'payload',manifest)
            if digest(stage/'VAULT')!=digest(exe):raise RuntimeError('Launcher hash mismatch')
            if dest.exists() or dest.is_symlink():raise RuntimeError('Installation path appeared during installation')
            stage.rename(dest)
        finally:
            if stage.exists():shutil.rmtree(stage)
    progress('Creating application-menu shortcut…',90)
    apps=data/'applications';apps.mkdir(parents=True,exist_ok=True);target=apps/'labs.vtm.evagalaxyvault.desktop'
    icon=str(dest/'payload'/'branding'/'vault.png')
    if any(c in icon for c in '\r\n'):raise RuntimeError('Unsupported icon path')
    entry='[Desktop Entry]\nType=Application\nName=EVA-GALAXY VAULT 2.0\nComment=Secure archives and private identities\nExec='+entry_arg(str(dest/'VAULT'))+'\nIcon='+icon.replace('\\','\\\\')+'\nTerminal=false\nCategories=Utility;Security;\n'
    fd,tmp=tempfile.mkstemp(prefix='.vault-menu-',dir=apps)
    try:
        with os.fdopen(fd,'w') as f:f.write(entry)
        os.chmod(tmp,0o644);os.replace(tmp,target)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    progress('Installation complete',100);return dest

def main():
    exe,payload=map(P,sys.argv[1:]);data=P(os.environ.get('XDG_DATA_HOME') or P.home()/'.local/share')
    if not data.is_absolute():data=P.home()/'.local/share'
    root=tk.Tk();root.title('EVA-GALAXY VAULT 2.0 | Setup');root.geometry('640x330');root.resizable(False,False)
    style=ttk.Style(root);style.theme_use('clam');style.configure('.',background='#111d30',foreground='#f3f7ff');style.configure('TButton',background='#176b88',foreground='white',padding=9)
    root.configure(background='#111d30');frame=ttk.Frame(root,padding=24);frame.pack(fill='both',expand=True)
    ttk.Label(frame,text='EVA-GALAXY VAULT 2.0',font=('TkDefaultFont',22,'bold')).pack(anchor='w');ttk.Label(frame,text='VTM Labs | Install for your Linux account').pack(anchor='w',pady=(4,16))
    ttk.Label(frame,text=str(data/'vtm-labs'/'eva-galaxy-vault-2.0'),wraplength=570).pack(anchor='w');status=tk.StringVar(value='Ready to install. No administrator access needed.');ttk.Label(frame,textvariable=status,wraplength=570).pack(anchor='w',pady=(18,8));bar=ttk.Progressbar(frame,maximum=100);bar.pack(fill='x');row=ttk.Frame(frame);row.pack(fill='x',pady=16)
    def progress(s,n):status.set(s);bar['value']=n;root.update_idletasks()
    def begin():
        button.state(['disabled']);close.state(['disabled']);root.protocol('WM_DELETE_WINDOW',lambda:None)
        try:
            dest=install(exe,payload,data,progress)
            def launch():subprocess.Popen([str(dest/'VAULT')],start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);root.destroy()
            button.configure(text='Open VAULT',command=launch)
        except Exception as e:status.set('Installation stopped.');messagebox.showerror('VAULT setup',str(e),parent=root)
        finally:button.state(['!disabled']);close.state(['!disabled']);root.protocol('WM_DELETE_WINDOW',root.destroy)
    button=ttk.Button(row,text='Install',command=begin);button.pack(side='right');close=ttk.Button(row,text='Close',command=root.destroy);close.pack(side='right',padx=8);root.mainloop()
if __name__=='__main__':main()
