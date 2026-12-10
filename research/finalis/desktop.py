#!/usr/bin/env python3
"""Separate FINALIS desktop lab. Generated fixtures and explicitly public real files only."""
import json
import os
from pathlib import Path
import queue
import subprocess
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog, font as tkfont

# Presentation layer only. The RC4 backend and security checks are unchanged.
BG='#0b1020'; PANEL='#131c31'; FIELD='#1b2944'; EDGE='#344467'
FG='#edf5ff'; MUTED='#a5b6d3'; CYAN='#56dcff'; VIOLET='#a58bff'; WARNING='#ffd0a0'

class FinalisApp:
    def setup_style(self):
        root=self.root
        root.configure(background=BG)
        family=tkfont.nametofont('TkDefaultFont').actual('family')
        fixed=tkfont.nametofont('TkFixedFont').actual('family')
        root.option_add('*TCombobox*Listbox.background', FIELD)
        root.option_add('*TCombobox*Listbox.foreground', FG)
        root.option_add('*TCombobox*Listbox.selectBackground', '#31518a')
        root.option_add('*TCombobox*Listbox.selectForeground', FG)
        style=ttk.Style(root);style.theme_use('clam')
        style.configure('.',background=BG,foreground=FG,font=(family,10),bordercolor=EDGE,lightcolor=EDGE,darkcolor=EDGE,troughcolor=BG,focuscolor=CYAN)
        style.configure('TFrame',background=BG)
        style.configure('Panel.TFrame',background=PANEL)
        style.configure('TLabel',background=BG,foreground=FG)
        style.configure('Muted.TLabel',foreground=MUTED)
        style.configure('Panel.TLabel',background=PANEL,foreground=FG)
        style.configure('Brand.TLabel',font=(family,22,'bold'),foreground=FG)
        style.configure('Help.TLabel',foreground=MUTED,font=(family,10),padding=(0,3))
        style.configure('Status.TLabel',background=PANEL,foreground=CYAN,padding=(12,7),font=(family,10,'bold'))
        style.configure('Step.TLabel',background=PANEL,foreground=FG,padding=(12,8),font=(family,10,'bold'))
        style.configure('Footer.TLabel',background=PANEL,foreground=MUTED,padding=(12,7))
        style.configure('Eyebrow.TLabel',font=(family,9,'bold'),foreground=CYAN)
        style.configure('Version.TLabel',font=(family,10,'bold'),foreground=VIOLET)
        style.configure('Fingerprint.TLabel',font=(fixed,9),foreground=MUTED)
        style.configure('Section.TLabel',font=(family,13,'bold'),foreground=FG)
        style.configure('Warning.TLabel',background='#302336',foreground=WARNING,padding=(10,5),font=(family,10,'bold'))
        style.configure('TLabelframe',background=BG,borderwidth=1,relief='solid',bordercolor=EDGE)
        style.configure('TLabelframe.Label',background=BG,foreground=CYAN,font=(family,10,'bold'))
        style.configure('TButton',background=FIELD,foreground=FG,borderwidth=1,padding=(9,5),relief='flat',anchor='center')
        style.map('TButton',background=[('disabled','#141d31'),('pressed','#294472'),('active','#263b63')],foreground=[('disabled','#7183a3')],bordercolor=[('focus',CYAN),('active',VIOLET)])
        style.configure('Primary.TButton',background='#4f3ab3',foreground='#ffffff',bordercolor='#856bf5',font=(family,10,'bold'))
        style.map('Primary.TButton',background=[('disabled','#252641'),('pressed','#7056df'),('active','#674dd7')],foreground=[('disabled','#8a8ca9')],bordercolor=[('focus',CYAN)])
        style.configure('TCheckbutton',background=BG,foreground=FG,indicatorbackground=FIELD,indicatorforeground=CYAN,padding=(1,4))
        style.map('TCheckbutton',background=[('active',BG)],foreground=[('disabled','#7183a3')],indicatorbackground=[('selected','#6250c5'),('disabled','#20283b')])
        style.configure('TCombobox',fieldbackground=FIELD,background=FIELD,foreground=FG,arrowcolor=CYAN,padding=4)
        style.map('TCombobox',fieldbackground=[('readonly',FIELD),('disabled','#141d31')],foreground=[('disabled','#7183a3'),('readonly',FG)],selectbackground=[('readonly',FIELD)],selectforeground=[('readonly',FG)])
        style.configure('TNotebook',background=BG,borderwidth=0,tabmargins=(0,0,0,0))
        style.configure('TNotebook.Tab',background=FIELD,foreground=MUTED,padding=(16,7),borderwidth=0,font=(family,10,'bold'))
        style.map('TNotebook.Tab',expand=[('selected',(0,0,0,0))],background=[('selected','#24365d'),('active','#1d2d4e')],foreground=[('selected',CYAN),('active',FG)])
        style.configure('Treeview',background=PANEL,fieldbackground=PANEL,foreground=FG,rowheight=29,borderwidth=0)
        style.configure('Treeview.Heading',background=FIELD,foreground=CYAN,font=(family,10,'bold'),relief='flat',padding=(8,5))
        style.map('Treeview',background=[('selected','#3d3979')],foreground=[('selected',FG)])
        style.map('Treeview.Heading',background=[('active','#263b63')])
        style.configure('Horizontal.TProgressbar',background=CYAN,troughcolor=FIELD,bordercolor=EDGE,lightcolor=CYAN,darkcolor=CYAN)
        for direction in ('Horizontal','Vertical'):
            style.configure(direction+'.TScrollbar',background=EDGE,arrowcolor=MUTED,troughcolor=PANEL,bordercolor=BG,lightcolor=EDGE,darkcolor=EDGE,borderwidth=0,arrowsize=12)
            style.map(direction+'.TScrollbar',background=[('active','#48628c')])
        assets=Path(__file__).with_name('branding');self.art={}
        for name in ('vault-64','archive','exchange','shield','key','add','open','check','extract','reset'):
            self.art[name]=tk.PhotoImage(master=root,file=str(assets/(name+'.png')))
        self.window_icon=tk.PhotoImage(master=root,file=str(assets/'vault.png'))
        root.iconphoto(True,self.window_icon)
        if os.name=='nt':
            try:root.iconbitmap(default=str(assets/'vault.ico'))
            except tk.TclError:pass

    def icon_button(self,parent,text,command,icon=None,primary=False):
        options={'style':'Primary.TButton' if primary else 'TButton'}
        if icon:options.update(image=self.art[icon],compound='left')
        return ttk.Button(parent,text=text,command=command,**options)

    def scroll_tab(self,tabs):
        outer=ttk.Frame(tabs)
        canvas=tk.Canvas(outer,background=BG,highlightthickness=0,borderwidth=0)
        bar=ttk.Scrollbar(outer,orient='vertical',command=canvas.yview)
        hbar=ttk.Scrollbar(outer,orient='horizontal',command=canvas.xview)
        outer.columnconfigure(0,weight=1);outer.rowconfigure(0,weight=1)
        canvas.configure(yscrollcommand=bar.set,xscrollcommand=hbar.set);canvas.grid(row=0,column=0,sticky='nsew')
        content=ttk.Frame(canvas,padding=(4,8,4,4));item=canvas.create_window(0,0,anchor='nw',window=content)
        def resize(_=None):
            width=max(1,canvas.winfo_width());height=max(1,canvas.winfo_height());needed=content.winfo_reqheight();needed_width=content.winfo_reqwidth()
            canvas.itemconfigure(item,width=max(width,needed_width),height=max(height,needed))
            canvas.configure(scrollregion=(0,0,max(width,needed_width),max(height,needed)))
            if needed>height:bar.grid(row=0,column=1,sticky='ns')
            else:bar.grid_remove()
            if needed_width>width:hbar.grid(row=1,column=0,sticky='ew')
            else:hbar.grid_remove()
        canvas.bind('<Configure>',resize);content.bind('<Configure>',resize)
        # Wheel events stay local to the tab background; trees retain their own scrolling.
        def wheel(e):
            if canvas.winfo_height()<content.winfo_reqheight():
                canvas.yview_scroll(-1 if (getattr(e,'num',0)==4 or getattr(e,'delta',0)>0) else 1,'units')
                return 'break'
        def bind_wheel(widget):
            if isinstance(widget,(ttk.Frame,ttk.LabelFrame,ttk.Label,ttk.Button,tk.Canvas)):
                widget.bind('<MouseWheel>',wheel);widget.bind('<Button-4>',wheel);widget.bind('<Button-5>',wheel)
            for child in widget.winfo_children():bind_wheel(child)
        outer.after_idle(lambda:bind_wheel(canvas))
        return outer,content

    def table(self,parent,first):
        frame=ttk.Frame(parent);frame.pack(fill='both',expand=True)
        frame.rowconfigure(0,weight=1);frame.columnconfigure(0,weight=1)
        tree=ttk.Treeview(frame,columns=('kind','size','sha'),show='tree headings',height=3)
        for col,title,width in (('#0',first,255),('kind','Type',85),('size','Bytes',100),('sha','SHA-256',470)):
            tree.heading(col,text=title);tree.column(col,width=width,minwidth=60,anchor='e' if col=='size' else 'w')
        tree.grid(row=0,column=0,sticky='nsew')
        # Full digests remain available through the horizontal scrollbar.
        tree.column('#0',width=240,stretch=True);tree.column('sha',width=470,stretch=False)
        y=ttk.Scrollbar(frame,orient='vertical',command=tree.yview);y.grid(row=0,column=1,sticky='ns')
        x=ttk.Scrollbar(frame,orient='horizontal',command=tree.xview);x.grid(row=1,column=0,sticky='ew')
        tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
        return tree

    def __init__(self,root,binary):
        self.root=root; self.binary=Path(binary).resolve(); self.events=queue.Queue();self.busy=False;self.session=None;self.verified=False;self.proc=None
        root.title('EVA-GALAXY VAULT 1.0 | Experimental');root.geometry('1200x880');root.minsize(940,700)
        self.setup_style()
        panel=ttk.Frame(root,padding=(22,12,22,10));panel.pack(fill='both',expand=True)
        header=ttk.Frame(panel);header.pack(fill='x',pady=(0,8))
        ttk.Label(header,image=self.art['vault-64']).pack(side='left',padx=(0,12))
        brand=ttk.Frame(header);brand.pack(side='left',fill='y')
        ttk.Label(brand,text='VTM LABS  /  VERSION 1.0',style='Eyebrow.TLabel').pack(anchor='w')
        ttk.Label(brand,text='EVA-GALAXY VAULT',style='Brand.TLabel').pack(anchor='w')
        ttk.Label(brand,text='Archive protection • Identity management • Recovery',style='Muted.TLabel').pack(anchor='w')
        right=ttk.Frame(header);right.pack(side='right',anchor='n')
        ttk.Label(right,text='EXPERIMENTAL',style='Version.TLabel').pack(anchor='e')
        ttk.Label(right,text='Offline desktop edition',style='Muted.TLabel').pack(anchor='e')
        ttk.Label(panel,text='PUBLIC DATA ONLY  |  Fixture keys are public. Never use confidential files.',style='Warning.TLabel').pack(fill='x',pady=(0,8))
        footer=ttk.Frame(panel,style='Panel.TFrame');footer.pack(side='bottom',fill='x',pady=(8,0))
        self.activity=tk.StringVar(value='Ready')
        ttk.Label(footer,textvariable=self.activity,style='Status.TLabel').pack(side='left')
        ttk.Label(footer,text='LOCAL PROCESSING  /  VTM LABS',style='Footer.TLabel').pack(side='right')
        tabs=ttk.Notebook(panel);tabs.pack(fill='both',expand=True);self.tabs=tabs
        archive_page,archive_tab=self.scroll_tab(tabs);exchange_page,exchange_tab=self.scroll_tab(tabs);recovery_page,recovery_tab=self.scroll_tab(tabs)
        tabs.add(archive_page,text='  Archives',image=self.art['archive'],compound='left');tabs.add(exchange_page,text='  Identity & exchange',image=self.art['exchange'],compound='left');tabs.add(recovery_page,text='  Recovery lab',image=self.art['shield'],compound='left');panel=archive_tab
        self.step_text=tk.StringVar(value='01  Configure protection   /   02  Create or open   /   03  Verify   /   04  Restore')
        ttk.Label(panel,textvariable=self.step_text,style='Step.TLabel',wraplength=820).pack(fill='x',pady=(0,6))
        config=ttk.LabelFrame(panel,text=' 01  Protection & identity ',padding=10);config.pack(fill='x')
        for i in range(3):config.columnconfigure(i,weight=1)
        self.mode=tk.StringVar(value='FORTRESS');self.recipient=tk.StringVar(value='recipient-alpha');self.sender=tk.StringVar(value='sender-alpha');self.compress=tk.BooleanVar(value=False);self.pad=tk.BooleanVar(value=True);self.confirm=tk.BooleanVar(value=False);self.pins=tk.StringVar();self.state=tk.StringVar(value='Ready. Choose protection and confirm fingerprints.')
        for i,text in enumerate(('Protection mode','Recipient identity','Trusted sender')):ttk.Label(config,text=text,style='Muted.TLabel').grid(row=0,column=i,sticky='w',pady=(0,3))
        self.modes=ttk.Combobox(config,state='readonly',values=('PERSONAL','QUANTUM','FORTRESS'),textvariable=self.mode,width=15);self.modes.grid(row=1,column=0,sticky='ew',padx=(0,12))
        self.recipients=ttk.Combobox(config,state='readonly',values=('recipient-alpha','recipient-beta'),textvariable=self.recipient,width=20);self.recipients.grid(row=1,column=1,sticky='ew',padx=(0,12))
        self.senders=ttk.Combobox(config,state='readonly',values=('sender-alpha','sender-beta'),textvariable=self.sender,width=20);self.senders.grid(row=1,column=2,sticky='ew')
        self.mode_help=tk.StringVar()
        ttk.Label(config,textvariable=self.mode_help,style='Help.TLabel',wraplength=820).grid(row=2,column=0,columnspan=3,sticky='w')
        self.codec=ttk.Checkbutton(config,text='Zstandard (size leakage)',variable=self.compress);self.codec.grid(row=3,column=0,sticky='w',pady=5);self.padding=ttk.Checkbutton(config,text='Size padding',variable=self.pad);self.padding.grid(row=3,column=1,sticky='w');self.confirmbox=ttk.Checkbutton(config,text='Confirm fingerprints',variable=self.confirm);self.confirmbox.grid(row=3,column=2,sticky='w')
        ttk.Label(config,textvariable=self.pins,wraplength=820,justify='left',style='Fingerprint.TLabel').grid(row=4,column=0,columnspan=3,sticky='w',pady=(0,3))
        self.private_identity=None;self.private_path=None;self.identity_status=tk.StringVar(value='Public fixture identities active.')
        ir=ttk.Frame(config);ir.grid(row=5,column=0,columnspan=3,sticky='ew')
        self.key_create=self.icon_button(ir,'Create private identity…',lambda:self.choose_identity(True),'add');self.key_open=self.icon_button(ir,'Unlock private identity…',lambda:self.choose_identity(False),'key');self.key_clear=self.icon_button(ir,'Use public fixtures',self.clear_identity)
        for b in (self.key_create,self.key_open,self.key_clear):b.pack(side='left',padx=(0,8))
        ttk.Label(config,textvariable=self.identity_status,wraplength=820,style='Muted.TLabel').grid(row=6,column=0,columnspan=3,sticky='w',pady=(4,0))
        self.controls=(self.modes,self.recipients,self.senders,self.codec,self.padding,self.confirmbox)
        actions=ttk.LabelFrame(panel,text=' 02  Archive operations ',padding=6);actions.pack(fill='x',pady=(8,5))
        self.create=self.icon_button(actions,'Create sample…',self.create_archive,'add');self.import_files=self.icon_button(actions,'Add public files…',self.create_from_files,'add',True);self.reopen=self.icon_button(actions,'Open session…',self.open_session,'open');self.verify=self.icon_button(actions,'Verify & browse',lambda:self.start('verify'),'check');self.restore=self.icon_button(actions,'Restore files',lambda:self.start('restore'),'extract');self.reset=self.icon_button(actions,'New session',self.new_session,'reset')
        for i,b in enumerate((self.create,self.import_files,self.reopen,self.verify,self.restore,self.reset)):
            actions.columnconfigure(i,weight=1,uniform='action');b.grid(row=0,column=i,sticky='ew',padx=3,pady=2)
        self.progress=ttk.Progressbar(actions,mode='determinate',value=0);self.progress.grid(row=1,column=0,columnspan=6,sticky='ew',padx=3,pady=(4,0))
        self.location=tk.StringVar(value='No archive created.');ttk.Label(panel,textvariable=self.location,wraplength=850,style='Muted.TLabel').pack(anchor='w',pady=(0,5))
        ttk.Label(panel,textvariable=self.state,wraplength=850,foreground=CYAN).pack(anchor='w',pady=(0,4))
        browser=ttk.LabelFrame(archive_page,text=' 03  Authenticated contents | verification required ',padding=6);browser.grid(row=2,column=0,columnspan=2,sticky='ew',padx=4,pady=(6,4))
        self.tree=self.table(browser,'Archive path')
        self.recovery=None;self.legacy_recovery_supported=os.name!='nt';self.recovery_state=tk.StringVar(value='No recovery workspace selected.' if self.legacy_recovery_supported else 'Legacy synthetic recovery demo is unavailable on Windows. Use Identity & exchange for NX2 recovery.')
        ttk.Label(recovery_tab,text='Recovery workspace',style='Section.TLabel').pack(anchor='w')
        ttk.Label(recovery_tab,text='Separate synthetic recovery fixture, not NX2 operational recovery. A simulated interruption leaves published files and a pending receipt. Verify and reconcile accounting only after confirming exclusive control.',wraplength=850,justify='left',style='Muted.TLabel').pack(anchor='w',pady=12)
        recactions=ttk.Frame(recovery_tab);recactions.pack(fill='x');self.rec_create=self.icon_button(recactions,'Create public fixture…',lambda:self.recovery_choose('recovery-create'),'add');self.rec_interrupt=self.icon_button(recactions,'Simulate interruption…',lambda:self.recovery_choose('recovery-interrupt'));self.rec_inspect=self.icon_button(recactions,'Inspect recovery…',lambda:self.recovery_choose('recovery-inspect'),'open');self.rec_reconcile=self.icon_button(recactions,'Verify & reconcile',self.reconcile,'check',True)
        for i,b in enumerate((self.rec_create,self.rec_interrupt,self.rec_inspect,self.rec_reconcile)):recactions.columnconfigure(i%2,weight=1);b.grid(row=i//2,column=i%2,sticky='ew',padx=4,pady=4)
        ttk.Label(recovery_tab,text='Recovery report',style='Section.TLabel').pack(anchor='w',pady=(16,0))
        ttk.Label(recovery_tab,textvariable=self.recovery_state,wraplength=850,justify='left',foreground=CYAN).pack(anchor='w',pady=18)
        self.setup_exchange(exchange_tab,exchange_page)
        ids=self.call('identities',[]);self.identities={i['id']:i['fingerprint'] for i in ids['identities']};assert ids['synthetic_only'] is True and ids['production_ready'] is False
        for var in (self.mode,self.recipient,self.sender,self.compress,self.pad):var.trace_add('write',self.changed)
        self.confirm.trace_add('write',lambda *_:self.refresh());self.changed();root.protocol('WM_DELETE_WINDOW',self.close);self.poll_id=root.after(50,self.poll)
    def call(self,op,args,selected=(),private=None):
        if private is not None:
            request=dict(private,files=[os.path.abspath(p) for p in selected]);extra=['-private-stdin'];payload=json.dumps(request)
        else:extra=['-public-files-stdin'] if selected else [];payload=json.dumps([os.path.abspath(p) for p in selected]) if selected else None
        p=subprocess.run([str(self.binary),'-op',op,*args,*extra],input=payload,capture_output=True,encoding="utf-8",timeout=None if op in ('create','verify','restore','exchange-create','exchange-verify','exchange-restore','exchange-reconcile','exchange-recover-create') else 180,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0));r=json.loads(p.stdout)
        if r.get('production_ready') is not False or (r.get('synthetic_only') is not True if op=='identities' else r.get('lab_only') is not True):raise ValueError('Unsafe or invalid laboratory report')
        if op not in ('identities','describe') and r.get('public_import') is not ('-public-import' in args):raise ValueError('Mismatched public input profile')
        if op not in ('identities','describe') and r.get('private_lab') is not ('-private-lab' in args):raise ValueError('Mismatched credential profile')
        if op!='identities' and r.get('operation')!=op:raise ValueError('Mismatched backend operation')
        if p.returncode!=0 or r.get('error'):raise RuntimeError(f"{r.get('error','Backend failed')} | Workspace: {r.get('workspace','')} | Published: {r.get('published',False)} | Residue: {r.get('residue','')}")
        return r
    def setup_exchange(self,tab,page):
        ttk.Label(tab,text='Identity & archive exchange',style='Section.TLabel').pack(anchor='w')
        ttk.Label(tab,text='PUBLIC DATA ONLY. Public contacts are not certificates. Confirm full role fingerprints independently of the card or archive. Saved trust is local only; no global revocation or replay protection.',wraplength=850,justify='left',style='Muted.TLabel').pack(anchor='w',pady=(3,5))
        top=ttk.Frame(tab);top.pack(fill='x');self.exchange_mode=tk.StringVar(value='FORTRESS');self.exchange_compress=tk.BooleanVar(value=False);self.exchange_pad=tk.BooleanVar(value=True)
        ttk.Label(top,text='Expected mode:').pack(side='left');ttk.Combobox(top,state='readonly',textvariable=self.exchange_mode,values=('PERSONAL','QUANTUM','FORTRESS'),width=15).pack(side='left',padx=8)
        ttk.Checkbutton(top,text='Compression (size leakage)',variable=self.exchange_compress).pack(side='left',padx=6);ttk.Checkbutton(top,text='Padding',variable=self.exchange_pad).pack(side='left',padx=6)
        self.exchange_buttons=[]
        def group(title,items,columns=3,check=False):
            frame=ttk.LabelFrame(tab,text=' '+title+' ',padding=4);frame.pack(fill='x',pady=(4,0))
            offset=0
            if check:
                self.use_trust=tk.BooleanVar(value=False)
                b=ttk.Checkbutton(frame,text='Use saved trust folder',variable=self.use_trust);b.grid(row=0,column=0,columnspan=columns,sticky='w');self.exchange_buttons.append(b);offset=1
            for i,(title,op,icon,primary) in enumerate(items):
                b=self.icon_button(frame,title,lambda op=op:self.exchange_choose(op),icon,primary);b.grid(row=offset+i//columns,column=i%columns,sticky='ew',padx=3,pady=2);self.exchange_buttons.append(b)
            for c in range(columns):frame.columnconfigure(c,weight=1)
        group('01  Archive exchange',[('Export contact…','contact-export','key',False),('Inspect contact…','contact-inspect','open',False),('Create for recipient…','exchange-create','add',True),('Verify archive…','exchange-verify','check',False),('Extract archive…','exchange-restore','extract',False)],5)
        group('02  Extraction recovery',[('Inspect interrupted extraction…','exchange-recovery-status','open',False),('Verify & reconcile published extraction…','exchange-reconcile','check',False)],2)
        group('03  Trusted contacts & identity',[('Trust contact…','contact-trust','shield',False),('Inspect saved pin…','contact-trusted','open',False),('Revoke saved pin…','contact-revoke',None,False),('Rewrap identity…','identity-rewrap','key',False)],4,True)
        group('04  Creation recovery & rotation',[('Inspect interrupted creation…','exchange-creation-status','open',False),('Verify & recover archive…','exchange-recover-create','check',False),('Rotate identity keys…','identity-rotate','key',False)],3)
        self.exchange_state=tk.StringVar(value='Choose an operation. Confirm fingerprints independently before enrolling trust.')
        ttk.Label(tab,textvariable=self.exchange_state,wraplength=850,justify='left',foreground=CYAN).pack(anchor='w',pady=4)
        browser=ttk.LabelFrame(page,text=' Authenticated archive contents ',padding=6);browser.grid(row=2,column=0,columnspan=2,sticky='ew',padx=4,pady=(6,4))
        self.exchange_tree=self.table(browser,'Authenticated path')
    def exchange_choose(self,op):
        if self.busy:return
        req={'identity_file':'','unlock':'','password':'','contact_file':'','archive_file':''};args=['-private-lab'];selected=();m=self.exchange_mode.get();create=op=='exchange-create';opening=op in ('exchange-verify','exchange-restore','exchange-reconcile','exchange-recover-create')
        if op in ('exchange-recovery-status','exchange-creation-status'):
            parent=filedialog.askdirectory(title='Choose existing VAULT-FINALIS-LAB workspace')
            if not parent:return
            args=['-workspace',os.path.abspath(parent)];req=None
        def choose_card():return filedialog.askopenfilename(title='Choose public contact card',filetypes=[('VAULT public contact','*.egvc')])
        if create or opening:
            if not messagebox.askyesno('Public data only','This experimental application is not approved for confidential data. Use only public files and trusted private laboratory folders. Continue?'):return
            args+=['-public-import','-mode',m]
        if op in ('contact-export','identity-rewrap','identity-rotate') or create or (opening and m!='PERSONAL'):
            path=filedialog.askopenfilename(title='Choose YOUR encrypted identity',filetypes=[('VAULT identity','*.egvi')]);
            if not path:return
            req['identity_file']=os.path.abspath(path);req['unlock']=simpledialog.askstring('Identity unlock','Your local identity passphrase',show='*',parent=self.root)
            if req['unlock'] is None:return
        if op in ('identity-rewrap','identity-rotate'):
            if op=='identity-rotate' and not messagebox.askyesno('Rotate identity keys','Create a distinct new identity? Keep your original identity to open old archives. Share the new public contact and independently confirm its pins; saved contacts are not automatically revoked or updated.'):return
            path=filedialog.asksaveasfilename(title='Save new encrypted copy (original unchanged)',defaultextension='.egvi',filetypes=[('VAULT identity','*.egvi')])
            if not path:return
            new=simpledialog.askstring('New passphrase','Enter a new distinct identity passphrase (at least 16 characters)',show='*',parent=self.root)
            if not new or simpledialog.askstring('Confirm passphrase','Repeat new identity passphrase',show='*',parent=self.root)!=new:return
            req.update(new_identity_file=os.path.abspath(path),new_unlock=new)
        if op in ('contact-trust','contact-trusted','contact-revoke'):
            folder=filedialog.askdirectory(title='Choose existing private trust directory (owner-only permissions)')
            if not folder:return
            role=simpledialog.askstring('Contact role','Enter sender or recipient',parent=self.root)
            if role not in ('sender','recipient'):return
            pin=simpledialog.askstring('Trust fingerprint','Full SHA-256 '+role+' fingerprint independently verified',parent=self.root)
            if not pin:return
            req.update(trust_dir=os.path.abspath(folder),trust_role=role,trust_pin=pin.strip().lower())
            if op=='contact-trust':
                path=choose_card()
                if not path:return
                req['contact_file']=os.path.abspath(path)
                if not messagebox.askyesno('Confirm trust','Confirm that this role fingerprint was independently verified, not obtained solely from the card. Save locally?'):return
            if op=='contact-revoke' and not messagebox.askyesno('Revoke saved pin','Revoke this role in this trust folder? The saved pin cannot be re-enrolled while its revocation marker exists.'):return
        if op=='contact-export':
            path=filedialog.asksaveasfilename(title='Export public keys only',defaultextension='.egvc',filetypes=[('VAULT public contact','*.egvc')]);
            if not path:return
            req['contact_file']=os.path.abspath(path)
        elif op=='contact-inspect' or opening or (create and m!='PERSONAL'):
            if (create or opening) and self.use_trust.get():
                folder=filedialog.askdirectory(title='Choose existing private trust directory')
                if not folder:return
                req['trust_dir']=os.path.abspath(folder)
            else:
                path=choose_card()
                if not path:return
                req['contact_file']=os.path.abspath(path)
        if create or opening:
            pin=simpledialog.askstring('Confirm sender fingerprint','Full SHA-256 sender fingerprint from your own identity export' if create else 'Full SHA-256 SENDER fingerprint obtained independently from the sender (not the archive or card)',parent=self.root)
            if not pin:return
            args+=['-sender-pin',pin.strip().lower()]
            if create and m!='PERSONAL':
                pin=simpledialog.askstring('Confirm recipient fingerprint','Full SHA-256 RECIPIENT fingerprint obtained independently from the recipient',parent=self.root)
                if not pin:return
                args+=['-recipient-pin',pin.strip().lower()]
            if m!='QUANTUM':
                req['password']=simpledialog.askstring('Archive password','Archive password (at least 16 characters, different from identity unlock)',show='*',parent=self.root)
                if not req['password']:return
                if create and simpledialog.askstring('Confirm archive password','Repeat archive password',show='*',parent=self.root)!=req['password']:return
            if create:
                selected=filedialog.askopenfilenames(title='Choose non-confidential public files');
                if not selected:return
                args+=['-compress='+str(self.exchange_compress.get()).lower(),'-pad='+str(self.exchange_pad.get()).lower()]
            elif op!='exchange-recover-create':
                path=filedialog.askopenfilename(title='Choose any NX2 laboratory archive',filetypes=[('VAULT archive','*.egvx')]);
                if not path:return
                req['archive_file']=os.path.abspath(path)
            if create or op in ('exchange-restore','exchange-reconcile'):
                parent=filedialog.askdirectory(title='Choose existing interrupted extraction workspace' if op=='exchange-reconcile' else 'Choose trusted output parent (new workspace created)');
                if not parent:return
                args+=['-workspace',os.path.abspath(parent)]
                if op=='exchange-reconcile':
                    try:rec=self.call('exchange-recovery-status',['-workspace',os.path.abspath(parent)])['recovery']
                    except Exception as e:self.exchange_state.set('Recovery inspection refused: '+str(e));return
                    if rec.get('state')!='published_pending_verification':self.exchange_state.set('No prepared published transaction eligible for reconciliation. Preserve all files.');return
                    if not messagebox.askyesno('Explicit owner confirmation','Confirm exclusive control of this private local laboratory workspace. The archive and published tree will be verified again. No files will be deleted. Continue?'):return
                    args+=['-recovery-id',rec['id'],'-owner-confirmed']
        if op=='exchange-recover-create':
            parent=filedialog.askdirectory(title='Choose existing interrupted creation workspace')
            if not parent:return
            parent=os.path.abspath(parent)
            try:candidates=self.call('exchange-creation-status',['-workspace',parent])['creation_candidates']
            except Exception as e:self.exchange_state.set('Creation inspection refused: '+str(e));return
            if not candidates:self.exchange_state.set('No archive candidates found. Preserve any files.');return
            candidate=simpledialog.askstring('Select exact archive candidate','Select a complete candidate (not proof of original intent):\n'+'\n'.join(candidates),initialvalue=candidates[0],parent=self.root)
            if candidate not in candidates:return
            if not messagebox.askyesno('Recover verified archive','Confirm exclusive control of this private workspace and selection of this exact archive. The sender, credentials and entire archive will be verified. Incomplete data will not be published; no files will be deleted or overwritten. Continue?'):return
            args+=['-workspace',parent,'-recovery-id',candidate,'-owner-confirmed']
        self.busy=True;self.exchange_tree.delete(*self.exchange_tree.get_children());self.exchange_state.set('Operation running…');self.refresh()
        def worker():
            try:self.events.put((op,self.call(op,args,selected,req),args,None))
            except Exception as e:self.events.put((op,None,args,str(e)))
        threading.Thread(target=worker,daemon=True).start()
    def choose_identity(self,create):
        if self.busy or self.session:return
        path=(filedialog.asksaveasfilename(title='Create encrypted laboratory identity',defaultextension='.egvi',filetypes=[('VAULT identity','*.egvi')]) if create else filedialog.askopenfilename(title='Open encrypted laboratory identity',filetypes=[('VAULT identity','*.egvi')]))
        if not path:return
        unlock=simpledialog.askstring('Identity unlock','Identity passphrase (at least 16 characters). Keep it safe; there is no recovery.',show='*',parent=self.root)
        if unlock is None:return
        if create and simpledialog.askstring('Confirm passphrase','Repeat identity passphrase',show='*',parent=self.root)!=unlock:return
        path=os.path.abspath(path)
        try:
            r=self.call('identity-create' if create else 'identity-open',['-private-lab'],private={'identity_file':path,'unlock':unlock,'password':''});info=r['identity']
            if any(len(info[k])!=64 or any(c not in '0123456789abcdef' for c in info[k]) for k in ('sender_pin','recipient_pin')):raise ValueError('Invalid fingerprints')
            self.private_identity=info;self.private_path=path;self.identities.update({'private-sender':info['sender_pin'],'private-recipient':info['recipient_pin']});self.senders.configure(values=('private-sender',));self.recipients.configure(values=('private-recipient',));self.sender.set('private-sender');self.recipient.set('private-recipient');self.identity_status.set('Private laboratory identity selected. Unlock is required for every operation.');self.changed()
        except Exception as e:self.identity_status.set('Identity refused: '+str(e))
    def clear_identity(self):
        if self.busy or self.session:return
        self.private_identity=None;self.private_path=None;self.senders.configure(values=('sender-alpha','sender-beta'));self.recipients.configure(values=('recipient-alpha','recipient-beta'));self.sender.set('sender-alpha');self.recipient.set('recipient-alpha');self.identity_status.set('Public fixture identities active.');self.changed()
    def credentials(self,op):
        unlock=simpledialog.askstring('Identity unlock','Unlock selected identity',show='*',parent=self.root)
        if unlock is None:return None
        password=''
        if self.mode.get()!='QUANTUM':
            password=simpledialog.askstring('Archive passphrase','Unique random archive passphrase (at least 16 characters, different from identity unlock; offline guesses possible)',show='*',parent=self.root)
            if password is None:return None
            if op=='create' and simpledialog.askstring('Confirm archive passphrase','Repeat archive passphrase',show='*',parent=self.root)!=password:return None
        return {'identity_file':self.private_path,'unlock':unlock,'password':password}
    def changed(self,*_):
        self.confirm.set(False);m=self.mode.get();rp=self.identities.get(self.recipient.get(),'');sp=self.identities.get(self.sender.get(),'');self.pins.set((('Private archive password' if self.private_identity else 'Public password')+(' + recipient key required' if m=='FORTRESS' else ' required') if m!='QUANTUM' else 'Recipient key required')+'\nSender: '+sp+('' if m=='PERSONAL' else '\nRecipient: '+rp));self.refresh()
    def refresh(self):
        locked=self.busy or self.session is not None
        for b in (self.key_create,self.key_open,self.key_clear):b.configure(state='disabled' if locked else 'normal')
        for c in self.controls:c.configure(state='disabled' if locked else ('readonly' if c in (self.modes,self.recipients,self.senders) else 'normal'))
        if not locked and self.mode.get()=='PERSONAL':self.recipients.configure(state='disabled')
        for b in self.exchange_buttons:b.configure(state='disabled' if self.busy else 'normal')
        for b in (self.rec_create,self.rec_interrupt,self.rec_inspect):b.configure(state='disabled' if self.busy or not self.legacy_recovery_supported else 'normal')
        self.rec_reconcile.configure(state='normal' if self.legacy_recovery_supported and not self.busy and self.recovery and self.recovery.get('state')=='published_pending_verification' else 'disabled')
        self.import_files.configure(state='normal' if not locked and self.confirm.get() else 'disabled');self.reopen.configure(state='normal' if not locked else 'disabled');self.create.configure(state='normal' if not locked and self.confirm.get() else 'disabled');self.verify.configure(state='normal' if not self.busy and self.session is not None else 'disabled');self.restore.configure(state='normal' if not self.busy and self.verified and self.session and not self.session.get('restored') else 'disabled');self.reset.configure(state='normal' if not self.busy and self.session else 'disabled')
        self.mode_help.set({'PERSONAL':'Password-based archive.','QUANTUM':'Hybrid ML-KEM-768 + X25519 recipient credentials.','FORTRESS':'Both the archive password and recipient private key are required.'}[self.mode.get()])
        self.activity.set('Operation running' if self.busy else 'Ready  /  no operation running')
        stage=('Working…' if self.busy else '04  Restoration complete' if self.session and self.session.get('restored') else '04  Ready to restore' if self.verified and self.session else '03  Verification required' if self.session else '02  Create or open archive' if self.confirm.get() else '01  Configure and confirm fingerprints')
        self.step_text.set('CURRENT STEP  /  '+stage)
    def args(self):
        m=self.mode.get();s=self.sender.get();a=['-mode',m,'-sender',s,'-sender-pin',self.identities[s],'-compress='+str(self.compress.get()).lower(),'-pad='+str(self.pad.get()).lower()]
        if m!='PERSONAL':r=self.recipient.get();a+=['-recipient',r,'-recipient-pin',self.identities[r]]
        if self.private_identity:a+=['-private-lab']
        return a
    def create_archive(self):
        if not self.confirm.get():return
        parent=filedialog.askdirectory(title='Choose a trusted parent for generated public test files')
        if parent:self.start('create',parent)
    def create_from_files(self):
        if self.busy or self.session or not self.confirm.get():return
        if not messagebox.askyesno('Public test files only','Select only non-confidential files that may be shared publicly. Private credentials do not authorise confidential use. Continue?' if self.private_identity else 'The password and private keys in this build are publicly known. Anyone can decrypt these archives. Select only non-confidential files that may be shared publicly. Continue?'):return
        selected=filedialog.askopenfilenames(title='Select public files (NX2 laboratory quotas apply)')
        if not selected:return
        parent=filedialog.askdirectory(title='Choose a trusted output parent')
        if parent:self.start('create',parent,selected)
    def open_session(self):
        if self.busy or self.session:return
        directory=filedialog.askdirectory(title='Choose an existing VAULT-FINALIS-LAB workspace')
        if not directory:return
        try:
            r=self.call('describe',['-workspace',str(Path(directory).resolve())]);t=r['ticket']
            if t.get('private_lab'):
                if not self.private_identity or self.private_identity['sender_pin']!=t['sender_pin'] or (t['mode']!='PERSONAL' and self.private_identity['recipient_pin']!=t['recipient_pin']):raise ValueError('Unlock the matching private identity first; session metadata cannot establish trust')
            elif self.private_identity:raise ValueError('Switch to public fixtures before opening a public session')
            if not messagebox.askyesno('Confirm identities and archive fingerprint', 'This local session record is not a trusted signature or freshness proof. Confirm these fingerprints before verifying:\n\nSender: '+t['sender_pin']+'\nRecipient: '+t['recipient_pin']+'\nArchive SHA-256: '+t['digest']):return
            self.mode.set(t['mode']);self.sender.set(t['sender']);self.recipient.set(t['recipient'] or 'recipient-alpha');self.compress.set(t['compress']);self.pad.set(t['pad']);self.confirm.set(True)
            self.session={'workspace':r['workspace'],'digest':t['digest'],'args':self.args()+(['-public-import'] if t.get('public_import') else [])};self.location.set('Archive: '+r['workspace']+' / '+r['archive_file']+'\nSHA-256: '+t['digest']);self.state.set('Session opened. Verify archive before restoration.');self.refresh()
        except Exception as e:self.state.set('Open refused: '+str(e))
    def recovery_choose(self,op):
        if self.busy or not self.legacy_recovery_supported:return
        directory=filedialog.askdirectory(title='Choose a trusted parent' if op!='recovery-inspect' else 'Choose an existing EVA-PUBLIC-RECOVERY workspace')
        if directory:self.run_recovery(op,['-workspace',str(Path(directory).resolve())])
    def reconcile(self):
        r=self.recovery
        if self.busy or not r or r.get('state')!='published_pending_verification':return
        if messagebox.askyesno('Verify public recovery receipt','Confirm exclusive control of this private laboratory workspace. The engine rechecks the exact receipt and published contents. No files are deleted. Only accounting may be cleared.'):
            self.run_recovery('recovery-reconcile',['-workspace',r['workspace'],'-recovery-id',r['id'],'-owner-confirmed'])
    def run_recovery(self,op,args):
        if self.busy:return
        self.busy=True;self.recovery=None;self.recovery_state.set('Recovery operation in progress…');self.refresh()
        def worker():
            try:self.events.put((op,self.call(op,args),args,None))
            except Exception as e:self.events.put((op,None,args,str(e)))
        threading.Thread(target=worker,daemon=True).start()
    def start(self,op,parent=None,selected=()):
        if self.busy:return
        if op=='create':
            if self.session or not self.confirm.get() or not parent:return
            args=self.args()+(['-public-import'] if selected else [])+['-workspace',str(Path(parent).resolve())]
        else:
            if not self.session or (op=='restore' and not self.verified):return
            args=self.session['args']+['-workspace',self.session['workspace'],'-digest',self.session['digest']]
        private=self.credentials(op) if '-private-lab' in args else None
        if '-private-lab' in args and private is None:return
        self.busy=True;self.progress.configure(mode='indeterminate');self.progress.start(10);self.state.set(op.capitalize()+' in progress…');self.refresh()
        def worker():
            try:self.events.put((op,self.call(op,args,selected,private),args,None))
            except Exception as e:self.events.put((op,None,args,str(e)))
        threading.Thread(target=worker,daemon=True).start()
    def poll(self):
        try:op,r,args,err=self.events.get_nowait()
        except queue.Empty:self.poll_id=self.root.after(50,self.poll);return
        self.busy=False;self.progress.stop();self.progress.configure(mode='determinate',value=0)
        if op.startswith(('exchange-','contact-')) or op in ('identity-rewrap','identity-rotate'):
            if err:self.exchange_state.set('Refused / incomplete: '+err)
            elif op=='identity-rewrap':
                i=r['identity'];self.exchange_state.set('New encrypted copy created; original remains valid. Key fingerprints unchanged.\nSender: '+i['sender_pin']+'\nRecipient: '+i['recipient_pin'])
            elif op=='identity-rotate':
                i=r['identity'];self.exchange_state.set('New identity keys created; original still required for old archives. Independently share and enrol new pins.\nSender: '+i['sender_pin']+'\nRecipient: '+i['recipient_pin'])
            elif op.startswith('contact-'):
                i=r['identity'];self.exchange_state.set(('Saved role revoked locally.' if op=='contact-revoke' else 'Saved role trust enrolled.' if op=='contact-trust' else 'Saved role trust active.' if op=='contact-trusted' else 'Public contact fingerprints (not proof of ownership):')+'\nSender: '+i['sender_pin']+'\nRecipient: '+i['recipient_pin'])
            elif op=='exchange-recovery-status':
                rec=r['recovery'];self.exchange_state.set(f"GUARDIAN VII: {rec['state']}\nWorkspace: {rec['workspace']}\nReceipt: {rec.get('id','none')}\nOutstanding charge: {rec['charge']:,} bytes. Preserve all files.")
            elif op=='exchange-creation-status':self.exchange_state.set('Unverified creation candidates (preserve all files):\n'+'\n'.join(r['creation_candidates']) if r['creation_candidates'] else 'No archive candidates found.')
            elif op=='exchange-recover-create':
                for e in r.get('entries',[]):self.exchange_tree.insert('','end',text=e['path'],values=(e['kind'],f"{e['bytes']:,}",e.get('sha256','')))
                self.exchange_state.set('Verified and published archive: '+str(Path(r['workspace'])/r['archive_file']))
            elif op=='exchange-create':self.exchange_state.set('Created public-data archive: '+str(Path(r['workspace'])/r['archive_file']))
            else:
                for e in r.get('entries',[]):self.exchange_tree.insert('','end',text=e['path'],values=(e['kind'],f"{e['bytes']:,}",e.get('sha256','')))
                self.exchange_state.set(('Reconciled; existing files preserved: '+r['restored'] if op=='exchange-reconcile' else 'Restored: '+r['restored'] if op=='exchange-restore' else 'Fully verified, no output files published')+'\nSHA-256: '+r['archive_sha256'])
        elif op.startswith('recovery-'):
            if err:self.recovery_state.set('Refused / incomplete: '+err)
            else:
                rec=r['recovery'];allowed={'recovery-create':('published',),'recovery-interrupt':('published_pending_verification',),'recovery-inspect':('clear','blocked','published_pending_verification','absent_pending_owner_check'),'recovery-reconcile':('reconciled',)}
                target=Path(args[1]);w=Path(rec['workspace']);valid=w.is_absolute() and w.name.startswith('EVA-PUBLIC-RECOVERY-') and (w.parent==target if op in ('recovery-create','recovery-interrupt') else w==target) and rec['state'] in allowed[op] and type(rec['charge']) is int and rec['charge']>=0
                if rec['state']=='published_pending_verification':valid=valid and rec['prepared'] is True and rec['stage_present'] is False and rec['destination_present'] is True and len(rec.get('id',''))==32 and all(c in '0123456789abcdef' for c in rec['id'])
                if rec['state'] in ('clear','reconciled','published'):valid=valid and rec['charge']==0
                if valid:
                    self.recovery=rec;self.recovery_state.set(f"State: {rec['state']}\nWorkspace: {rec['workspace']}\nOutstanding charge: {rec['charge']:,} bytes\nReceipt: {rec.get('id','none')}\nFiles are preserved.")
                else:self.recovery_state.set('Invalid recovery result; preserve workspace for review.')
        elif err:
            self.verified=False;self.tree.delete(*self.tree.get_children());self.state.set('Refused / incomplete: '+err)
        elif op=='create':
            if not r['published'] or not r['durable'] or r.get('residue'):
                self.state.set('Incomplete archive publication')
            else:
                self.session={'workspace':r['workspace'],'digest':r['archive_sha256'],'args':args[:args.index('-workspace')]};self.location.set(f"Archive: {r['workspace']} / {r['archive_file']}   ({r['archive_bytes']:,} bytes)\nSHA-256: {r['archive_sha256']}");self.state.set('Archive created. Verify before restoration.')
        else:
            self.tree.delete(*self.tree.get_children());
            for e in r['entries']:self.tree.insert('','end',text=e['path'],values=(e['kind'],f"{e['bytes']:,}",e.get('sha256','')))
            self.verified=True
            if op=='restore':self.session['restored']=r['restored'];self.state.set('Restored: '+r['restored']+' | Journal pending: 0; retained: 0')
            else:self.state.set('Full signature, credentials and content verified. No plaintext files published.')
        self.refresh();self.poll_id=self.root.after(50,self.poll)
    def new_session(self):
        if self.busy:return
        self.session=None;self.verified=False;self.confirm.set(False);self.tree.delete(*self.tree.get_children());self.location.set('No archive created.');self.state.set('New session. Previous archive and files preserved.');self.refresh()
    def close(self):
        if self.busy:messagebox.showinfo('Operation running','The current bounded laboratory operation must finish before closing.');return
        self.root.after_cancel(self.poll_id)
        self.root.destroy()
if __name__=='__main__':
    if os.name=='nt':
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID('VTMLabs.EvaGalaxyVault.Experimental.1')
        except (AttributeError,OSError):
            pass
    binary=Path(__file__).with_name('finalis-lab'+('.exe' if os.name=='nt' else ''));root=tk.Tk();FinalisApp(root,binary);root.mainloop()
