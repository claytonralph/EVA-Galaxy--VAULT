"""VAULT laboratory desktop. No credential input or operational archive routes."""
import os
import json
import pathlib
import queue
import re
import subprocess
import sys
import threading
import tempfile
try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
except ImportError:
    raise SystemExit('Tk is required for the desktop. On Ubuntu: sudo apt install python3-tk. The native CLI does not require Tk.')

BASE = pathlib.Path(__file__).resolve().parent
SUFFIX = '.exe' if sys.platform == 'win32' else ''
PROTOTYPE = BASE / ('vault-prototype' + SUFFIX)
INSPECTOR = BASE / ('vault' + SUFFIX)
TRINITY_TEST = BASE / ('vault-trinity-lab.test' + SUFFIX)
RECOVERY = BASE / ('vault-recovery-lab' + SUFFIX)
DEMO_ARGS = ['-test.run=^TestDesktopFixture$', '-test.v', '-test.timeout=2m']
TRINITY_ARGS = ['-test.run=^TestE2EPersistentArchiveAllModes$', '-test.v', '-test.timeout=5m']
MAX_NATIVE_LINE = 65536
MAX_LOG_CHARS = 512 * 1024


def strict_json(raw):
    def unique(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError('duplicate report field')
            result[k] = v
        return result
    def nonfinite(_):
        raise ValueError('nonfinite report value')
    return json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)


def digest_valid(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def public_identity_catalogue(report):
    """Strictly admit four synthetic native identities; never a trust store."""
    if (not isinstance(report, dict) or set(report) != {'schema', 'synthetic_only', 'production_ready', 'identities'}
            or type(report['schema']) is not int or report['schema'] != 1
            or report['synthetic_only'] is not True or report['production_ready'] is not False
            or not isinstance(report['identities'], list) or len(report['identities']) != 4):
        raise ValueError('Invalid synthetic identity report')
    expected = {role + '-' + name: (role, algo) for role, algo in
                [('recipient', 'ML-KEM-768+X25519'), ('sender', 'ML-DSA-65')] for name in ('alpha', 'beta')}
    fixture_pins = {'recipient-alpha': '2fb76d623f034c8b95c665f7164b55b9b801ff7c52032f0254173a7a876605c3', 'recipient-beta': '4925023e614e7a3d550c8152e093bba0ad8328c777dc17e39e64e264a867775d', 'sender-alpha': '24814825308291401fd3d516ad38cf8d86b986360146e21ef00aeb3fd3ec5db4', 'sender-beta': 'e306fcde0fbc47558627c6697294f1584be19a0a3f48e46eeb6780af1dfa3814'}
    result, fingerprints = {}, set()
    for row in report['identities']:
        if not isinstance(row, dict) or set(row) != {'id', 'role', 'algorithm', 'fingerprint'}:
            raise ValueError('Invalid identity fields')
        ident = row['id']
        if (not isinstance(ident, str) or ident not in expected or ident in result
                or (row['role'], row['algorithm']) != expected[ident]
                or not digest_valid(row['fingerprint']) or row['fingerprint'] != fixture_pins[ident]
                or row['fingerprint'] in fingerprints):
            raise ValueError('Invalid identity value or duplicate')
        result[ident] = row.copy()
        fingerprints.add(row['fingerprint'])
    return result


def public_identity_plan(catalogue, mode, recipient, recipient_pin, sender, sender_pin):
    """A display-only plan for public fixtures. No factors or authority returned."""
    if mode not in ('PERSONAL', 'QUANTUM', 'FORTRESS'):
        raise ValueError('Unknown protection mode')
    def checked(ident, pin, role):
        row = catalogue.get(ident)
        if not row or row['role'] != role or not digest_valid(pin) or pin != row['fingerprint']:
            raise ValueError('Confirm the complete ' + role + ' fingerprint')
        return ident
    if mode == 'PERSONAL':
        if recipient or recipient_pin:
            raise ValueError('PERSONAL must not include a recipient')
        recipient = None
    else:
        recipient = checked(recipient, recipient_pin, 'recipient')
    sender = checked(sender, sender_pin, 'sender')
    return {'mode': mode, 'recipient': recipient, 'sender': sender,
            'password_required': mode in ('PERSONAL', 'FORTRESS'),
            'recipient_private_key_required': mode in ('QUANTUM', 'FORTRESS'),
            'synthetic_only': True, 'archive_authority': False}


def distribution_label():
    try:
        with (BASE / 'VERIFICATION.json').open('rb') as f:
            data = f.read(65537)
        if len(data) > 65536:
            raise ValueError('metadata too large')
        m = strict_json(data)
        if (m.get('production_ready') is False and m.get('synthetic_only') is True
                and m.get('nx2_operational_route_enabled') is False
                and isinstance(m.get('package'), str)
                and re.fullmatch(r'[A-Za-z0-9.\-]{1,100}', m['package'])):
            return m['package'] + ' | Laboratory distribution'
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        pass
    return 'Unverified distribution metadata | Laboratory only'


class NativeTask:
    """One native child at a time; cancellation is cooperative on every OS."""
    def __init__(self, binary, args, events, control=True, fixture_env=None):
        self.binary, self.args, self.events = binary, args, events
        self.control = control
        self.fixture_env = fixture_env or {}
        self.lock = threading.Lock()
        self.requested = False
        self.proc = None

    def cancel(self):
        with self.lock:
            self.requested = True
            self._send_cancel()

    def _send_cancel(self):
        if self.control and self.proc is not None and self.proc.stdin is not None and not self.proc.stdin.closed:
            try:
                self.proc.stdin.write('cancel\n')
                self.proc.stdin.flush()
            except OSError:
                pass
            finally:
                try:
                    self.proc.stdin.close()
                except OSError:
                    pass

    def run(self):
        code = 1
        try:
            # Never inherit test-child or fixture-export switches. The research
            # button launches only the fixed parent test with generated data.
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('VAULT_', 'EVA_', 'NX2_'))}
            env.update(self.fixture_env)
            args = ['--control-stdin', *self.args] if self.control and 'VAULT_DESKTOP_CONTROL' not in self.fixture_env else self.args
            with subprocess.Popen([str(self.binary), *args], env=env,
                                  stdin=subprocess.PIPE if self.control else subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, encoding='utf-8',
                                  errors='replace', shell=False) as proc:
                with self.lock:
                    self.proc = proc
                    if self.requested:
                        self._send_cancel()
                while True:
                    line = proc.stdout.readline(MAX_NATIVE_LINE + 1)
                    if not line:
                        break
                    if len(line) > MAX_NATIVE_LINE:
                        # Discard the whole oversized record, not just its prefix.
                        self.events.put(('invalid-output', None))
                        while line and not line.endswith('\n'):
                            line = proc.stdout.readline(MAX_NATIVE_LINE + 1)
                        continue
                    self.events.put(('line', line))
                code = proc.wait()
        except OSError as exc:
            self.events.put(('line', f'Cannot launch native executable: {exc}\n'))
        finally:
            with self.lock:
                self.proc = None
                requested = self.requested
            self.events.put(('done', (code, requested)))


class App:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue(maxsize=128)
        self.output_invalid = False
        self.phase_markers = []
        self.completion_markers = []
        self.test_outcomes = []
        self.test_terminal = 0
        self.log_chars = 0
        self.task = None
        self.kind = ''
        self.closing = False
        self.last_code = None
        self.controls = []
        root.title('EVA-GALAXY VAULT | Laboratory desktop')
        root.geometry('940x760')
        root.minsize(720, 620)
        style = ttk.Style(root)
        if 'clam' in style.theme_names():
            style.theme_use('clam')
        style.configure('TButton', padding=(10, 5))
        style.configure('TNotebook.Tab', padding=(12, 6))
        style.configure('Horizontal.TProgressbar', background='#236b9f', troughcolor='#e5e9ef')
        panel = ttk.Frame(root, padding=18)
        panel.pack(fill='both', expand=True)
        ttk.Label(panel, text='EVA-GALAXY VAULT', font=('TkDefaultFont', 22, 'bold')).pack(anchor='w')
        ttk.Label(panel, text=distribution_label()).pack(anchor='w', pady=(0, 8))
        ttk.Label(panel, text='Non-sensitive test data only. The three credential modes use public demonstration credentials only. User credentials and persistent personal archives are not enabled.', wraplength=660).pack(anchor='w', pady=(0, 10))
        tabs = ttk.Notebook(panel)
        tabs.pack(fill='x')
        test = ttk.Frame(tabs, padding=12)
        inspect = ttk.Frame(tabs, padding=12)
        release = ttk.Frame(tabs, padding=12)
        trinity = ttk.Frame(tabs, padding=12)
        demo = ttk.Frame(tabs, padding=12)
        tabs.add(demo, text='Vault demonstration')
        tabs.add(test, text='Archive laboratory')
        tabs.add(inspect, text='Read-only tools')
        tabs.add(release, text='Release status')
        tabs.add(trinity, text='TRINITY III')
        recovery = ttk.Frame(tabs, padding=12)
        tabs.add(recovery, text='Recovery lab')
        self.recovery_report = None
        self.recovery_details = tk.StringVar(value='No recovery workspace inspected.')
        ttk.Label(recovery, text='Generated public data only. Simulate an interrupted MONOLITH publication, inspect the persistent receipt, then verify the published files before clearing accounting. Never deletes files.', wraplength=650).pack(anchor='w')
        if sys.platform == 'win32':
            ttk.Label(recovery, text='Windows transactional publication and recovery remain disabled pending native qualification.', wraplength=650).pack(anchor='w', pady=8)
        else:
            self.action(recovery, 'Create a public recovery demonstration…', lambda: self.create_recovery(False))
            self.action(recovery, 'Simulate interrupted publication…', lambda: self.create_recovery(True))
            self.action(recovery, 'Inspect existing recovery workspace…', self.inspect_recovery)
            self.action(recovery, 'Verify published files and reconcile…', self.reconcile_recovery)
        ttk.Label(recovery, textvariable=self.recovery_details, wraplength=650).pack(anchor='w', pady=8)
        ttk.Label(recovery, text='Use a stable local directory under your exclusive control. This is not a real A1 archive, power-loss test or production recovery tool.', wraplength=650).pack(anchor='w')
        ttk.Label(demo, text='Create a persistent encrypted demonstration vault, then reopen it in a new process.', wraplength=630).pack(anchor='w')
        self.demo_mode = tk.StringVar(value='PERSONAL')
        self.demo_path = tk.StringVar(value='No demonstration vault selected')
        self.demo_details = tk.StringVar(value='No authenticated inspection yet.')
        mode_row = ttk.Frame(demo)
        mode_row.pack(fill='x', pady=8)
        for label, detail in [('PERSONAL', 'Public test password'), ('QUANTUM', 'Public test recipient key'), ('FORTRESS', 'Both public test factors')]:
            radio = ttk.Radiobutton(mode_row, text=f'{label} | {detail}', variable=self.demo_mode, value=label)
            radio.pack(anchor='w')
            self.controls.append(radio)
        self.action(demo, 'Create new demonstration vault…', self.create_fixture)
        self.action(demo, 'Verify saved demonstration vault (read-only)…', self.inspect_fixture)
        self.action(demo, 'Reopen saved demonstration vault…', self.reopen_fixture)
        self.action(demo, 'Restore to a new destination…', self.restore_elsewhere)
        self.action(demo, 'Inspect potential recovery residues…', self.recover_fixture)
        ttk.Label(demo, textvariable=self.demo_path, wraplength=650).pack(anchor='w', pady=6)
        ttk.Label(demo, textvariable=self.demo_details, wraplength=650).pack(anchor='w', pady=4)
        browser = ttk.Frame(tabs, padding=12)
        tabs.add(browser, text='Archive browser')
        ttk.Label(browser, text='Read-only authenticated content listing for PUBLIC demonstration vaults. Uses the selected public mode. No files are extracted.', wraplength=650).pack(anchor='w')
        browser_mode = ttk.Frame(browser)
        browser_mode.pack(anchor='w', pady=(4, 0))
        ttk.Label(browser_mode, text='Public protection mode: ').pack(side='left')
        self.browser_modes = {}
        for mode in ('PERSONAL', 'QUANTUM', 'FORTRESS'):
            radio = ttk.Radiobutton(browser_mode, text=mode, variable=self.demo_mode, value=mode)
            radio.pack(side='left', padx=4)
            self.browser_modes[mode] = radio
            self.controls.append(radio)
        self.browse_details = tk.StringVar(value='No verified content listing.')
        self.action(browser, 'Browse and verify public demonstration vault…', self.browse_fixture)
        self.restore_verified_button = self.action(browser, 'Restore this verified public vault…', self.restore_verified)
        self.restore_verified_button.configure(state='disabled')
        self.verified_browse = None
        self.browse_rows = ()
        self.browse_sort = ('path', False)
        self.browse_source = None
        ttk.Label(browser, textvariable=self.browse_details, wraplength=650).pack(anchor='w', pady=4)
        search_row = ttk.Frame(browser)
        search_row.pack(fill='x', pady=(0, 4))
        ttk.Label(search_row, text='Filter verified paths:').pack(side='left')
        self.browse_filter = tk.StringVar(value='')
        self.browse_filter_entry = ttk.Entry(search_row, textvariable=self.browse_filter, width=28)
        self.browse_filter_entry.pack(side='left', padx=6, fill='x', expand=True)
        self.controls.append(self.browse_filter_entry)
        self.browse_visible = tk.StringVar(value='0 entries')
        ttk.Label(search_row, textvariable=self.browse_visible).pack(side='right')
        ttk.Label(browser, text='Filtering changes the display only. Restore always restores the entire verified vault.', wraplength=650).pack(anchor='w')
        tree_frame = ttk.Frame(browser)
        tree_frame.pack(fill='both', expand=True)
        self.browse_tree = ttk.Treeview(tree_frame, columns=('path', 'type', 'bytes'), show='headings', height=7)
        for col, label, width in [('path','Authenticated path',360),('type','Type',100),('bytes','Logical bytes',110)]:
            self.browse_tree.heading(col, text=label, command=lambda c=col: self.sort_browse(c))
            self.browse_tree.column(col, width=width, stretch=col=='path', anchor='e' if col=='bytes' else 'w')
        scroll = ttk.Scrollbar(tree_frame, orient='vertical', command=self.browse_tree.yview)
        horizontal = ttk.Scrollbar(tree_frame, orient='horizontal', command=self.browse_tree.xview)
        self.browse_tree.configure(yscrollcommand=scroll.set, xscrollcommand=horizontal.set)
        tree_frame.columnconfigure(0, weight=1)
        tree_frame.rowconfigure(0, weight=1)
        self.browse_tree.grid(row=0, column=0, sticky='nsew')
        scroll.grid(row=0, column=1, sticky='ns')
        horizontal.grid(row=1, column=0, sticky='ew')
        self.browse_filter.trace_add('write', lambda *_: self.render_browse())
        self.demo_mode.trace_add('write', self.mode_changed)
        ttk.Label(demo, text='Generated files only. Credentials are PUBLIC. Never store real data in these archives. The selected mode is checked against the signed header before restoration.', wraplength=650).pack(anchor='w')
        self.cleanup = tk.BooleanVar(value=True)
        ttk.Label(test, text='Create, authenticate and restore a test archive. Verify original and restored content.').pack(anchor='w')
        self.action(test, 'Run generated sample round trip', lambda: self.start_demo())
        self.action(test, 'Select non-sensitive test folder…', self.select_folder)
        ttk.Checkbutton(test, text='Remove verified temporary workspace after success', variable=self.cleanup).pack(anchor='w', pady=6)
        ttk.Label(test, text='Failed or uncertain workspaces are retained. Cleanup is not secure erasure.', wraplength=630).pack(anchor='w')
        ttk.Label(inspect, text='Preflight checks metadata only. QLC1 inspection checks a trusted sender and ciphertext, not credentials or restorability.', wraplength=630).pack(anchor='w')
        self.action(inspect, 'Preflight a file…', lambda: self.preflight(False))
        self.action(inspect, 'Preflight a folder…', lambda: self.preflight(True))
        row = ttk.Frame(inspect)
        row.pack(fill='x', pady=(8, 0))
        ttk.Label(row, text='Trusted sender SHA-256:').pack(side='left')
        self.pin = ttk.Entry(row, width=65)
        self.pin.pack(side='left', fill='x', expand=True, padx=6)
        self.action(inspect, 'Inspect signed QLC1 laboratory archive…', self.inspect)
        identities = ttk.Frame(tabs, padding=12)
        tabs.add(identities, text='Identity lab')
        self.identity_catalogue = {}
        self.identity_plan = None
        self.identity_mode = tk.StringVar(value='PERSONAL')
        self.identity_recipient = tk.StringVar(value='')
        self.identity_sender = tk.StringVar(value='')
        self.identity_recipient_pin = tk.StringVar(value='')
        self.identity_sender_pin = tk.StringVar(value='')
        self.identity_details = tk.StringVar(value='Load public fixtures to begin.')
        ttk.Label(identities, text='PUBLIC test keys only. Rehearse identity selection and fingerprint confirmation. No private keys, passwords, trust persistence or archive access.', wraplength=670).pack(anchor='w')
        self.action(identities, 'Load public test identities', self.load_identity_catalogue)
        mode_row = ttk.Frame(identities)
        mode_row.pack(fill='x', pady=4)
        for mode in ('PERSONAL', 'QUANTUM', 'FORTRESS'):
            control = ttk.Radiobutton(mode_row, text=mode, variable=self.identity_mode, value=mode)
            control.pack(side='left', padx=4)
            self.controls.append(control)
        for role, selection, pin in [('recipient', self.identity_recipient, self.identity_recipient_pin),
                                     ('sender', self.identity_sender, self.identity_sender_pin)]:
            row = ttk.Frame(identities)
            row.pack(fill='x', pady=2)
            ttk.Label(row, text=role.title(), width=10).pack(side='left')
            combo = ttk.Combobox(row, textvariable=selection, values=('', role+'-alpha', role+'-beta'), width=18)
            combo.pack(side='left', padx=4)
            entry = ttk.Entry(row, textvariable=pin, width=65)
            entry.pack(side='left', fill='x', expand=True)
            self.controls.extend((combo, entry))
        ttk.Label(identities, text='Use the fixture fingerprints in the read-only log for this rehearsal. Real sender verification requires an independent channel.', wraplength=670).pack(anchor='w')
        buttons = ttk.Frame(identities)
        buttons.pack(fill='x')
        self.action(buttons, 'Validate public plan', self.validate_identity_plan)
        self.action(buttons, 'Clear selection and confirmation', self.reset_identity_plan)
        ttk.Label(identities, textvariable=self.identity_details, wraplength=670).pack(anchor='w', pady=4)
        for value in (self.identity_mode, self.identity_recipient, self.identity_sender,
                      self.identity_recipient_pin, self.identity_sender_pin):
            value.trace_add('write', self.invalidate_identity_plan)
        ttk.Label(release, text='Read the actual native capability and release-gate reports. Test success never grants production approval.', wraplength=630).pack(anchor='w')
        self.action(release, 'Show current capabilities', lambda: self.start(INSPECTOR, ['capabilities'], 'read-only'))
        self.action(release, 'Show current release gates', lambda: self.start(INSPECTOR, ['release-status'], 'read-only'))
        self.action(release, 'Run native cryptographic self-test', lambda: self.start(INSPECTOR, ['selftest'], 'read-only'))
        ttk.Label(trinity, text='A1 Core format 4: PERSONAL, QUANTUM and FORTRESS. Generated fixtures only. Each test creates an archive, exits, reopens in a fresh process, and compares all restored files.', wraplength=630).pack(anchor='w')
        self.action(trinity, 'Run three-mode persistent archive qualification', self.start_trinity)
        ttk.Label(trinity, text='No user-supplied credentials or archives. The isolated test has a five-minute timeout and is not cooperatively cancellable. Completion is not approval for production use.', wraplength=630).pack(anchor='w', pady=(6, 0))
        self.status = tk.StringVar(value='Ready. Choose a laboratory operation.')
        ttk.Label(panel, textvariable=self.status, wraplength=660).pack(anchor='w', pady=(12, 6))
        self.progress = ttk.Progressbar(panel, maximum=6, mode='determinate')
        self.progress.pack(fill='x')
        frame = ttk.Frame(panel)
        self.log = tk.Text(frame, wrap='none', state='disabled', height=6, padx=8, pady=8)
        scroll = ttk.Scrollbar(frame, command=self.log.yview)
        xscroll = ttk.Scrollbar(frame, orient='horizontal', command=self.log.xview)
        self.log.configure(yscrollcommand=scroll.set, xscrollcommand=xscroll.set)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        self.log.grid(row=0, column=0, sticky='nsew')
        scroll.grid(row=0, column=1, sticky='ns')
        xscroll.grid(row=1, column=0, sticky='ew')
        bar = ttk.Frame(panel)
        bar.pack(side='bottom', fill='x', pady=(4, 0))
        self.cancel_button = ttk.Button(bar, text='Cancel safely', command=self.cancel, state='disabled')
        self.cancel_button.pack(side='left')
        ttk.Button(bar, text='Save log…', command=self.save_log).pack(side='right')
        ttk.Button(bar, text='Clear log', command=self.clear_log).pack(side='right', padx=8)
        frame.pack(fill='both', expand=True, pady=10)
        root.protocol('WM_DELETE_WINDOW', self.close)
        self.poll_id = root.after(50, self.poll)
        root.bind('<Destroy>', self.on_destroy, add='+')

    def on_destroy(self, event):
        if event.widget is self.root and self.poll_id is not None:
            self.root.after_cancel(self.poll_id)
            self.poll_id = None

    def action(self, parent, title, command):
        button = ttk.Button(parent, text=title, command=command)
        button.pack(anchor='w', pady=(5, 0))
        self.controls.append(button)
        return button

    def invalidate_identity_plan(self, *_):
        self.identity_plan = None
        self.identity_details.set('Selection changed. Reconfirm the full fingerprints; no archive authority.')

    def reset_identity_plan(self):
        self.identity_mode.set('PERSONAL')
        for value in (self.identity_recipient, self.identity_sender, self.identity_recipient_pin, self.identity_sender_pin):
            value.set('')
        self.identity_details.set('Selection cleared. No archive authority.')

    def load_identity_catalogue(self):
        if self.task:
            return
        self.identity_catalogue = {}
        self.reset_identity_plan()
        self.start(INSPECTOR, ['identity-lab'], 'identity-lab')

    def validate_identity_plan(self):
        self.identity_plan = None
        try:
            self.identity_plan = public_identity_plan(self.identity_catalogue, self.identity_mode.get(),
                self.identity_recipient.get(), self.identity_recipient_pin.get(), self.identity_sender.get(), self.identity_sender_pin.get())
        except ValueError as exc:
            self.identity_details.set(str(exc) + '. No archive authority.')
            return
        factors = ('password AND recipient private key' if self.identity_plan['mode'] == 'FORTRESS' else
                   'password' if self.identity_plan['mode'] == 'PERSONAL' else 'recipient private key')
        self.identity_details.set('Public plan validated: ' + factors + ' required. No credentials verified; no archive authority.')

    def append(self, text):
        self.log.configure(state='normal')
        self.log.insert('end', text)
        self.log_chars += len(text)
        if self.log_chars > MAX_LOG_CHARS:
            excess = self.log_chars - MAX_LOG_CHARS
            self.log.delete('1.0', f'1.0 + {excess} chars')
            self.log_chars = MAX_LOG_CHARS
        self.log.see('end')
        self.log.configure(state='disabled')

    def clear_log(self):
        if self.task:
            return
        self.log.configure(state='normal')
        self.log.delete('1.0', 'end')
        self.log_chars = 0
        self.log.configure(state='disabled')

    def save_log(self):
        if not messagebox.askyesno('Save diagnostic log', 'Logs retain only the latest 512 Ki characters and can contain local paths. Save only if you are comfortable retaining that information.'):
            return
        name = filedialog.asksaveasfilename(defaultextension='.txt', filetypes=[('Text log', '*.txt')])
        if name:
            try:
                with pathlib.Path(name).open('x', encoding='utf-8') as stream:
                    stream.write(self.log.get('1.0', 'end-1c'))
            except OSError as exc:
                messagebox.showerror('Cannot save log', str(exc))

    def start_demo(self, folder=None):
        args = ['--cleanup'] if self.cleanup.get() else []
        args += ['demo'] if folder is None else ['test-folder', '--non-sensitive', str(folder)]
        self.start(PROTOTYPE, args, 'round-trip')

    def select_folder(self):
        path = filedialog.askdirectory(title='Choose a folder of non-sensitive test data')
        if path and messagebox.askyesno('Laboratory test only', 'Test all files in this stable folder? Do not use sensitive data. This is not a backup. Ephemeral keys are not saved.'):
            self.start_demo(pathlib.Path(path).absolute())

    def preflight(self, directory):
        path = filedialog.askdirectory() if directory else filedialog.askopenfilename()
        if path:
            p = pathlib.Path(path).absolute()
            if not p.name:
                messagebox.showerror('Invalid selection', 'Select a file or named folder, not the filesystem root.')
                return
            self.start(INSPECTOR, ['plan-sources', str(p.parent), ('dir:' if directory else 'file:') + p.name], 'read-only')

    def inspect(self):
        pin = self.pin.get().strip()
        if len(pin) != 64 or any(c not in '0123456789abcdefABCDEF' for c in pin) or pin == '0'*64:
            messagebox.showerror('Trusted sender required', 'Enter an independently obtained 64-character hexadecimal SHA-256 fingerprint.')
            return
        path = filedialog.askopenfilename(title='Choose a signed QLC1 laboratory container')
        if path:
            self.start(INSPECTOR, ['inspect-quantum', str(pathlib.Path(path).absolute()), pin], 'read-only')

    def create_fixture(self):
        if self.task:
            return
        parent = filedialog.askdirectory(title='Choose where to save a PUBLIC demonstration vault')
        if not parent:
            return
        try:
            folder = pathlib.Path(tempfile.mkdtemp(prefix='EVA-PUBLIC-DEMO-', dir=pathlib.Path(parent).resolve())).resolve()
        except OSError as exc:
            messagebox.showerror('Cannot create demonstration folder', str(exc))
            return
        self.run_fixture('create', folder)

    def reopen_fixture(self):
        if self.task:
            return
        folder = filedialog.askdirectory(title='Choose a previously created EVA-PUBLIC-DEMO folder')
        if folder:
            self.run_fixture('reopen', pathlib.Path(folder).resolve())

    def restore_elsewhere(self):
        if self.task:
            return
        source = filedialog.askdirectory(title='Choose a previously created EVA-PUBLIC-DEMO folder')
        if not source:
            return
        dest = filedialog.askdirectory(title='Choose a parent for a new PUBLIC restored folder')
        if not dest:
            return
        try:
            folder = pathlib.Path(tempfile.mkdtemp(prefix='EVA-PUBLIC-RESTORE-', dir=pathlib.Path(dest).resolve())).resolve()
        except OSError as exc:
            messagebox.showerror('Cannot create destination', str(exc))
            return
        self.run_fixture('reopen', pathlib.Path(source).resolve(), folder)

    def recover_fixture(self):
        if self.task:
            return
        folder = filedialog.askdirectory(title='Choose the demonstration folder to inventory (read-only)')
        if folder:
            self.run_fixture('recover', pathlib.Path(folder).resolve())

    def inspect_fixture(self):
        if self.task:
            return
        folder = filedialog.askdirectory(title='Choose a previously created EVA-PUBLIC-DEMO folder')
        if folder:
            self.run_fixture('inspect', pathlib.Path(folder).resolve())

    def clear_browse(self, message='No verified content listing.'):
        self.verified_browse = None
        self.browse_rows = ()
        self.restore_verified_button.configure(state='disabled')
        self.browse_filter.set('')
        self.render_browse()
        self.browse_details.set(message)

    def sort_browse(self, column):
        if column not in ('path', 'type', 'bytes') or self.task:
            return
        self.browse_sort = (column, not self.browse_sort[1] if self.browse_sort[0] == column else False)
        self.render_browse()

    def render_browse(self):
        self.browse_tree.delete(*self.browse_tree.get_children())
        query = self.browse_filter.get().casefold()
        column, reverse = self.browse_sort
        keys = {'path': lambda r: r['path'].casefold(), 'type': lambda r: not r['directory'], 'bytes': lambda r: r['bytes']}
        rows = [r for r in self.browse_rows if query in r['path'].casefold()]
        for row in sorted(rows, key=keys[column], reverse=reverse):
            self.browse_tree.insert('', 'end', values=(row['path'], 'Directory' if row['directory'] else 'File', f"{row['bytes']:,}"))
        self.browse_visible.set(f'{len(rows)}/{len(self.browse_rows)} entries')

    def mode_changed(self, *_):
        self.demo_details.set('Mode selection changed; verify again.')
        self.clear_browse('Mode selection changed; verify again.')

    def browse_fixture(self):
        if self.task:
            return
        self.clear_browse()
        folder = filedialog.askdirectory(title='Choose a PUBLIC demonstration vault to verify and browse')
        if folder:
            self.run_fixture('browse', pathlib.Path(folder).resolve())

    def accept_browse_report(self):
        report = self.browse_candidate
        if self.browse_count != 1 or not isinstance(report, dict) or set(report) != {'mode','sha256','entries'} or report.get('mode') != self.demo_mode.get() or self.browse_source is None:
            return False
        digest = report.get('sha256')
        entries = report.get('entries')
        if not digest_valid(digest) or not isinstance(entries, list) or not 1 <= len(entries) <= 64:
            return False
        seen = set()
        total = 0
        for row in entries:
            if not isinstance(row, dict) or set(row) != {'path','directory','bytes'}:
                return False
            path, directory, size = row.get('path'), row.get('directory'), row.get('bytes')
            if not isinstance(path, str) or not 1 <= len(path) <= 1024 or any(ord(c) < 32 or ord(c) > 126 for c in path) or any(x in ('', '.', '..') for x in path.split('/')) or any(c in path for c in '\\:') or path.casefold() in seen:
                return False
            if type(directory) is not bool or type(size) is not int or size < 0 or (directory and size != 0):
                return False
            seen.add(path.casefold())
            total += size
            if total > 48 << 20:
                return False
        dirs = {r['path'] for r in entries if r['directory']}
        if any('/' in r['path'] and r['path'].rsplit('/', 1)[0] not in dirs for r in entries):
            return False
        self.browse_rows = tuple(dict(r) for r in entries)
        self.verified_browse = (self.browse_source, report['mode'], digest)
        self.render_browse()
        self.browse_details.set(f"Verified {report['mode']} public content: {len(entries)} entries, {total:,} logical bytes. No files restored.\nSHA-256: {digest}")
        return True

    def restore_verified(self):
        if self.task or self.verified_browse is None:
            return
        source, mode, digest = self.verified_browse
        if mode != self.demo_mode.get():
            self.clear_browse('Mode selection changed; verify again.')
            return
        dest = filedialog.askdirectory(title='Choose a parent for a new PUBLIC restored folder')
        if not dest:
            return
        if not messagebox.askyesno('Restore verified public vault',
                f'Restore the entire verified PUBLIC vault from {source}? The native engine must reauthenticate the same archive SHA-256 before restoring. Existing files are not overwritten.'):
            return
        try:
            folder = pathlib.Path(tempfile.mkdtemp(prefix='EVA-PUBLIC-RESTORE-', dir=pathlib.Path(dest).resolve())).resolve()
        except OSError as exc:
            messagebox.showerror('Cannot create destination', str(exc))
            return
        self.run_fixture('reopen', source, folder, expected_digest=digest)

    def run_fixture(self, phase, folder, output=None, expected_digest=''):
        mode = self.demo_mode.get()
        self.demo_path.set(f'{mode} | {folder}')
        self.demo_details.set('No authenticated inspection for this operation yet.')
        self.inspection = None
        self.inspection_count = 0
        self.clear_browse()
        self.browse_candidate = None
        self.browse_count = 0
        self.browse_source = folder if phase == 'browse' else None
        self.start(TRINITY_TEST, DEMO_ARGS, 'fixture-' + phase, {
            'VAULT_DESKTOP_PHASE': phase, 'VAULT_DESKTOP_DIR': str(folder),
            'VAULT_DESKTOP_MODE': mode, 'VAULT_DESKTOP_CONTROL': '1',
            'VAULT_DESKTOP_OUTPUT': str(output) if output is not None else '',
            'VAULT_DESKTOP_EXPECTED_DIGEST': expected_digest,
        })

    def start_recovery(self, args, kind):
        if self.task:
            return
        self.recovery_report = None
        self.recovery_details.set('Waiting for native recovery report…')
        self.recovery_candidate = None
        self.recovery_expected = tuple(args)
        self.recovery_report_count = 0
        self.start(RECOVERY, args, 'recovery-' + kind)
        if self.task is None:
            self.recovery_details.set('Native recovery executable unavailable.')

    def create_recovery(self, interrupt):
        if self.task:
            return
        parent = filedialog.askdirectory(title='Choose a private local parent for generated public test data')
        if parent:
            self.start_recovery(['simulate-interruption' if interrupt else 'create', str(pathlib.Path(parent).resolve())], 'create')

    def inspect_recovery(self):
        if self.task:
            return
        folder = filedialog.askdirectory(title='Choose an existing EVA-PUBLIC-RECOVERY workspace')
        if folder:
            self.start_recovery(['inspect', str(pathlib.Path(folder).resolve())], 'inspect')

    def reconcile_recovery(self):
        if self.task:
            return
        r = self.recovery_report
        if not r or r['state'] != 'published_pending_verification':
            messagebox.showerror('Inspection required', 'Inspect a pending published recovery workspace first.')
            return
        if messagebox.askyesno('Verify and reconcile public fixture',
                f"Verify published files in {r['workspace']}? Confirm exclusive control of this private laboratory workspace. The native engine rechecks the transaction ID and contents. No files are deleted. Only accounting may be cleared."):
            self.start_recovery(['reconcile-published', r['workspace'], r['id'], '--owner-confirmed'], 'reconcile')

    def accept_recovery_report(self):
        r = self.recovery_candidate
        if self.recovery_report_count != 1 or not isinstance(r, dict):
            return False
        state = r.get('state')
        expected = self.recovery_expected[0]
        allowed = {'create': ('published',), 'simulate-interruption': ('published_pending_verification',), 'inspect': ('clear', 'blocked', 'published_pending_verification', 'absent_pending_owner_check'), 'reconcile-published': ('reconciled',)}
        if not isinstance(state, str) or state not in allowed.get(expected, ()):
            return False
        if not isinstance(r.get('workspace'), str) or not pathlib.Path(r['workspace']).is_absolute():
            return False
        workspace = pathlib.Path(r['workspace'])
        target = pathlib.Path(self.recovery_expected[1])
        if not workspace.name.startswith('EVA-PUBLIC-RECOVERY-') or (workspace.parent != target if expected in ('create', 'simulate-interruption') else workspace != target):
            return False
        if any(type(r.get(k)) is not int or r[k] < 0 for k in ('charge', 'logical_bytes')) or any(type(r.get(k)) is not bool for k in ('prepared', 'stage_present', 'destination_present')):
            return False
        if state == 'published_pending_verification':
            ident = r.get('id', '')
            if not isinstance(ident, str) or len(ident) != 32 or any(c not in '0123456789abcdef' for c in ident) or not r['prepared'] or r['stage_present'] or not r['destination_present'] or r.get('destination') != 'restored-public':
                return False
        if state in ('published', 'reconciled', 'clear') and r['charge'] != 0:
            return False
        self.recovery_report = r
        descriptions = {'clear': 'No pending transaction receipt or outstanding charge; this does not inventory existing files.', 'published': 'Generated files published; accounting clear.', 'reconciled': 'Published files verified; accounting cleared. Files preserved.', 'published_pending_verification': 'Published output present; verification and explicit reconciliation required.', 'absent_pending_owner_check': 'Both recorded paths absent. Manual investigation required; this interface will not clear it.', 'blocked': 'Unresolved or ambiguous transaction. Do not retry or delete files.'}
        self.recovery_details.set(f"{descriptions[state]}\nWorkspace: {r['workspace']}\nOutstanding declared charge: {r['charge']:,} bytes | Recorded logical bytes: {r['logical_bytes']:,}")
        return True

    def start_trinity(self):
        self.start(TRINITY_TEST, TRINITY_ARGS, 'trinity')

    def start(self, binary, args, kind, fixture_env=None):
        if self.task:
            return
        if not binary.is_file():
            self.status.set(f'Native executable not found: {binary.name}')
            return
        self.kind = kind
        self.native_markers = []
        self.test_outcomes = []
        self.test_terminal = 0
        self.output_invalid = False
        self.phase_markers = []
        self.completion_markers = []
        if kind == 'identity-lab':
            self.identity_catalogue = {}
            self.invalidate_identity_plan()
            self.identity_candidate = None
            self.identity_report_count = 0
        if kind == 'fixture-inspect':
            self.inspection = None
            self.inspection_count = 0
            self.demo_details.set('No authenticated inspection for this operation yet.')
        if kind == 'fixture-browse':
            self.clear_browse()
            self.browse_candidate = None
            self.browse_count = 0
        self.last_code = None
        self.task = NativeTask(binary, args, self.events, control=kind != 'trinity', fixture_env=fixture_env)
        for control in self.controls:
            control.configure(state='disabled')
        self.cancel_button.configure(state='normal' if self.task.control else 'disabled')
        self.progress.configure(value=0)
        self.status.set('Running synthetic credential qualification; no cooperative cancellation.' if not self.task.control else 'Running laboratory operation…')
        self.append('\n--- New operation ---\n')
        threading.Thread(target=self.task.run, daemon=True).start()

    def cancel(self):
        if self.task and self.task.control:
            self.task.cancel()
            self.cancel_button.configure(state='disabled')
            self.status.set('Cancellation requested. Waiting for native cleanup; no forced termination.')

    def poll(self):
        self.poll_id = None
        for _ in range(200):
            try:
                kind, value = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == 'line':
                self.append(value)
                if self.kind.startswith('fixture-') or self.kind == 'trinity':
                    if value.startswith(('PUBLIC FIXTURE CREATED: ', 'PUBLIC FIXTURE REOPENED: ', 'AUTHENTICATED DECLARED MODE: ', 'RECOVERY INVENTORY ONLY: ')) or 'process 2 reopened and restored' in value:
                        if len(self.native_markers) < 16:
                            self.native_markers.append(value.strip())
                        else:
                            self.output_invalid = True
                if self.kind.startswith('fixture-') or self.kind == 'trinity':
                    match = re.match(r'^\s*--- (PASS|FAIL|SKIP): (Test[^\s]+) \(', value)
                    if match and len(self.test_outcomes) < 16:
                        self.test_outcomes.append(match.groups())
                    elif match:
                        self.output_invalid = True
                    if value.strip() == 'PASS':
                        self.test_terminal += 1
                if self.kind == 'identity-lab':
                    self.identity_report_count += 1
                    try:
                        self.identity_candidate = public_identity_catalogue(strict_json(value))
                    except (ValueError, RecursionError, TypeError):
                        self.identity_candidate = None
                if self.kind.startswith('recovery-') and value.startswith('{'):
                    self.recovery_report_count += 1
                    try:
                        self.recovery_candidate = strict_json(value)
                    except (ValueError, RecursionError):
                        self.recovery_candidate = None
                if self.kind == 'fixture-browse' and value.startswith('PUBLIC CONTENT VERIFIED: '):
                    self.browse_count += 1
                    try:
                        self.browse_candidate = strict_json(value.partition(': ')[2])
                    except (ValueError, RecursionError):
                        self.browse_candidate = None
                if self.kind == 'fixture-inspect' and value.startswith('PUBLIC INSPECTION: '):
                    self.inspection_count += 1
                    try:
                        self.inspection = strict_json(value.partition(': ')[2])
                    except (ValueError, RecursionError):
                        self.inspection = None
                if self.kind == 'round-trip' and len(value) >= 5 and value[0] == '[' and value[1] in '123456' and value[2:5] == '/6]':
                    self.progress['value'] = int(value[1])
                    if len(self.phase_markers) < 7:
                        self.phase_markers.append(int(value[1]))
                if self.kind == 'round-trip' and value.strip() in ('DEMO PASSED | Production readiness: NO', 'FOLDER TEST PASSED | Production readiness: NO'):
                    if len(self.completion_markers) < 2:
                        self.completion_markers.append(value.strip())
            elif kind == 'invalid-output':
                if not self.output_invalid:
                    self.append('Native output record exceeded the laboratory limit; completion will not be accepted.\n')
                self.output_invalid = True
            elif kind == 'done':
                code, requested = value
                if code == 0 and self.output_invalid:
                    code = 1
                self.last_code = code
                self.task = None
                if code == 0:
                    required = {'fixture-create': 'PUBLIC FIXTURE CREATED: ', 'fixture-reopen': 'PUBLIC FIXTURE REOPENED: all restored file SHA-256 digests match', 'fixture-recover': 'RECOVERY INVENTORY ONLY: '}
                    expected_tests = {'TestDesktopFixture'} if self.kind.startswith('fixture-') else {'TestE2EPersistentArchiveAllModes', *('TestE2EPersistentArchiveAllModes/mode'+str(i) for i in (1,2,3))} if self.kind == 'trinity' else set()
                    test_outcomes = getattr(self, 'test_outcomes', [])
                    named_pass = not expected_tests or (getattr(self, 'test_terminal', 0) == 1 and len(test_outcomes) == len(expected_tests) and set(test_outcomes) == {('PASS', n) for n in expected_tests})
                    exact_marker = self.kind not in required or sum(m.startswith(required[self.kind]) for m in self.native_markers) == 1
                    mode_marker = self.kind not in ('fixture-reopen','fixture-inspect','fixture-browse') or [m for m in self.native_markers if m.startswith('AUTHENTICATED DECLARED MODE: ')] == ['AUTHENTICATED DECLARED MODE: '+self.demo_mode.get()]
                    trinity_markers = self.kind != 'trinity' or sum('process 2 reopened and restored' in m for m in self.native_markers) == 3
                    if not (named_pass and exact_marker and mode_marker and trinity_markers):
                        self.last_code = 1
                        label = 'Native completion evidence missing; operation NOT accepted. Check the packaged test executable.'
                    elif self.kind.startswith('recovery-'):
                        if self.accept_recovery_report():
                            label = 'Recovery laboratory operation completed. See the transaction report; no production approval.'
                        else:
                            label = 'Recovery report missing or inconsistent. No reconciliation status accepted.'
                            self.recovery_details.set(label)
                            self.last_code = 1
                    elif self.kind == 'identity-lab':
                        if self.identity_report_count == 1 and self.identity_candidate is not None and not requested:
                            self.identity_catalogue = self.identity_candidate
                            self.identity_details.set('Four public fixture fingerprints loaded. Confirm selections explicitly.')
                            label = 'Synthetic identity catalogue loaded; no real trust or archive authority.'
                        else:
                            self.identity_catalogue = {}
                            self.identity_details.set('Identity report refused. No archive authority.')
                            self.last_code = 1
                            label = 'Public identity report NOT accepted.'
                    elif self.kind == 'fixture-create':
                        label = 'Public demonstration vault saved. You can reopen it after restarting the app.'
                    elif self.kind == 'fixture-browse':
                        if self.accept_browse_report():
                            label = 'Public archive content authenticated and listed. No extraction or production approval.'
                        else:
                            label = 'Content report missing or inconsistent; no listing accepted.'
                            self.clear_browse(label)
                            self.last_code = 1
                    elif self.kind == 'fixture-inspect':
                        info = self.inspection
                        if (self.inspection_count == 1 and isinstance(info, dict) and info.get('mode') == self.demo_mode.get()
                                and info.get('format') == 'EGVARC01' and info.get('core_format') == 4
                                and info.get('credential_validity') == 'not_checked'
                                and info.get('restorability') == 'not_established'
                                and digest_valid(info.get('sha256'))
                                and set(info) == {'mode','format','core_format','archive_bytes','sha256','slots','chunks','credential_validity','restorability'}
                                and all(type(info.get(k)) is int and info[k] > 0 for k in ('archive_bytes', 'slots', 'chunks'))):
                            self.demo_details.set(f"Verified {info['mode']} | {info['format']} / Core {info['core_format']} | {info['archive_bytes']:,} bytes | {info['slots']} slot(s) | {info['chunks']} chunks. Credentials and restorability NOT checked.")
                            label = 'Public signature and archive integrity verified. No files restored.'
                        else:
                            label = 'Inspection report missing or inconsistent; no verification displayed.'
                            self.last_code = 1
                    elif self.kind == 'fixture-recover':
                        label = 'Read-only recovery inventory complete. No files deleted; active or foreign entries possible.'
                    elif self.kind == 'fixture-reopen':
                        label = 'Public demonstration vault authenticated and restored; file digests match.'
                    elif self.kind == 'trinity':
                        label = 'Three-mode synthetic qualification passed. All release gates remain open.'
                    elif self.kind == 'round-trip':
                        if self.phase_markers == list(range(1, 7)) and len(self.completion_markers) == 1:
                            label = 'Round trip passed. Not production-ready.'
                        else:
                            self.last_code = 1
                            label = 'Round-trip completion evidence missing or inconsistent; operation NOT accepted.'
                    else:
                        label = 'Read-only operation completed. No decryption authority established.'
                    if requested:
                        label += ' Completed before cancellation took effect.'
                else:
                    label = f'Operation cancelled or failed (exit {code}). Inspect log.' if requested else f'Operation failed (exit {code}). Inspect log.'
                    if self.kind.startswith('recovery-'):
                        self.recovery_details.set('Operation failed or cancelled. Inspect the workspace again; published files or unresolved accounting may remain.')
                    if self.kind == 'fixture-browse':
                        self.clear_browse('Browse rejected or cancelled. No verified listing.')
                    if self.kind.startswith('fixture-'):
                        label += ' Output or uncertain residue may remain; inspect recovery state before retrying.'
                self.status.set(label)
                self.cancel_button.configure(state='disabled')
                for control in self.controls:
                    control.configure(state='normal')
                self.restore_verified_button.configure(state='normal' if self.verified_browse else 'disabled')
                if self.closing:
                    self.root.destroy()
                    return
        self.poll_id = self.root.after(50, self.poll)

    def close(self):
        if self.task:
            if not self.task.control:
                if messagebox.askyesno('Qualification running', 'Close after the synthetic qualification finishes?'):
                    self.closing = True
                return
            if messagebox.askyesno('Operation running', 'Request cancellation and close after native cleanup completes?'):
                self.closing = True
                self.cancel()
        else:
            self.root.destroy()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == '__main__':
    main()
