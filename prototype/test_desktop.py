"""Linux virtual-display desktop integration checks against native binaries.
Run from a built source tree: xvfb-run -a python3 prototype/test_desktop.py
"""
import json
import os
import pathlib
import shutil
import sys
import tempfile
import time
import tkinter as tk
import unittest
from unittest.mock import patch

import desktop


class DesktopIntegration(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.app = desktop.App(self.root)
        self.root.update()

    def tearDown(self):
        self.root.destroy()

    def await_task(self, seconds=20):
        deadline = time.monotonic() + seconds
        while self.app.task is not None and time.monotonic() < deadline:
            self.root.update()
            time.sleep(.01)
        self.assertIsNone(self.app.task, 'native operation did not complete')
        return self.app.last_code, self.app.log.get('1.0', 'end')

    def test_identity_lab_three_modes(self):
        self.app.load_identity_catalogue()
        self.assertEqual(self.await_task()[0], 0)
        cat = self.app.identity_catalogue
        self.assertEqual(len(cat), 4)
        self.app.identity_sender.set('sender-alpha')
        self.app.identity_sender_pin.set(cat['sender-alpha']['fingerprint'])
        self.app.validate_identity_plan()
        self.assertTrue(self.app.identity_plan['password_required'])
        self.assertFalse(self.app.identity_plan['recipient_private_key_required'])
        self.assertFalse(self.app.identity_plan['archive_authority'])
        for mode in ('QUANTUM', 'FORTRESS'):
            self.app.identity_mode.set(mode)
            self.assertIsNone(self.app.identity_plan)
            self.app.identity_recipient.set('recipient-beta')
            self.app.identity_recipient_pin.set(cat['recipient-beta']['fingerprint'])
            self.app.validate_identity_plan()
            self.assertEqual(self.app.identity_plan['password_required'], mode == 'FORTRESS')
            self.assertTrue(self.app.identity_plan['recipient_private_key_required'])
            self.assertFalse(self.app.identity_plan['archive_authority'])
        self.app.identity_sender_pin.set('0'*64)
        self.assertIsNone(self.app.identity_plan)
        self.app.validate_identity_plan()
        self.assertIsNone(self.app.identity_plan)
        self.app.reset_identity_plan()
        self.assertIsNone(self.app.identity_plan)
        self.assertEqual(self.app.identity_recipient_pin.get(), '')

    def test_identity_lab_role_and_factor_rejection(self):
        self.app.load_identity_catalogue()
        self.assertEqual(self.await_task()[0], 0)
        c = self.app.identity_catalogue
        good = ('sender-beta', c['sender-beta']['fingerprint'])
        for args in [('FORTRESS', '', '', *good), ('QUANTUM', 'sender-alpha', c['sender-alpha']['fingerprint'], *good),
                     ('PERSONAL', 'recipient-alpha', c['recipient-alpha']['fingerprint'], *good),
                     ('PERSONAL', '', '', 'recipient-alpha', c['recipient-alpha']['fingerprint']),
                     ('FORTRESS', 'recipient-alpha', '0'*64, *good), ('unknown', '', '', *good)]:
            with self.assertRaises(ValueError):
                desktop.public_identity_plan(c, *args)

    def test_identity_lab_rejects_bad_native_report(self):
        self.app.load_identity_catalogue()
        self.assertEqual(self.await_task()[0], 0)
        rows = list(self.app.identity_catalogue.values())
        valid = dict(schema=1, synthetic_only=True, production_ready=False, identities=rows)
        for report in [dict(valid, production_ready=True), dict(valid, identities=rows[:3]+[rows[0]]),
                       dict(valid, identities=[dict(rows[0], private_key='bad')]+rows[1:]),
                       dict(valid, identities=[dict(rows[0], fingerprint=rows[1]['fingerprint'])]+rows[1:])]:
            with self.assertRaises(ValueError):
                desktop.public_identity_catalogue(report)
        script = 'print(' + repr(json.dumps(valid)) + '); print(' + repr(json.dumps(valid)) + ')'
        self.app.start(pathlib.Path(sys.executable), ['-I', '-S', '-B', '-c', script], 'identity-lab', {'VAULT_DESKTOP_CONTROL':'1'})
        self.assertEqual(self.await_task()[0], 1)
        self.assertFalse(self.app.identity_catalogue)
        self.assertIsNone(self.app.identity_plan)

    @unittest.skipIf(os.name == 'nt', 'Windows recovery publication gated')
    def test_recovery_lab_reconcile(self):
        with tempfile.TemporaryDirectory() as name:
            with patch.object(desktop.filedialog, 'askdirectory', return_value=name):
                self.app.create_recovery(True)
            code, log = self.await_task()
            self.assertEqual(code, 0, log)
            report = self.app.recovery_report.copy()
            self.assertEqual(report['state'], 'published_pending_verification')
            folder = pathlib.Path(report['workspace'])
            file = folder / 'restored-public/public/readme.txt'
            original = file.read_bytes()
            with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                self.app.inspect_recovery()
            self.assertEqual(self.await_task()[0], 0)
            self.assertEqual(self.app.recovery_report, report)
            with patch.object(desktop.messagebox, 'askyesno', return_value=False):
                self.app.reconcile_recovery()
            self.assertIsNone(self.app.task)
            with patch.object(desktop.messagebox, 'askyesno', return_value=True):
                self.app.reconcile_recovery()
            self.assertEqual(self.await_task()[0], 0)
            self.assertEqual(self.app.recovery_report['state'], 'reconciled')
            self.assertEqual(file.read_bytes(), original)
            with patch.object(desktop.messagebox, 'showerror') as error:
                self.app.reconcile_recovery()
                error.assert_called_once()

    def test_no_tests_exit_zero_is_not_success(self):
        script = 'print("testing: warning: no tests to run\\nPASS")'
        self.app.start(pathlib.Path(sys.executable), ['-I', '-S', '-B', '-c', script], 'fixture-create', {'VAULT_DESKTOP_CONTROL':'1'})
        code, log = self.await_task()
        self.assertEqual(code, 1, log)
        self.assertIn('NOT accepted', self.app.status.get())

    def test_round_trip_requires_complete_evidence(self):
        for script in ('print("DEMO PASSED | Production readiness: NO")',
                       'print("\\n".join("[%d/6] step" % i for i in [1,2,3,4,6,5])); print("DEMO PASSED | Production readiness: NO")'):
            self.app.start(pathlib.Path(sys.executable), ['-I', '-S', '-B', '-c', script], 'round-trip', {'VAULT_DESKTOP_CONTROL':'1'})
            self.assertEqual(self.await_task()[0], 1)
            self.assertIn('NOT accepted', self.app.status.get())

    def test_oversized_native_record_refused(self):
        script = 'print("x" * %d); print("\\n".join("[%%d/6] step" %% i for i in range(1,7))); print("DEMO PASSED | Production readiness: NO")' % (desktop.MAX_NATIVE_LINE + 8)
        self.app.start(pathlib.Path(sys.executable), ['-I', '-S', '-B', '-c', script], 'round-trip', {'VAULT_DESKTOP_CONTROL':'1'})
        code, log = self.await_task()
        self.assertEqual(code, 1, log)
        self.assertIn('exceeded the laboratory limit', log)
        self.assertNotIn('x'*200, log)
        self.app.append(('a' * 63 + '\n') * (desktop.MAX_LOG_CHARS // 64))
        self.app.append('final marker')
        self.assertLessEqual(len(self.app.log.get('1.0', 'end-1c')), desktop.MAX_LOG_CHARS)
        self.assertTrue(self.app.log.get('1.0', 'end-1c').endswith('final marker'))

    def test_round_trip_cleanup(self):
        self.app.start_demo()
        code, log = self.await_task()
        self.assertEqual(code, 0, log)
        self.assertEqual(int(float(self.app.progress['value'])), 6)
        paths = [line.partition(': ')[2] for line in log.splitlines() if line.startswith('Workspace removed: ')]
        self.assertEqual(len(paths), 1)
        self.assertFalse(pathlib.Path(paths[0]).exists())

    def test_selected_folder_and_preflight(self):
        with tempfile.TemporaryDirectory() as name:
            path = pathlib.Path(name)
            original = path / 'public.txt'
            original.write_bytes(b'public fixture')
            with patch.object(desktop.filedialog, 'askdirectory', return_value=name), patch.object(desktop.messagebox, 'askyesno', return_value=True):
                self.app.select_folder()
            code, log = self.await_task()
            self.assertEqual(code, 0, log)
            self.assertEqual(original.read_bytes(), b'public fixture')
            self.app.clear_log()
            with patch.object(desktop.filedialog, 'askopenfilename', return_value=str(original)):
                self.app.preflight(False)
            code, log = self.await_task()
            self.assertEqual(code, 0, log)
            report = next(json.loads(line) for line in log.splitlines() if line.startswith('{'))
            self.assertEqual(report['logical_bytes'], 14)
            self.assertFalse(report['archive_created'])
            self.assertEqual(report['content_integrity'], 'not_checked')

    def test_release_status_and_inspection_rejection(self):
        self.app.start(desktop.INSPECTOR, ['release-status'], 'read-only')
        code, log = self.await_task()
        self.assertEqual(code, 0, log)
        report = next(json.loads(line) for line in log.splitlines() if line.startswith('{'))
        self.assertFalse(report['production_ready'])
        self.assertEqual(len(report['open_relic_gates']), 9)
        self.assertEqual(len(report['open_acceptance_criteria']), 17)
        self.app.clear_log()
        with patch.object(desktop.messagebox, 'showerror') as error:
            self.app.inspect()
            error.assert_called_once()
        self.assertIsNone(self.app.task)
        self.app.pin.insert(0, 'ab' * 32)
        with tempfile.TemporaryDirectory() as name:
            invalid = pathlib.Path(name) / 'invalid.qlc1'
            invalid.write_bytes(b'not a container')
            with patch.object(desktop.filedialog, 'askopenfilename', return_value=str(invalid)):
                self.app.inspect()
            code, log = self.await_task()
            self.assertNotEqual(code, 0)
            self.assertIn('inspection failed', log)

    def test_trinity_persistent_qualification(self):
        with patch.dict(os.environ, {'VAULT_E2E_PHASE': 'open', 'VAULT_E2E_KEEP': 'should-not-be-created'}):
            self.app.start_trinity()
            self.assertFalse(self.app.task.control)
            self.assertEqual(str(self.app.cancel_button['state']), 'disabled')
            code, log = self.await_task(300)
        self.assertEqual(code, 0, log)
        self.assertEqual(log.count('process 2 reopened and restored'), 3, log)
        self.assertIn('All release gates remain open', self.app.status.get())

    def test_persistent_desktop_fixture_modes(self):
        for mode in ('PERSONAL', 'QUANTUM', 'FORTRESS'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as name:
                self.app.demo_mode.set(mode)
                self.app.clear_log()
                with patch.object(desktop.filedialog, 'askdirectory', return_value=name):
                    self.app.create_fixture()
                code, log = self.await_task(120)
                self.assertEqual(code, 0, log)
                folder = next(pathlib.Path(name).glob('EVA-PUBLIC-DEMO-*'))
                self.assertTrue((folder / 'PUBLIC-DEMO.egv').is_file())
                self.app.demo_mode.set('QUANTUM' if mode != 'QUANTUM' else 'PERSONAL')
                with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                    self.app.reopen_fixture()
                code, log = self.await_task(120)
                self.assertNotEqual(code, 0, log)
                self.assertFalse((folder / 'restored-public').exists())
                self.app.demo_mode.set(mode)
                with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                    self.app.reopen_fixture()
                code, log = self.await_task(120)
                self.assertEqual(code, 0, log)
                self.assertIn('AUTHENTICATED DECLARED MODE: ' + mode, log)
                self.assertIn('all restored file SHA-256 digests match', log)
                self.assertTrue((folder / 'restored-public/readme.txt').is_file())
                with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                    self.app.reopen_fixture()
                code, log = self.await_task(120)
                self.assertNotEqual(code, 0, log)

    def test_read_only_public_inspection_and_tamper(self):
        for mode in ('PERSONAL', 'QUANTUM', 'FORTRESS'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as name:
                self.app.demo_mode.set(mode)
                with patch.object(desktop.filedialog, 'askdirectory', return_value=name):
                    self.app.create_fixture()
                self.assertEqual(self.await_task(120)[0], 0)
                folder = next(pathlib.Path(name).glob('EVA-PUBLIC-DEMO-*'))
                archive = folder / 'PUBLIC-DEMO.egv'
                marker = folder / 'PUBLIC-DEMO.json'
                before = {p.relative_to(folder): p.read_bytes() for p in folder.rglob('*') if p.is_file()}
                with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                    self.app.inspect_fixture()
                code, log = self.await_task(120)
                self.assertEqual(code, 0, log)
                self.assertIn('Verified ' + mode, self.app.demo_details.get())
                self.assertIn('NOT checked', self.app.demo_details.get())
                self.assertEqual(before, {p.relative_to(folder): p.read_bytes() for p in folder.rglob('*') if p.is_file()})
                self.assertFalse((folder / 'restored-public').exists())
                self.app.demo_mode.set('QUANTUM' if mode != 'QUANTUM' else 'PERSONAL')
                self.assertIn('verify again', self.app.demo_details.get())
                with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                    self.app.inspect_fixture()
                self.assertNotEqual(self.await_task(120)[0], 0)
                self.app.demo_mode.set(mode)
                # Rewrite the untrusted marker to match tampered bytes. The signature must still fail.
                import hashlib
                data = bytearray(archive.read_bytes()); data[-1] ^= 1; archive.write_bytes(data)
                record = json.loads(marker.read_text()); record['Digest'] = hashlib.sha256(data).hexdigest(); marker.write_text(json.dumps(record))
                with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                    self.app.inspect_fixture()
                self.assertNotEqual(self.await_task(120)[0], 0)
                self.assertNotIn('Verified ', self.app.demo_details.get())
                self.assertFalse((folder / 'restored-public').exists())

    def test_duplicate_inspection_report_refused(self):
        # Feed the exact event protocol without launching an untrusted executable.
        info = {'mode':'PERSONAL','format':'EGVARC01','core_format':4,
                'credential_validity':'not_checked','restorability':'not_established',
                'archive_bytes':1,'slots':1,'chunks':2}
        self.app.kind = 'fixture-inspect'
        self.app.native_markers = []
        self.app.inspection_count = 0
        self.app.inspection = None
        self.app.demo_details.set('No authenticated inspection for this operation yet.')
        line = 'PUBLIC INSPECTION: ' + json.dumps(info) + '\n'
        self.app.events.put(('line',line))
        self.app.events.put(('line',line))
        self.app.events.put(('done',(0,False)))
        self.root.update()
        import time
        deadline = time.monotonic() + 2
        while self.app.last_code is None and time.monotonic() < deadline:
            self.root.update(); time.sleep(.02)
        self.assertEqual(self.app.last_code,1)
        self.assertNotIn('Verified ',self.app.demo_details.get())

    def test_authenticated_browse_all_modes(self):
        import hashlib
        for mode in ('PERSONAL', 'QUANTUM', 'FORTRESS'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as name:
                self.app.demo_mode.set(mode)
                with patch.object(desktop.filedialog, 'askdirectory', return_value=name):
                    self.app.create_fixture()
                code, log = self.await_task(120)
                self.assertEqual(code, 0, log)
                folder = next(pathlib.Path(name).glob('EVA-PUBLIC-DEMO-*'))
                before = {p.relative_to(folder): p.read_bytes() for p in folder.rglob('*') if p.is_file()}
                with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                    self.app.browse_fixture()
                code, log = self.await_task(120)
                self.assertEqual(code, 0, log)
                rows = {self.app.browse_tree.item(i, 'values')[0]: self.app.browse_tree.item(i, 'values')[1:] for i in self.app.browse_tree.get_children()}
                self.assertEqual(set(rows), {'data.bin','folder','folder/pattern.bin','folder/sub','folder/sub/empty.txt','folder/sub/note.txt','readme.txt'})
                self.assertEqual(rows['data.bin'], ('File','1,048,576'))
                self.assertEqual(rows['folder'], ('Directory','0'))
                self.assertEqual(before, {p.relative_to(folder): p.read_bytes() for p in folder.rglob('*') if p.is_file()})
                self.assertFalse((folder/'restored-public').exists())
                self.app.demo_mode.set('QUANTUM' if mode != 'QUANTUM' else 'PERSONAL')
                self.assertFalse(self.app.browse_tree.get_children())
                with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                    self.app.browse_fixture()
                self.assertNotEqual(self.await_task(120)[0], 0)
                self.assertFalse(self.app.browse_tree.get_children())
                self.app.demo_mode.set(mode)
                archive = folder/'PUBLIC-DEMO.egv'; marker = folder/'PUBLIC-DEMO.json'
                data = bytearray(archive.read_bytes()); data[-1] ^= 1; archive.write_bytes(data)
                record = json.loads(marker.read_text()); record['Digest'] = hashlib.sha256(data).hexdigest(); marker.write_text(json.dumps(record))
                with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                    self.app.browse_fixture()
                self.assertNotEqual(self.await_task(120)[0], 0)
                self.assertFalse(self.app.browse_tree.get_children())

    def test_verified_browser_restore_binding(self):
        with tempfile.TemporaryDirectory() as name:
            parent = pathlib.Path(name)
            with patch.object(desktop.filedialog, 'askdirectory', return_value=name):
                self.app.create_fixture()
            self.assertEqual(self.await_task(120)[0], 0)
            folder = next(parent.glob('EVA-PUBLIC-DEMO-*'))
            with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                self.app.browse_fixture()
            self.assertEqual(self.await_task(120)[0], 0)
            self.assertIsNotNone(self.app.verified_browse)
            self.assertEqual(str(self.app.restore_verified_button['state']), 'normal')
            source, mode, digest = self.app.verified_browse
            self.app.browse_filter.set('NOTE')
            self.assertEqual(self.app.browse_visible.get(), '1/7 entries')
            self.assertEqual(self.app.browse_tree.item(self.app.browse_tree.get_children()[0], 'values')[0], 'folder/sub/note.txt')
            self.assertEqual(self.app.verified_browse, (source, mode, digest))
            self.app.browse_filter.set('does-not-exist')
            self.assertEqual(self.app.browse_visible.get(), '0/7 entries')
            self.assertEqual(str(self.app.restore_verified_button['state']), 'normal')
            # A different previously verified digest must not publish files.
            self.app.verified_browse = (source, mode, '0' * 64)
            with patch.object(desktop.filedialog, 'askdirectory', return_value=name), patch.object(desktop.messagebox, 'askyesno', return_value=True):
                self.app.restore_verified()
            code, log = self.await_task(120)
            self.assertNotEqual(code, 0, log)
            self.assertIn('previously verified archive digest mismatch', log)
            self.assertFalse(any(parent.glob('EVA-PUBLIC-RESTORE-*/restored-public')))
            self.assertEqual(str(self.app.restore_verified_button['state']), 'disabled')
            with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                self.app.browse_fixture()
            self.assertEqual(self.await_task(120)[0], 0)
            with patch.object(desktop.filedialog, 'askdirectory', return_value=name), patch.object(desktop.messagebox, 'askyesno', return_value=True):
                self.app.restore_verified()
            self.assertEqual(self.await_task(120)[0], 0)
            restored = list(parent.glob('EVA-PUBLIC-RESTORE-*/restored-public'))
            self.assertEqual(len(restored), 1)
            self.assertTrue((restored[0]/'readme.txt').is_file())
            self.assertTrue((restored[0]/'data.bin').is_file())

    def test_browser_mode_controls_clear_stale_listing(self):
        self.app.browse_tree.insert('', 'end', values=('old.txt', 'File', '1'))
        self.app.browser_modes['FORTRESS'].invoke()
        self.assertEqual(self.app.demo_mode.get(), 'FORTRESS')
        self.assertFalse(self.app.browse_tree.get_children())
        self.assertIn('verify again', self.app.browse_details.get())
        self.assertTrue(self.app.browse_tree.cget('xscrollcommand'))

    def test_browse_report_rejects_duplicate_and_invalid_rows(self):
        self.app.browse_count = 1
        self.app.browse_source = pathlib.Path.cwd()
        row = {'path':'readme.txt','directory':False,'bytes':1}
        self.app.browse_candidate = {'mode':'PERSONAL','sha256':'a'*64,'entries':[row,row]}
        self.assertFalse(self.app.accept_browse_report())
        self.app.browse_candidate['entries'] = [dict(row,path='../outside')]
        self.assertFalse(self.app.accept_browse_report())
        self.app.browse_candidate['entries'] = [dict(row,bytes=49<<20)]
        self.assertFalse(self.app.accept_browse_report())
        for rows in ([dict(row,path='C:/outside')], [dict(row,path='a\\b')], [row,dict(row,path='README.TXT')], [dict(row,path='folder/file')], [row,dict(row,path='readme.txt/child')], [dict(row,bytes=True)], [dict(row,extra=True)]):
            self.app.browse_candidate['entries'] = rows
            self.assertFalse(self.app.accept_browse_report(), rows)
        self.app.browse_candidate['entries'] = [row]
        self.app.browse_count = 2
        self.assertFalse(self.app.accept_browse_report())
        self.assertFalse(self.app.browse_tree.get_children())

    def test_archive_browser_sort_filter(self):
        self.app.browse_source = pathlib.Path.cwd()
        self.app.browse_count = 1
        self.app.browse_candidate = {'mode':'PERSONAL','sha256':'a'*64,'entries':[
            {'path':'small','directory':False,'bytes':2},
            {'path':'large','directory':False,'bytes':100},
            {'path':'folder','directory':True,'bytes':0},
            {'path':'folder/note','directory':False,'bytes':10}]}
        self.assertTrue(self.app.accept_browse_report())
        def paths():
            return [self.app.browse_tree.item(i,'values')[0] for i in self.app.browse_tree.get_children()]
        self.app.sort_browse('bytes')
        self.assertEqual(paths(), ['folder','small','folder/note','large'])
        self.app.sort_browse('bytes')
        self.assertEqual(paths(), ['large','folder/note','small','folder'])
        self.app.browse_filter.set('FOLDER')
        self.assertEqual(paths(), ['folder/note','folder'])
        self.assertEqual(self.app.browse_visible.get(), '2/4 entries')
        self.app.demo_mode.set('QUANTUM')
        self.assertEqual(paths(), [])
        self.assertEqual(self.app.browse_filter.get(), '')
        self.assertIsNone(self.app.verified_browse)

    def test_strict_native_json(self):
        for raw in ('{"a":1,"a":2}', '{"x":{"a":1,"a":2}}', '{"x":NaN}', '{"x":Infinity}'):
            with self.assertRaises(ValueError):
                desktop.strict_json(raw)
        self.assertEqual(desktop.strict_json('{"a":1}'), {'a':1})

    def test_fixture_requires_exact_named_completion(self):
        marker = 'PUBLIC FIXTURE CREATED: test (1 bytes)'
        named = '--- PASS: TestDesktopFixture (0.01s)'
        for lines in ([marker,'PASS'],[marker,named,'PASS','PASS'],[marker,marker,named,'PASS'],[marker,'--- PASS: TestOther (0s)','PASS'],[marker,named,'--- SKIP: TestDesktopFixture/sub (0s)','PASS']):
            script = 'print(' + repr('\n'.join(lines)) + ')'
            self.app.start(pathlib.Path(sys.executable), ['-I','-S','-B','-c',script], 'fixture-create', {'VAULT_DESKTOP_CONTROL':'1'})
            self.assertEqual(self.await_task()[0],1, lines)
            self.assertIn('NOT accepted', self.app.status.get())

    def test_distribution_label_is_gated(self):
        with tempfile.TemporaryDirectory() as name:
            root = pathlib.Path(name)
            metadata = root/'VERIFICATION.json'
            with patch.object(desktop,'BASE',root):
                self.assertIn('Unverified',desktop.distribution_label())
                data = {'package':'1.0-prototype.17-test','production_ready':False,'synthetic_only':True,'nx2_operational_route_enabled':False}
                metadata.write_text(json.dumps(data))
                self.assertEqual(desktop.distribution_label(),'1.0-prototype.17-test | Laboratory distribution')
                for key in ('production_ready','synthetic_only','nx2_operational_route_enabled'):
                    metadata.write_text(json.dumps({**data,key:not data[key]}))
                    self.assertIn('Unverified',desktop.distribution_label())

    def test_external_restore_and_recovery(self):
        with tempfile.TemporaryDirectory() as name, tempfile.TemporaryDirectory() as dest:
            self.app.demo_mode.set('FORTRESS')
            with patch.object(desktop.filedialog, 'askdirectory', return_value=name):
                self.app.create_fixture()
            self.assertEqual(self.await_task(120)[0], 0)
            folder = next(pathlib.Path(name).glob('EVA-PUBLIC-DEMO-*'))
            self.assertTrue((folder / 'work/fixture-accounting.vj01').is_file())
            with patch.object(desktop.filedialog, 'askdirectory', side_effect=[str(folder), dest]):
                self.app.restore_elsewhere()
            code, log = self.await_task(120)
            self.assertEqual(code, 0, log)
            restored = next(pathlib.Path(dest).glob('EVA-PUBLIC-RESTORE-*')) / 'restored-public'
            self.assertTrue((restored / 'readme.txt').is_file())
            self.assertFalse((folder / 'restored-public').exists())
            self.assertFalse((folder / 'work/.eva-fixture-operation').exists())
            residue = folder / 'work/.eva-credential-foreign'
            residue.mkdir()
            (residue / 'preserve').write_bytes(b'foreign')
            before = (folder / 'work/fixture-accounting.vj01').read_bytes()
            with patch.object(desktop.filedialog, 'askdirectory', return_value=str(folder)):
                self.app.recover_fixture()
            code, log = self.await_task(120)
            self.assertEqual(code, 0, log)
            self.assertIn('POTENTIAL RESIDUE', log)
            self.assertIn('pending=0 retained=0 declared_bytes=0', log)
            self.assertIn('advisory only, not reconciled', log)
            self.assertIn('.eva-credential-foreign', log)
            self.assertEqual((residue / 'preserve').read_bytes(), b'foreign')
            self.assertEqual((folder / 'work/fixture-accounting.vj01').read_bytes(), before)

    def test_fixture_cancel(self):
        with tempfile.TemporaryDirectory() as name:
            with patch.object(desktop.filedialog, 'askdirectory', return_value=name):
                self.app.create_fixture()
            self.assertTrue(self.app.task.control)
            self.app.cancel()
            code, log = self.await_task(120)
            self.assertNotEqual(code, 0, log)
            folder = next(pathlib.Path(name).glob('EVA-PUBLIC-DEMO-*'))
            self.assertFalse((folder / 'PUBLIC-DEMO.egv').exists())
            self.assertIn('residue may remain', self.app.status.get())

    def test_log_cannot_overwrite_existing_file(self):
        with tempfile.TemporaryDirectory() as name:
            target = pathlib.Path(name) / 'existing.txt'
            target.write_bytes(b'preserve this')
            with patch.object(desktop.messagebox, 'askyesno', return_value=True), patch.object(desktop.filedialog, 'asksaveasfilename', return_value=str(target)), patch.object(desktop.messagebox, 'showerror') as error:
                self.app.save_log()
                error.assert_called_once()
            self.assertEqual(target.read_bytes(), b'preserve this')

    def test_cooperative_cancel(self):
        with tempfile.TemporaryDirectory() as name:
            root = pathlib.Path(name)
            original = root / 'fixture.bin'
            with original.open('wb') as stream:
                stream.truncate(64 << 20)
            self.app.start_demo(root)
            self.app.cancel()
            code, log = self.await_task()
            self.assertNotEqual(code, 0, log)
            self.assertEqual(original.stat().st_size, 64 << 20)
            for line in log.splitlines():
                if line.startswith('Test workspace: '):
                    work = pathlib.Path(line.partition(': ')[2])
                    if work.name.startswith('eva-vault-folder-test-') and work.parent == pathlib.Path(tempfile.gettempdir()).resolve():
                        shutil.rmtree(work, ignore_errors=True)  # test-owned fixture only


if __name__ == '__main__':
    unittest.main(verbosity=2)
