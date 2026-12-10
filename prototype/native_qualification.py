"""Native synthetic evidence runner. No release approval, no confidential data.
Explicit test manifests prevent false success from empty or wrong test binaries.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import platform
import re
import subprocess
import stat
import sys
import zipfile

BASE = pathlib.Path(__file__).resolve().parent
COMMON = '''TestNX2CreateTransaction TestNX2CreatePublicationRace TestNX2StageOwnershipRefusal
TestNX2ZstdSingleFramePreflight TestNX2NativeExclusiveRename TestNX2CapacityGateBeforeStaging
TestNX2WriteFailures TestNX2PostRenameSyncFailureRetainsAccounting TestExtractFileTransaction
TestNX2ExtractionPreflightAndPartialStage TestNamePolicyCases TestCancellationIsClassified
TestRoundTripAllModes TestRecoverySlotPreservesFortressAnd TestNX2ArchiveInputRegularOnly TestNX2CancellationBoundaries'''.split()
OS_TESTS = {
    'Linux': 'TestNX2LinuxSourceRoundTrip TestNX2LinuxSourceRefusal TestNX2LinuxSourceRejectsChangeBetweenPasses TestNX2LinuxFilesystemAllModes TestNX2ArchiveInputSpecialFiles'.split(),
    'Windows': 'TestNX2WindowsSource TestNX2WindowsStreamRecord TestNX2WindowsLongPathRename'.split(),
    'Darwin': ['TestNX2DarwinSource', 'TestNX2ArchiveInputSpecialFiles'],
}
GUARDIAN_COMMON = 'TestRecoveryReceiptCodec TestRecoveryLockPrimitive TestDiskLabRoundTrip TestDiskLabFailureCleanup TestDiskStageDeclaredSizeAndEarlyCancel'.split()
GUARDIAN_PUBLICATION = 'TestRecoveryNormal TestRecoveryLock TestRecoveryExplicitReconcile TestRecoveryCorruptAndUnassociated TestRecoveryInterrupted TestRecoveryPublishedReconcile TestRecoveryMissingJournal TestRecoveryPreparedWithoutAccounting TestPublishSynthetic TestPublishNoOverwrite TestPublishPreCommitFailures TestPublishPostCommitOutcomes TestPublishInvalidDestination TestPublishInterrupted'.split()
GUI = '''test_recovery_lab_reconcile test_no_tests_exit_zero_is_not_success test_round_trip_cleanup test_round_trip_requires_complete_evidence test_oversized_native_record_refused
 test_selected_folder_and_preflight test_release_status_and_inspection_rejection test_trinity_persistent_qualification
 test_persistent_desktop_fixture_modes test_read_only_public_inspection_and_tamper test_authenticated_browse_all_modes test_duplicate_inspection_report_refused
 test_browser_mode_controls_clear_stale_listing test_browse_report_rejects_duplicate_and_invalid_rows
 test_external_restore_and_recovery test_verified_browser_restore_binding test_fixture_cancel test_log_cannot_overwrite_existing_file test_cooperative_cancel
 test_archive_browser_sort_filter test_strict_native_json test_fixture_requires_exact_named_completion test_distribution_label_is_gated test_identity_lab_three_modes test_identity_lab_role_and_factor_rejection test_identity_lab_rejects_bad_native_report'''.split()


def assess_go(log, required, code):
    # Match exact named outcomes, including subtest skips. No-test PASS is invalid.
    outcomes = {}
    duplicates = []
    for status, name in re.findall(r'^\s*--- (PASS|FAIL|SKIP): (Test[^\s]+) \(', log, re.M):
        if name in outcomes:
            duplicates.append(name)
        outcomes[name] = status
    missing = sorted(set(required) - outcomes.keys())
    skipped = sorted(n for n, s in outcomes.items() if s == 'SKIP')
    failed = sorted(n for n, s in outcomes.items() if s == 'FAIL')
    valid = code == 0 and not missing and not duplicates and not failed and len(re.findall(r'^PASS\s*$', log, re.M)) == 1 and all(n.split("/")[0] in required and n.split("/")[0] in outcomes for n in outcomes)
    return {'exit': code, 'missing': missing, 'duplicates': duplicates, 'skipped': skipped,
            'failed': failed, 'passed': sorted(n for n,s in outcomes.items() if s == 'PASS'),
            'status': 'FAIL' if not valid else 'INCOMPLETE' if skipped else 'PASS'}


def assess_gui(log, required, code):
    outcomes = {}
    duplicates = []
    for name, status in re.findall(r'^(test_\w+) \([^\n]*\) \.\.\. (ok|skipped[^\n]*|FAIL|ERROR)\s*$', log, re.M):
        if name in outcomes:
            duplicates.append(name)
        outcomes[name] = status
    missing = sorted(set(required) - outcomes.keys())
    skipped = sorted(n for n,s in outcomes.items() if s.startswith('skipped'))
    failed = sorted(n for n,s in outcomes.items() if s in ('FAIL','ERROR'))
    terminal = re.findall(r'^OK(?: \(skipped=(\d+)\))?\s*$', log, re.M)
    valid = code == 0 and not missing and not duplicates and not failed and terminal == ([str(len(skipped))] if skipped else ['']) and set(outcomes) == set(required) and [int(n) for n in re.findall(r'^Ran (\d+) tests? in [^\n]+$',log,re.M)] == [len(outcomes)]
    return {'exit':code,'missing':missing,'duplicates':duplicates,'skipped':skipped,'failed':failed,
            'passed':sorted(n for n,s in outcomes.items() if s=='ok'),
            'status':'FAIL' if not valid else 'INCOMPLETE' if skipped else 'PASS'}


def qualification_env():
    # Never inherit test-child, fixture, crash, or vector-export selectors.
    # Explicit child selectors inside the Go tests remain unaffected.
    prefixes = ("VAULT_", "EVA_", "NX2_")
    return {k: v for k, v in os.environ.items() if not k.upper().startswith(prefixes)}


def execute(command, path, timeout=900):
    try:
        proc = subprocess.run(command, cwd=BASE, env=qualification_env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        raw, code = proc.stdout, proc.returncode
    except subprocess.TimeoutExpired as e:
        raw, code = (e.stdout or b'') + b'\nQUALIFICATION TIMEOUT\n', 124
    except OSError as e:
        raw, code = str(e).encode('utf-8'), 127
    path.write_bytes(raw)
    return raw.decode('utf-8', errors='replace').replace('\r\n','\n'), code


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def verify_package(base, suffix, bundled=False):
    """Internal hash consistency only; not upstream authenticity or attestation."""
    manifest = base / 'SHA256SUMS.txt'
    if manifest.is_symlink() or getattr(manifest.lstat(), 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT or not manifest.is_file():
        raise ValueError('Unsafe package manifest')
    expected, seen = {}, set()
    for line in manifest.read_text(encoding='utf-8').splitlines():
        m = re.fullmatch(r'([0-9a-f]{64})  (.+)', line)
        if not m:
            raise ValueError('Malformed package manifest')
        h, name = m.groups()
        parts = name.split('/')
        if any(not x or x in ('.','..') or ':' in x or chr(92) in x or x.endswith((' ', '.')) for x in parts) or name.casefold() in seen:
            raise ValueError('Unsafe or duplicate manifest path: ' + name)
        seen.add(name.casefold())
        f = base
        for part in parts:
            f = f / part
            if not f.exists() or f.is_symlink() or getattr(f, 'is_junction', lambda: False)() or getattr(f.lstat(), 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError('Linked package path: ' + name)
        if not f.is_file() or not f.resolve().is_relative_to(base.resolve()) or digest(f) != h:
            raise ValueError('Package hash mismatch: ' + name)
        expected[name] = h
    actual = set()
    for f in base.rglob('*'):
        st = f.lstat()
        if f.is_symlink() or getattr(st, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            raise ValueError('Linked or irregular package entry: ' + str(f))
        if stat.S_ISREG(st.st_mode) and f != manifest:
            actual.add(f.relative_to(base).as_posix())
    if actual != set(expected):
        raise ValueError('Package manifest coverage mismatch')
    required = {'desktop.py','test_desktop.py','native_qualification.py','VERIFICATION.json'}
    required.update(x+suffix for x in ('guardian-native.test','nx2-native.test','vault','vault-prototype','vault-recovery-lab','vault-trinity-lab.test'))
    if bundled:
        required.update(('START-VAULT-LOCAL-RUNTIME.sh','runtime/bin/python3.13'))
    if not required <= expected.keys():
        raise ValueError('Missing required package entries: ' + ', '.join(sorted(required-expected.keys())))
    metadata = json.loads((base/'VERIFICATION.json').read_text(encoding='utf-8'))
    if metadata.get('synthetic_only') is not True or metadata.get('production_ready') is not False or metadata.get('nx2_operational_route_enabled') is not False:
        raise ValueError('Not a gated laboratory distribution')
    if not re.fullmatch(r'[0-9a-f]{40}', str(metadata.get('commit',''))):
        raise ValueError('Missing package source commit')
    return {'manifest_sha256':digest(manifest),'entries':len(expected),'metadata':metadata,'execution_sha256':{k:expected[k] for k in sorted(required)}}


def expected_platform(host, machine):
    arch = {'amd64':'x64','x86_64':'x64','arm64':'arm64','aarch64':'arm64'}.get(machine.lower())
    if arch is None:
        raise ValueError('Unsupported native architecture: ' + machine)
    if host == 'Windows':
        import ctypes
        k = ctypes.windll.kernel32
        k.GetCurrentProcess.restype = ctypes.c_void_p
        k.IsWow64Process2.argtypes = [ctypes.c_void_p,ctypes.POINTER(ctypes.c_ushort),ctypes.POINTER(ctypes.c_ushort)]
        process, native = ctypes.c_ushort(), ctypes.c_ushort()
        if not k.IsWow64Process2(k.GetCurrentProcess(), ctypes.byref(process), ctypes.byref(native)):
            raise ValueError('Unable to verify native Windows architecture')
        if process.value != 0 or {0x8664:'x64',0xaa64:'arm64'}.get(native.value) != arch:
            raise ValueError('Windows emulation or architecture mismatch')
    if host == 'Darwin' and arch == 'x64':
        probe = subprocess.run(['/usr/sbin/sysctl','-n','hw.optional.arm64'],capture_output=True,text=True,timeout=5)
        if probe.returncode == 0 and probe.stdout.strip() == '1':
            raise ValueError('Rosetta execution is not native Intel qualification')
    return ('macOS' if host == 'Darwin' else host) + '-' + arch


def finish_report(out, report, make_zip=False):
    (out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    if make_zip:
        target = out.with_name(out.name + '.zip')
        with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED) as z:
            for f in sorted(out.iterdir()):
                if f.is_file(): z.write(f,f.name)
        print('Evidence ZIP:',target)
    print('Evidence:',out,'Status:',report['status'])
    return {'PASS':0,'FAIL':1,'INCOMPLETE':2}[report['status']]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expect-os', required=True, choices=OS_TESTS)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--bundled-linux', action='store_true', help='Use the local lab runtime for the GUI test.')
    parser.add_argument('--zip-evidence', action='store_true', help='Create a single evidence ZIP beside the report directory.')
    args = parser.parse_args()
    host = platform.system()
    if host != args.expect_os or (args.bundled_linux and host != 'Linux'):
        parser.error('Native OS mismatch')
    out = args.output.resolve()
    if out.is_relative_to(BASE):
        parser.error("Evidence must be outside application directory")
    out.mkdir(parents=True, exist_ok=False)
    suffix = '.exe' if host == 'Windows' else ''
    report = {'schema':2,'time_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'platform':platform.platform(),'machine':platform.machine(),'python':sys.version,
              'production_approval':False,'synthetic_only':True,'tests':{},'sha256':{}}
    try:
        report['package_integrity'] = verify_package(BASE,suffix,args.bundled_linux)
        target = expected_platform(host,platform.machine())
        if report['package_integrity']['metadata'].get('platform') != target:
            raise ValueError('Package/native architecture mismatch: ' + target)
        report['native_target'] = target
        report['sha256'].update(report['package_integrity']['execution_sha256'])
    except (OSError,ValueError,KeyError,AttributeError,subprocess.SubprocessError) as exc:
        report['status'] = 'FAIL'
        report['preflight_error'] = str(exc)
        return finish_report(out,report,args.zip_evidence)
    groups = {'guardian': GUARDIAN_COMMON + (['TestWindowsRenameCandidate'] if host=='Windows' else GUARDIAN_PUBLICATION),
              'nx2': COMMON + OS_TESTS[host]}
    for name, required in groups.items():
        binary = BASE / (name + '-native.test' + suffix)
        if binary.is_file():
            report['sha256'][binary.name] = digest(binary)
        pattern = '^(' + '|'.join(required) + ')$'
        log, code = execute([str(binary),'-test.short','-test.v','-test.count=1','-test.run',pattern],out/(name+'.log'))
        report['tests'][name] = assess_go(log,required,code)
    for name in ('desktop.py','test_desktop.py','native_qualification.py'):
        if (BASE/name).is_file(): report['sha256'][name]=digest(BASE/name)
    gui_cmd = [sys.executable, '-I', '-S', '-B', '-c', 'import pathlib,runpy,sys; p=pathlib.Path.cwd();sys.path.insert(0,str(p));runpy.run_path(str(p/"test_desktop.py"),run_name="__main__")', '-v']
    if args.bundled_linux:
        gui_cmd = [str(BASE/'START-VAULT-LOCAL-RUNTIME.sh'), '--test', '-v']
    log, code = execute(gui_cmd,out/'desktop.log')
    report['tests']['desktop'] = assess_gui(log,GUI,code)
    statuses = [g['status'] for g in report['tests'].values()]
    report['status'] = 'FAIL' if 'FAIL' in statuses else 'INCOMPLETE' if 'INCOMPLETE' in statuses else 'PASS'
    try:
        if verify_package(BASE,suffix,args.bundled_linux) != report['package_integrity']:
            raise ValueError('Package changed during qualification')
    except (OSError,ValueError,KeyError,AttributeError) as exc:
        report['status'] = 'FAIL'
        report['error'] = 'Postflight integrity: ' + str(exc)
    # Even all selected checks passing is not full M4 coverage or gate approval.
    report['limitations'] = ['Selected short synthetic tests only; no production approval.',
                             'Windows GUARDIAN publication remains disabled; not exercised by this runner.' if host=='Windows' else 'External security review remains mandatory.',
                             'Portable codec and runtime provenance remain separate gates.']
    print(json.dumps({k:v['status'] for k,v in report['tests'].items()},indent=2))
    return finish_report(out,report,args.zip_evidence)


if __name__ == '__main__':
    sys.exit(main())
