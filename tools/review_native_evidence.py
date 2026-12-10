#!/usr/bin/env python3
"""Offline reviewer of selected synthetic qualification evidence, not attestation.
Use a reference generated from a separately trusted distribution SHA-256.
Never extract or execute returned evidence. Never grants production approval.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {'Linux-x64': ('Linux', 'linux', 'amd64'), 'Windows-x64': ('Windows', 'windows', 'amd64'),
           'macOS-x64': ('Darwin', 'darwin', 'amd64'), 'macOS-arm64': ('Darwin', 'darwin', 'arm64')}
HEX = re.compile(r'[0-9a-f]{64}')
MAX_LOG = 17 * 1024 * 1024
MAX_REPORT = 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(items):
    result = {}
    for key, value in items:
        require(key not in result, 'duplicate JSON key: ' + key)
        result[key] = value
    return result


def json_read(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError('nonfinite JSON value: ' + x)))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def file_digest(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def zip_entries(z, max_entries):
    infos = z.infolist()
    require(len(infos) <= max_entries, 'too many ZIP entries')
    result, seen = {}, set()
    for i in infos:
        name = i.filename
        require(i.orig_filename == name and not i.is_dir() and not (i.flag_bits & 1), 'invalid ZIP member')
        require(not any(p in ('', '.', '..') or ':' in p or '\\' in p or p.endswith((' ', '.')) for p in name.split('/')), 'unsafe ZIP member')
        require(name.casefold() not in seen, 'duplicate ZIP member')
        mode = (i.external_attr >> 16) & 0xFFFF
        require(stat.S_IFMT(mode) in (0, stat.S_IFREG), 'nonregular ZIP member')
        seen.add(name.casefold())
        result[name] = i
    return result


def read_member(z, entries, name, limit):
    require(name in entries, 'missing ZIP member: ' + name)
    i = entries[name]
    require(i.file_size <= limit, 'ZIP member exceeds limit: ' + name)
    with z.open(i) as f:
        raw = f.read(limit + 1)
    require(len(raw) == i.file_size and len(raw) <= limit, 'ZIP member length mismatch')
    return raw


def manifest(raw):
    rows, seen = {}, set()
    for line in raw.decode('utf-8').splitlines():
        m = re.fullmatch(r'([0-9a-f]{64})  (.+)', line)
        require(m is not None, 'invalid manifest row')
        h, name = m.groups()
        require(name.casefold() not in seen, 'duplicate manifest row')
        rows[name] = h
        seen.add(name.casefold())
    require(bool(rows), 'empty manifest')
    return rows


def generate_reference(distribution, expected_sha, root=ROOT):
    require(HEX.fullmatch(expected_sha) is not None, 'expected exact trusted SHA-256')
    require(file_digest(distribution) == expected_sha, 'distribution digest differs from trusted value')
    plan = json_read((root/'cmd/vault-qualify/test-plan.json').read_bytes())
    # Read GUI plan as literal source, without importing or executing distribution code.
    source = (root/'prototype/native_qualification.py').read_text(encoding='utf-8')
    match = re.search(r"^GUI = '''(.*?)'''\.split\(\)", source, re.M | re.S)
    require(match is not None, 'GUI plan unavailable')
    gui = match.group(1).split()
    ref = {'schema': 1, 'distribution_sha256': expected_sha, 'targets': {}, 'production_approval': False}
    with zipfile.ZipFile(distribution) as z:
        entries = zip_entries(z, 5000)
        outer = manifest(read_member(z, entries, 'SHA256SUMS.txt', 8<<20))
        require(set(entries) == set(outer) | {'SHA256SUMS.txt'}, 'outer manifest coverage mismatch')
        require(sum(i.file_size for i in entries.values()) <= 2<<30, 'distribution expands beyond limit')
        for name, h in outer.items():
            with z.open(entries[name]) as f:
                require(hashlib.file_digest(f, 'sha256').hexdigest() == h, 'outer hash mismatch: ' + name)
        for target, (host, goos, goarch) in TARGETS.items():
            prefix = f'Applications/{target}/'
            raw = read_member(z, entries, prefix+'SHA256SUMS.txt', 8<<20)
            rows = manifest(raw)
            actual = {k[len(prefix):]:v for k,v in outer.items() if k.startswith(prefix) and k != prefix+'SHA256SUMS.txt'}
            require(rows == actual, 'inner manifest mismatch: ' + target + '; unlisted=' + str(sorted(actual.keys()-rows.keys())) + '; missing=' + str(sorted(rows.keys()-actual.keys())) + '; different=' + str(sorted(k for k in rows.keys() & actual.keys() if rows[k]!=actual[k])))
            md = json_read(read_member(z, entries, prefix+'VERIFICATION.json', MAX_REPORT))
            require(md.get('platform') == target and md.get('production_ready') is False and md.get('synthetic_only') is True and md.get('nx2_operational_route_enabled') is False, 'invalid package gates')
            suffix = '.exe' if host == 'Windows' else ''
            backend = [n+suffix for n in ('vault-qualify','guardian-native.test','nx2-native.test')]
            full = ['desktop.py','test_desktop.py','native_qualification.py','VERIFICATION.json'] + [n+suffix for n in ('guardian-native.test','nx2-native.test','vault','vault-prototype','vault-recovery-lab','vault-trinity-lab.test')]
            bundled = full + ['START-VAULT-LOCAL-RUNTIME.sh','runtime/bin/python3.13'] if target == 'Linux-x64' else []
            require(json_read(read_member(z,entries,prefix+'backend-test-plan.json',MAX_REPORT)) == plan, 'test plan mismatch')
            ref['targets'][target] = {'metadata':md,'manifest_sha256':digest(raw),'entries':len(rows),'goos':goos,'goarch':goarch,'host':host,
                'backend':{n:rows[n] for n in backend},'full':{n:rows[n] for n in full},'bundled':{n:rows[n] for n in bundled},
                'plans':{**plan[host], 'desktop':gui}}
    require(len({t['metadata']['commit'] for t in ref['targets'].values()}) == 1, 'mixed source commits')
    return ref


def replay(log, required, code, gui=False):
    require(type(code) is int, 'invalid exit code')
    required = set(required)
    if gui:
        matches = [(s,n) for n,s in re.findall(r'^(test_\w+) \([^\n]*\) \.\.\. (ok|skipped[^\n]*|FAIL|ERROR)\s*$',log,re.M)]
        terminal = re.findall(r'^OK(?: \(skipped=(\d+)\))?\s*$',log,re.M)
        totals = re.findall(r'^Ran (\d+) tests? in [^\n]+$',log,re.M)
        skip_count = sum(status.startswith('skipped') for status, _ in matches)
        terminal_ok = terminal == ([str(skip_count)] if skip_count else ['']) and len(totals) == 1 and int(totals[0]) == len(matches)
    else:
        matches = re.findall(r'^\s*--- (PASS|FAIL|SKIP): (Test[^\s]+) \(',log,re.M)
        terminal_ok = len(re.findall(r'^PASS\s*$',log,re.M)) == 1
    seen, dup, passed, skipped, failed = set(), [], [], [], []
    for status,name in matches:
        require(name.split('/')[0] in required, 'unexpected test: ' + name)
        if name in seen: dup.append(name)
        seen.add(name)
        if status in ('PASS','ok'): passed.append(name)
        elif status == 'SKIP' or status.startswith('skipped'): skipped.append(name)
        else: failed.append(name)
    missing = required - seen
    require(all(n.split('/')[0] in seen for n in seen), 'orphan subtest')
    result = {'exit':code,'missing':sorted(missing),'duplicates':sorted(dup),'passed':sorted(passed),'skipped':sorted(skipped),'failed':sorted(failed)}
    result['status'] = 'FAIL' if code or missing or dup or failed or not terminal_ok else 'INCOMPLETE' if skipped else 'PASS'
    return result


def review(evidence, ref, expected_target):
    target = ref['targets'][expected_target]
    require(Path(evidence).stat().st_size <= 64<<20, 'evidence archive exceeds limit')
    result = {'evidence_sha256':file_digest(evidence),'target':expected_target,'production_approval':False,'native_attestation':False,'status':'REJECTED'}
    with zipfile.ZipFile(evidence) as z:
        entries = zip_entries(z, 4)
        require(set(entries) <= {'report.json','guardian.log','nx2.log','desktop.log'}, 'unexpected evidence entry')
        report = json_read(read_member(z,entries,'report.json',MAX_REPORT))
        require(report.get('production_approval') is False and report.get('synthetic_only') is True, 'invalid report scope')
        schema = report.get('schema')
        require(type(schema) is int and schema in (1,2), 'unknown report schema')
        groups = ['guardian','nx2'] + (['desktop'] if schema == 2 else [])
        result['scope'] = 'backend' if schema == 1 else 'backend-and-desktop'
        if report.get('error') or report.get('preflight_error'):
            require(report.get('status') == 'FAIL', 'error with nonfailure status')
            result['status'] = 'PREFLIGHT_OR_RUN_FAILURE_UNQUALIFIED'
            return result
        require(report.get('native_target') == expected_target, 'target mismatch')
        require(set(entries) == {'report.json'} | {n+'.log' for n in groups}, 'missing or unexpected log')
        if schema == 1:
            require(report.get('scope') == 'selected-native-backend-only' and report.get('desktop_qualified') is False, 'invalid backend scope')
            require((report.get('goos'),report.get('goarch')) == (target['goos'],target['goarch']), 'OS or architecture mismatch')
            integrity = report
            count = integrity.get('manifest_entries')
            expected_hashes = target['backend']
        else:
            integrity = report['package_integrity']
            count = integrity.get('entries')
            allowed = {'amd64','x86_64'} if target['goarch']=='amd64' else {'arm64','aarch64'}
            require(str(report.get('machine','')).lower() in allowed, 'machine mismatch')
            host_prefixes = ('Darwin-', 'macOS-') if target['host']=='Darwin' else (target['host']+'-',)
            require(str(report.get('platform','')).startswith(host_prefixes), 'host mismatch')
            actual_hashes = integrity.get('execution_sha256')
            expected_hashes = target['bundled'] if target['bundled'] and actual_hashes == target['bundled'] else target['full']
            require(report.get('sha256') == expected_hashes, 'full report execution hashes mismatch')
        require(integrity.get('metadata') == target['metadata'], 'stale or different metadata')
        require(integrity.get('manifest_sha256') == target['manifest_sha256'] and count == target['entries'], 'manifest mismatch')
        require(integrity.get('execution_sha256') == expected_hashes, 'execution hashes mismatch')
        require(set(report['tests']) == set(groups), 'test group mismatch')
        results = {}
        for name in groups:
            raw = read_member(z,entries,name+'.log',MAX_LOG)
            log = raw.decode('utf-8',errors='strict').replace('\r\n','\n')
            given = report['tests'][name]
            actual = replay(log,target['plans'][name],given['exit'],name=='desktop')
            require(actual == given, 'reported outcomes differ from log: ' + name)
            results[name] = actual
        statuses = {o['status'] for o in results.values()}
        aggregate = 'FAIL' if 'FAIL' in statuses else 'INCOMPLETE' if 'INCOMPLETE' in statuses else 'PASS'
        require(report.get('status') == aggregate, 'aggregate status mismatch')
        result['status'] = 'CONSISTENT_SELECTED_PASS' if aggregate=='PASS' else 'CONSISTENT_UNQUALIFIED_'+aggregate
        result['commit'] = target['metadata']['commit']
        result['named_passes'] = {k:len(v['passed']) for k,v in results.items()}
        result['limitations'] = ['Self-reported execution, not authenticated host or remote attestation.', 'Selected synthetic tests only; does not close any release gate.']
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='command',required=True)
    g=sub.add_parser('reference'); g.add_argument('distribution',type=Path); g.add_argument('--trusted-sha256',required=True); g.add_argument('--output',type=Path,required=True)
    v=sub.add_parser('review'); v.add_argument('reference',type=Path); v.add_argument('evidence',type=Path); v.add_argument('--target',choices=TARGETS,required=True)
    args=p.parse_args()
    try:
        if args.command=='reference':
            ref=generate_reference(args.distribution,args.trusted_sha256)
            with args.output.open('x',encoding='utf-8') as f: json.dump(ref,f,indent=2); f.write('\n')
            print('Reference created; retain through a trusted channel:',args.output)
            return 0
        ref=json_read(args.reference.read_bytes())
        result=review(args.evidence,ref,args.target)
        print(json.dumps(result,indent=2))
        return 0 if result['status']=='CONSISTENT_SELECTED_PASS' else 2
    except (ValueError,KeyError,TypeError,AttributeError,OSError,zipfile.BadZipFile,RuntimeError) as e:
        print(json.dumps({'status':'REJECTED','production_approval':False,'reason':str(e)},indent=2))
        return 1

if __name__=='__main__': sys.exit(main())
