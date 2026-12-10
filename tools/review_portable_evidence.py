#!/usr/bin/env python3
"""Offline intake for XI portable native evidence. Consistency, not attestation.
Reference must come from an independently trusted kit digest and be retained
separately. No evidence member is executed or extracted to a supplied path.
"""
import argparse
import io
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import tempfile
import zipfile
from review_native_evidence import (TARGETS, file_digest, digest, manifest, json_read,
    read_member, zip_entries, require, review, replay, MAX_LOG, MAX_REPORT)
from refresh_portable_identity_kit import extract_checked, verify_tree
from verify_windows_inspection_log import EXACT as INSPECTOR_EXACT, assess as assess_inspector

CODEC = ('TestZstdPortableResourceAndConcurrency','TestZstdFrameProfile','TestReplayArchiveVectors',
         'TestNX2ZstdSingleFramePreflight','TestZstdRoundTripAllModes','TestZstdIncompressibleStaysRaw','TestZstdForgedBlocksRejected')
FRAME_CASES = ('trailing','second-frame','truncated','reserved-block','no-last','incorrect-output','oversized-block')
EXIT_FIELDS = ('runtime_exit','application_exit','codec_exit','postflight_exit')

def reference(kit, trusted, target):
    require(re.fullmatch(r'[0-9a-f]{64}',trusted) is not None and file_digest(kit)==trusted,'untrusted kit digest')
    host,goos,goarch=TARGETS[target];win=host=='Windows';suffix='.exe' if win else ''
    with tempfile.TemporaryDirectory(prefix='vault-portable-ref-') as name:
        root=Path(name);extract_checked(kit,root,win);outer=verify_tree(root);app=root/'Application';inner=verify_tree(app)
        md=json_read((app/'VERIFICATION.json').read_bytes())
        require(md.get('platform')==target and md.get('production_ready') is False and md.get('synthetic_only') is True and md.get('nx2_operational_route_enabled') is False and md.get('public_identity_lab') is True,'wrong XI lab scope')
        prov=json_read((root/'SOURCE-PROVENANCE.json').read_bytes())
        require(prov['application_manifest']==inner['SHA256SUMS.txt'] and prov['application_source']==md['commit'],'app provenance mismatch')
        require(prov['codec_sha256']==outer['Codec/nx2-portable.test'+suffix],'codec provenance mismatch')
        plan=json_read((app/'backend-test-plan.json').read_bytes())[host]
        text=(app/'native_qualification.py').read_text(encoding='utf-8');m=re.search(r"^GUI = '''(.*?)'''\.split\(\)",text,re.M|re.S);require(m is not None,'missing desktop plan')
        gui=m.group(1).split();require(len(set(gui))==len(gui)==md['desktop_test_count'],'bad GUI plan')
        full=['desktop.py','test_desktop.py','native_qualification.py','VERIFICATION.json']+[n+suffix for n in ('guardian-native.test','nx2-native.test','vault','vault-prototype','vault-recovery-lab','vault-trinity-lab.test')]
        cases=json_read((root/'Vectors/vectors.json').read_bytes())['cases'];names=[PurePosixPath(c['file']).name for c in cases]
        require(len(names)==len(set(names))==44,'wrong vector corpus')
        exact=list(CODEC)+['TestReplayArchiveVectors/'+n for n in names]+['TestNX2ZstdSingleFramePreflight/'+n for n in FRAME_CASES]
        native={'metadata':md,'manifest_sha256':inner['SHA256SUMS.txt'],'entries':len(inner)-1,'goos':goos,'goarch':goarch,'host':host,'full':{n:inner[n] for n in full},'bundled':{},'plans':{**plan,'desktop':gui}}
        ref={'schema':1,'target':target,'kit_sha256':trusted,'kit_manifest':outer['SHA256SUMS.txt'],'application':{'targets':{target:native}},'codec_exact':sorted(exact),'production_approval':False}
        if 'Inspector/inspection.test.exe' in outer:
            require(win and prov.get('inspector_test_sha256')==outer['Inspector/inspection.test.exe'] and 'Inspector/verify_windows_inspection_log.py' in outer and prov.get('inspector_log_verifier_sha256')==outer['Inspector/verify_windows_inspection_log.py'],'inspector provenance mismatch')
            ref.update(schema=2,inspector_exact=list(INSPECTOR_EXACT),inspector_sha256=outer['Inspector/inspection.test.exe'],outer_manifest_entries=len(outer)-1)
        return ref

def runtime_check(raw, target, application_report):
    obj=json_read(raw.strip());require(set(obj)=={'python','machine','tk','ssl','paths'},'bad runtime probe schema')
    require(obj['python']==application_report['python'] and obj['machine']==application_report['machine'],'runtime/application mismatch')
    require(isinstance(obj['python'],str) and obj['python'].startswith('3.13.18 ') and isinstance(obj['tk'],str) and obj['tk'].startswith('8.6.' if target.startswith('Windows') else '9.0.') and isinstance(obj['ssl'],str) and obj['ssl'].startswith('OpenSSL '),'runtime version mismatch')
    paths=obj['paths'];require(isinstance(paths,list) and len(paths)==3 and all(isinstance(p,str) and len(p)<=4096 for p in paths),'invalid runtime paths')
    pathclass=PureWindowsPath if target.startswith('Windows') else PurePosixPath
    paths=[pathclass(p) for p in paths];require(all(p.is_absolute() and '..' not in p.parts for p in paths),'nonabsolute probe path')
    # Path layout is checked as reported; only native execution can resolve actual links.
    candidates=[parent for parent in paths[0].parents if parent.name.lower()==('runtime' if target.startswith('Windows') else 'python')]
    require(len(candidates)>=1 and all(p.is_relative_to(candidates[0]) for p in paths),'runtime paths differ from private root')
    require(paths[0].name=='__init__.py' and paths[0].parent.name=='tkinter','unexpected tkinter module')
    require(paths[1].name.startswith('tcl') and paths[2].name.startswith('tk'),'unexpected Tk libraries')
    return {'python':obj['python'],'tk':obj['tk'],'machine':obj['machine']}

def evaluate(evidence, ref):
    target=ref['target'];win=target.startswith('Windows');require(type(ref['schema']) is int and ref['schema'] in (1,2) and ref['production_approval'] is False,'invalid reference')
    inspector=ref['schema']==2
    if inspector: require(win and ref.get('inspector_exact')==list(INSPECTOR_EXACT) and re.fullmatch(r'[0-9a-f]{64}',ref['inspector_sha256']) is not None,'invalid inspector reference')
    exit_fields=EXIT_FIELDS+('inspector_exit','inspector_log_exit') if inspector else EXIT_FIELDS
    require(Path(evidence).stat().st_size<=64<<20,'evidence too large')
    with zipfile.ZipFile(evidence) as z:
        entries=zip_entries(z,20 if inspector else 16)
        base={'summary.json','runtime.log','application-console.log','portable-codec.log','postflight.log','application/report.json','application/guardian.log','application/nx2.log','application/desktop.log'}
        optional={'runtime.stderr','application-console.stderr','portable-codec.stderr'} if win else set()
        if inspector:
            base|={'inspector.log','inspector-review.log'};optional|={'inspector.stderr','inspector-review.stderr'}
        require(set(entries)<=base|optional,'unexpected evidence member')
        summary=json_read(read_member(z,entries,'summary.json',MAX_REPORT).decode('utf-8-sig').encode('utf-8'))
        require(set(summary)==set(exit_fields)|{'production_approval','synthetic_only','kit_manifest'},'invalid summary schema')
        require(summary['production_approval'] is False and summary['synthetic_only'] is True and summary['kit_manifest']==ref['kit_manifest'],'summary scope or kit mismatch')
        require(all(type(summary[k]) is int for k in exit_fields),'invalid exit status')
        if any(summary[k] for k in exit_fields):return {'status':'REPORTED_FAILURE_UNQUALIFIED','production_approval':False,'target':target,'exits':{k:summary[k] for k in exit_fields}}
        require(base<=set(entries),'missing success evidence member')
        # Reuse the independent native reviewer without extracting untrusted paths.
        with tempfile.TemporaryDirectory(prefix='vault-review-') as tmp:
            nested=Path(tmp)/'application.zip'
            with zipfile.ZipFile(nested,'x',zipfile.ZIP_DEFLATED) as a:
                for n in sorted(base):
                    if n.startswith('application/'):a.writestr(n.split('/',1)[1],read_member(z,entries,n,MAX_REPORT if n.endswith('report.json') else MAX_LOG))
            app=review(nested,ref['application'],target)
        report=json_read(read_member(z,entries,'application/report.json',MAX_REPORT))
        runtime=runtime_check(read_member(z,entries,'runtime.log',MAX_REPORT),target,report)
        codec=read_member(z,entries,'portable-codec.log',MAX_LOG).decode('utf-8').replace('\r\n','\n')
        result=replay(codec,CODEC,0)
        require(result['status']=='PASS' and result['passed']==ref['codec_exact'],'codec outcomes differ from exact vector and frame plan')
        # Postflight has no detailed output on Unix; Windows emits verification count.
        postflight=read_member(z,entries,'postflight.log',MAX_REPORT)
        if inspector:
            count=ref.get('outer_manifest_entries');require(type(count) is int and count>0,'missing exact outer entry count; regenerate reference')
            encoding='utf-16' if postflight.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig'
            require(postflight.decode(encoding).strip()==f'Verified {count} candidate package files.','incorrect Windows postflight evidence')
        elif not win:require(not postflight.strip(),'unexpected Unix postflight output')
        read_member(z,entries,'application-console.log',MAX_LOG)
        require(app['status']=='CONSISTENT_SELECTED_PASS','application did not pass')
        response={'status':'CONSISTENT_PORTABLE_PASS','target':target,'kit_sha256':ref['kit_sha256'],'evidence_sha256':file_digest(evidence),'application':app,'codec_named_passes':len(result['passed']),'runtime':runtime,'production_approval':False,'native_attestation':False}
        if inspector:
            log=read_member(z,entries,'inspector.log',MAX_LOG).decode('utf-8').replace('\r\n','\n')
            checked=assess_inspector(log,summary['inspector_exit'])
            claimed=json_read(read_member(z,entries,'inspector-review.log',MAX_REPORT))
            require(checked==claimed and checked['status']=='PASS' and checked['passed']==ref['inspector_exact'],'inspector outcomes differ from exact plan')
            response['inspector_named_passes']=len(checked['passed'])
        return response

def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='command',required=True)
    r=s.add_parser('reference');r.add_argument('kit',type=Path);r.add_argument('--trusted-sha256',required=True);r.add_argument('--target',choices=TARGETS,required=True);r.add_argument('--output',type=Path,required=True)
    v=s.add_parser('review');v.add_argument('reference',type=Path);v.add_argument('evidence',type=Path);a=p.parse_args()
    try:
        if a.command=='reference':
            ref=reference(a.kit,a.trusted_sha256,a.target)
            with a.output.open('x') as f:json.dump(ref,f,indent=2);f.write('\n')
            return 0
        result=evaluate(a.evidence,json_read(a.reference.read_bytes()));print(json.dumps(result,indent=2));return 0 if result['status']=='CONSISTENT_PORTABLE_PASS' else 2
    except (ValueError,TypeError,KeyError,AttributeError,OSError,zipfile.BadZipFile,RuntimeError) as e:
        print(json.dumps({'status':'REJECTED','production_approval':False,'reason':str(e)},indent=2));return 1
if __name__=='__main__':raise SystemExit(main())
