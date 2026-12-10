#!/usr/bin/env python3
"""Offline native qualification for the frozen FINALIS application. Public data only."""
import argparse, hashlib, json, os, pathlib, platform, re, secrets, shutil, subprocess, sys, tempfile, time, zipfile
P=pathlib.Path
ROOT=P(__file__).resolve().parent
MOD='github.com/claytonralph/Eva-Galaxy-Vault/'
OUTPUT_ZIP=re.compile(r'UPLOAD-RESULTS(?:-[a-z0-9_]+)?\.zip')

def generated(n):
    return n=='RESULTS' or n.startswith('RESULTS/') or bool(OUTPUT_ZIP.fullmatch(n))

def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def verify(root):
    expected={}; folded=set()
    for line in (root/'SHA256SUMS.txt').read_text(encoding='utf-8-sig').splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  ([^\\:\x00-\x1f]+)',line)
        if not m:raise ValueError('invalid manifest line')
        h,n=m.groups(); parts=n.split('/')
        if any(not x or x in ('.','..') or x.endswith(('.', ' ')) for x in parts) or n.casefold() in folded or n=='SHA256SUMS.txt':raise ValueError('unsafe manifest name '+n)
        if generated(n):raise ValueError('reserved output name in manifest '+n)
        folded.add(n.casefold());expected[n]=h
    actual=set()
    for p in root.rglob('*'):
        st=p.lstat()
        if p.is_symlink() or getattr(st,'st_file_attributes',0)&0x400:raise ValueError('alias in kit '+str(p))
        if p.is_dir():continue
        if not p.is_file():raise ValueError('nonregular kit member')
        n=p.relative_to(root).as_posix()
        if n=='SHA256SUMS.txt' or generated(n):continue
        if n not in expected or digest(p)!=expected[n]:raise ValueError('hash mismatch '+n)
        actual.add(n)
    if not expected or actual!=set(expected):raise ValueError('manifest coverage mismatch')

def run_log(name, cmd, cwd, env, evidence, timeout):
    start=time.monotonic(); path=evidence/(name+'.log')
    print('Running',name,flush=True)
    with path.open('xb') as f:
        try:
            p=subprocess.run([str(x) for x in cmd],cwd=cwd,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
            code=p.returncode
        except (OSError,subprocess.TimeoutExpired) as e:
            f.write(('\nRUNNER ERROR: '+str(e)+'\n').encode());code=-1
    text=path.read_text(encoding='utf-8',errors='replace')
    return dict(name=name,exit=code,seconds=round(time.monotonic()-start,2),status='PASS' if code==0 else 'FAIL',skip_lines=[s.strip() for s in text.splitlines() if '--- SKIP:' in s or 'skipped ' in s or 'skipped=' in s])

def large_test(binpath, data, work, env, evidence, size, modes):
    # Physical copies of a supplied, manifest-verified public upstream file. The final
    # partial copy is a prefix of that file. Not a diverse corpus or sparse-file test.
    # No input or recovery data outside this exclusively-created workspace is removed.
    if shutil.disk_usage(work).free < 3*size+8*1024**3:
        return dict(name=f'large-{size}',status='BLOCKED',reason='Need 3x logical size plus 8 GiB free on selected volume')
    data_size=data.stat().st_size; results=[]; start=time.monotonic()
    def invoke(op, opts=(), req=None, ok=True):
        args=[str(binpath),'-op',op,*opts]
        if req is not None:args+=['-private-lab','-private-stdin']
        p=subprocess.run(args,input=json.dumps(req) if req is not None else None,env=env,capture_output=True,encoding='utf-8',timeout=4*3600)
        if (p.returncode==0)!=ok:raise RuntimeError(op+' failed: '+p.stdout[:2000]+p.stderr[:1000])
        result=json.loads(p.stdout)
        if result.get('production_ready') is not False:raise RuntimeError('production gate absent')
        return result
    with tempfile.TemporaryDirectory(prefix='large-public-',dir=work) as t:
        root=P(t); inputs=root/'inputs';inputs.mkdir(mode=0o700);source_hash=digest(data); expected={};paths=[];remaining=size
        while remaining:
            n=min(remaining,data_size); p=inputs/('public-%06d.bin'%len(paths)); h=hashlib.sha256()
            with data.open('rb') as src,p.open('xb') as dst:
                left=n
                while left:
                    b=src.read(min(left,8<<20))
                    if not b:raise RuntimeError('unexpected source EOF')
                    dst.write(b);h.update(b);left-=len(b)
                dst.flush();os.fsync(dst.fileno())
            expected[p.name]=h.hexdigest();paths.append(str(p));remaining-=n
        unlock=secrets.token_urlsafe(32);pw=secrets.token_urlsafe(32)
        req=dict(identity_file=str(root/'test.egvi'),unlock=unlock,password='')
        ids=invoke('identity-create',req=req)['identity']
        for mode in modes:
            # Each iteration has its own exclusively-created parent, removed only after
            # the successful/failed test; the public corpus is shared read-only.
            parent=root/mode;parent.mkdir(mode=0o700)
            opts=['-mode',mode,'-sender','private-sender','-sender-pin',ids['sender_pin'],'-public-import','-compress=false','-pad=false']
            if mode!='PERSONAL':opts+=['-recipient','private-recipient','-recipient-pin',ids['recipient_pin']]
            creds=dict(req,password='' if mode=='QUANTUM' else pw)
            c=invoke('create',['-workspace',str(parent),*opts],dict(creds,files=paths)); w=P(c['workspace'])
            base=['-workspace',str(w),'-digest',c['archive_sha256'],*opts]
            if not c['published'] or not c['durable']:raise RuntimeError('creation not durable')
            v=invoke('verify',base,creds)
            if {e['path']:e['sha256'] for e in v['entries']}!=expected:raise RuntimeError('catalogue mismatch')
            r=invoke('restore',base,creds)
            if not r['published'] or r['journal_pending']!=0 or r['journal_retained']!=0:raise RuntimeError('publication/accounting incomplete')
            restored=P(r['restored']); actual={p.name:digest(p) for p in restored.iterdir()}
            if actual!=expected or sum(p.stat().st_size for p in restored.iterdir())!=size:raise RuntimeError('restored content mismatch')
            if {P(p).name:digest(P(p)) for p in paths}!=expected or digest(data)!=source_hash:raise RuntimeError('input changed')
            row=dict(mode=mode,logical_bytes=size,archive_bytes=c['archive_bytes'],files=len(paths),archive_sha256=c['archive_sha256'],status='PASS');results.append(row)
            (evidence/f'large-{size}-{mode}.json').write_text(json.dumps(row,indent=2)+'\n')
            print(row,flush=True);shutil.rmtree(parent)
    return dict(name=f'large-{size}',status='PASS',seconds=round(time.monotonic()-start,2),results=results)

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--work-parent',type=P,default=None,help='Existing local directory for isolated work and evidence; choose a large NTFS/APFS/ext4 volume for large tests');ap.add_argument('--large',nargs='+',type=int,choices=(50,100));ap.add_argument('--smoke-bytes',type=int,help='Engineering-only smaller physical byte-count test; not 50/100 GB qualification');ap.add_argument('--mode',choices=('PERSONAL','QUANTUM','FORTRESS','ALL'),default='ALL');ap.add_argument('--large-only',action='store_true');a=ap.parse_args()
    verify(ROOT)
    target=(ROOT/'App'/'TARGET.txt').read_text().strip();machine=platform.machine().lower(); arch='arm64' if machine in ('arm64','aarch64') else 'x86_64' if machine in ('amd64','x86_64') else machine
    host=platform.system();expected={'Windows':'Windows/amd64','Linux':'Linux/x86_64','Darwin':f'Darwin/{arch}'}.get(host)
    # Current Windows application uses a Windows/x64 target text; verify actual architecture too.
    if host=='Windows' and arch=='x86_64' and target.lower() in ('windows/amd64','windows/x64','windows/x86_64'):pass
    elif target!=expected or (host=='Linux' and arch!='x86_64'):raise RuntimeError('native target mismatch '+target+' vs '+str(expected))
    parent=(a.work_parent or ROOT/'RESULTS').resolve()
    if a.work_parent and (not parent.is_dir() or parent==ROOT or ROOT in parent.parents):raise RuntimeError('external work parent must be an existing directory outside kit')
    results=ROOT/'RESULTS';results.mkdir(exist_ok=True)
    evidence=P(tempfile.mkdtemp(prefix='run-',dir=results)); rows=[]
    print('Evidence folder:',evidence,flush=True)
    meta=dict(baseline=json.loads((ROOT/'App'/'COMPONENT-INVENTORY.json').read_text())['source_commit'],kit_manifest_sha256=digest(ROOT/'SHA256SUMS.txt'),host=host,release=platform.release(),machine=platform.machine(),python=sys.version,filesystem='not established',large_size_unit='decimal GB',production_ready=False)
    if host=='Windows':
        import ctypes
        vol=P(parent.anchor); name=ctypes.create_unicode_buffer(64)
        if ctypes.windll.kernel32.GetVolumeInformationW(str(vol),None,0,None,None,None,name,len(name)):meta['filesystem']=name.value
    else:
        try:meta['filesystem']=subprocess.check_output(['df','-T',str(parent)] if host=='Linux' else ['df',str(parent)],text=True).strip()
        except Exception:pass
    (evidence/'HOST.json').write_text(json.dumps(meta,indent=2)+'\n')
    try:
        with tempfile.TemporaryDirectory(prefix='work-',dir=parent) as t:
            work=P(t); env=dict(os.environ); config=work/'config';config.mkdir(mode=0o700); tmp=work/'temp';tmp.mkdir(mode=0o700)
            for n in ('PYTHONPATH','PYTHONHOME','PYTHONSTARTUP','TCLLIBPATH','TK_LIBRARY','TCL_LIBRARY','GOFLAGS','GOEXPERIMENT','GODEBUG'):env.pop(n,None)
            env.update(TMPDIR=str(tmp),TEMP=str(tmp),TMP=str(tmp),XDG_CONFIG_HOME=str(config),APPDATA=str(config),HOME=str(config),PYTHONDONTWRITEBYTECODE='1',GOTOOLCHAIN='local',GOPROXY='off',GOSUMDB='off')
            # Use an isolated HOME on macOS so the per-user recovery key is test-only.
            app=ROOT/'App'; binary=app/('finalis-lab.exe' if host=='Windows' else 'finalis-lab');env['FINALIS_BIN']=str(binary)
            env['FINALIS_PUBLIC_LARGE_FILE']=str(ROOT/'PublicCorpus'/'upstream-go.tar.gz');env['FINALIS_PUBLIC_CORPUS']=str(ROOT/'PublicCorpus'/'files')
            if a.large_only and not (a.large or a.smoke_bytes):raise ValueError('large-only requires explicit test size')
            if not a.large_only:
                src=work/'Source';shutil.copytree(ROOT/'Source',src)
                if host=='Windows':
                    # Fast native gates before running the expensive regression.
                    preflight=(('winfs','internal/winfs','^TestNativeMetadataABI$'),('fsidentity','internal/fsidentity','^TestPinnedDirectoryIdentity$'),('nexus2','research/nexus2','^TestWindowsDirectoryFlush(Admission|NestedRoot|IdentityMismatch)$'),('nexus2','research/nexus2','^TestNX2ArchiveInputRegularOnly$'),('application','internal/application','^TestWindowsInspectionSharing$'))
                    for i,(name,rel,pattern) in enumerate(preflight):
                        row=run_log('preflight-'+str(i+1)+'-'+name,[ROOT/'GoTests'/(name+'.test.exe'),'-test.v','-test.run='+pattern,'-test.timeout=60s'],src/rel,env,evidence,90)
                        rows.append(row)
                        if row['status']!='PASS':raise RuntimeError('Windows preflight failed: '+name+' '+pattern)
                for pkg in (ROOT/'GoTests'/'packages.txt').read_text().splitlines():
                    if not pkg.startswith(MOD):raise RuntimeError('invalid package mapping')
                    rel=pkg[len(MOD):]; name=rel.rsplit('/',1)[-1];exe=ROOT/'GoTests'/(name+('.test.exe' if host=='Windows' else '.test'))
                    rows.append(run_log('go-'+name,[exe,'-test.v','-test.timeout=15m'],src/rel,env,evidence,960))
                for name in ('test_workflow','test_identity','test_exchange','test_trust','test_creation_recovery','test_rotation','test_desktop'):
                    script=app/(name+'.py'); code='import runpy,sys;sys.path.insert(0,sys.argv[1]);sys.argv=[sys.argv[2]];runpy.run_path(sys.argv[0],run_name="__main__")'
                    rows.append(run_log(name,[sys.executable,'-I','-B','-c',code,str(app),str(script)],app,env,evidence,1800))
            modes=('PERSONAL','QUANTUM','FORTRESS') if a.mode=='ALL' else (a.mode,)
            sizes=[x*10**9 for x in a.large or []]+([a.smoke_bytes] if a.smoke_bytes else [])
            for size in sizes:
                if not 0<size<=100*10**9:raise ValueError('bad test size')
                try:rows.append(large_test(binary,ROOT/'PublicCorpus'/'upstream-go.tar.gz',work,env,evidence,size,modes))
                except Exception as e:rows.append(dict(name=f'large-{size}',status='FAIL',reason=str(e)))
    except Exception as e:rows.append(dict(name='runner',status='FAIL',reason=str(e)))
    summary=dict(meta=meta,results=rows,status='PASS' if rows and all(r['status']=='PASS' for r in rows) else 'NOT-PASS',large_requested=a.large or [],mode=a.mode,large_only=a.large_only)
    (evidence/'SUMMARY.json').write_text(json.dumps(summary,indent=2)+'\n')
    bundle=ROOT/'UPLOAD-RESULTS.zip'
    if bundle.exists():bundle=ROOT/('UPLOAD-RESULTS-'+evidence.name[4:]+'.zip')
    temp=evidence/'bundle.tmp'
    try:
        with zipfile.ZipFile(temp,'x',zipfile.ZIP_STORED) as z:
            for p in sorted(evidence.iterdir()):
                if p!=temp and p.is_file():z.write(p,p.name)
        with zipfile.ZipFile(temp) as z:
            if z.testzip() is not None or 'SUMMARY.json' not in z.namelist():raise RuntimeError('ZIP verification failed')
        # Exclusive destination creation; never overwrite earlier evidence.
        with temp.open('rb') as src,bundle.open('xb') as dst:
            shutil.copyfileobj(src,dst);dst.flush();os.fsync(dst.fileno())
        temp.unlink()
        print('Qualification:',summary['status'],flush=True)
        print('UPLOAD THIS FILE:',bundle,flush=True)
    except Exception as e:
        print('ZIP packaging error:',repr(e),flush=True)
        print('ALL LOGS PRESERVED IN:',evidence,flush=True)
        (evidence/'PACKAGING-ERROR.txt').write_text(repr(e)+'\n')
        return 2
    return 0 if summary['status']=='PASS' else 1
if __name__=='__main__':
    try:sys.exit(main())
    except Exception as e:
        print('Qualification startup failed:',repr(e),flush=True)
        sys.exit(2)
