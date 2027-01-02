"""Dedicated explicit ordinary CPWL supervisor/child listing observation candidate.

No product/foreign/test-body selector. The existing CPWL role is unchanged.
A future separate parent must bind a fresh CPWL claim with a verified ordinary
supervisor and exact staged source receipt, and admit its exact owned Job role.
"""
import ctypes as C
from ctypes import wintypes as W
from contextlib import ExitStack,contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import time
import ctypes

HERE=Path(__file__).resolve().parent
APPROVED_POLICY_SHA='23354fbed52abfaa51f91ff4840ddc5d703155418726ded6d9f87c1318575edc' # explicit reviewed-role candidate; not yet remotely admitted
MODE='RF_SOURCE_ORDINARY_MAPPING_ONLY_0111'
NEW_SOURCES=('windows-0111-ordinary-source-listing-owner.py','windows-0111-source-comctl-provenance.py','windows-0111-source-mapping-followup.py')
SUPPLEMENTAL=('windows-0111-source-listing-mapping.py','windows-0111-source-import-exact-acceptance.py','windows-0111-source-pe-structural-proof.py','windows-0111-source-pe-structural-actual-nonpass-52870602348.json','windows-0111-same-run-native.py','windows-0111-listing-only.py','windows-0111-native-evidence.py','windows-0111-native-owner-admission.py','check-windows-0111-source.py')


def need(ok,message='EXACT_ORDINARY_SOURCE_LISTING_NONPASS'):
    if not ok:raise ValueError(message)


def sha(b):return hashlib.sha256(b).hexdigest()
def canon(q):return json.dumps(q,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()+b'\n'
def load(name):
    filename='windows-0111-'+name+'.py'
    # All supplemental listing imports resolve within its exact read-only
    # stage. Existing CPWL baseline runtime manifest remains unchanged.
    path=HERE/filename
    need(path.is_file() and path.resolve(strict=True)==path);return runpy.run_path(str(path))


VARIANT_SOURCE='windows-0111-source-test-manifest-variant.py'
def listing_source_names(variant=False):
    # Relative imports in existing reviewed helpers require their full source
    # closure. Duplicate only bounded read-only source/JSON (never binaries,
    # packages, registry or build cache); the owned stage removes it after drain.
    need(type(variant) is bool);names=sorted(set(load('standard-user-native-runtime')['layout_source_names']())|set(NEW_SOURCES)|set(SUPPLEMENTAL)|({VARIANT_SOURCE} if variant else set()))
    need(len(names)<=128 and all(type(n) is str and 0<len(n)<=180 and all(re.fullmatch('[A-Za-z0-9_.-]+',x) and x not in ('.','..') for x in n.split('/')) and n.endswith(('.py','.json')) for n in names));return names


def closure_pin(rows):
    need(set(rows)==set(listing_source_names(VARIANT_SOURCE in rows)) and all(set(r)=={'identitySha256','sha256','bytes'} and type(r['bytes']) is int and 0<r['bytes']<=1<<20 and re.fullmatch('[a-f0-9]{64}',r['identitySha256']) and re.fullmatch('[a-f0-9]{64}',r['sha256']) for r in rows.values()) and sum(r['bytes'] for r in rows.values())<=32<<20)
    return {'count':len(rows),'sha256':sha(canon(rows))}


def held_source_closure(api,stack,root,variant=False):
    names=listing_source_names(variant);expected={root:set()};rows={}
    for name in [*names,'fixture.exe','source-first.json']:
        path=root/name
        for x in [path,*path.parents]:
            if x==root:break
            expected.setdefault(x.parent,set()).add(x.name)
    for directory,children in sorted(expected.items(),key=lambda x:len(x[0].parts)):
        stack.enter_context(api.held(directory,True));need({p.name for p in directory.iterdir()}==children)
    for name in names:
        h=stack.enter_context(api.held(root/name,False));rows[name]=file_pin(api,h)
    return closure_pin(rows)


def policy():
    return {'schema': 1, 'scope': 'ORDINARY_CPWL_SOURCE_LISTING_ONLY', 'exactArgs': ['--list', '--exact'], 'fixedInventoryCount': 28, 'outerActiveLimit': 3, 'outerExpectedTotal': 3, 'innerActiveLimit': 1, 'innerExpectedTotal': 1, 'innerSeconds': 90, 'outerSeconds': 120, 'maxStreamBytes': 65536, 'maxClaimBytes': 4096, 'maxResultBytes': 16384, 'historicalMappingNonpassSha256': '8d19e9e3979ab5048e3e020b71a921d76e39fdcc75a5f6997dba57a5d4404a1f', 'sourceFirstPolicySha256': '5a05d3e91c3a781cefd94c0c77b36a517cb00e8565165da7e51afee6ea9a678e', 'nativePolicySha256': '3a1e69b9567fb506d14d31c1fe9eb2f141b097653871de2a482c1c5d828c44e9', 'compositePolicySha256': '3f4c987b5aac779b226fc42890b9673ab4526746e9ca343b3e4acb55ab9bc5fd', 'cpwlMaterialPolicySha256': 'd13427972ab22982abe6dc7ec8caecbdd3d242d4381f82781f6a520fb5a941f5', 'sourceClosureGitBytesRequired': True, 'applicationConfigAbsentRequired': True, 'nativeLoadAuthorized': False, 'testExecutionAuthorized': False, 'productBuildAuthorized': False, 'releaseAuthorized': False}


def require_admission(env):
    # Only this separate explicitly requested observation. Shared admission
    # retains the exact old CPWL/native role checks; no new execution family.
    q=policy();need(type(APPROVED_POLICY_SHA) is str and sha(canon(q))==APPROVED_POLICY_SHA)
    L=load('listing-only');G=load('standard-user-contract');need(env.get(MODE)=='true' and L['selected'](env) and env.get('RF_SOURCE_MAPPING_ONLY_0111','false')=='false')
    G['require_context'](env)
    N=load('standard-user-native-runtime');F=load('source-first-composite');A=load('standard-user-admission')
    need(N['POLICY_SHA256']==q['nativePolicySha256'] and F['POLICY_SHA256']==q['compositePolicySha256'] and A['CPWL_POLICY_SHA256']==q['cpwlMaterialPolicySha256'])
    need(load('source-mapping-followup')['LISTING']==q['historicalMappingNonpassSha256'])
    N['require_admission'](env)
    return q


def require_hosted_parent(env):
    # Parent only, before build/account and again before staging. The child
    # has only the allowlisted environment + held parent claim, never Git.
    q=require_admission(env);D=load('source-compile-diagnostic');need(D['SOURCE_FIRST_POLICY_SHA256']==q['sourceFirstPolicySha256'])
    D['require_source_first_pins'](D['source_first_policy']())
    O=runpy.run_path(str(HERE/'observe-windows-0111-producer.py'))
    head=O['run'](['git','rev-parse','HEAD']);tree=O['run'](['git','rev-parse','HEAD^{tree}'])
    identity=O['hosted_identity'](env,head,tree);O['attest_source_paths']()
    return identity


def source_git_raw(filename,head,held_bytes):
    # Every staged dependency is the exact reviewed Git blob, not merely
    # an arbitrary current host file whose hash can be carried into a claim.
    G=load('standard-user-contract')
    need(filename in listing_source_names(True) and G['commit'](head) and type(held_bytes) is bytes and 0<len(held_bytes)<=1<<20)
    raw=subprocess.check_output(['git','show',head+':rillframe-dist/'+filename],cwd=HERE.parent,timeout=30)
    need(raw==held_bytes);return sha(raw)


def exact_source_receipt(raw,expected,meta):
    N=load('same-run-native');q=N['strict_json'](raw)
    need(raw==N['canonical'](q) and q['failedStage'] is None)
    if q.get('schema')==3:load('source-test-manifest-variant')['validate_typed_receipt'](q,expected,meta)
    else:need(q['scope']=='STANDARD_NATIVE_SOURCE_FIRST_ONLY' and q['status']=='ACTUAL_SOURCE_COMPILE_ONLY_REVIEW_REQUIRED')
    need(all(q[k]==expected[k] and type(q[k]) is type(expected[k]) for k in ('recipeHeadSha','recipeTree','runId','runAttempt')) and expected['runAttempt']==1)
    need(q['compile']['actualTestExe']==meta and all(q[k] is False for k in ('testExecutionAuthorized','nativeLoadAuthorized','productBuildAuthorized','releaseAuthorized')))
    p=q['postCompileProgress'];need(p['peImports'] is not None)
    imports=load('source-import-exact-acceptance')['validate_current'](p['peDescriptorDiagnostic'],p['peThunkProof'],p['exactImportObservation'],meta['sha256'])
    need(p['peImports']=={'count':len(imports),'canonicalSha256':sha(canon(imports))})
    return q,imports


def file_pin(api,h):return {'identitySha256':h[1],'sha256':h[2],'bytes':api.file_identity(h[0],False)[3]}


@contextmanager
def held_listing_stage(api,probe,resources,work,parent,user,initial_token,lease,binding,producer_work,expected):
    """Parent-only actual owned immutable stage, borrowed existing RuntimeStage.

    Current live source lease remains held through new CPWL supervisor lifecycle.
    Only two fixed data files are copied; no producer candidate DLL/CLI or bundle.
    """
    require_admission(os.environ)
    D=load('source-compile-diagnostic');U=load('restricted-native-candidate');ST=load('standard-user-stage');RT=load('standard-user-runtime')
    original,receipt,imports=lease.verify(binding,HERE.parent,producer_work/'cargo',producer_work,os.environ)
    meta=receipt['compile']['actualTestExe'];source_receipt=U['canonical'](producer_work/'standard-source-first.json');need(0<source_receipt.stat().st_size<=256<<10)
    root=work/'listing';need(not os.path.lexists(root))
    with ExitStack() as holds,ExitStack() as dest:
        stage=ST['RuntimeStage'](api,probe,root,parent,user,dest,ST['LifecycleTrace']())
        try:
            stage.directories(root)
            rh=holds.enter_context(api.held(source_receipt,False));raw=source_receipt.read_bytes();need(sha(raw)==rh[2] and len(raw)==api.file_identity(rh[0],False)[3] and exact_source_receipt(raw,expected,meta)==(receipt,imports))
            eh=holds.enter_context(api.held(U['canonical'](original),False));need(file_pin(api,eh)['bytes']==meta['bytes'] and eh[2]==meta['sha256'])
            source_path,source_handle=stage.copy('source','fixture.exe',eh[0],meta['bytes'],meta['sha256']);receipt_path,receipt_handle=stage.copy('source','source-first.json',rh[0],len(raw),rh[2]);need(source_path==root/'source'/'fixture.exe' and receipt_path==root/'source'/'source-first.json')
            staged_sources={}
            for filename in listing_source_names(receipt['schema']==3):
                source=U['canonical'](HERE/filename);h=holds.enter_context(api.held(source,False));size=api.file_identity(h[0],False)[3];need(0<size<=1<<20);raw=source.read_bytes();need(len(raw)==size and source_git_raw(filename,expected['recipeHeadSha'],raw)==h[2])
                copy,copy_handle=stage.copy('source',filename,h[0],size,h[2]);need(copy==root/'source'/filename);staged_sources[filename]=(copy,copy_handle)
            imp=W.HANDLE();need(api.duplicate(initial_token,0x8|0x4,None,2,2,C.byref(imp)) and imp.value)
            try:
                for p,directory,identity,digest,descriptor in stage.owned:
                    h=holds.enter_context(stage.held_directory(p,descriptor) if directory else api.held(U['canonical'](p),False));observed=stage.identity(h[0],p,directory,descriptor)
                    need(observed[:3]==identity[:3] and (directory or observed==identity and h[2]==digest) and RT['read_only_mask'](api.effective_access(h[0],imp),directory))
            finally:need(api.close(imp))
            pins={'exe':file_pin(api,source_handle),'receipt':file_pin(api,receipt_handle),'sourceClosure':closure_pin({n:file_pin(api,h) for n,(_,h) in staged_sources.items()})}
            def recheck():
                need(lease.verify(binding,HERE.parent,producer_work/'cargo',producer_work,os.environ)==(original,receipt,imports))
                need(file_pin(api,source_handle)==pins['exe'] and file_pin(api,receipt_handle)==pins['receipt'] and sha(source_path.read_bytes())==pins['exe']['sha256'] and sha(receipt_path.read_bytes())==pins['receipt']['sha256']);need(closure_pin({n:file_pin(api,h) for n,(_,h) in staged_sources.items()})==pins['sourceClosure'] and all(sha(p.read_bytes())==h[2] for p,h in staged_sources.values()))
            yield pins,recheck
            resources.child_closed();recheck()
        finally:
            resources.no_launch_if_fresh();resources.child_closed();holds.close();dest.close();stage.clean()


def bind_listing_claim(harmless,expected,pins,supervisor_root):
    require_admission(os.environ);G=load('standard-user-contract');G['validate_token'](harmless['token'],harmless['token']['userSidSha256'])
    need(type(supervisor_root) is dict and set(supervisor_root)=={'pid','creation'} and type(supervisor_root['pid']) is int and supervisor_root['pid']>0 and type(supervisor_root['creation']) is str and re.fullmatch('[1-9][0-9]{0,19}',supervisor_root['creation']))
    need(set(pins)=={'exe','receipt','sourceClosure'} and set(pins['sourceClosure'])=={'count','sha256'} and pins['sourceClosure']['count'] in (len(listing_source_names()),len(listing_source_names(True))) and G['digest'](pins['sourceClosure']['sha256']) and all(set(x)=={'identitySha256','sha256','bytes'} and G['digest'](x['identitySha256']) and G['digest'](x['sha256']) and type(x['bytes']) is int and 0<x['bytes']<=256<<20 for x in [pins['exe'],pins['receipt']]))
    need(set(expected)=={'recipeHeadSha','recipeTree','runId','runAttempt'} and G['commit'](expected['recipeHeadSha']) and G['commit'](expected['recipeTree']) and type(expected['runId']) is int and expected['runId']>0 and type(expected['runAttempt']) is int and expected['runAttempt']==1)
    need(expected=={'recipeHeadSha':os.environ.get('GITHUB_SHA'),'recipeTree':os.environ.get('RF_EXPECTED_RECIPE_TREE'),'runId':int(os.environ['GITHUB_RUN_ID']),'runAttempt':1})
    return {'scope':'EXACT_ORDINARY_SOURCE_LISTING_CLAIM','ordinaryPolicySha256':APPROVED_POLICY_SHA,'harmlessClaim':harmless,'expected':expected,'pins':pins,'supervisorRoot':supervisor_root,'runtimeTrustAuthorized':False,'testExecutionAuthorized':False}


def actual_token(api,R,process,expected,privileges):
    """Same reviewed native collection used by the existing CPWL child."""
    A=load('standard-user-account');G=load('standard-user-contract');bind=A['bind'];adv=C.WinDLL('advapi32.dll',winmode=0x800,use_last_error=True)
    ss=bind(adv,'ConvertSidToStringSidW',W.BOOL,[C.c_void_p,C.POINTER(C.c_void_p)])
    lookup=bind(adv,'LookupPrivilegeValueW',W.BOOL,[W.LPCWSTR,W.LPCWSTR,C.POINTER(R['LUID'])]);lookup_name=bind(adv,'LookupPrivilegeNameW',W.BOOL,[W.LPCWSTR,C.POINTER(R['LUID']),W.LPWSTR,C.POINTER(W.DWORD)])
    def sid_text(sid):
        p=C.c_void_p();need(api.validsid(sid) and ss(sid,C.byref(p)) and bool(p.value))
        try:return C.wstring_at(p),api.sid_hash(sid)
        finally:need(api.free(p) is None)
    token=W.HANDLE();need(api.openToken(process,8,C.byref(token)))
    try:
        t=api.token_info(token,1);need(len(t)>=C.sizeof(R['SID_ATTR']));own=sid_text(R['SID_ATTR'].from_buffer(t).sid);need(own[1]==expected['userSidSha256'])
        row=A['read_token_row'](api,R,lookup,lookup_name,sid_text,token,own,tuple(privileges),expected['sessionId']);G['validate_token'](row,expected['userSidSha256']);need(row==expected);return row
    finally:need(api.close(token))


def current_root():
    k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True);get=k.GetCurrentProcess;get.restype=W.HANDLE;times=k.GetProcessTimes;times.argtypes=(W.HANDLE,*([C.POINTER(W.FILETIME)]*4));times.restype=W.BOOL
    p=get();t=[W.FILETIME() for _ in range(4)];need(times(p,*[C.byref(x) for x in t]));return p,{'pid':os.getpid(),'creation':str(t[0].dwHighDateTime<<32|t[0].dwLowDateTime)}


class OrdinaryProbe:
    """Actual same-root token, exact module snapshot and COMCTL IAT backing."""
    def __init__(self,stack,imports,source_receipt,exe,claim):
        with listing_child_phase(28):
            self.claim=claim;self.samples=0;M=load('source-listing-mapping');self.M=M;self.R=load('restricted-access-observation');self.api=self.R['APIs']();self.base=M['Probe'](stack,imports,['start']);self.subject=None;self.best=[];self.unknown=set();self.iat=None
        with listing_child_phase(29):
            self.F=load('source-comctl-provenance');self.context,self.context_path,self.recheck=self.F['held_context'](self.api,stack,exe,claim['pins']['exe']['sha256']);p=source_receipt['postCompileProgress'];self.slots=self.F['comctl_slots'](exe.read_bytes(),p['peDescriptorDiagnostic'],p['peThunkProof'],claim['pins']['exe']['sha256'])
        # Keep System32 COMCTL held (original inventory evidence), but an explicit
        # v6 context requires its resolved assembly, never a generic substitution.
        _,pins,_=M['inventory']();self.index=sorted(pins).index('comctl32.dll');need(self.index in self.base.required);self.system={p:i for p,i in self.base.known.items() if i!=self.index};self.required=self.base.required-{self.index};need(self.context_path not in self.system)
        k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True);bind=self.R['api'];self.enum=bind(k,'K32EnumProcessModulesEx',W.BOOL,[W.HANDLE,C.POINTER(W.HANDLE),W.DWORD,C.POINTER(W.DWORD),W.DWORD]);self.mapped=bind(k,'K32GetMappedFileNameW',W.DWORD,[W.HANDLE,C.c_void_p,W.LPWSTR,W.DWORD])
    def suspended(self,process,pid,creation,exe_handle):
        need(self.subject is None);self.image=self.M['final'](self.api,exe_handle);root={'pid':pid,'creation':creation};harmless=self.claim['harmlessClaim'];owner,owner_root=current_root();need(owner_root==self.claim['supervisorRoot']);expected=harmless['token'];a=actual_token(self.api,self.R,owner,expected,harmless['privilegeNames']);b=actual_token(self.api,self.R,process,expected,harmless['privilegeNames']);self.token=load('source-mapping-followup')['ordinary_child_pending'](load('standard-user-contract'),a,b,expected['userSidSha256'],owner_root,root);self.subject=self.M['digest']([pid,creation])
    def sample(self,process,pid,creation):
        need(self.subject==self.M['digest']([pid,creation]));
        if self.samples>=512:return
        self.samples+=1;mods=(W.HANDLE*256)();n=W.DWORD();buf=C.create_unicode_buffer(32768)
        if not self.enum(process,mods,C.sizeof(mods),C.byref(n),3):return
        need(n.value<=C.sizeof(mods) and n.value%C.sizeof(W.HANDLE)==0);rows={}
        for base in mods[:n.value//C.sizeof(W.HANDLE)]:
            if not base or not 0<self.mapped(process,base,buf,len(buf))<len(buf)-1:return
            name=buf.value.casefold();need(name not in rows);rows[name]=int(base)
        if self.image not in rows:return
        indexes={self.system[x] for x in rows if x in self.system};unknown={self.M['digest'](x) for x in rows if x not in self.system and x not in (self.image,self.context_path)};self.unknown.update(unknown);need(len(self.unknown)<=255)
        if len(indexes&self.required)>len(set(self.best)&self.required):self.best=sorted(indexes)
        if self.required<=indexes and self.context_path in rows:
            try:iat=self.F['read_comctl_iat'](process,rows[self.image],self.slots,self.mapped,self.context_path)
            except ValueError:return # loader may not have resolved IAT yet; no positive claim
            self.iat=iat;self.best=sorted(indexes)
    def finish(self,capture):
        need(self.subject==self.M['digest']([capture['rootPid'],capture['rootCreation']]));self.recheck();need(self.iat is not None and self.required<=set(self.best) and not self.unknown)
        return {'scope':'EXACT_ORDINARY_LISTING_MAPPING_PENDING_EXTERNAL_CALLER','rootIdentitySha256':self.subject,'token':self.token,'systemIdentitySha256':self.base.ids,'mappedSystemIndexes':self.best,'attempts':self.samples,'unknownPathDigests':[],'comctlContext':self.context,'comctlIat':self.iat,'completeInventoryClaimed':False,'externalCallerVerified':False,'runtimeTrustAuthorized':False,'testExecutionAuthorized':False}

# Isolated capture derived from exact reviewed owned capture; no legacy dispatch change.
def capture_inner(argv,cwd,env,probe,image_handle,listing_stats):
    require_admission(os.environ)
    need(type(probe) is OrdinaryProbe and type(listing_stats) is dict and not listing_stats)
    listing=True;observed=True;root_observer=None;timeout=90;progress=[None]
    M=load('same-run-native');need(argv==M['commands_for'](cwd/'source'/'fixture.exe')[0] and cwd==Path.cwd()/'listing')
    # Existing reviewed owned Job, bounded pipes, absolute deadline and
    # strict natural drain. No console host in the single-process Job.
    need(os.name=="nt" and type(timeout) in (int,float) and 0<timeout<=900 and type(observed) is bool,
         "Windows native capture deadline")
    need(listing or callable(root_observer),"exact owned root observation")
    import _winapi
    import msvcrt
    from ctypes import wintypes as w
    kernel=ctypes.WinDLL("kernel32.dll",use_last_error=True,winmode=0x800)

    class BasicLimits(ctypes.Structure):
        _fields_=[("PerProcessUserTimeLimit",ctypes.c_longlong),("PerJobUserTimeLimit",ctypes.c_longlong),
                  ("LimitFlags",w.DWORD),("MinimumWorkingSetSize",ctypes.c_size_t),("MaximumWorkingSetSize",ctypes.c_size_t),
                  ("ActiveProcessLimit",w.DWORD),("Affinity",ctypes.c_size_t),("PriorityClass",w.DWORD),("SchedulingClass",w.DWORD)]
    class IoCounters(ctypes.Structure):
        _fields_=[(n,ctypes.c_ulonglong) for n in ("ReadOperationCount","WriteOperationCount","OtherOperationCount","ReadTransferCount","WriteTransferCount","OtherTransferCount")]
    class ExtendedLimits(ctypes.Structure):
        _fields_=[("BasicLimitInformation",BasicLimits),("IoInfo",IoCounters),*( (n,ctypes.c_size_t) for n in ("ProcessMemoryLimit","JobMemoryLimit","PeakProcessMemoryUsed","PeakJobMemoryUsed"))]
    class BasicAccounting(ctypes.Structure):
        _fields_=[(n,ctypes.c_longlong) for n in ("TotalUserTime","TotalKernelTime","ThisPeriodTotalUserTime","ThisPeriodTotalKernelTime")]+[(n,w.DWORD) for n in ("TotalPageFaultCount","TotalProcesses","ActiveProcesses","TotalTerminatedProcesses")]
    create=kernel.CreateJobObjectW;create.argtypes=(w.LPVOID,w.LPCWSTR);create.restype=w.HANDLE
    configure=kernel.SetInformationJobObject;configure.argtypes=(w.HANDLE,ctypes.c_int,w.LPVOID,w.DWORD);configure.restype=w.BOOL
    assign=kernel.AssignProcessToJobObject;assign.argtypes=(w.HANDLE,w.HANDLE);assign.restype=w.BOOL
    terminate=kernel.TerminateJobObject;terminate.argtypes=(w.HANDLE,w.UINT);terminate.restype=w.BOOL
    query=kernel.QueryInformationJobObject;query.argtypes=(w.HANDLE,ctypes.c_int,w.LPVOID,w.DWORD,ctypes.POINTER(w.DWORD));query.restype=w.BOOL
    resume=kernel.ResumeThread;resume.argtypes=(w.HANDLE,);resume.restype=w.DWORD
    peek=kernel.PeekNamedPipe;peek.argtypes=(w.HANDLE,w.LPVOID,w.DWORD,ctypes.POINTER(w.DWORD),ctypes.POINTER(w.DWORD),ctypes.POINTER(w.DWORD));peek.restype=w.BOOL

    job=None;process=None;thread=None;reader=None;writer=None;errreader=None;errwriter=None;duplicates=[];assigned=False;complete=False
    deadline=time.monotonic()+timeout;raw=bytearray();errraw=bytearray();root_exit_deadline=None;cap=64*1024
    root_pid=None;creation=None;exit_code=None;info=None;eof=False;erreof=False
    getpid=kernel.GetProcessId;getpid.argtypes=(w.HANDLE,);getpid.restype=w.DWORD
    times=kernel.GetProcessTimes;times.argtypes=(w.HANDLE,*([ctypes.POINTER(w.FILETIME)]*4));times.restype=w.BOOL
    member=kernel.IsProcessInJob;member.argtypes=(w.HANDLE,w.HANDLE,ctypes.POINTER(w.BOOL));member.restype=w.BOOL
    def close(handle):
        if handle is not None:_winapi.CloseHandle(handle)
    def inheritable(handle):
        current=_winapi.GetCurrentProcess()
        h=_winapi.DuplicateHandle(current,handle,current,0,True,_winapi.DUPLICATE_SAME_ACCESS)
        duplicates.append(h);return h
    def active():
        info=BasicAccounting();need(bool(query(job,1,ctypes.byref(info),ctypes.sizeof(info),None)),"owned job accounting failed")
        return info
    try:
        job=create(None,None);need(bool(job),"cannot create owned native job")
        limits=ExtendedLimits();limits.BasicLimitInformation.LimitFlags=0x2000|8;limits.BasicLimitInformation.ActiveProcessLimit=1 # exact inner root
        need(bool(configure(job,9,ctypes.byref(limits),ctypes.sizeof(limits))),"cannot bind owned native job limits")
        reader,writer=_winapi.CreatePipe(None,0)
        if observed:errreader,errwriter=_winapi.CreatePipe(None,0)
        with open(os.devnull,"rb") as nullin,open(os.devnull,"wb") as nullout:
            stdin=inheritable(msvcrt.get_osfhandle(nullin.fileno()));stdout=inheritable(writer)
            stderr_handle=errwriter if observed else _winapi.GetStdHandle(_winapi.STD_ERROR_HANDLE)
            if stderr_handle in (None,0,-1,ctypes.c_void_p(-1).value):stderr_handle=msvcrt.get_osfhandle(nullout.fileno())
            stderr=inheritable(stderr_handle)
            startup=subprocess.STARTUPINFO(dwFlags=_winapi.STARTF_USESTDHANDLES,hStdInput=stdin,hStdOutput=stdout,hStdError=stderr,
                                           lpAttributeList={"handle_list":[stdin,stdout,stderr]})
            exe=shutil.which(argv[0],path=env.get("PATH"));need(exe is not None and Path(exe).is_absolute() and Path(exe).suffix.lower()==".exe","native executable identity")
            # CREATE_SUSPENDED | DETACHED_PROCESS, with explicit inherited pipes.
            process,thread,pid,_=_winapi.CreateProcess(exe,subprocess.list2cmdline(argv),None,None,True,0x4|0x8,env,str(cwd),startup)
            # While the root is suspended, no child can escape job assignment.
            need(bool(assign(job,process)),"cannot assign suspended native root to owned job");assigned=True
            if observed:
                in_job=w.BOOL();stamp=[w.FILETIME() for _ in range(4)]
                need(member(process,job,ctypes.byref(in_job)) and in_job.value and getpid(process)==pid and pid>0 and times(process,*[ctypes.byref(t) for t in stamp]),"actual native root/job identity")
                root_pid=int(pid);creation=str(stamp[0].dwHighDateTime<<32|stamp[0].dwLowDateTime)
                need(creation!="0","native root creation unavailable")
            if probe is not None:
                progress[0]="mapping-token"
                with listing_child_phase(32):probe.suspended(process,root_pid,creation,image_handle)
                progress[0]=None
            need(resume(thread)==1,"cannot resume owned native root")
        close(thread);thread=None
        for h in duplicates:close(h)
        duplicates.clear();close(writer);writer=None
        if observed:close(errwriter);errwriter=None
        eof=False;erreof=not observed
        while True:
            now=time.monotonic();need(now<deadline,"native regression deadline")
            if (probe is not None or root_observer is not None) and _winapi.WaitForSingleObject(process,0)!=_winapi.WAIT_OBJECT_0:
                in_job=w.BOOL();stamp=[w.FILETIME() for _ in range(4)]
                need(member(process,job,ctypes.byref(in_job)) and in_job.value and getpid(process)==root_pid and times(process,*[ctypes.byref(t) for t in stamp]) and str(stamp[0].dwHighDateTime<<32|stamp[0].dwLowDateTime)==creation,"same actual live owned root")
                if probe is not None:
                    progress[0]="mapping-sample"
                    with listing_child_phase(33):probe.sample(process,root_pid,creation)
                    progress[0]=None
                else:root_observer(process,root_pid,creation)
                need(time.monotonic()<deadline,"native regression deadline after root observation")
            if not eof:
                count=w.DWORD()
                if not peek(reader,None,0,None,ctypes.byref(count),None):
                    need(ctypes.get_last_error() in (109,232),"native stdout pipe failed");eof=True
                elif count.value:
                    chunk,code=_winapi.ReadFile(reader,min(count.value,cap-len(raw)+1,65536))
                    need(code==0 and bool(chunk),"native stdout read failed");raw.extend(chunk)
                    need(len(raw)<=cap,"native regression stdout oversized")
            if not erreof:
                count=w.DWORD()
                if not peek(errreader,None,0,None,ctypes.byref(count),None):
                    need(ctypes.get_last_error() in (109,232),"native stderr pipe failed");erreof=True
                elif count.value:
                    chunk,code=_winapi.ReadFile(errreader,min(count.value,cap-len(errraw)+1,65536))
                    need(code==0 and bool(chunk),"native stderr read failed");errraw.extend(chunk)
                    need(len(errraw)<=cap,"native regression stderr oversized")
            if _winapi.WaitForSingleObject(process,0)==_winapi.WAIT_OBJECT_0:
                exit_code=_winapi.GetExitCodeProcess(process)
                info=active()
                need(exit_code==0,"native regression command failed")
                if root_exit_deadline is None:root_exit_deadline=min(deadline,now+5)
                if eof and erreof and info.ActiveProcesses==0:
                    need(bool(raw),"native regression stdout absent")
                    if observed:
                        need(not errraw and root_pid is not None and creation is not None and info.TotalProcesses==1,"native observed capture scope")
                        text=bytes(raw).decode("utf8")
                        result={"stdout":text,"stdoutSha256":hashlib.sha256(raw).hexdigest(),"stdoutBytes":len(raw),"stderrSha256":hashlib.sha256(errraw).hexdigest(),"stderrBytes":len(errraw),
                                "rootPid":root_pid,"rootCreation":creation,"rootExitCode":0,"jobTotalProcesses":int(info.TotalProcesses),"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False}
                        complete=True;return result
                    complete=True;return bytes(raw).decode("utf8")
                need(now<root_exit_deadline,"native root exited without full owned job and pipe drain")
            time.sleep(0 if probe is not None and probe.samples<512 else .01)
    finally:
        # No joins or blocking pipe reads. The only signalled processes are the
        # suspended exact root before successful assignment, or the owned job.
        if process is not None and not complete:
            if assigned:terminate(job,1) # closing the job also kills all descendants
            else:
                try:_winapi.TerminateProcess(process,1)
                except OSError:pass
        close(job)
        if process is not None and not complete:_winapi.WaitForSingleObject(process,5000)
        close(thread);close(process);close(reader);close(writer);close(errreader);close(errwriter)
        for h in duplicates:close(h)
        if listing:
            # Prefix counts and digests are final only when the pipe reached EOF.
            listing_stats.update(rootExitCode=exit_code,stdoutEof=eof,stderrEof=erreof,
                naturalDrain=bool(info is not None and eof and erreof and info.ActiveProcesses==0),
                jobTotalProcesses=None if info is None else int(info.TotalProcesses),
                jobActiveProcesses=None if info is None else int(info.ActiveProcesses),
                stdoutBytes=len(raw),stdoutSha256=hashlib.sha256(raw).hexdigest(),
                stderrBytes=len(errraw),stderrSha256=hashlib.sha256(errraw).hexdigest())


RESULT_CAP=16<<10


def capture_class():
    """Dedicated capture subclass; old CPWL/foreign caps remain byte-exact."""
    require_admission(os.environ);P=load('standard-user-cpwl');U=P['U']
    class ListingCapture(P['OwnedCapture']):
        def __init__(self,stage,work,parent,user):
            require_admission(os.environ);super().__init__(stage,work,parent,user,self_foreign=False)
        def check(self,role,h):
            p,physical,dacl=self.rows[role];need(U['canonical'](p)==p);identity=self.stage.identity(h,p,False,dacl)
            need(identity[:3]==physical and 0<=identity[3]<=(RESULT_CAP if role=='result' else P['CAP']));return identity
        def read(self,role,h):
            before=self.check(role,h);need(0<before[3]<=(RESULT_CAP if role=='result' else P['CAP']) and self.a.seek(h,0,None,0));b=C.create_string_buffer(before[3]);n=W.DWORD();need(self.a.read(h,b,len(b),C.byref(n),None) and n.value==len(b) and self.check(role,h)==before);return b.raw
        def bind_claim(self,claim):
            need(claim.get('scope')=='EXACT_ORDINARY_SOURCE_LISTING_CLAIM');return super().bind_claim(claim)
    return ListingCapture


def write_owned_listing_result(api,result,raw,env):
    require_admission(os.environ);CPL=load('standard-user-cpwl-child');P=CPL['P'];A=CPL['A'];need(type(raw) is bytes and 0<len(raw)<=RESULT_CAP and result==Path.cwd()/'cpwl-result.json')
    h=api.open(str(result),P['RESULT_MASK'],3,None,3,0x200000,None);need(h not in (None,C.c_void_p(-1).value))
    try:
        before=CPL['held_identity'](api,h,result);need(before[3]==0 and P['physical_digest'](before)==env['resultIdentitySha256'])
        k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True);write=A['bind'](k,'WriteFile',W.BOOL,[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p]);b=C.create_string_buffer(raw);n=W.DWORD();need(write(h,b,len(b),C.byref(n),None) and n.value==len(b));after=CPL['held_identity'](api,h,result);need(after[:3]==before[:3] and after[3]==len(raw))
    finally:need(api.close(h))


# Exit codes are finite diagnostic labels only. No exception text, paths, or
# untrusted payload crosses the ordinary child's exit-status boundary.
CHILD_EXIT_LABELS={20:'bootstrap',21:'admission-argv',22:'claim-read',
                   23:'baseline-token',24:'held-source-import',25:'inner-listing',
                   26:'post-recheck-result',27:'result-write',
                   28:'inner-system-pins',29:'inner-comctl-context',30:'inner-observer-env',
                   31:'inner-owned-capture',32:'inner-suspended-token',33:'inner-live-mapping',
                   34:'inner-listing-oracle',35:'inner-final-mapping'}
CHILD_EXIT_OTHER='unclassified'

class ListingChildFailure(Exception):
    def __init__(self,code):self.code=code


@contextmanager
def listing_child_phase(code):
    need(type(code) is int and code in CHILD_EXIT_LABELS)
    try:yield
    except ListingChildFailure:raise
    except Exception:raise ListingChildFailure(code) from None


def actual_ordinary_listing(claim,nonce,api):
    """Actual child entry after separate parent CPWL admission and claim bind."""
    with listing_child_phase(22):
        require_admission(os.environ);G=load('standard-user-contract');N=load('same-run-native');R=load('restricted-access-observation');need(set(claim)=={'scope','ordinaryPolicySha256','harmlessClaim','expected','pins','supervisorRoot','runtimeTrustAuthorized','testExecutionAuthorized'} and claim['scope']=='EXACT_ORDINARY_SOURCE_LISTING_CLAIM' and claim['ordinaryPolicySha256']==APPROVED_POLICY_SHA and claim['runtimeTrustAuthorized'] is claim['testExecutionAuthorized'] is False)
        harmless=claim['harmlessClaim'];need(harmless['nonce']==nonce);need(bind_listing_claim(harmless,claim['expected'],claim['pins'],claim['supervisorRoot'])==claim)
        work=Path.cwd();exe=work/'listing'/'source'/'fixture.exe';receipt=work/'listing'/'source'/'source-first.json'
        need(HERE==work/'listing'/'source' and Path(__import__('sys').executable)==work/'runtime'/'python'/'python.exe')
    with listing_child_phase(23):
        collect=runpy.run_path(str(work/'runtime'/'source'/'windows-0111-standard-user-child.py'))['collect_proof'];baseline=collect(G['canonical'](harmless),nonce,verify_profile=True,native_layout=True);p=G['canonical'](json.loads(baseline));need(p==baseline and json.loads(p)['token']==harmless['token']);owner,root=current_root();need(root==claim['supervisorRoot']);actual_token(api,R,owner,harmless['token'],harmless['privilegeNames'])
    with listing_child_phase(26):
        with ExitStack() as stack:
            with listing_child_phase(24):
                variant=claim['pins']['sourceClosure']['count']==len(listing_source_names(True))
                need(held_source_closure(api,stack,HERE,variant)==claim['pins']['sourceClosure'])
                eh=stack.enter_context(api.held(exe,False));rh=stack.enter_context(api.held(receipt,False));need(file_pin(api,eh)==claim['pins']['exe'] and file_pin(api,rh)==claim['pins']['receipt']);raw=receipt.read_bytes();meta={k:claim['pins']['exe'][k] for k in ('bytes','sha256')};need(sha(raw)==rh[2]);q,imports=exact_source_receipt(raw,claim['expected'],meta);need((q.get('schema')==3) is variant)
                src=exe.read_bytes();need(sha(src)==meta['sha256'])
                if variant:
                    V=load('source-test-manifest-variant');P=load('source-comctl-provenance')
                    embedded,lang=P['embedded_manifest'](src);need(V['row'](embedded)==V['MANIFEST'] and type(lang) is int and lang==0 and P['classify_manifest'](src)=='v6')
                diag,proof,observation,checked=load('source-import-exact-acceptance')['current_details'](src,N['approved_source_vocabulary'](),meta['sha256']);p=q['postCompileProgress'];need(checked==imports and diag==p['peDescriptorDiagnostic'] and proof==p['peThunkProof'] and observation==p['exactImportObservation']);del src
            with listing_child_phase(30):
                probe=OrdinaryProbe(stack,imports,q,exe,claim);argv=N['commands_for'](exe)[0]
                system=api.system_root().parent;env={'SystemRoot':str(system),'WINDIR':str(system),'PATH':str(system/'System32'),'USERPROFILE':os.environ['USERPROFILE'],'TEMP':os.environ['TEMP'],'TMP':os.environ['TMP']};need(all(Path(env[k]).is_absolute() and Path(env[k]).resolve(strict=True)==Path(env[k]) for k in ('USERPROFILE','TEMP','TMP')))
            with listing_child_phase(31):
                stats={};obs=capture_inner(argv,work/'listing',env,probe,eh[0],stats)
            with listing_child_phase(34):
                safe=N['validate_owned_capture'](obs,single=True);N['verify_listing'](obs['stdout'])
            with listing_child_phase(35):mapping=probe.finish(safe)
            with listing_child_phase(26):
                need(file_pin(api,eh)==claim['pins']['exe'] and file_pin(api,rh)==claim['pins']['receipt'] and sha(exe.read_bytes())==meta['sha256'] and sha(receipt.read_bytes())==rh[2]);actual_token(api,R,owner,harmless['token'],harmless['privilegeNames'])
    with listing_child_phase(26):
        out={'scope':'ORDINARY_CPWL_SOURCE_LISTING_PENDING_EXTERNAL_CALLER','claimSha256':sha(canon(claim)),'baselineProof':json.loads(baseline),'listing':safe,'reviewedCount':28,'inventorySha256':sha(canon(argv[3:])),'mapping':mapping,'sourceFirstSha256':claim['pins']['receipt']['sha256'],'testExe':meta,'externalCallerVerified':False,'testBodiesExecuted':False,'runtimeTrustAuthorized':False,'testExecutionAuthorized':False,'productBuildAuthorized':False,'releaseAuthorized':False}
        raw=canon(out);need(0<len(raw)<=RESULT_CAP);return raw


def listing_child_main():
    import sys
    with listing_child_phase(21):
        require_admission(os.environ);G=load('standard-user-contract');CPL=load('standard-user-cpwl-child');R=load('restricted-access-observation');api=R['APIs']()
        need(len(sys.argv)==2 and G['nonce'](sys.argv[1]));work=Path.cwd();need(HERE==work/'listing'/'source' and Path(sys.executable)==work/'runtime'/'python'/'python.exe')
    with listing_child_phase(22):
        with contextmanager(CPL['read_claim'])(api,work/'cpwl-claim.json') as env:
            raw=actual_ordinary_listing(env['claim'],sys.argv[1],api)
            with listing_child_phase(27):
                write_owned_listing_result(api,work/'cpwl-result.json',raw,env)



def main():
    try:listing_child_main()
    except ListingChildFailure as problem:raise SystemExit(problem.code) from None


def validate_outer_members(row,claim,child):
    """Dedicated exact 3-member outer Job closure; never weaken legacy two.

    Source root is observed externally and matched to the inner root digest,
    actual staged executable hash, ordinary token and parent supervisor.
    """
    M=load('standard-user-cpwl-diagnostic');G=load('standard-user-contract');need(set(row)=={'schema','total','active','members','reasons','coverageComplete','authority'} and row['schema']==1 and row['total']==3 and row['active']==0 and row['reasons']==[] and row['coverageComplete'] is True and row['authority'] is False)
    need(type(row['members']) is list and len(row['members'])==3);by={m['role']:m for m in row['members']};need(set(by)=={'ROOT','SYSTEM32_CONHOST','LISTING_ROOT'})
    pair={**row,'total':2,'members':[by['ROOT'],by['SYSTEM32_CONHOST']]};token=claim['harmlessClaim']['token'];M['exact_two_drained'](pair,0,token['sessionId'])
    source=by['LISTING_ROOT'];probe=child['mapping'];root=by['ROOT'];need(set(source)==set(root));need(source['identitySha256']==probe['rootIdentitySha256']==sha(canon([child['listing']['rootPid'],child['listing']['rootCreation']])) and source['identitySha256'] not in {root['identitySha256'],by['SYSTEM32_CONHOST']['identitySha256']})
    need(root['identitySha256']==sha(canon([claim['supervisorRoot']['pid'],claim['supervisorRoot']['creation']])) and source['executableSha256']==claim['pins']['exe']['sha256'] and source['size']==claim['pins']['exe']['bytes'] and source['exitCode']==0 and source['newObserved'] is True and source['ownerTokenMatched'] is True and source['tokenSession']==root['tokenSession'] and source['tokenType']==1 and source['tokenStateSha256']==root['tokenStateSha256'] and source['adminEnabled'] is source['restricted'] is False and G['digest'](source['tokenStateSha256']))
    return row


def observer_class():
    """Actual dedicated outer observer for just one exact staged listing EXE.

    Legacy supervisor/conhost classification is delegated unchanged. A missing
    short-lived child event is fail-closed, not inferred from inner result.
    """
    require_admission(os.environ);M=load('standard-user-cpwl-diagnostic');U=M['U'];R=M['R'];G=M['G']
    class ListingObserver(M['Observer']):
        def __init__(self,k,job,api,exe,owner,birth,listing_path,listing_pin):
            need(listing_path==listing_path.parent.parent.parent/'listing'/'source'/'fixture.exe');self.listing_path=U['canonical'](listing_path);self.listing_pin=listing_pin;super().__init__(k,job,api,exe,owner,birth)
        def observe(self,h,pid,root):
            if root:return super().observe(h,pid,True)
            b=C.create_unicode_buffer(32768);n=W.DWORD(len(b));need(self.image(h,0,b,C.byref(n)) and 0<n.value<len(b) and n.value==len(b.value));path=Path(b.value)
            if path!=self.listing_path:return super().observe(h,pid,False)
            def identity():
                member=W.BOOL();need(self.member(h,self.job,C.byref(member)) and member.value and self.pid(h)==pid);return self.birth(self.times,h)
            born=identity();held=self.stack.enter_context(self.api.a.held(path,False));need(file_pin(self.api.a,held)==self.listing_pin)
            nt=C.create_unicode_buffer(32768);backing=C.create_unicode_buffer(32768);need(0<self.native_image(h,nt,len(nt))<len(nt)-1 and 0<self.api.a.final(held[0],backing,len(backing),2)<len(backing)-1 and nt.value.casefold()==backing.value.casefold())
            tok=W.HANDLE();need(self.api.open_token(h,8,C.byref(tok)))
            try:
                data=self.api.a.token_info(tok,1);need(len(data)>=C.sizeof(R['SID_ATTR']));sid=R['SID_ATTR'].from_buffer(data).sid;need(self.api.a.validsid(sid));session=self.api.a.token_info(tok,12);kind=self.api.a.token_info(tok,8);need(len(session)>=4 and len(kind)>=4)
                with self.api.a.known_sid('S-1-5-32-544') as admin,self.api.a.known_sid('S-1-5-32-545') as users:state=self.api.a.token_state(tok,self.api.a.sid_hash(admin),self.api.a.sid_hash(users),self.api.a.dangerous_ids())
                need(int.from_bytes(kind[:4],'little')==state['tokenType']);row={'identitySha256':sha(canon([pid,str(born)])),'role':'LISTING_ROOT','executableSha256':held[2],'size':self.api.a.file_identity(held[0],False)[3],'ownerTokenMatched':self.api.a.sid_hash(sid)==self.owner,'tokenSession':int.from_bytes(session[:4],'little'),'tokenType':state['tokenType'],'tokenStateSha256':state['effectiveStateSha256'],'adminEnabled':state['adminEnabled'],'restricted':state['restricted'],'exitCode':None,'newObserved':False}
            finally:need(self.close_handle(tok))
            n=W.DWORD(len(b));need(self.image(h,0,b,C.byref(n)) and Path(b.value)==path and identity()==born);return row
        def finish(self,total,active):
            self.poll();rows=[]
            for pid,(h,_,row) in sorted(self.entries.items()):
                ec=W.DWORD();status=int(ec.value) if self.wait(h,0)==0 and self.exit(h,C.byref(ec)) else None;rows.append({**row,'exitCode':status,'newObserved':pid in self.new})
            if total!=len(rows) or set(self.entries)!=self.new or not self.exits<=set(self.entries):self.reasons.add('INCOMPLETE_COVERAGE')
            if active!=0 or any(r['exitCode'] is None for r in rows):self.reasons.add('DRAIN_UNPROVEN')
            if any(r['executableSha256'] is None or r['ownerTokenMatched'] is None for r in rows):self.reasons.add('UNRESOLVED_MEMBER')
            return {'schema':1,'total':total,'active':active,'members':rows,'reasons':sorted(self.reasons),'coverageComplete':not self.reasons,'authority':False}
    return ListingObserver





def validate_child_result(raw,claim,expected_slots):
    N=load('same-run-native');q=N['strict_json'](raw)
    need(raw==canon(q) and set(q)=={'scope','claimSha256','baselineProof','listing','reviewedCount','inventorySha256','mapping','sourceFirstSha256','testExe','externalCallerVerified','testBodiesExecuted','runtimeTrustAuthorized','testExecutionAuthorized','productBuildAuthorized','releaseAuthorized'})
    need(q['scope']=='ORDINARY_CPWL_SOURCE_LISTING_PENDING_EXTERNAL_CALLER' and q['claimSha256']==sha(canon(claim)) and q['reviewedCount']==28 and q['inventorySha256']==sha(canon([*N['CASES'],N['D3D']])) and q['sourceFirstSha256']==claim['pins']['receipt']['sha256'] and q['testExe']=={k:claim['pins']['exe'][k] for k in ('bytes','sha256')})
    need(all(q[k] is False for k in ('externalCallerVerified','testBodiesExecuted','runtimeTrustAuthorized','testExecutionAuthorized','productBuildAuthorized','releaseAuthorized')))
    L=load('native-evidence');L['source_capture'](q['listing']);m=q['mapping'];need(m['scope']=='EXACT_ORDINARY_LISTING_MAPPING_PENDING_EXTERNAL_CALLER' and m['unknownPathDigests']==[] and all(m[k] is False for k in ('completeInventoryClaimed','externalCallerVerified','runtimeTrustAuthorized','testExecutionAuthorized')) and m['comctlContext']['signatureTrustVerified'] is False and m['comctlIat']['allSlotsSameHeldBacking'] is True)
    need(set(m)=={'scope','rootIdentitySha256','token','systemIdentitySha256','mappedSystemIndexes','attempts','unknownPathDigests','comctlContext','comctlIat','completeInventoryClaimed','externalCallerVerified','runtimeTrustAuthorized','testExecutionAuthorized'})
    need(m['rootIdentitySha256']==sha(canon([q['listing']['rootPid'],q['listing']['rootCreation']])) and type(m['attempts']) is int and 0<m['attempts']<=512)
    G=load('standard-user-contract');_,pins,direct=load('source-listing-mapping')['inventory']();ids=m['systemIdentitySha256'];ix=m['mappedSystemIndexes'];comctl=sorted(pins).index('comctl32.dll');need(type(ids) is list and len(ids)==70 and len(set(ids))==70 and all(G['digest'](x) for x in ids));need(type(ix) is list and all(type(i) is int and 0<=i<70 and i!=comctl for i in ix) and ix==sorted(set(ix)) and {i for i,n in enumerate(sorted(pins)) if n in (direct|{'ucrtbase.dll'})-{'comctl32.dll'}}<=set(ix))
    t=m['token'];ordinary=claim['harmlessClaim']['token'];need(set(t)=={'scope','supervisorTokenSha256','childTokenSha256','supervisorRootSha256','childRootSha256','externalCallerVerified','ordinaryRootProven','runtimeTrustAuthorized','testExecutionAuthorized'} and t['scope']=='ORDINARY_SOURCE_ROOT_PENDING_EXTERNAL_CALLER' and t['supervisorTokenSha256']==t['childTokenSha256']==sha(canon(ordinary)) and t['supervisorRootSha256']==sha(canon(claim['supervisorRoot'])) and t['childRootSha256']==sha(canon({'pid':q['listing']['rootPid'],'creation':q['listing']['rootCreation']})) and all(t[k] is False for k in ('externalCallerVerified','ordinaryRootProven','runtimeTrustAuthorized','testExecutionAuthorized')))
    c=m['comctlContext'];need(set(c)=={'scope','sourceSha256','manifestSha256','dependencyIdentitySha256','language','contextSha256','assemblyDirectorySha256','assemblyManifestSha256','file','externalManifestAbsent','applicationConfigAbsent','applicationContextBound','policyAbsent','signatureTrustVerified','runtimeTrustAuthorized','testExecutionAuthorized'} and c['scope']=='COMCTL_HELD_CONTEXT_PENDING_MAPPING' and c['sourceSha256']==q['testExe']['sha256'] and all(G['digest'](c[x]) for x in ('manifestSha256','dependencyIdentitySha256','contextSha256','assemblyDirectorySha256','assemblyManifestSha256')) and type(c['language']) is int and 0<=c['language']<=0xffff and c['externalManifestAbsent'] is c['applicationConfigAbsent'] is c['applicationContextBound'] is c['policyAbsent'] is True and c['signatureTrustVerified'] is c['runtimeTrustAuthorized'] is c['testExecutionAuthorized'] is False)
    f=c['file'];need(set(f)=={'identitySha256','sha256','bytes'} and G['digest'](f['identitySha256']) and G['digest'](f['sha256']) and type(f['bytes']) is int and 0<f['bytes']<=32<<20)
    i=m['comctlIat'];need(set(i)=={'scope','slotCount','slotProjectionSha256','allSlotsSameHeldBacking','runtimeTrustAuthorized','testExecutionAuthorized'} and i['scope']=='COMCTL_IAT_MAPPING_PENDING_EXTERNAL_CALLER' and type(i['slotCount']) is int and 0<i['slotCount']==len(expected_slots)<=4096 and i['slotProjectionSha256']==sha(canon(expected_slots)) and i['allSlotsSameHeldBacking'] is True and i['runtimeTrustAuthorized'] is i['testExecutionAuthorized'] is False)
    return q


JOB_CALL_PHASES=frozenset(('preflight','paths','environment','bind','capture-create','ledger-start','hold-exe','hold-listing','hold-source-closure','hold-runtime-sources','hold-manifest','hold-userenv','capture-prepare','job-create','job-limits','observer-create','process-create','process-handles-and-assign','birth-token','suspended','observer-root','claim-bind','resume','capture-loop','root-exit','root-job-count','root-exit-query','root-exit-status','observer-finish','capture-finish','child-source-proof','child-result-proof','outer-members-proof','runtime-proof','final-recheck'))
JOB_CALL_CLEANUP=frozenset(('cleanup-drain','cleanup-observer','cleanup-handles','cleanup-holds','cleanup-ledger','cleanup-capture'))
JOB_CALL_ERRORS=frozenset(('value','os','key','type','ctypes-argument','runtime','other','cpwl-return'))

def validate_job_call_diagnostic(row):
    need(type(row) is dict and set(row)=={'first','cleanup'})
    need(row['first'] is not None or row['cleanup'] is not None)
    for key,allowed in (('first',JOB_CALL_PHASES),('cleanup',JOB_CALL_CLEANUP)):
        v=row[key]
        if v is None:continue
        need(type(v) is dict and type(v.get('phase')) is str and v['phase'] in allowed)
        if v['phase']=='root-exit-status' and v.get('category')=='child-exit':
            need(key=='first' and set(v)=={'phase','category','win32Error','childExit'} and v['win32Error'] is None
                 and type(v['childExit']) is str and v['childExit'] in (*CHILD_EXIT_LABELS.values(),CHILD_EXIT_OTHER))
            continue
        need(set(v)=={'phase','category','win32Error'} and type(v['category']) is str and v['category'] in JOB_CALL_ERRORS)
        code=v['win32Error'];need(code is None or v['category'] in ('os','cpwl-return') and type(code) is int and 0<code<=0xffffffff)
    return row

class ListingJobTrace:
    """Passive finite projection only; no exception strings or identity."""
    def __init__(self):
        self.phase='preflight';self.first=self.cleanup=None
    def begin(self,phase):self.phase=phase
    def capture(self,e,cleanup=False):
        category=('ctypes-argument' if isinstance(e,C.ArgumentError) else 'os' if isinstance(e,OSError) else 'key' if isinstance(e,KeyError) else 'type' if isinstance(e,TypeError) else 'value' if isinstance(e,ValueError) else 'runtime' if isinstance(e,RuntimeError) else 'other')
        code=getattr(e,'winerror',None) if category=='os' else None
        row={'phase':self.phase,'category':category,'win32Error':code if type(code) is int and 0<code<=0xffffffff else None}
        key='cleanup' if cleanup else 'first'
        if getattr(self,key) is None:setattr(self,key,row)
    def returned_cpwl_error(self,ok,error):
        if ok is False and self.phase=='process-create' and self.first is None and type(error) is int and 0<error<=0xffffffff:
            self.first={'phase':'process-create','category':'cpwl-return','win32Error':error}
    def returned_child_exit(self,code):
        need(self.phase=='root-exit-status' and type(code) is int and 0<code<=0xffffffff)
        if self.first is None:
            self.first={'phase':self.phase,'category':'child-exit','win32Error':None,
                        'childExit':CHILD_EXIT_LABELS.get(code,CHILD_EXIT_OTHER)}
    def report(self):return validate_job_call_diagnostic({'first':self.first,'cleanup':self.cleanup})


class ClosedListingNonpass(ValueError):
    """Raised only after actual owned parent Job, capture and handles closed."""


# Keep the listing entry outside sys.modules' stdlib census, exactly as the
# isolated outer producer does. The admitted listing source remains held.
def listing_child_argv(exe,entry,nonce):
    bootstrap=("try:\n"
               "    import runpy,sys\n"
               "    sys.argv=sys.argv[1:]\n"
               "    runpy.run_path(sys.argv[0])['main']()\n"
               "except Exception:\n"
               "    raise SystemExit(20) from None\n")
    return [str(exe),'-I','-S','-B','-c',bootstrap,str(entry),nonce]


def checked_listing_root_exit(d,counts,query_exit):
    """Query failures cannot be classified as a child exit."""
    d.begin('root-job-count');z=counts()
    d.begin('root-exit-query');ok,code=query_exit();need(ok)
    d.begin('root-exit-status')
    if code!=0:d.returned_child_exit(code)
    need(code==0)
    return z


def run_parent_capture(P,ledger,api,stage,credential,name,identity,old,privileges,desktop,profile,temp,work,harmless,policy_pins,parent,pins,expected,recheck,diagnostic=None):
    """Separate CPWL parent owner, not used by prior CPWL role or workflow.

    Caller is the existing owner mint/account/profile/desktop context, and has
    entered held_listing_stage. The only additional active member admitted is
    its staged exact listing child, externally observed and bound to child proof.
    """
    d=diagnostic if diagnostic is not None else ListingJobTrace();d.begin('preflight')
    require_admission(os.environ);P['require_admission']();G=P['G'];U=P['U'];J=P['J'];A=P['A'];need(type(ledger) is J['JobLedger'] and type(credential) is P['OneShotCredential'] and credential.name==name and ledger._state=='fresh');need(api.get(name)==identity and stage.parent==parent and stage.user==identity[0] and harmless['token']==old and harmless['privilegeNames']==list(privileges) and desktop=='RFStd_'+harmless['nonce']+'\\Desk_'+harmless['nonce'])
    d.begin('paths');a=api.a;exe=U['canonical'](Path(policy_pins['pythonPath']));source=U['canonical'](Path(policy_pins['sourceRoot']));work=U['canonical'](work);need(exe==work/'runtime'/'python'/'python.exe' and source==work/'runtime'/'source')
    entry=U['canonical'](work/'listing'/'source'/'windows-0111-ordinary-source-listing-owner.py');listing=U['canonical'](work/'listing'/'source'/'fixture.exe');need(set(policy_pins)=={'pythonPath','pythonSha256','sourceRoot','sourcePins'} and G['digest'](policy_pins['pythonSha256']) and pins['sourceClosure']['count'] in (len(listing_source_names()),len(listing_source_names(True))))
    d.begin('environment');env=J['child_environment'](os.environ,U['canonical'](a.system_root()).parent,U['canonical'](profile),U['canonical'](temp));env[MODE]='true';env['RF_SOURCE_MAPPING_ONLY_0111']='false';env['RF_SOURCE_LISTING_ONLY_0111']='true';env['RF_STANDARD_USER_NATIVE_0111']='true';env['RF_PRODUCT_MANAGED_LINK_PROBE_0111']='off'
    for key in load('listing-only')['OTHERS']:env[key]='false'
    cmd=C.create_unicode_buffer(subprocess.list2cmdline(listing_child_argv(exe,entry,harmless['nonce'])));envbuf=C.create_unicode_buffer('\0'.join(f'{k}={v}' for k,v in sorted(env.items(),key=lambda r:r[0].casefold()))+'\0\0')
    d.begin('bind');k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True);adv=C.WinDLL('advapi32.dll',winmode=0x800,use_last_error=True);b=A['bind'];H=W.HANDLE;D=W.DWORD;B=W.BOOL;V=C.c_void_p
    create=b(adv,'CreateProcessWithLogonW',B,list(P['CPWL_ARGS']));createjob=b(k,'CreateJobObjectW',H,[V,W.LPCWSTR]);setjob=b(k,'SetInformationJobObject',B,[H,C.c_int,V,D]);assign=b(k,'AssignProcessToJobObject',B,[H,H]);query=b(k,'QueryInformationJobObject',B,[H,C.c_int,V,D,C.POINTER(D)]);member=b(k,'IsProcessInJob',B,[H,H,C.POINTER(B)]);wait=b(k,'WaitForSingleObject',D,[H,D]);resume=b(k,'ResumeThread',D,[H]);pidof=b(k,'GetProcessId',D,[H]);tidof=b(k,'GetThreadId',D,[H]);thread_owner=b(k,'GetProcessIdOfThread',D,[H]);birthp=b(k,'GetProcessTimes',B,[H,*([C.POINTER(W.FILETIME)]*4)]);birtht=b(k,'GetThreadTimes',B,[H,*([C.POINTER(W.FILETIME)]*4)]);image=b(k,'QueryFullProcessImageNameW',B,[H,D,W.LPWSTR,C.POINTER(D)]);exitcode=b(k,'GetExitCodeProcess',B,[H,C.POINTER(D)]);close=b(k,'CloseHandle',B,[H]);kill=b(k,'TerminateJobObject',B,[H,W.UINT]);killroot=b(k,'TerminateProcess',B,[H,W.UINT])
    d.begin('capture-create');cap=capture_class()(stage,work,parent,identity[0]);stack=ExitStack();job=proc=thread=observer=None;assigned=False;natural=False;primary=None;d.begin('ledger-start');ledger._start()
    def counts():
        z=U['JOB_ACCOUNTING']();need(query(job,1,C.byref(z),C.sizeof(z),None));return z
    def birth(fn,h):
        ts=[W.FILETIME() for _ in range(4)];need(fn(h,*[C.byref(t) for t in ts]));x=int(ts[0].dwHighDateTime)<<32|int(ts[0].dwLowDateTime);need(x>0);return x
    def token():
        h=H();need(api.open_token(proc,8,C.byref(h)))
        try:return P['child_token'](old,api.token_row(h,identity,privileges,old['sessionId']))
        finally:need(close(h))
    try:
        d.begin('hold-exe');eh=stack.enter_context(a.held(exe,False));need(eh[2]==policy_pins['pythonSha256']);d.begin('hold-listing');lh=stack.enter_context(a.held(listing,False));need(file_pin(a,lh)==pins['exe'])
        d.begin('hold-source-closure');need(held_source_closure(a,stack,work/'listing'/'source',pins['sourceClosure']['count']==len(listing_source_names(True)))==pins['sourceClosure'])
        d.begin('hold-runtime-sources')
        for filename,digest in policy_pins['sourcePins'].items():
            p=U['canonical'](source/filename);need(p.is_relative_to(source) and stack.enter_context(a.held(p,False))[2]==digest)
        d.begin('hold-manifest');mh=stack.enter_context(a.held(work/'runtime-manifest.json',False));raw=(work/'runtime-manifest.json').read_bytes();need(0<len(raw)<=128<<10 and sha(raw)==mh[2]==harmless['runtimeManifestSha256']);runtime=load('standard-user-runtime');manifest=runtime['validate_manifest'](json.loads(raw),cpwl=True,native_layout=True);need(raw==G['canonical'](manifest))
        d.begin('hold-userenv');pin=next(r for r in manifest['modules'] if r['base']=='system32' and r['relative']=='userenv.dll');uh=stack.enter_context(a.held(a.system_root()/'userenv.dll',False));need(uh[2]==pin['sha256'] and a.file_identity(uh[0],False)[3]==pin['size'])
        d.begin('capture-prepare');cap.prepare();d.begin('job-create');job=createjob(None,None);need(bool(job));d.begin('job-limits');limits=U['EXT_LIMITS']();limits.basic.flags=0x2000|8;limits.basic.activeLimit=3;need(setjob(job,9,C.byref(limits),C.sizeof(limits)))
        d.begin('observer-create');observer=observer_class()(k,job,api,exe,old['userSidSha256'],birth,listing,pins['exe']);si=U['SI']();si.cb=C.sizeof(si);si.desktop=desktop;pi=U['PI']();d.begin('process-create');ok,error=credential.invoke(create,name,exe,cmd,envbuf,work,si,pi);d.returned_cpwl_error(ok,error);need(ok);d.begin('process-handles-and-assign');proc,thread=pi.process,pi.thread;need(proc and thread and assign(job,proc));assigned=True;d.begin('birth-token');pb,tb=birth(birthp,proc),birth(birtht,thread);actual=token()
        def suspended():
            need(wait(proc,0)==258 and wait(thread,0)==258 and pidof(proc)==pi.pid and tidof(thread)==pi.tid and thread_owner(thread)==pi.pid and birth(birthp,proc)==pb and birth(birtht,thread)==tb and token()==actual);buf=C.create_unicode_buffer(32768);n=D(len(buf));need(image(proc,0,buf,C.byref(n)) and Path(buf.value)==exe);z=counts();m=B();need(z.total==1 and z.active==1 and member(proc,job,C.byref(m)) and m.value)
        d.begin('suspended');suspended();d.begin('observer-root');observer.bind_root(proc,int(pi.pid),pb,eh[2],actual['sessionId']);observer.poll();d.begin('claim-bind');bound=bind_listing_claim({**harmless,'token':actual},expected,pins,{'pid':int(pi.pid),'creation':str(pb)});claim_raw=cap.bind_claim(bound);d.begin('suspended');suspended();recheck();d.begin('resume');need(resume(thread)==1)
        deadline=time.monotonic()+120
        while True:
            d.begin('capture-loop');need(time.monotonic()<deadline);cap.poll_size();observer.poll()
            if wait(proc,0)==0:
                def query_exit():
                    ec=D();ok=exitcode(proc,C.byref(ec));return bool(ok),int(ec.value)
                z=checked_listing_root_exit(d,counts,query_exit)
                if z.active==0:break
            time.sleep(.02)
        d.begin('observer-finish');members=observer.finish(int(z.total),int(z.active));d.begin('capture-finish');raw,again=cap.finish();need(again==claim_raw and pidof(proc)==pi.pid and birth(birthp,proc)==pb);d.begin('child-source-proof');child_source,checked_imports=exact_source_receipt((work/'listing'/'source'/'source-first.json').read_bytes(),expected,{k:pins['exe'][k] for k in ('bytes','sha256')});sp=child_source['postCompileProgress'];slots=load('source-comctl-provenance')['comctl_slots'](listing.read_bytes(),sp['peDescriptorDiagnostic'],sp['peThunkProof'],pins['exe']['sha256']);d.begin('child-result-proof');child=validate_child_result(raw,bound,slots);d.begin('outer-members-proof');validate_outer_members(members,bound,child);d.begin('runtime-proof');proof=P['validate_file_proof'](G['canonical'](child['baselineProof']),bound['harmlessClaim']);runtime['verify_subset'](manifest['modules'],proof['moduleSubset'],native_layout=True);runtime['verify_subset'](manifest['stdlib'],proof['stdlibSubset']);d.begin('final-recheck');recheck();natural=True
        capture={'claimSize':len(claim_raw),'claimSha256':sha(claim_raw),'resultSize':len(raw),'resultSha256':sha(raw),'claimIdentitySha256':P['physical_digest'](cap.rows['claim'][1]),'resultIdentitySha256':P['physical_digest'](cap.rows['result'][1]),'noDeleteHold':True,'noWriteFinalHold':True,'naturalDrain':True}
        return {'scope':'ORDINARY_CPWL_SOURCE_OWNER_PENDING_EXTERNAL_CALLER','claim':bound,'claimSha256':sha(claim_raw),'resultSha256':sha(raw),'fileCapture':capture,'child':child,'members':members,'actualSupervisorToken':actual,'outerJob':{'activeLimit':3,'total':3,'active':0,'rootExit':0,'assignedBeforeResume':True,'naturalDrain':True,'forcedTermination':False},'externalCallerVerified':False,'runtimeTrustAuthorized':False,'testExecutionAuthorized':False,'releaseAuthorized':False}
    except Exception as problem:
        d.capture(problem);primary=problem
    finally:
        # Exact owned resource cleanup; no successful authority if forced.
        drained=False
        try:
            d.begin('cleanup-drain')
            if proc:
                if not natural:
                    # A signaled supervisor can leave its own listing child live.
                    if assigned:
                        if counts().active>0:need(kill(job,125))
                    elif wait(proc,0)!=0:need(killroot(proc,125))
                need(wait(proc,5000)==0)
                if assigned:
                    until=time.monotonic()+5
                    while counts().active>0:
                        need(time.monotonic()<until);time.sleep(.02)
                    z=counts();need(z.active==0 and (not natural or z.total==3))
            drained=True
        except Exception as problem:
            d.capture(problem,cleanup=True);raise
        finally:
            # A failed observer must not skip closing the kill-on-close Job.
            try:
                d.begin('cleanup-observer')
                if observer is not None:observer.close()
            except Exception as problem:
                d.capture(problem,cleanup=True);raise
            finally:
                try:
                    d.begin('cleanup-handles')
                    for h in (thread,proc,job):
                        if h:need(close(h))
                except Exception as problem:
                    d.capture(problem,cleanup=True);raise
                finally:
                    try:d.begin('cleanup-holds');stack.close()
                    except Exception as problem:d.capture(problem,cleanup=True);raise
        try:d.begin('cleanup-ledger');need(drained);ledger._close();d.begin('cleanup-capture');cap.cleanup(ledger)
        except Exception as problem:d.capture(problem,cleanup=True);raise
    if primary is not None:raise ClosedListingNonpass("ORDINARY_LISTING_PARENT_CLOSED_NONPASS") from None





def run_provisioned_listing(policy,expected,intent,trace_observation=None):
    """Actual isolated fresh owner mint, using existing CPWL resource managers.

    Explicit admission binds the reviewed role and current recipe. The input intent exists only inside
    the current producer with its live exact source-first lease; no general
    user/account/process or arbitrary path launch API is created.
    """
    actual_identity=require_hosted_parent(os.environ);need(all(actual_identity[k]==intent['sourceExpected'][k] for k in ('recipeHeadSha','recipeTree','runId','runAttempt')));P=load('standard-user-cpwl');G=P['G'];U=P['U'];J=P['J'];A=P['A'];S=P['S'];P['require_admission']();layout=load('standard-user-native-runtime');layout['require_admission']();reviewed=P['require_admission']()
    need(policy['modulePins']==layout['layout_pins']() and sorted(policy['sourcePins'])==layout['layout_source_names']() and policy['admissionSha256']==expected['policySha256']==sha(G['canonical'](reviewed)))
    need(set(intent)=={'lease','binding','producerWork','sourceExpected'} and isinstance(intent['producerWork'],Path) and intent['producerWork']==U['canonical'](Path(os.environ['RUNNER_TEMP']))/f"nsh-0111-producer-{expected['runId']}" and intent['sourceExpected']=={'recipeHeadSha':expected['recipeHead'],'recipeTree':expected['recipeTree'],'runId':expected['runId'],'runAttempt':1})
    O=load('standard-user-owner');R=O['RUNTIME'];ST=O['STAGE'];import threading
    class Resources(O['OwnerResources']):
        def __init__(self):self._ledger=J['JobLedger'](J['_MINT']);self._complete=False;self._thread=threading.current_thread()
    class Account(A['AccountAPIs']):
        def require_dependents_closed(self):resources.account_closed_ready()
    class Scope(S['ScopeAPIs']):
        def require_dependents_closed(self):resources.child_closed()
    resources=Resources();api=Account();scope=Scope(api);trace=ST['LifecycleTrace']();profile_trace=S['ProfileTrace']();ui_trace=S['UITrace']();nonce=expected['nonce'];priv=tuple(policy['privilegeNames']);need(priv==tuple(A['PRIVILEGE_NAMES']))
    # Passive in-process observation only. The caller projects only finite phase labels.
    # No trace is used to make an admission or lifecycle decision.
    if type(trace_observation) is list:trace_observation.append(trace)
    with api.a.current_token(query_only=True) as h:
        parent=U['token_user'](scope.ui,h)[0];need(re.fullmatch(r'S-1-5-21-(?:[0-9]+-){3}[0-9]+',parent))
    work_expected=U['canonical'](Path(os.environ['RUNNER_TEMP']))/('rf-standard-preflight-'+nonce)
    with P['owned_account'](api,nonce,priv) as (name,identity,token,old,credential):
        trace.accountReady=True;trace.begin('account-ready');dependent_started=False;deferred_failure=None
        try:
            userenv=load('standard-user-cpwl-userenv');observed=userenv['observe'](api.a,token);userenv['require_reviewed'](observed)
            with O['owned_stage'](api.a,scope,resources,parent,identity[0],nonce,trace) as (work,temp):
                with ST['runtime_stage'](api.a,scope.ui,resources,work,parent,identity[0],trace) as stage:
                    trace.begin('material')
                    with R['held_runtime'](api.a,token,policy,Path(policy['pythonPath']).parent,api.a.system_root(),stage,cpwl=True,native_layout=True) as (stdlib,source_rows):
                        manifest={'schema':4,'stdlib':stdlib,'modules':policy['modulePins'],'sources':source_rows,'provenance':'CURRENT_HOST_OWNED_READONLY_COPY_ONLY'};dependent_started=True;trace.begin('profile')
                        with S['isolated_profile'](scope,name,identity,token,profile_trace) as (profile,physical):
                            try:
                                with O['hold_dir'](api.a,profile) as actual:
                                    need(actual==physical);trace.begin('ui')
                                    with S['isolated_ui'](scope,parent,identity[0],nonce,ui_trace,P['account_ui_sddl']) as (desktop,ui):
                                        try:
                                            with O['held_manifest'](api.a,resources,work,manifest,trace,cpwl=True,native_layout=True) as manifest_sha:
                                                harmless={'nonce':nonce,'token':old,'privilegeNames':list(priv),'runtimeManifestSha256':manifest_sha,'profileIdentitySha256':P['physical_digest'](physical),**{k:ui[role][sub] for k,role,sub in (('stationIdentitySha256','window-station','identitySha256'),('desktopIdentitySha256','desktop','identitySha256'),('stationDescriptorSha256','window-station','descriptorSha256'),('desktopDescriptorSha256','desktop','descriptorSha256'))}}
                                                with held_listing_stage(api.a,scope.ui,resources,work,parent,identity[0],token,intent['lease'],intent['binding'],intent['producerWork'],intent['sourceExpected']) as (pins,recheck):
                                                    trace.begin('job-call');trace.jobCalled=True;job_diagnostic=ListingJobTrace()
                                                    try:
                                                        actual=run_parent_capture(P,resources._ledger,api,stage,credential,name,identity,old,priv,desktop,profile,temp,work,harmless,{'pythonPath':str(stage.root/'python'/'python.exe'),'pythonSha256':policy['pythonSha256'],'sourceRoot':str(stage.root/'source'),'sourcePins':policy['sourcePins']},parent,pins,intent['sourceExpected'],recheck,job_diagnostic)
                                                    except ClosedListingNonpass as problem:
                                                        trace.job=job_diagnostic.report();trace.capture(problem);resources.child_closed();need(credential.wiped and not resources._complete);deferred_failure=problem
                                                    except Exception as problem:
                                                        if job_diagnostic.first is None and job_diagnostic.cleanup is None:job_diagnostic.capture(problem)
                                                        trace.job=job_diagnostic.report();trace.capture(problem);raise
                                        finally:resources.no_launch_if_fresh()
                            finally:resources.no_launch_if_fresh()
            resources.complete_resources()
        except Exception as problem:
            trace.capture(problem);raise
        finally:
            resources.no_launch_if_fresh()
            if not dependent_started and not resources._complete and not os.path.lexists(work_expected):scope.ui.no_thread_token();trace.begin('resources-complete');resources.complete_resources()
    # This point is reachable only after the existing exact account, stage,
    # profile, UI and source-held cleanup context managers all returned.
    need(resources._complete and resources._ledger._state=='closed' and api.provisioning_receipt()['accountDeletedAbsent'] is True and credential.wiped and not os.path.lexists(work_expected))
    A['validate_provisioning'](api.provisioning_receipt(),complete=True)
    if deferred_failure is not None:raise deferred_failure
    need(credential.accepted)
    return {'scope':'ORDINARY_CPWL_PROVISIONED_SOURCE_LISTING_PENDING_EXTERNAL_CALLER','expected':expected,'sourceExpected':intent['sourceExpected'],'actual':actual,'membershipProvisioning':api.provisioning_receipt(),'initialToken':old,'userenvObservation':observed,'runtimeManifest':manifest,'cleanupVerified':True,'externalCallerVerified':False,'runtimeTrustAuthorized':False,'testExecutionAuthorized':False,'productBuildAuthorized':False,'releaseAuthorized':False}


if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit(2) from None
