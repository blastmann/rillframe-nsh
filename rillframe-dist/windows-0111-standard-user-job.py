"""Prospective standard-user harmless child launch and actual Job ledger.

No account, child or Win32 API may be reached under the current hard false.
This source does not authorize full native or candidate execution.
"""
import ctypes as C,hashlib,json,os,runpy,subprocess,threading,time
from contextlib import ExitStack
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
A=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
H=W.HANDLE;D=W.DWORD;P=C.c_void_p;B=W.BOOL
CAP=4096;DEADLINE=30
SOURCES=("windows-0111-standard-user-child.py","windows-0111-standard-user-contract.py","windows-0111-standard-user-account.py","windows-0111-restricted-access-observation.py","windows-0111-restricted-native-candidate.py","windows-0111-standard-user-runtime.py","windows-0111-native-owner-policy-proposal.json","windows-0111-standard-user-admission.py","windows-0111-standard-user-policy-proposal.json")
HOST_KEYS=(*U["HOSTED_KEYS"],"RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111")
class JobError(Exception):
    def __init__(self,stage):super().__init__(stage if stage in STAGES else "unverified")
STAGES=frozenset(("unverified","owner","inputs","pipe","attributes","create","job","token","identity","resume","capture","drain","close","proof"))
def need(ok,stage):
    if not ok:raise JobError(stage)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def child_environment(host,system,profile,temp):
    G["require_context"](host)
    need(all(isinstance(x,Path) and x.is_absolute() for x in (system,profile,temp)) and profile!=temp and not profile.is_relative_to(system) and not temp.is_relative_to(system),"inputs")
    env={k:host[k] for k in HOST_KEYS}
    if host.get("RF_STANDARD_USER_NATIVE_0111")=="true":
        G["require_native_admission"](host);env["RF_STANDARD_USER_NATIVE_0111"]="true"
    env.update(U["child_environment_paths"](system,profile,temp))
    need(all(type(k) is str and type(v) is str and k and v and "=" not in k and "\0" not in k+v for k,v in env.items()),"inputs")
    return env
def validate_proof(raw,claim):
    need(type(raw) is bytes and 0<len(raw)<=CAP,"proof")
    doc=json.loads(raw)
    need(raw==G["canonical"](doc) and G["exact"](doc,"marker nonce token stationIdentitySha256 desktopIdentitySha256 stationDescriptorSha256 desktopDescriptorSha256 profileIdentitySha256 profileEnvironmentMatched runtimeManifestSha256 stdlibSubset moduleSubset sourceMaterialSha256"),"proof")
    need(doc["marker"]=="STANDARD_USER_PREFLIGHT_CHILD" and doc["profileEnvironmentMatched"] is True and all(doc[k]==claim[k] for k in ("nonce","token","stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256","profileIdentitySha256","runtimeManifestSha256")),"proof")
    need(G["digest"](doc["sourceMaterialSha256"]),"proof")
    G["validate_token"](doc["token"],claim["token"]["userSidSha256"])
    return doc

# Private owner ledger. On unknown drain/handle closure it remains false;
# cleanup cannot rely on a child, caller flag or receipt.
_MINT=object()
class JobLedger:
    def __init__(self,mint):
        need(mint is _MINT,"owner")
        self._thread=threading.current_thread();self._state="fresh"
    def _check(self):need(threading.current_thread() is self._thread,"owner")
    def _start(self):self._check();need(self._state=="fresh","owner");self._state="starting"
    def _close(self):self._check();need(self._state=="starting","owner");self._state="closed"
    def require_closed(self):self._check();need(self._state=="closed","drain")
    def _no_launch(self):self._check();need(self._state=="fresh","owner");self._state="closed"

JOB_PHASES=frozenset(("admission","owner","claim","policy","paths","environment","command","bind","ledger-start","hold-exe","hold-source","hold-manifest","pipe-create","pipe-duplicate","pipe-close","pipe-capacity","pipe-write","attribute-size","attribute-init","attribute-update","startup","job-create","job-limits","process-create","process-handles","job-assign","job-accounting","token","token-close","birth","identity","image","resume","capture-deadline","peek-stdout","peek-stderr","read-stdout","read-stderr","root-status","root-exit","proof","post-identity","cleanup-status","cleanup-kill","cleanup-wait","cleanup-accounting","cleanup-attributes","cleanup-pipes","cleanup-handles","cleanup-holds","cleanup-ledger"))
JOB_FLAGS=("ledgerStarted","jobCreated","processCreated","processHandlePresent","threadHandlePresent","processHandles","assigned","resumed","rootSignaled","naturalDrain","stdoutEof","stderrEof","cleanupKillAttempted","cleanupDrainVerified","ledgerClosed")
def validate_job_diagnostic(row):
    need(G["exact"](row,"schema firstFailure rollbackFailure rootExit totalProcesses activeProcesses stdoutSize stderrSize "+" ".join(JOB_FLAGS)) and type(row["schema"]) is int and row["schema"]==1,"proof")
    need(all(type(row[k]) is bool for k in JOB_FLAGS),"proof")
    for k in ("rootExit","totalProcesses","activeProcesses"):
        need(row[k] is None or G["uint"](row[k]),"proof")
    for k in ("stdoutSize","stderrSize"):need(row[k] is None or type(row[k]) is int and 0<=row[k]<=CAP+1,"proof")
    need((row["totalProcesses"] is None)==(row["activeProcesses"] is None) and (row["totalProcesses"] is None or row["activeProcesses"]<=row["totalProcesses"]),"proof")
    for k,pre in (("jobCreated","ledgerStarted"),("processCreated","jobCreated"),("processHandlePresent","processCreated"),("threadHandlePresent","processCreated"),("processHandles","processCreated"),("assigned","processHandles"),("resumed","assigned"),("rootSignaled","processHandlePresent"),("cleanupKillAttempted","processHandlePresent"),("ledgerClosed","ledgerStarted")):
        need(not row[k] or row[pre],"proof")
    need(row["processHandles"]==(row["processHandlePresent"] and row["threadHandlePresent"]),"proof")
    need(row["rootExit"] is None or row["rootSignaled"],"proof")
    need(not row["naturalDrain"] or row["resumed"] and row["rootSignaled"] and row["rootExit"]==0 and row["totalProcesses"]==1 and row["activeProcesses"]==0 and row["stdoutEof"] and row["stderrEof"],"proof")
    need(not row["cleanupDrainVerified"] or not row["processCreated"] or row["processHandlePresent"] and row["rootSignaled"],"proof")
    need(not (row["cleanupDrainVerified"] and row["assigned"]) or type(row["totalProcesses"]) is int and row["totalProcesses"]==1 and type(row["activeProcesses"]) is int and row["activeProcesses"]==0,"proof")
    need(not row["ledgerClosed"] or row["cleanupDrainVerified"],"proof")
    need((row["stdoutSize"] is None)==(row["stderrSize"] is None) and (row["stdoutSize"] is None or row["resumed"]),"proof")
    need(not(row["stdoutEof"] or row["stderrEof"]) or row["stdoutSize"] is not None,"proof")
    for k in ("firstFailure","rollbackFailure"):
        f=row[k]
        if f is not None:need(G["exact"](f,"phase category win32Error ctypesArgumentError") and f["phase"] in JOB_PHASES and (f["category"] is None or f["category"] in STAGES) and (f["win32Error"] is None or G["uint"](f["win32Error"]) and f["win32Error"]>0) and type(f["ctypesArgumentError"]) is bool and (not f["ctypesArgumentError"] or f["win32Error"] is None),"proof")
    need(row["firstFailure"] is not None or row["rollbackFailure"] is not None,"proof")
    return row
class JobTrace:
    def __init__(self):
        self.first=self.rollback=None;self.row={"schema":1,**dict.fromkeys(JOB_FLAGS,False),**dict.fromkeys(("rootExit","totalProcesses","activeProcesses","stdoutSize","stderrSize"),None)};self.begin("admission")
    def begin(self,phase):need(phase in JOB_PHASES,"proof");self.current={"phase":phase,"category":None,"win32Error":None,"ctypesArgumentError":False}
    def error(self,n):
        if G["uint"](n) and n>0:self.current["win32Error"]=n
    def api(self,phase,fn,*args):
        self.begin(phase);C.set_last_error(0);result=fn(*args)
        if not result:self.error(C.get_last_error()&0xffffffff)
        return result
    def wait(self,phase,fn,*args):
        self.begin(phase);C.set_last_error(0);result=fn(*args)
        if result==0xffffffff:self.error(C.get_last_error()&0xffffffff)
        return result
    def capture(self,e,cleanup=False):
        if isinstance(e,JobError):self.current["category"]=str(e)
        elif isinstance(e,C.ArgumentError):self.current["ctypesArgumentError"]=True;self.current["win32Error"]=None
        elif isinstance(e,OSError):self.error(getattr(e,"winerror",None))
        if cleanup:
            if self.rollback is None:self.rollback=dict(self.current)
        elif self.first is None:self.first=dict(self.current)
    def report(self):return validate_job_diagnostic({**self.row,"firstFailure":self.first,"rollbackFailure":self.rollback})
def run_harmless(ledger,account_api,primary,account,expected_token,privileges,desktop_name,profile,temp,work,claim,policy,trace=None):
    trace=trace if trace is not None else JobTrace()
    try:return _run_harmless(ledger,account_api,primary,account,expected_token,privileges,desktop_name,profile,temp,work,claim,policy,trace)
    except Exception as problem:
        if trace.first is None and trace.rollback is None:trace.capture(problem)
        raise
def no_process_drain(process_created,proc):
    # A successful CreateProcess return without a usable process handle
    # cannot establish absence of a child or allow ledger/account cleanup.
    return process_created is False and proc is None
def _run_harmless(ledger,account_api,primary,account,expected_token,privileges,desktop_name,profile,temp,work,claim,policy,trace):
    G["require_cpas_admission"](os.environ) # retired; CPWL never enables this backend
    trace.begin("owner")
    need(os.name=="nt" and type(ledger) is JobLedger and threading.current_thread() is threading.main_thread() and threading.active_count()==1,"owner")
    trace.begin("claim");G["validate_token"](expected_token,account[1])
    need(G["exact"](claim,"nonce token privilegeNames profileIdentitySha256 stationIdentitySha256 desktopIdentitySha256 stationDescriptorSha256 desktopDescriptorSha256 runtimeManifestSha256") and G["nonce"](claim["nonce"]) and claim["token"]==expected_token and claim["privilegeNames"]==list(privileges) and all(G["digest"](claim[k]) for k in ("profileIdentitySha256","stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256","runtimeManifestSha256")),"inputs")
    need(desktop_name=="RFStd_"+claim["nonce"]+"\\Desk_"+claim["nonce"],"inputs")
    # Future immutable reviewed policy is required; never infer from path
    # or caller-supplied hashes alone. Current preflight cannot admit it.
    trace.begin("policy");need(G["exact"](policy,"pythonPath pythonSha256 sourceRoot sourcePins") and G["digest"](policy["pythonSha256"]) and set(SOURCES)<=set(policy["sourcePins"]) and len(policy["sourcePins"])<=128 and all(G["digest"](v) for v in policy["sourcePins"].values()),"inputs")
    trace.begin("paths");a=account_api.a;exe=U["canonical"](Path(policy["pythonPath"]))
    source_root=U["canonical"](Path(policy["sourceRoot"]));source=U["canonical"](source_root/SOURCES[0])
    system=U["canonical"](a.system_root()).parent
    profile=U["canonical"](profile);temp=U["canonical"](temp);work=U["canonical"](work)
    need(exe==work/"runtime"/"python"/"python.exe" and source_root==work/"runtime"/"source","inputs")
    trace.begin("environment");env=child_environment(os.environ,system,profile,temp)
    trace.begin("command");command=[str(exe),"-I","-S","-B",str(source),claim["nonce"]]
    raw_claim=G["canonical"](claim);need(len(raw_claim)<=CAP,"inputs")
    trace.begin("bind");import _winapi
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    adv=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True)
    bind=A["bind"];SI=U["SI"];SIEX=U["SIEX"];PI=U["PI"];EXT=U["EXT_LIMITS"];ACC=U["JOB_ACCOUNTING"]
    init=bind(k,"InitializeProcThreadAttributeList",B,[P,D,D,C.POINTER(C.c_size_t)])
    update=bind(k,"UpdateProcThreadAttribute",B,[P,D,C.c_size_t,P,C.c_size_t,P,C.POINTER(C.c_size_t)])
    delete=bind(k,"DeleteProcThreadAttributeList",None,[P])
    create=bind(adv,"CreateProcessAsUserW",B,[H,W.LPCWSTR,W.LPWSTR,P,P,B,D,P,W.LPCWSTR,C.POINTER(SI),C.POINTER(PI)])
    createjob=bind(k,"CreateJobObjectW",H,[P,W.LPCWSTR]);setjob=bind(k,"SetInformationJobObject",B,[H,C.c_int,P,D])
    assign=bind(k,"AssignProcessToJobObject",B,[H,H]);query=bind(k,"QueryInformationJobObject",B,[H,C.c_int,P,D,C.POINTER(D)])
    member=bind(k,"IsProcessInJob",B,[H,H,C.POINTER(B)])
    getpid=bind(k,"GetProcessId",D,[H]);gettid=bind(k,"GetThreadId",D,[H]);thread_owner=bind(k,"GetProcessIdOfThread",D,[H])
    gettimes=bind(k,"GetProcessTimes",B,[H,*([C.POINTER(W.FILETIME)]*4)])
    getthreadtimes=bind(k,"GetThreadTimes",B,[H,*([C.POINTER(W.FILETIME)]*4)])
    image=bind(k,"QueryFullProcessImageNameW",B,[H,D,W.LPWSTR,C.POINTER(D)])
    resume=bind(k,"ResumeThread",D,[H]);wait=bind(k,"WaitForSingleObject",D,[H,D])
    kill=bind(k,"TerminateJobObject",B,[H,W.UINT]);killroot=bind(k,"TerminateProcess",B,[H,W.UINT])
    close=bind(k,"CloseHandle",B,[H]);exitcode=bind(k,"GetExitCodeProcess",B,[H,C.POINTER(D)])
    peek=bind(k,"PeekNamedPipe",B,[H,P,D,C.POINTER(D),C.POINTER(D),C.POINTER(D)])
    pipeinfo=bind(k,"GetNamedPipeInfo",B,[H,C.POINTER(D),C.POINTER(D),C.POINTER(D),C.POINTER(D)])
    write=bind(k,"WriteFile",B,[H,P,D,C.POINTER(D),P])
    handles=[];job=proc=thread=None;assigned=False;initialized=False;attr=None;natural=False;proof=None;trace.begin("ledger-start");ledger._start();trace.row["ledgerStarted"]=True
    def own(h):need(bool(h),"pipe");handles.append(h);return h
    def release(h):
        need(h in handles and trace.api("pipe-close",close,h),"close");handles.remove(h)
    def pair():
        trace.begin("pipe-create");r,w=_winapi.CreatePipe(None,8192);return own(r),own(w)
    def inherit(h):trace.begin("pipe-duplicate");return own(_winapi.DuplicateHandle(_winapi.GetCurrentProcess(),h,_winapi.GetCurrentProcess(),0,True,_winapi.DUPLICATE_SAME_ACCESS))
    def accounting():
        counts=ACC();need(trace.api("job-accounting",query,job,1,C.byref(counts),C.sizeof(counts),None),"job");trace.row["totalProcesses"]=int(counts.total);trace.row["activeProcesses"]=int(counts.active);return counts
    def birth(fn,handle):
        t=[W.FILETIME() for _ in range(4)];need(trace.api("birth",fn,handle,*[C.byref(x) for x in t]),"identity")
        n=t[0].dwHighDateTime<<32|t[0].dwLowDateTime;need(n>0,"identity");return n
    def child_state():
        p=H();need(trace.api("token",account_api.open_token,proc,8,C.byref(p)),"token")
        try:return account_api.token_row(p,account,privileges,expected_token["sessionId"])
        finally:
            previous=dict(trace.current);need(trace.api("token-close",close,p),"close");trace.current=previous
    def image_check():
        p=C.create_unicode_buffer(32768);n=D(len(p));need(trace.api("image",image,proc,0,p,C.byref(n)) and Path(p.value)==exe,"identity")
    stack=ExitStack()
    try:
        # Exact source bytes and executable held no write/delete until
        # actual child exit/drain and postcheck. No copied candidate.
        trace.begin("hold-exe");eh=stack.enter_context(a.held(exe,False));need(eh[2]==policy["pythonSha256"],"inputs")
        for name,digest in policy["sourcePins"].items():
            trace.begin("hold-source");f=stack.enter_context(a.held(U["canonical"](source_root/name),False));need(f[2]==digest,"inputs")
        trace.begin("hold-manifest");manifest=U["canonical"](work/"runtime-manifest.json");mh=stack.enter_context(a.held(manifest,False));need(mh[2]==claim["runtimeManifestSha256"],"inputs")
        stdin_r,stdin_w=pair();out_r,out_w=pair();err_r,err_w=pair()
        std=(inherit(stdin_r),inherit(out_w),inherit(err_w))
        for h in (stdin_r,out_w,err_w):release(h)
        # Pre-fill bounded private control pipe before process exists.
        # Actual pipe capacity must be sufficient; never start an
        # unbounded synchronous write to an unverified buffer.
        server_flags=D();insize=D()
        # CreatePipe returns the inbound server/read end. Query its actual
        # incoming capacity, not the minimum of both directions (the unused
        # outbound buffer may legitimately be zero on a one-way pipe).
        need(trace.api("pipe-capacity",pipeinfo,std[0],C.byref(server_flags),None,C.byref(insize),None) and server_flags.value&1 and insize.value>=len(raw_claim),"pipe")
        body=C.create_string_buffer(raw_claim);written=D();need(trace.api("pipe-write",write,stdin_w,body,len(raw_claim),C.byref(written),None) and written.value==len(raw_claim),"pipe");release(stdin_w)
        n=C.c_size_t();trace.begin("attribute-size");C.set_last_error(0);ok=init(None,1,0,C.byref(n));error=C.get_last_error()&0xffffffff
        if not ok and not 0<n.value<=65536:trace.error(error)
        need(0<n.value<=65536,"attributes")
        attrs=C.create_string_buffer(n.value);attr=C.cast(attrs,P)
        need(trace.api("attribute-init",init,attr,1,0,C.byref(n)),"attributes");initialized=True
        hlist=(H*3)(*std);need(trace.api("attribute-update",update,attr,0,0x00020002,C.cast(hlist,P),C.sizeof(hlist),None,None),"attributes")
        trace.begin("startup");si=SIEX();si.startup.cb=C.sizeof(si);si.startup.flags=0x100;si.startup.desktop=desktop_name;si.startup.stdin,si.startup.stdout,si.startup.stderr=std;si.attributes=attr
        envbuf=C.create_unicode_buffer("\0".join(f"{key}={val}" for key,val in sorted(env.items(),key=lambda kv:kv[0].casefold()))+"\0\0")
        cmd=C.create_unicode_buffer(subprocess.list2cmdline(command))
        job=trace.api("job-create",createjob,None,None);need(bool(job),"job");trace.row["jobCreated"]=True
        limits=EXT();limits.basic.flags=0x2000|0x8;limits.basic.activeLimit=1
        need(trace.api("job-limits",setjob,job,9,C.byref(limits),C.sizeof(limits)),"job")
        pi=PI();flags=0x4|0x400|0x80000 # suspended, Unicode env, extended startup
        need(trace.api("process-create",create,primary,str(exe),cmd,None,None,True,flags,envbuf,str(work),C.byref(si.startup),C.byref(pi)),"create")
        trace.row["processCreated"]=True;trace.begin("process-handles");proc,thread=pi.process,pi.thread;trace.row["processHandlePresent"]=bool(proc);trace.row["threadHandlePresent"]=bool(thread);need(bool(proc) and bool(thread),"create");trace.row["processHandles"]=True
        need(trace.api("job-assign",assign,job,proc),"job");assigned=True;trace.row["assigned"]=True
        for h in std:release(h)
        counts=accounting();m=B();need(counts.total==1 and counts.active==1 and trace.api("job-accounting",member,proc,job,C.byref(m)) and m.value,"job")
        pb,tb=birth(gettimes,proc),birth(getthreadtimes,thread)
        actual_token=child_state();need(actual_token==expected_token,"token")
        def recheck():
            trace.begin("identity");need(trace.wait("identity",wait,proc,0)==258 and trace.wait("identity",wait,thread,0)==258 and getpid(proc)==pi.pid and gettid(thread)==pi.tid and thread_owner(thread)==pi.pid and birth(gettimes,proc)==pb and birth(getthreadtimes,thread)==tb,"identity")
            image_check();need(child_state()==expected_token,"token")
            counts=accounting();m=B();need(counts.total==1 and counts.active==1 and trace.api("job-accounting",member,proc,job,C.byref(m)) and m.value,"job")
        recheck();trace.begin("resume");C.set_last_error(0);rr=resume(thread)
        if rr==0xffffffff:trace.error(C.get_last_error()&0xffffffff)
        need(rr==1,"resume");trace.row["resumed"]=True
        deadline=time.monotonic()+DEADLINE;streams={out_r:bytearray(),err_r:bytearray()};eof=set();trace.row["stdoutSize"]=trace.row["stderrSize"]=0
        while True:
            trace.begin("capture-deadline");need(time.monotonic()<deadline,"capture")
            for h,raw in streams.items():
                if h in eof:continue
                avail=D();label="stdout" if h==out_r else "stderr";trace.begin("peek-"+label);C.set_last_error(0)
                if not peek(h,None,0,None,C.byref(avail),None):
                    error=C.get_last_error()&0xffffffff
                    if error not in (109,232):trace.error(error)
                    need(error in (109,232),"capture");eof.add(h);trace.row[label+"Eof"]=True
                elif avail.value:
                    trace.begin("read-"+label);data,code=_winapi.ReadFile(h,min(avail.value,CAP-len(raw)+1))
                    if code:trace.error(code)
                    need(code==0 and bool(data),"capture");raw.extend(data);trace.row[label+"Size"]=len(raw);need(len(raw)<=CAP,"capture")
            trace.begin("root-status")
            if trace.wait("root-status",wait,proc,0)==0:
                trace.row["rootSignaled"]=True;counts=accounting();ex=D();need(trace.api("root-exit",exitcode,proc,C.byref(ex)),"drain");trace.row["rootExit"]=int(ex.value);need(ex.value==0 and counts.total==1,"drain")
                if counts.active==0 and eof==set(streams):break
            time.sleep(.02)
        natural=True;trace.row["naturalDrain"]=True
        trace.begin("proof");need(not streams[err_r],"proof")
        stdout=bytes(streams[out_r]);proof=validate_proof(stdout,claim)
        trace.begin("post-identity");need(getpid(proc)==pi.pid and birth(gettimes,proc)==pb,"identity")
        result={"childProof":proof,"actualChildToken":actual_token,"job":{"rootIdentitySha256":sha(G["canonical"]([int(pi.pid),str(pb),eh[1]])),"executableSha256":eh[2],"assignedBeforeResume":True,"rootExit":0,"totalProcesses":1,"activeProcesses":0,"naturalDrain":True,"timeout":False,"forcedTermination":False,"stdoutEof":True,"stderrEof":True},"outputs":{"stdoutSize":len(stdout),"stdoutSha256":sha(stdout),"stderrSize":0,"stderrSha256":sha(b"")}}
    except Exception as problem:
        trace.capture(problem);raise
    finally:
        # Never mark closed from an unknown cleanup. Only our exact retained
        # process or Job may be terminated; no external process census/kill.
        try:
            trace.begin("cleanup-status");drained=no_process_drain(trace.row["processCreated"],proc)
            if proc:
                if not natural and trace.wait("cleanup-status",wait,proc,0)!=0:
                    trace.row["cleanupKillAttempted"]=True
                    need((trace.api("cleanup-kill",kill,job,125) if assigned else trace.api("cleanup-kill",killroot,proc,125)),"drain")
                need(trace.wait("cleanup-wait",wait,proc,5000)==0,"drain")
                if trace.row["processHandlePresent"]:trace.row["rootSignaled"]=True
                if assigned:need(accounting().active==0 and accounting().total==1,"drain")
                drained=True
            trace.row["cleanupDrainVerified"]=drained
            if initialized:trace.begin("cleanup-attributes");delete(attr)
            trace.begin("cleanup-pipes")
            for h in list(handles):
                need(h in handles and trace.api("cleanup-pipes",close,h),"close");handles.remove(h)
            for h in (thread,proc,job):
                if h:need(trace.api("cleanup-handles",close,h),"close")
            trace.begin("cleanup-holds");need(drained,"drain");stack.close()
            trace.begin("cleanup-ledger");ledger._close();trace.row["ledgerClosed"]=True
        except Exception as problem:trace.capture(problem,cleanup=True);raise
    need(proof is not None,"proof");return result
