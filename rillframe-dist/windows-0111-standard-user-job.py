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
HOST_KEYS=(*U["HOSTED_KEYS"],"RF_STANDARD_USER_PREFLIGHT_0111")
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

def run_harmless(ledger,account_api,primary,account,expected_token,privileges,desktop_name,profile,temp,work,claim,policy):
    G["require_preflight_admission"](os.environ) # hardfalse before all APIs
    need(os.name=="nt" and type(ledger) is JobLedger and threading.current_thread() is threading.main_thread() and threading.active_count()==1,"owner")
    G["validate_token"](expected_token,account[1])
    need(G["exact"](claim,"nonce token privilegeNames profileIdentitySha256 stationIdentitySha256 desktopIdentitySha256 stationDescriptorSha256 desktopDescriptorSha256 runtimeManifestSha256") and G["nonce"](claim["nonce"]) and claim["token"]==expected_token and claim["privilegeNames"]==list(privileges) and all(G["digest"](claim[k]) for k in ("profileIdentitySha256","stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256","runtimeManifestSha256")),"inputs")
    need(desktop_name=="RFStd_"+claim["nonce"]+"\\Desk_"+claim["nonce"],"inputs")
    # Future immutable reviewed policy is required; never infer from path
    # or caller-supplied hashes alone. Current preflight cannot admit it.
    need(G["exact"](policy,"pythonPath pythonSha256 sourceRoot sourcePins") and G["digest"](policy["pythonSha256"]) and set(SOURCES)<=set(policy["sourcePins"]) and len(policy["sourcePins"])<=128 and all(G["digest"](v) for v in policy["sourcePins"].values()),"inputs")
    a=account_api.a;exe=U["canonical"](Path(policy["pythonPath"]))
    source_root=U["canonical"](Path(policy["sourceRoot"]));source=U["canonical"](source_root/SOURCES[0])
    system=U["canonical"](a.system_root()).parent
    profile=U["canonical"](profile);temp=U["canonical"](temp);work=U["canonical"](work)
    need(exe==work/"runtime"/"python"/"python.exe" and source_root==work/"runtime"/"source","inputs")
    env=child_environment(os.environ,system,profile,temp)
    command=[str(exe),"-I","-S","-B",str(source),claim["nonce"]]
    raw_claim=G["canonical"](claim);need(len(raw_claim)<=CAP,"inputs")
    import _winapi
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
    handles=[];job=proc=thread=None;assigned=False;initialized=False;attr=None;natural=False;proof=None;ledger._start()
    def own(h):need(bool(h),"pipe");handles.append(h);return h
    def release(h):
        need(h in handles and close(h),"close");handles.remove(h)
    def pair():
        r,w=_winapi.CreatePipe(None,8192);return own(r),own(w)
    def inherit(h):return own(_winapi.DuplicateHandle(_winapi.GetCurrentProcess(),h,_winapi.GetCurrentProcess(),0,True,_winapi.DUPLICATE_SAME_ACCESS))
    def accounting():
        counts=ACC();need(query(job,1,C.byref(counts),C.sizeof(counts),None),"job");return counts
    def birth(fn,handle):
        t=[W.FILETIME() for _ in range(4)];need(fn(handle,*[C.byref(x) for x in t]),"identity")
        n=t[0].dwHighDateTime<<32|t[0].dwLowDateTime;need(n>0,"identity");return n
    def child_state():
        p=H();need(account_api.open_token(proc,8,C.byref(p)),"token")
        try:return account_api.token_row(p,account,privileges,expected_token["sessionId"])
        finally:need(close(p),"close")
    def image_check():
        p=C.create_unicode_buffer(32768);n=D(len(p));need(image(proc,0,p,C.byref(n)) and Path(p.value)==exe,"identity")
    stack=ExitStack()
    try:
        # Exact source bytes and executable held no write/delete until
        # actual child exit/drain and postcheck. No copied candidate.
        eh=stack.enter_context(a.held(exe,False));need(eh[2]==policy["pythonSha256"],"inputs")
        for name,digest in policy["sourcePins"].items():
            f=stack.enter_context(a.held(U["canonical"](source_root/name),False));need(f[2]==digest,"inputs")
        manifest=U["canonical"](work/"runtime-manifest.json");mh=stack.enter_context(a.held(manifest,False));need(mh[2]==claim["runtimeManifestSha256"],"inputs")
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
        need(pipeinfo(std[0],C.byref(server_flags),None,C.byref(insize),None) and server_flags.value&1 and insize.value>=len(raw_claim),"pipe")
        body=C.create_string_buffer(raw_claim);written=D();need(write(stdin_w,body,len(raw_claim),C.byref(written),None) and written.value==len(raw_claim),"pipe");release(stdin_w)
        n=C.c_size_t();init(None,1,0,C.byref(n));need(0<n.value<=65536,"attributes")
        attrs=C.create_string_buffer(n.value);attr=C.cast(attrs,P)
        need(init(attr,1,0,C.byref(n)),"attributes");initialized=True
        hlist=(H*3)(*std);need(update(attr,0,0x00020002,C.cast(hlist,P),C.sizeof(hlist),None,None),"attributes")
        si=SIEX();si.startup.cb=C.sizeof(si);si.startup.flags=0x100;si.startup.desktop=desktop_name;si.startup.stdin,si.startup.stdout,si.startup.stderr=std;si.attributes=attr
        envbuf=C.create_unicode_buffer("\0".join(f"{key}={val}" for key,val in sorted(env.items(),key=lambda kv:kv[0].casefold()))+"\0\0")
        cmd=C.create_unicode_buffer(subprocess.list2cmdline(command))
        job=createjob(None,None);need(bool(job),"job")
        limits=EXT();limits.basic.flags=0x2000|0x8;limits.basic.activeLimit=1
        need(setjob(job,9,C.byref(limits),C.sizeof(limits)),"job")
        pi=PI();flags=0x4|0x400|0x80000 # suspended, Unicode env, extended startup
        need(create(primary,str(exe),cmd,None,None,True,flags,envbuf,str(work),C.byref(si.startup),C.byref(pi)),"create")
        proc,thread=pi.process,pi.thread;need(bool(proc) and bool(thread),"create")
        need(assign(job,proc),"job");assigned=True
        for h in std:release(h)
        counts=accounting();m=B();need(counts.total==1 and counts.active==1 and member(proc,job,C.byref(m)) and m.value,"job")
        pb,tb=birth(gettimes,proc),birth(getthreadtimes,thread)
        actual_token=child_state();need(actual_token==expected_token,"token")
        def recheck():
            need(wait(proc,0)==258 and wait(thread,0)==258 and getpid(proc)==pi.pid and gettid(thread)==pi.tid and thread_owner(thread)==pi.pid and birth(gettimes,proc)==pb and birth(getthreadtimes,thread)==tb,"identity")
            image_check();need(child_state()==expected_token,"token")
            counts=accounting();m=B();need(counts.total==1 and counts.active==1 and member(proc,job,C.byref(m)) and m.value,"job")
        recheck();need(resume(thread)==1,"resume")
        deadline=time.monotonic()+DEADLINE;streams={out_r:bytearray(),err_r:bytearray()};eof=set()
        while True:
            need(time.monotonic()<deadline,"capture")
            for h,raw in streams.items():
                if h in eof:continue
                avail=D();C.set_last_error(0)
                if not peek(h,None,0,None,C.byref(avail),None):
                    need(C.get_last_error() in (109,232),"capture");eof.add(h)
                elif avail.value:
                    data,code=_winapi.ReadFile(h,min(avail.value,CAP-len(raw)+1));need(code==0 and bool(data),"capture");raw.extend(data);need(len(raw)<=CAP,"capture")
            if wait(proc,0)==0:
                counts=accounting();ex=D();need(exitcode(proc,C.byref(ex)) and ex.value==0 and counts.total==1,"drain")
                if counts.active==0 and eof==set(streams):break
            time.sleep(.02)
        natural=True
        need(not streams[err_r],"proof")
        stdout=bytes(streams[out_r]);proof=validate_proof(stdout,claim)
        need(getpid(proc)==pi.pid and birth(gettimes,proc)==pb,"identity")
        result={"childProof":proof,"actualChildToken":actual_token,"job":{"rootIdentitySha256":sha(G["canonical"]([int(pi.pid),str(pb),eh[1]])),"executableSha256":eh[2],"assignedBeforeResume":True,"rootExit":0,"totalProcesses":1,"activeProcesses":0,"naturalDrain":True,"timeout":False,"forcedTermination":False,"stdoutEof":True,"stderrEof":True},"outputs":{"stdoutSize":len(stdout),"stdoutSha256":sha(stdout),"stderrSize":0,"stderrSha256":sha(b"")}}
    finally:
        # Never mark closed from an unknown cleanup. Only our exact retained
        # process or Job may be terminated; no external process census/kill.
        drained=proc is None
        if proc is not None:
            if not natural and wait(proc,0)!=0:
                need((kill(job,125) if assigned else killroot(proc,125)),"drain")
            need(wait(proc,5000)==0,"drain")
            if assigned:need(accounting().active==0 and accounting().total==1,"drain")
            drained=True
        if initialized:delete(attr)
        for h in list(handles):release(h)
        for h in (thread,proc,job):
            if h:need(close(h),"close")
        need(drained,"drain");stack.close();ledger._close()
    need(proof is not None,"proof");return result
