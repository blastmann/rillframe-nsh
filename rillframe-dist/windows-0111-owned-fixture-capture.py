"""Tiny fixture-only capture, adapted from the immutable reviewed native owner."""
import ctypes, hashlib, os, re, subprocess, time
from pathlib import Path
from contextlib import ExitStack

def need(ok, message):
    if not ok:
        raise ValueError(message)

FIXTURE_COMMANDS={"guard":"cl.exe","entry":"cl.exe","archive":"lib.exe","link":"link.exe","object-symbols":"dumpbin.exe","archive-symbols":"dumpbin.exe","imports":"dumpbin.exe"}
FIXTURE_FAILURE_STAGES=("job-create","job-configure","pipe-create","launch","job-assign","root-identity","job-observer","resume","pipe-setup","capture","deadline","stdout-read","stderr-read","root-status","job-accounting","residual-identity","drain-deadline","setup-or-cleanup-unavailable")
def fixture_diagnostic_codes(raw,errraw):
    # Only bounded MSVC-shaped diagnostic identifiers, never original text.
    codes=sorted({m.group(1).decode("ascii").upper() for stream in (raw,errraw) for m in re.finditer(rb"\b(?:error|warning)\s+((?:LNK|C|D)[0-9]{4})\b",stream,re.I)})
    return {"codes":codes[:16],"truncated":len(codes)>16}
class FixtureCaptureFailure(ValueError):
    def __init__(self,receipt):
        super().__init__("tiny fixture capture nonpass")
        self.receipt=receipt
def stderr_class(raw):
    return "EMPTY" if not raw else "MSVC_DIAGNOSTIC_CODE" if fixture_diagnostic_codes(b"",raw)["codes"] else "UNCLASSIFIED"
def fixture_failure_receipt(tag,stage,raw,errraw,root_exit,total,active,eof,erreof,assigned,termination,job_observation=None):
    need(tag in FIXTURE_COMMANDS and stage in FIXTURE_FAILURE_STAGES,"fixture failure scope")
    # A cap failure may read exactly one byte beyond the 64KiB bound.
    need(len(raw)<=65537 and len(errraw)<=65537,"fixture partial capture bound")
    return {"command":tag,"substage":stage,"rootExitCode":root_exit,"jobTotalProcesses":total,"jobActiveProcesses":active,
            "stdoutBytes":len(raw),"stdoutSha256":hashlib.sha256(raw).hexdigest(),"stderrBytes":len(errraw),"stderrSha256":hashlib.sha256(errraw).hexdigest(),
            "diagnosticCodes":fixture_diagnostic_codes(raw,errraw),"stderrClass":stderr_class(errraw),"jobObservation":job_observation,"stdoutEof":bool(eof),"stderrEof":bool(erreof),"jobAssigned":bool(assigned),"naturalDrain":False,"terminationRequired":bool(termination)}
def capture_fixture_proof(tag,argv,cwd,env,api,expected_root):
    # Only the exact tiny fixture caller supplies its already-held executable,
    # arguments and canonical own work root. No PATH fallback, producer/native
    # acceptance mode, or arbitrary additional scope.
    need(tag in FIXTURE_COMMANDS and type(argv) is list and argv and Path(argv[0]).is_absolute() and Path(argv[0]).name==FIXTURE_COMMANDS[tag] and Path(cwd).is_absolute(),"tiny fixture command identity")
    repo="blastmann/rillframe-nsh";ref="refs/heads/dot/windows-0111-notice-candidate-intake"
    exact={"RF_LINK_FORMAT_FIXTURE_0111":"true","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":repo,"GITHUB_REF":ref,"GITHUB_WORKFLOW_REF":repo+"/.github/workflows/rillframe-windows-desktop-release-r2.yml@"+ref,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1"}
    need(all(env.get(k)==v for k,v in exact.items()) and all(env.get(k,"false")=="false" for k in ("RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_STANDARD_USER_NATIVE_0111")),"tiny fixture exclusive hosted identity")
    need(type(expected_root) is str and re.fullmatch("[0-9a-f]{64}",expected_root),"tiny root expected digest")
    try:return _capture(argv,cwd,env,fixture_tag=tag,api=api,expected_root=expected_root)
    except FixtureCaptureFailure:raise
    except Exception:
        # API binding or cleanup itself failed; do not fabricate empty streams,
        # root exit, Job state, or successful cleanup from the absent result.
        raise FixtureCaptureFailure({"command":tag,"substage":"setup-or-cleanup-unavailable","rootExitCode":None,"jobTotalProcesses":None,"jobActiveProcesses":None,"stdoutBytes":None,"stdoutSha256":None,"stderrBytes":None,"stderrSha256":None,"diagnosticCodes":None,"stderrClass":None,"jobObservation":None,"stdoutEof":None,"stderrEof":None,"jobAssigned":None,"naturalDrain":False,"terminationRequired":None}) from None
MAX_MEMBERS=8;MAX_ACTIVE_SAMPLES=512
def require_before_deadline(deadline,clock=None):
    need((time.monotonic if clock is None else clock)()<deadline,"tiny absolute capture deadline")
def identity_token(pid,birth):
    need(type(pid) is int and 0<pid<=0xffffffff and type(birth) is int and 0<birth<1<<64,"tiny process identity")
    return hashlib.sha256(f"{pid}:{birth}".encode("ascii")).hexdigest()
def same_live_member(prior,current):
    need(prior==current,"tiny PID reuse or changed image")
    return True
class ActiveJobObserver:
    # Observe only this private Job's still-active residual identities. A
    # naturally exited member before sampling is NOT declared observed.
    def __init__(self,k,job,api,expected_path,expected_sha):
        from ctypes import wintypes as w
        self.job=job;self.api=api;self.expected_path=Path(expected_path);self.expected_sha=expected_sha
        self.root=None;self.entries={};self.latest=[];self.latest_unknown=0;self.samples=0;self.failed=False;self.unavailable=set();self.previous=set();self.departed=set();self.stack=ExitStack();self.h=[];self.w=w
        def bind(n,r,a):
            f=getattr(k,n);f.restype=r;f.argtypes=a;return f
        H=w.HANDLE;D=w.DWORD;B=w.BOOL;P=ctypes.c_void_p
        self.query=bind("QueryInformationJobObject",B,(H,ctypes.c_int,P,D,ctypes.POINTER(D)))
        self.open=bind("OpenProcess",H,(D,B,D));self.close_handle=bind("CloseHandle",B,(H,));self.pid=bind("GetProcessId",D,(H,))
        self.member=bind("IsProcessInJob",B,(H,H,ctypes.POINTER(B)));self.times=bind("GetProcessTimes",B,(H,*([ctypes.POINTER(w.FILETIME)]*4)))
        self.image=bind("QueryFullProcessImageNameW",B,(H,D,w.LPWSTR,ctypes.POINTER(D)));self.native_image=bind("K32GetProcessImageFileNameW",D,(H,w.LPWSTR,D));self.wait=bind("WaitForSingleObject",D,(H,D))
        class IdList(ctypes.Structure):
            _fields_=[("assigned",D),("listed",D),("pids",ctypes.c_size_t*MAX_MEMBERS)]
        self.IdList=IdList
    def birth(self,handle,pid):
        w=self.w;stamp=[w.FILETIME() for _ in range(4)];in_job=w.BOOL()
        need(self.member(handle,self.job,ctypes.byref(in_job)) and in_job.value and self.pid(handle)==pid and self.times(handle,*[ctypes.byref(t) for t in stamp]),"tiny owned member identity")
        return (int(stamp[0].dwHighDateTime)<<32)|int(stamp[0].dwLowDateTime)
    def observe(self,handle,pid,root=False):
        born=self.birth(handle,pid);b=ctypes.create_unicode_buffer(32768);n=self.w.DWORD(len(b))
        need(self.image(handle,0,b,ctypes.byref(n)) and 0<n.value<len(b) and n.value==len(b.value),"tiny owned image query")
        path=Path(b.value);need(path.is_absolute() and path.resolve(strict=True)==path,"tiny canonical member image")
        if root:need(path==self.expected_path,"tiny root image path")
        h=self.stack.enter_context(self.api.held(path,False));nt=ctypes.create_unicode_buffer(32768);backing=ctypes.create_unicode_buffer(32768)
        need(0<self.native_image(handle,nt,len(nt))<len(nt)-1 and 0<self.api.final(h[0],backing,len(backing),2)<len(backing)-1 and nt.value.casefold()==backing.value.casefold(),"tiny held image backing")
        size=self.api.file_identity(h[0],False)[3];need(type(size) is int and 0<size<=128<<20 and re.fullmatch("[0-9a-f]{64}",h[2]),"tiny image size/hash")
        n=self.w.DWORD(len(b));need(self.image(handle,0,b,ctypes.byref(n)) and Path(b.value)==path and self.birth(handle,pid)==born,"tiny member identity changed")
        role="ROOT" if root else "TOOLSET_SIBLING" if path.parent==self.expected_path.parent else "OTHER_OWNED_IMAGE"
        if root:need(h[2]==self.expected_sha,"tiny root executable hash")
        return {"identitySha256":identity_token(pid,born),"role":role,"imageSha256":h[2],"size":size}
    def bind_root(self,handle,pid,birth):
        need(self.root is None,"tiny root already bound")
        self.root=self.observe(handle,pid,True);need(self.root["identitySha256"]==identity_token(pid,birth),"tiny root birth changed")
        self.root_pid=pid
    def sample(self):
        need(self.root is not None and self.samples<MAX_ACTIVE_SAMPLES,"tiny active sample cap")
        self.samples+=1
        try:
            ids=self.IdList();need(self.query(self.job,3,ctypes.byref(ids),ctypes.sizeof(ids),None),"tiny active member list query")
            need(0<=ids.assigned==ids.listed<=MAX_MEMBERS,"tiny active member list capacity")
            pids=[int(x) for x in ids.pids[:ids.listed]];need(len(set(pids))==len(pids) and all(0<p<=0xffffffff for p in pids),"tiny active member list identities")
            current=set(pids)-{self.root_pid};need(not current&self.departed,"tiny residual PID reuse")
            self.departed.update(self.previous-current);self.previous=current
            latest=[];unknown=0
            for pid in sorted(current):
                if pid in self.entries:
                    handle,row=self.entries[pid];state=self.wait(handle,0);need(state in (0,258),"tiny residual wait")
                    if state==258:same_live_member(row["identitySha256"],identity_token(pid,self.birth(handle,pid)))
                    else:
                        # The previous sample can race natural exit. If the
                        # PID is now live again, require the exact old birth.
                        current_handle=self.open(0x1000|0x100000,False,pid)
                        if current_handle:
                            try:
                                state_now=self.wait(current_handle,0);need(state_now in (0,258),"tiny residual recheck wait")
                                if state_now==258:same_live_member(row["identitySha256"],identity_token(pid,self.birth(current_handle,pid)))
                            finally:need(bool(self.close_handle(current_handle)),"tiny residual recheck close")
                elif pid in self.unavailable:
                    unknown+=1;continue
                else:
                    need(len(self.entries)+len(self.unavailable)<MAX_MEMBERS,"tiny retained member cap")
                    handle=self.open(0x1000|0x100000,False,pid)
                    if not handle:self.unavailable.add(pid);unknown+=1;continue
                    try:
                        state=self.wait(handle,0);need(state in (0,258),"tiny new residual wait")
                        if state==0:self.unavailable.add(pid);unknown+=1;continue
                        # A live foreign/reused PID is invalid, not merely
                        # an unavailable image. Confirm Job membership first.
                        born=self.birth(handle,pid)
                        try:row=self.observe(handle,pid)
                        except Exception:
                            state=self.wait(handle,0);need(state in (0,258),"tiny residual observation recheck")
                            if state==258:same_live_member(identity_token(pid,born),identity_token(pid,self.birth(handle,pid)))
                            self.unavailable.add(pid);unknown+=1;continue
                        same_live_member(identity_token(pid,born),row["identitySha256"])
                        self.h.append(handle);self.entries[pid]=(handle,row);handle=None
                    finally:
                        if handle is not None:need(bool(self.close_handle(handle)),"tiny unknown residual close")
                latest.append(row["identitySha256"])
            self.latest=sorted(latest);self.latest_unknown=unknown
        except Exception:self.failed=True;raise
    def receipt(self):
        return {"root":self.root,"residualMembers":[row for _,row in sorted(self.entries.values(),key=lambda item:item[1]["identitySha256"])],"latestActiveIdentitySha256":self.latest,"latestUnknownCount":self.latest_unknown,"unavailableIdentityCount":len(self.unavailable),"sampleCount":self.samples,"invalidIdentity":self.failed,"allLifetimeMembersObserved":False}
    def close(self):
        ok=True
        try:
            for handle in self.h:
                try:ok=bool(self.close_handle(handle)) and ok
                except Exception:ok=False
        finally:self.stack.close()
        need(ok,"tiny residual handles close")
def _capture(argv,cwd,env,*,fixture_tag,api,expected_root):
    need(os.name=="nt" and fixture_tag in FIXTURE_COMMANDS,"tiny fixture capture deadline")
    timeout=45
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
    root_pid=None;creation=None
    stage="job-create";root_exit=None;job_total=None;job_active=None;eof=False;erreof=False;observer=None;next_sample=0.0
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
        stage="job-configure";limits=ExtendedLimits();limits.BasicLimitInformation.LimitFlags=0x2000 # KILL_ON_JOB_CLOSE
        need(bool(configure(job,9,ctypes.byref(limits),ctypes.sizeof(limits))),"cannot bind owned native job limits")
        stage="pipe-create";reader,writer=_winapi.CreatePipe(None,0)
        errreader,errwriter=_winapi.CreatePipe(None,0)
        stage="launch"
        with open(os.devnull,"rb") as nullin:
            stdin=inheritable(msvcrt.get_osfhandle(nullin.fileno()));stdout=inheritable(writer)
            stderr_handle=errwriter
            need(stderr_handle not in (None,0,-1,ctypes.c_void_p(-1).value),"tiny fixture stderr pipe identity")
            stderr=inheritable(stderr_handle)
            startup=subprocess.STARTUPINFO(dwFlags=_winapi.STARTF_USESTDHANDLES,hStdInput=stdin,hStdOutput=stdout,hStdError=stderr,
                                           lpAttributeList={"handle_list":[stdin,stdout,stderr]})
            exe=argv[0];need(exe is not None and Path(exe).is_absolute() and Path(exe).suffix.lower()==".exe","native executable identity")
            process,thread,pid,_=_winapi.CreateProcess(exe,subprocess.list2cmdline(argv),None,None,True,0x4|0x08000000,env,str(cwd),startup)
            # While the root is suspended, no child can escape job assignment.
            stage="job-assign";need(bool(assign(job,process)),"cannot assign suspended native root to owned job");assigned=True
            stage="root-identity";in_job=w.BOOL();stamp=[w.FILETIME() for _ in range(4)]
            need(member(process,job,ctypes.byref(in_job)) and in_job.value and getpid(process)==pid and pid>0 and times(process,*[ctypes.byref(t) for t in stamp]),"actual native root/job identity")
            root_pid=int(pid);creation=str(stamp[0].dwHighDateTime<<32|stamp[0].dwLowDateTime)
            need(creation!="0","native root creation unavailable")
            stage="job-observer";observer=ActiveJobObserver(kernel,job,api,exe,expected_root);observer.bind_root(process,int(pid),int(creation))
            stage="deadline";require_before_deadline(deadline)
            stage="resume";need(resume(thread)==1,"cannot resume owned native root")
        stage="pipe-setup";close(thread);thread=None
        for h in duplicates:close(h)
        duplicates.clear();close(writer);writer=None
        close(errwriter);errwriter=None
        eof=False;erreof=False
        while True:
            stage="deadline";now=time.monotonic();need(now<deadline,"native regression deadline")
            if not eof:
                stage="stdout-read";count=w.DWORD()
                if not peek(reader,None,0,None,ctypes.byref(count),None):
                    need(ctypes.get_last_error() in (109,232),"native stdout pipe failed");eof=True
                elif count.value:
                    chunk,code=_winapi.ReadFile(reader,min(count.value,cap-len(raw)+1,65536))
                    need(code==0 and bool(chunk),"native stdout read failed");raw.extend(chunk)
                    need(len(raw)<=cap,"native regression stdout oversized")
            if not erreof:
                stage="stderr-read";count=w.DWORD()
                if not peek(errreader,None,0,None,ctypes.byref(count),None):
                    need(ctypes.get_last_error() in (109,232),"native stderr pipe failed");erreof=True
                elif count.value:
                    chunk,code=_winapi.ReadFile(errreader,min(count.value,cap-len(errraw)+1,65536))
                    need(code==0 and bool(chunk),"native stderr read failed");errraw.extend(chunk)
                    need(len(errraw)<=cap,"native regression stderr oversized")
            stage="root-status"
            if _winapi.WaitForSingleObject(process,0)==_winapi.WAIT_OBJECT_0:
                root_exit=_winapi.GetExitCodeProcess(process)
                if root_exit_deadline is None:root_exit_deadline=deadline
                stage="job-accounting";info=active();job_total=int(info.TotalProcesses);job_active=int(info.ActiveProcesses)
                stage="residual-identity"
                if now>=next_sample or (info.ActiveProcesses==0 and (observer.latest or observer.latest_unknown)):
                    observer.sample();next_sample=now+.1
                if eof and erreof and info.ActiveProcesses==0 and not observer.latest and observer.latest_unknown==0:
                    stage="deadline";require_before_deadline(deadline)
                    need(root_pid is not None and creation is not None and 0<job_total<=4096,"tiny fixture capture ownership")
                    result={"stdout":bytes(raw),"stdoutSha256":hashlib.sha256(raw).hexdigest(),"stdoutBytes":len(raw),"stderrSha256":hashlib.sha256(errraw).hexdigest(),"stderrBytes":len(errraw),
                            "diagnosticCodes":fixture_diagnostic_codes(raw,errraw),"stderrClass":stderr_class(errraw),"jobObservation":observer.receipt(),"rootPid":root_pid,"rootCreation":creation,"rootExitCode":int(root_exit),"jobTotalProcesses":job_total,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False}
                    complete=True;return result
                stage="drain-deadline";need(now<root_exit_deadline,"native root exited without full owned job and pipe drain")
            time.sleep(.01)
    except Exception:
        # Failure is never a natural drain or a successful fixture command.
        # Receipt contains only actual observed partial stream hashes/counts.
        # The finally block below still owns termination and bounded wait.
        raise FixtureCaptureFailure(fixture_failure_receipt(fixture_tag,stage,raw,errraw,root_exit,job_total,job_active,eof,erreof,assigned,process is not None and not complete,observer.receipt() if observer is not None else None)) from None
    finally:
        # Always attempt every owned cleanup even if an earlier one fails.
        # An inability to establish cleanup never produces a positive result.
        cleanup_ok=True
        if process is not None and not complete:
            try:
                if assigned:terminate(job,1) # kill-on-close remains active
                else:_winapi.TerminateProcess(process,1)
            except Exception:cleanup_ok=False
        try:close(job)
        except Exception:cleanup_ok=False
        if process is not None and not complete:
            try:cleanup_ok=(_winapi.WaitForSingleObject(process,5000)==_winapi.WAIT_OBJECT_0) and cleanup_ok
            except Exception:cleanup_ok=False
        if observer is not None:
            try:observer.close()
            except Exception:cleanup_ok=False
        for handle in (thread,process,reader,writer,errreader,errwriter,*duplicates):
            try:close(handle)
            except Exception:cleanup_ok=False
        need(cleanup_ok,"tiny fixture cleanup unverified")
