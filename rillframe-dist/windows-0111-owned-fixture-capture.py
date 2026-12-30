"""Tiny fixture-only capture, adapted from the immutable reviewed native owner."""
import ctypes, hashlib, os, re, subprocess, time
from pathlib import Path

def need(ok, message):
    if not ok:
        raise ValueError(message)

FIXTURE_COMMANDS={"guard":"cl.exe","entry":"cl.exe","archive":"lib.exe","link":"link.exe","object-symbols":"dumpbin.exe","archive-symbols":"dumpbin.exe","imports":"dumpbin.exe"}
FIXTURE_FAILURE_STAGES=("job-create","job-configure","pipe-create","launch","job-assign","root-identity","resume","pipe-setup","capture","deadline","stdout-read","stderr-read","root-status","job-accounting","drain-deadline","setup-or-cleanup-unavailable")
def fixture_diagnostic_codes(raw,errraw):
    # Only bounded MSVC-shaped diagnostic identifiers, never original text.
    codes=sorted({m.group(1).decode("ascii").upper() for stream in (raw,errraw) for m in re.finditer(rb"\b(?:error|warning)\s+((?:LNK|C|D)[0-9]{4})\b",stream,re.I)})
    return {"codes":codes[:16],"truncated":len(codes)>16}
class FixtureCaptureFailure(ValueError):
    def __init__(self,receipt):
        super().__init__("tiny fixture capture nonpass")
        self.receipt=receipt
def fixture_failure_receipt(tag,stage,raw,errraw,root_exit,total,active,eof,erreof,assigned,termination):
    need(tag in FIXTURE_COMMANDS and stage in FIXTURE_FAILURE_STAGES,"fixture failure scope")
    # A cap failure may read exactly one byte beyond the 64KiB bound.
    need(len(raw)<=65537 and len(errraw)<=65537,"fixture partial capture bound")
    return {"command":tag,"substage":stage,"rootExitCode":root_exit,"jobTotalProcesses":total,"jobActiveProcesses":active,
            "stdoutBytes":len(raw),"stdoutSha256":hashlib.sha256(raw).hexdigest(),"stderrBytes":len(errraw),"stderrSha256":hashlib.sha256(errraw).hexdigest(),
            "diagnosticCodes":fixture_diagnostic_codes(raw,errraw),"stdoutEof":bool(eof),"stderrEof":bool(erreof),"jobAssigned":bool(assigned),"naturalDrain":False,"terminationRequired":bool(termination)}
def capture_fixture_proof(tag,argv,cwd,env):
    # Only the exact tiny fixture caller supplies its already-held executable,
    # arguments and canonical own work root. No PATH fallback, producer/native
    # acceptance mode, or arbitrary additional scope.
    need(tag in FIXTURE_COMMANDS and type(argv) is list and argv and Path(argv[0]).is_absolute() and Path(argv[0]).name==FIXTURE_COMMANDS[tag] and Path(cwd).is_absolute(),"tiny fixture command identity")
    repo="blastmann/rillframe-nsh";ref="refs/heads/dot/windows-0111-notice-candidate-intake"
    exact={"RF_LINK_FORMAT_FIXTURE_0111":"true","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":repo,"GITHUB_REF":ref,"GITHUB_WORKFLOW_REF":repo+"/.github/workflows/rillframe-windows-desktop-release-r2.yml@"+ref,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1"}
    need(all(env.get(k)==v for k,v in exact.items()) and all(env.get(k,"false")=="false" for k in ("RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_STANDARD_USER_NATIVE_0111")),"tiny fixture exclusive hosted identity")
    try:return _capture(argv,cwd,env,fixture_tag=tag)
    except FixtureCaptureFailure:raise
    except Exception:
        # API binding or cleanup itself failed; do not fabricate empty streams,
        # root exit, Job state, or successful cleanup from the absent result.
        raise FixtureCaptureFailure({"command":tag,"substage":"setup-or-cleanup-unavailable","rootExitCode":None,"jobTotalProcesses":None,"jobActiveProcesses":None,"stdoutBytes":None,"stdoutSha256":None,"stderrBytes":None,"stderrSha256":None,"diagnosticCodes":None,"stdoutEof":None,"stderrEof":None,"jobAssigned":None,"naturalDrain":False,"terminationRequired":None}) from None
def _capture(argv,cwd,env,*,fixture_tag):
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
    stage="job-create";root_exit=None;job_total=None;job_active=None;eof=False;erreof=False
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
                if root_exit_deadline is None:root_exit_deadline=min(deadline,now+5)
                stage="job-accounting";info=active();job_total=int(info.TotalProcesses);job_active=int(info.ActiveProcesses)
                if eof and erreof and info.ActiveProcesses==0:
                    need(root_pid is not None and creation is not None and 0<job_total<=4096,"tiny fixture capture ownership")
                    result={"stdout":bytes(raw),"stdoutSha256":hashlib.sha256(raw).hexdigest(),"stdoutBytes":len(raw),"stderrSha256":hashlib.sha256(errraw).hexdigest(),"stderrBytes":len(errraw),
                            "diagnosticCodes":fixture_diagnostic_codes(raw,errraw),"rootPid":root_pid,"rootCreation":creation,"rootExitCode":int(root_exit),"jobTotalProcesses":job_total,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False}
                    complete=True;return result
                stage="drain-deadline";need(now<root_exit_deadline,"native root exited without full owned job and pipe drain")
            time.sleep(.01)
    except Exception:
        # Failure is never a natural drain or a successful fixture command.
        # Receipt contains only actual observed partial stream hashes/counts.
        # The finally block below still owns termination and bounded wait.
        raise FixtureCaptureFailure(fixture_failure_receipt(fixture_tag,stage,raw,errraw,root_exit,job_total,job_active,eof,erreof,assigned,process is not None and not complete)) from None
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
