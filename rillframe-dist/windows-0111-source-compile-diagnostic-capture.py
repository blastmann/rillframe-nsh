"""Separate source-compile diagnostic owned Job; never candidate/native admission."""
import ctypes, hashlib, os, runpy, shutil, subprocess, time
from pathlib import Path

def need(ok, message):
    if not ok:
        raise ValueError(message)

def capture_source_diagnostic(argv,cwd,env):
    """Bound Windows stdout and own the full test tree before any execution.

    Do not use Popen's already-running root or a blocking reader future: a
    descendant may retain stdout even after that root exits. The suspended
    root is assigned to a private kill-on-close job before ResumeThread.
    """
    need(os.name=="nt" and env.get("RF_SOURCE_COMPILE_DIAGNOSTIC_0111")=="true" and all(env.get(k,"false")=="false" for k in ("RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_STANDARD_USER_NATIVE_0111","RF_LINK_FORMAT_FIXTURE_0111")) and len(argv)==9 and argv[1:4]==["-I","-S","-B"] and env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("RUNNER_OS")=="Windows" and env.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and env.get("GITHUB_REF")=="refs/heads/dot/windows-0111-notice-candidate-intake" and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_RUN_ATTEMPT")=="1" and Path(argv[4])==Path(__file__).resolve().parent/"windows-0111-source-compile-diagnostic.py" and argv[5]=="--child" and Path(argv[6])==Path(__file__).resolve().parent.parent and Path(argv[7])==Path(cwd)==Path(env["RUNNER_TEMP"]).resolve()/("nsh-0111-source-compile-diagnostic-"+env["GITHUB_RUN_ID"]),"exact separate source diagnostic capture mode")
    # Repeat exact independently pinned mode admission before loading Win32.
    runpy.run_path(str(Path(__file__).resolve().parent/"windows-0111-source-compile-diagnostic.py"))["require_admission"](env)
    timeout=3600;observed=True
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
    root_pid=None;creation=None;root_exit=None;info=None;stage="setup";eof=False;erreof=False;failure=None;forced=False;post_active=None;post_total=None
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
        stage="job-create";job=create(None,None);need(bool(job),"cannot create owned native job")
        limits=ExtendedLimits();limits.BasicLimitInformation.LimitFlags=0x2000 # KILL_ON_JOB_CLOSE
        need(bool(configure(job,9,ctypes.byref(limits),ctypes.sizeof(limits))),"cannot bind owned native job limits")
        stage="pipes";reader,writer=_winapi.CreatePipe(None,0)
        if observed:errreader,errwriter=_winapi.CreatePipe(None,0)
        with open(os.devnull,"rb") as nullin,open(os.devnull,"wb") as nullout:
            stdin=inheritable(msvcrt.get_osfhandle(nullin.fileno()));stdout=inheritable(writer)
            stderr_handle=errwriter if observed else _winapi.GetStdHandle(_winapi.STD_ERROR_HANDLE)
            if stderr_handle in (None,0,-1,ctypes.c_void_p(-1).value):stderr_handle=msvcrt.get_osfhandle(nullout.fileno())
            stderr=inheritable(stderr_handle)
            startup=subprocess.STARTUPINFO(dwFlags=_winapi.STARTF_USESTDHANDLES,hStdInput=stdin,hStdOutput=stdout,hStdError=stderr,
                                           lpAttributeList={"handle_list":[stdin,stdout,stderr]})
            exe=shutil.which(argv[0],path=env.get("PATH"));need(exe is not None and Path(exe).is_absolute() and Path(exe).suffix.lower()==".exe","native executable identity")
            stage="launch";process,thread,pid,_=_winapi.CreateProcess(exe,subprocess.list2cmdline(argv),None,None,True,0x4|0x08000000,env,str(cwd),startup)
            # While the root is suspended, no child can escape job assignment.
            stage="assign";need(bool(assign(job,process)),"cannot assign suspended native root to owned job");assigned=True
            stage="root-identity"
            if observed:
                in_job=w.BOOL();stamp=[w.FILETIME() for _ in range(4)]
                need(member(process,job,ctypes.byref(in_job)) and in_job.value and getpid(process)==pid and pid>0 and times(process,*[ctypes.byref(t) for t in stamp]),"actual native root/job identity")
                root_pid=int(pid);creation=str(stamp[0].dwHighDateTime<<32|stamp[0].dwLowDateTime)
                need(creation!="0","native root creation unavailable")
            stage="resume";need(time.monotonic()<deadline and resume(thread)==1,"cannot resume owned native root")
        close(thread);thread=None
        for h in duplicates:close(h)
        duplicates.clear();close(writer);writer=None
        if observed:close(errwriter);errwriter=None
        eof=False;erreof=not observed
        while True:
            stage="deadline";now=time.monotonic();need(now<deadline,"diagnostic deadline");stage="stdout"
            if not eof:
                count=w.DWORD()
                if not peek(reader,None,0,None,ctypes.byref(count),None):
                    need(ctypes.get_last_error() in (109,232),"native stdout pipe failed");eof=True
                elif count.value:
                    chunk,code=_winapi.ReadFile(reader,min(count.value,cap-len(raw)+1,65536))
                    need(code==0 and bool(chunk),"native stdout read failed");raw.extend(chunk)
                    need(len(raw)<=cap,"native regression stdout oversized")
            stage="stderr"
            if not erreof:
                count=w.DWORD()
                if not peek(errreader,None,0,None,ctypes.byref(count),None):
                    need(ctypes.get_last_error() in (109,232),"native stderr pipe failed");erreof=True
                elif count.value:
                    chunk,code=_winapi.ReadFile(errreader,min(count.value,cap-len(errraw)+1,65536))
                    need(code==0 and bool(chunk),"native stderr read failed");errraw.extend(chunk)
                    need(len(errraw)<=cap,"native regression stderr oversized")
            stage="job-accounting";info=active()
            if _winapi.WaitForSingleObject(process,0)==_winapi.WAIT_OBJECT_0:
                root_exit=int(_winapi.GetExitCodeProcess(process))
                if eof and erreof and info.ActiveProcesses==0:
                    stage="deadline";need(time.monotonic()<deadline,"diagnostic deadline")
                    complete=True;break
            time.sleep(.01)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        failure=stage
    finally:
        # This separate diagnostic scope never accepts a forced drain. If
        # a root/descendant is still active, terminate only the already
        # assigned private Job (or exact suspended unassigned root) as
        # bounded failure cleanup. Record actual accounting after cleanup.
        if process is not None and not complete:
            if assigned:
                forced=bool(terminate(job,1))
                end=time.monotonic()+5
                while time.monotonic()<end:
                    try:
                        after=active();post_active=int(after.ActiveProcesses);post_total=int(after.TotalProcesses)
                        if post_active==0:break
                    except OSError:break
                    time.sleep(.02)
            else:
                try:_winapi.TerminateProcess(process,1);forced=True
                except OSError:pass
        close(job)
        if process is not None and not complete:_winapi.WaitForSingleObject(process,5000)
        close(thread);close(process);close(reader);close(writer);close(errreader);close(errwriter)
        for h in duplicates:close(h)
    # Private raw child stdout is consumed by the exact diagnostic parent,
    # never published by this function. No process identifiers are exported.
    status={"rootExitCode":root_exit,"rootIdentitySha256":None if root_pid is None or creation is None else hashlib.sha256(f"{root_pid}:{creation}".encode("ascii")).hexdigest(),"jobAssigned":assigned,"jobTotalProcesses":None if info is None else int(info.TotalProcesses),"jobActiveProcesses":None if info is None else int(info.ActiveProcesses),"stdoutEof":eof,"stderrEof":erreof,"naturalDrain":complete,"forcedTermination":forced,"postCleanupActiveProcesses":post_active,"postCleanupTotalProcesses":post_total,"failedStage":failure,"stdoutBytes":len(raw),"stdoutSha256":hashlib.sha256(raw).hexdigest(),"stderrBytes":len(errraw),"stderrSha256":hashlib.sha256(errraw).hexdigest()}
    return status,bytes(raw)
