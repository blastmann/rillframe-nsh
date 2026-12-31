"""Owned native capture copied from reviewed r4 recipe; no release paths."""
import ctypes, hashlib, os, shutil, subprocess, time
from pathlib import Path

def need(ok, message):
    if not ok:
        raise ValueError(message)

def capture_native_proof(argv,cwd,env,*,timeout=900,observed=False,root_observer=None):
    """Bound Windows stdout and own the full test tree before any execution.

    Do not use Popen's already-running root or a blocking reader future: a
    descendant may retain stdout even after that root exits. The suspended
    root is assigned to a private kill-on-close job before ResumeThread.
    """
    need(os.name=="nt" and type(timeout) in (int,float) and 0<timeout<=900 and type(observed) is bool,
         "Windows native capture deadline")
    need(root_observer is None or (observed is True and callable(root_observer)),"exact owned root observation")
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
        limits=ExtendedLimits();limits.BasicLimitInformation.LimitFlags=0x2000 # KILL_ON_JOB_CLOSE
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
            process,thread,pid,_=_winapi.CreateProcess(exe,subprocess.list2cmdline(argv),None,None,True,0x4|0x08000000,env,str(cwd),startup)
            # While the root is suspended, no child can escape job assignment.
            need(bool(assign(job,process)),"cannot assign suspended native root to owned job");assigned=True
            if observed:
                in_job=w.BOOL();stamp=[w.FILETIME() for _ in range(4)]
                need(member(process,job,ctypes.byref(in_job)) and in_job.value and getpid(process)==pid and pid>0 and times(process,*[ctypes.byref(t) for t in stamp]),"actual native root/job identity")
                root_pid=int(pid);creation=str(stamp[0].dwHighDateTime<<32|stamp[0].dwLowDateTime)
                need(creation!="0","native root creation unavailable")
            need(resume(thread)==1,"cannot resume owned native root")
        close(thread);thread=None
        for h in duplicates:close(h)
        duplicates.clear();close(writer);writer=None
        if observed:close(errwriter);errwriter=None
        eof=False;erreof=not observed
        while True:
            now=time.monotonic();need(now<deadline,"native regression deadline")
            if root_observer is not None and _winapi.WaitForSingleObject(process,0)!=_winapi.WAIT_OBJECT_0:
                in_job=w.BOOL();stamp=[w.FILETIME() for _ in range(4)]
                need(member(process,job,ctypes.byref(in_job)) and in_job.value and getpid(process)==root_pid and times(process,*[ctypes.byref(t) for t in stamp]) and str(stamp[0].dwHighDateTime<<32|stamp[0].dwLowDateTime)==creation,"same actual live owned root")
                root_observer(process,root_pid,creation)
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
                need(_winapi.GetExitCodeProcess(process)==0,"native regression command failed")
                if root_exit_deadline is None:root_exit_deadline=min(deadline,now+5)
                info=active()
                if eof and erreof and info.ActiveProcesses==0:
                    need(bool(raw),"native regression stdout absent")
                    if observed:
                        need(not errraw and root_pid is not None and creation is not None and 0<info.TotalProcesses<=4096,"native observed capture scope")
                        text=bytes(raw).decode("utf8")
                        result={"stdout":text,"stdoutSha256":hashlib.sha256(raw).hexdigest(),"stdoutBytes":len(raw),"stderrSha256":hashlib.sha256(errraw).hexdigest(),"stderrBytes":len(errraw),
                                "rootPid":root_pid,"rootCreation":creation,"rootExitCode":0,"jobTotalProcesses":int(info.TotalProcesses),"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False}
                        complete=True;return result
                    complete=True;return bytes(raw).decode("utf8")
                need(now<root_exit_deadline,"native root exited without full owned job and pipe drain")
            time.sleep(.01)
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
