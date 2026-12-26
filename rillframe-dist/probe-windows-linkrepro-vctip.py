"""Narrow hosted inert compiler-helper observation; never regulates other jobs."""
import contextlib
import os
from pathlib import Path
import stat
import struct
import time
import uuid

HELPER = "vctip.exe"
GRACE_SECONDS = 5
SIGNATURE_POLICY = "WinVerifyTrust-generic-v2-cache-only-Microsoft-CN-and-O"


def need(ok, code):
    if not ok:
        raise ValueError(code)


def eligible(role, root_exit, active_count, drain_seconds):
    return role in ("compile_entry", "compile_direct", "compile_search", "compile_default") and \
           type(root_exit) is int and root_exit == 0 and type(active_count) is int and active_count == 1 and \
           drain_seconds >= GRACE_SECONDS


def stable_job_count(before, after):
    return type(before) is int and type(after) is int and 1 <= before <= 0xffffffff and before == after


@contextlib.contextmanager
def hold_ancestors(W, parent):
    """Hold actual ordinary directory objects root-first, no share-delete."""
    import ctypes as c
    from ctypes import wintypes as w
    need(os.name == "nt", "fixture_helper_path")
    class FileId(c.Structure):
        _fields_=[("volume",c.c_ulonglong),("identifier",c.c_ubyte*16)]
    class Basic(c.Structure):
        _fields_=[("creation",c.c_longlong),("access",c.c_longlong),("write",c.c_longlong),
                  ("change",c.c_longlong),("attributes",w.DWORD)]
    class Standard(c.Structure):
        _fields_=[("allocation",c.c_longlong),("size",c.c_longlong),("links",w.DWORD),
                  ("delete_pending",c.c_ubyte),("directory",c.c_ubyte)]
    kernel=c.WinDLL("kernel32.dll",use_last_error=True,winmode=0x800)
    def bind(name,args,result):
        f=getattr(kernel,name);f.argtypes=args;f.restype=result;return f
    create=bind("CreateFileW",(w.LPCWSTR,w.DWORD,w.DWORD,w.LPVOID,w.DWORD,w.DWORD,w.HANDLE),w.HANDLE)
    query=bind("GetFileInformationByHandleEx",(w.HANDLE,c.c_int,w.LPVOID,w.DWORD),w.BOOL)
    close=bind("CloseHandle",(w.HANDLE,),w.BOOL)
    filetype=bind("GetFileType",(w.HANDLE,),w.DWORD)
    drive=bind("GetDriveTypeW",(w.LPCWSTR,),w.UINT)
    def info(handle,kind,cls):
        out=cls();need(bool(query(handle,kind,c.byref(out),c.sizeof(out))),"fixture_helper_directory")
        return out
    def identity(handle):
        f=info(handle,18,FileId);b=info(handle,0,Basic);s=info(handle,1,Standard)
        need(filetype(handle)==1 and f.volume!=0 and any(f.identifier) and
             not b.attributes&0x400 and bool(b.attributes&0x10) and bool(s.directory) and not s.delete_pending,
             "fixture_helper_directory")
        return (f.volume,bytes(f.identifier))
    def open_dir(path):
        h=create(str(path),0x81,3,None,3,0x02200000,None) # LIST_DIRECTORY|READ_ATTRIBUTES, no share-delete, open reparse
        need(h not in (None,c.c_void_p(-1).value),"fixture_helper_directory")
        return h
    parent=W["canonical_owned_name"](parent)
    need(parent.is_absolute() and drive(parent.anchor)==3,"fixture_helper_directory")
    held=[]
    try:
        for path in reversed((parent,*parent.parents)):
            named=path.lstat()
            need(stat.S_ISDIR(named.st_mode) and not getattr(named,"st_file_attributes",0)&0x400,
                 "fixture_helper_directory")
            h=open_dir(path)
            try: row=identity(h)
            except BaseException:
                close(h);raise
            held.append((path,h,row))
        def verify():
            for path,h,row in held:
                need(identity(h)==row,"fixture_helper_directory")
                i=path.lstat()
                need(stat.S_ISDIR(i.st_mode) and not getattr(i,"st_file_attributes",0)&0x400,"fixture_helper_directory")
                probe=open_dir(path)
                try:need(identity(probe)==row,"fixture_helper_directory")
                finally:close(probe)
        verify();yield verify;verify()
    finally:
        for _,h,_ in reversed(held):close(h)


def coff_object(raw):
    need(type(raw) is bytes and 60 <= len(raw) <= 1024**2, "fixture_coff_size")
    machine, sections, _, table, symbols, optional, flags = struct.unpack_from("<HHIIIHH", raw)
    need(machine == 0x8664 and 1 <= sections <= 96 and optional == 0 and not flags & 0x2000 and
         20 + 40*sections <= len(raw), "fixture_coff_header")
    need(table >= 20+40*sections and symbols > 0 and table+18*symbols+4 <= len(raw), "fixture_coff_symbols")
    for i in range(sections):
        base = 20+40*i
        size, offset = struct.unpack_from("<II", raw, base+16)
        if offset:
            need(offset >= 20+40*sections and offset+size <= len(raw), "fixture_coff_section")
    return True


def microsoft_signature(path):
    """Hosted local trust-cache observation, not complete distribution rights.

    Called only on the fixed sibling while its ordinary image is held against
    write/delete. No command, raw certificate, URL or arbitrary path output.
    """
    import ctypes as c
    from ctypes import wintypes as w
    need(os.name == "nt", "fixture_signature_platform")
    class GUID(c.Structure):
        _fields_=[("Data1",w.DWORD),("Data2",w.WORD),("Data3",w.WORD),("Data4",c.c_ubyte*8)]
    class FileInfo(c.Structure):
        _fields_=[("cbStruct",w.DWORD),("pcwszFilePath",w.LPCWSTR),("hFile",w.HANDLE),("pgKnownSubject",c.POINTER(GUID))]
    class TrustData(c.Structure):
        _fields_=[("cbStruct",w.DWORD),("pPolicyCallbackData",w.LPVOID),("pSIPClientData",w.LPVOID),
                  ("dwUIChoice",w.DWORD),("fdwRevocationChecks",w.DWORD),("dwUnionChoice",w.DWORD),
                  ("pFile",c.POINTER(FileInfo)),("dwStateAction",w.DWORD),("hWVTStateData",w.HANDLE),
                  ("pwszURLReference",w.LPCWSTR),("dwProvFlags",w.DWORD),("dwUIContext",w.DWORD),
                  ("pSignatureSettings",w.LPVOID)]
    # Only the ABI prefix through the first actual signer certificate is read.
    class ProviderCert(c.Structure):
        _fields_=[("cbStruct",w.DWORD),("pCert",w.LPVOID)]
    class ProviderSigner(c.Structure):
        _fields_=[("cbStruct",w.DWORD),("sftVerifyAsOf",w.FILETIME),("csCertChain",w.DWORD),
                  ("pasCertChain",c.POINTER(ProviderCert))]
    def bind(dll,name,args,result):
        f=getattr(dll,name);f.argtypes=args;f.restype=result;return f
    trust=c.WinDLL("wintrust.dll",winmode=0x800)
    crypt=c.WinDLL("crypt32.dll",winmode=0x800)
    verify=bind(trust,"WinVerifyTrust",(w.HWND,c.POINTER(GUID),c.POINTER(TrustData)),c.c_long)
    provider=bind(trust,"WTHelperProvDataFromStateData",(w.HANDLE,),w.LPVOID)
    signer=bind(trust,"WTHelperGetProvSignerFromChain",(w.LPVOID,w.DWORD,w.BOOL,w.DWORD),c.POINTER(ProviderSigner))
    getname=bind(crypt,"CertGetNameStringW",(w.LPVOID,w.DWORD,w.DWORD,w.LPVOID,w.LPWSTR,w.DWORD),w.DWORD)
    action=GUID.from_buffer_copy(uuid.UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le)
    item=FileInfo(c.sizeof(FileInfo),str(path),None,None)
    data=TrustData()
    data.cbStruct=c.sizeof(data);data.dwUIChoice=2;data.fdwRevocationChecks=0
    data.dwUnionChoice=1;data.pFile=c.pointer(item);data.dwStateAction=1
    # WTD_CACHE_ONLY_URL_RETRIEVAL + WTD_REVOCATION_CHECK_NONE: local trust
    # observation only, no live revocation or network completeness claim.
    data.dwProvFlags=0x1000|0x10;data.dwUIContext=0
    try:
        if verify(None,c.byref(action),c.byref(data)) != 0 or not data.hWVTStateData:return False
        prov=provider(data.hWVTStateData)
        if not prov:return False
        sg=signer(prov,0,False,0)
        if not sg or sg.contents.cbStruct<c.sizeof(ProviderSigner) or sg.contents.csCertChain<1 or not sg.contents.pasCertChain:return False
        cert=sg.contents.pasCertChain.contents
        if cert.cbStruct<c.sizeof(ProviderCert) or not cert.pCert:return False
        for oid in (b"2.5.4.3",b"2.5.4.10"):
            buf=c.create_unicode_buffer(128);attr=c.create_string_buffer(oid)
            count=getname(cert.pCert,3,0,c.cast(attr,w.LPVOID),buf,len(buf))
            if count!=len("Microsoft Corporation")+1 or buf.value!="Microsoft Corporation":return False
        return True
    finally:
        data.dwStateAction=2
        verify(None,c.byref(action),c.byref(data))


@contextlib.contextmanager
def prepare(P, W, tool_parent):
    """Retain signed image and its ordinary ancestors from prelaunch to drain."""
    path=tool_parent/HELPER
    stack=contextlib.ExitStack()
    try:
        info=path.lstat()
    except FileNotFoundError:
        yield None, "absent"
        return
    try:
        need(stat.S_ISREG(info.st_mode) and not getattr(info,"st_file_attributes",0)&1024,"fixture_helper_path")
        verify_dirs=stack.enter_context(hold_ancestors(W,tool_parent))
        actual=W["held_path"](tool_parent,path)
        need(actual==path and W["path_identity"](actual.lstat())==W["path_identity"](info),"fixture_helper_path")
        row=stack.enter_context(P["held_executable"](actual))
        if not microsoft_signature(actual):
            status="signature_refused"
            expected=None
        else:
            def verify():
                verify_dirs()
                need(P["hash_executable"](actual)==row,"fixture_helper_changed")
            verify()
            status="verified"
            expected=(actual,dict(row),verify)
    except Exception:
        status="identity_refused"
        expected=None
    if expected is None:
        stack.close()
        yield None,status
        return
    with stack:
        yield expected,status
        verify()


def drain_verified(P,W,expected,job,root,deadline,verify_output,terminate,query,before_total):
    """Return a proof row only for the sole, live, verified Microsoft helper.

    The exact Job remains held. No process enumeration outside this Job, no
    image lookup by name, no external process kill, and no PIDs/paths in output.
    """
    import ctypes as c
    from ctypes import wintypes as w
    import _winapi
    kernel=c.WinDLL("kernel32.dll",use_last_error=True,winmode=0x800)
    def bind(name,args,result):
        f=getattr(kernel,name);f.argtypes=args;f.restype=result;return f
    open_process=bind("OpenProcess",(w.DWORD,w.BOOL,w.DWORD),w.HANDLE)
    pid_of=bind("GetProcessId",(w.HANDLE,),w.DWORD)
    in_job=bind("IsProcessInJob",(w.HANDLE,w.HANDLE,c.POINTER(w.BOOL)),w.BOOL)
    image=bind("QueryFullProcessImageNameW",(w.HANDLE,w.DWORD,w.LPWSTR,c.POINTER(w.DWORD)),w.BOOL)
    times=bind("GetProcessTimes",(w.HANDLE,c.POINTER(w.FILETIME),c.POINTER(w.FILETIME),c.POINTER(w.FILETIME),c.POINTER(w.FILETIME)),w.BOOL)
    class Pids(c.Structure):
        _fields_=[("assigned",w.DWORD),("listed",w.DWORD),("ids",c.c_size_t*4)]
    class Accounting(c.Structure):
        _fields_=[(n,c.c_longlong) for n in ("TotalUserTime","TotalKernelTime","ThisPeriodTotalUserTime","ThisPeriodTotalKernelTime")]+[(n,w.DWORD) for n in ("TotalPageFaultCount","TotalProcesses","ActiveProcesses","TotalTerminatedProcesses")]
    def current_total():
        info=Accounting()
        need(bool(query(job,1,c.byref(info),c.sizeof(info),None)),"fixture_job_accounting")
        return int(info.TotalProcesses)
    def sole_pid():
        ids=Pids()
        if not query(job,3,c.byref(ids),c.sizeof(ids),None) or ids.assigned!=1 or ids.listed!=1:return None
        pid=int(ids.ids[0])
        return pid if 0<pid<=0xffffffff and pid!=pid_of(root) else None
    def creation(handle):
        a,b,d,e=w.FILETIME(),w.FILETIME(),w.FILETIME(),w.FILETIME()
        need(bool(times(handle,c.byref(a),c.byref(b),c.byref(d),c.byref(e))),"fixture_helper_times")
        return (int(a.dwHighDateTime)<<32)|int(a.dwLowDateTime)
    def matches(handle,pid,birth,path):
        member=w.BOOL()
        if time.monotonic()>=deadline or _winapi.WaitForSingleObject(handle,0)!=_winapi.WAIT_TIMEOUT or pid_of(handle)!=pid or \
           not in_job(handle,job,c.byref(member)) or not member.value or creation(handle)!=birth or sole_pid()!=pid:return False
        buf=c.create_unicode_buffer(32768);size=w.DWORD(len(buf))
        if not image(handle,0,buf,c.byref(size)) or not 0<size.value<len(buf):return False
        # Before any path lookup, require the exact expected sibling spelling
        # (Windows case-insensitive). No arbitrary image path is opened.
        found=Path(buf.value)
        if os.path.normcase(str(found))!=os.path.normcase(str(path)):return False
        return W["path_identity"](W["held_path"](path.parent,found).lstat())==W["path_identity"](path.lstat())
    if expected is None or time.monotonic()>=deadline:return None, "not_eligible"
    path,record,verify_image=expected
    need(stable_job_count(before_total,current_total()),"fixture_helper_late_member")
    verify_image()
    pid=sole_pid()
    if pid is None:return None, "not_sole"
    handle=open_process(0x1000|0x100000,False,pid) # QUERY_LIMITED_INFORMATION | SYNCHRONIZE
    if not handle:return None, "open_refused"
    try:
        birth=creation(handle)
        if birth<creation(root) or not matches(handle,pid,birth,path):return None, "image_identity_refused"
        verify_image()
        if not matches(handle,pid,birth,path):return None, "held_identity_refused"
        before=verify_output()
        if not matches(handle,pid,birth,path):return None, "image_identity_refused"
        need(stable_job_count(before_total,current_total()),"fixture_helper_late_member")
        # Only after all exact checks; root already exited zero. Kill only
        # this owned Job, never an arbitrary PID. No new success if drain
        # or output identity fails.
        need(bool(terminate(job,1)),"fixture_helper_cleanup")
        remain=max(0,int((deadline-time.monotonic())*1000))
        need(_winapi.WaitForSingleObject(handle,remain)==_winapi.WAIT_OBJECT_0,"fixture_helper_cleanup")
        need(time.monotonic()<deadline and verify_output()==before,"fixture_helper_after")
        verify_image()
        need(stable_job_count(before_total,current_total()),"fixture_helper_late_member")
        return {"mode":"verified_vctip_owned_cleanup","helperImage":record,
                "signaturePolicy":SIGNATURE_POLICY,"soleOwnedProcess":True,
                "sameCreationIdentity":True,"rootExitedZero":True,
                "ownedCleanup":True,"coffInput":before,"jobTotalProcesses":before_total,
                "jobTotalUnchanged":True}, "verified_cleanup"
    finally:
        _winapi.CloseHandle(handle)
