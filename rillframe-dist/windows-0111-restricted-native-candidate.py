"""Source-only prospective restricted candidate ABI gate. Not integrated or admitted.
No caller-supplied Boolean, fixture success, ACL receipt or token is authority.
"""
import ctypes as C, ctypes.wintypes as W, hashlib, io, json, os, re, runpy, secrets, shutil, subprocess, sys, threading, time, weakref
from contextlib import ExitStack,contextmanager,redirect_stdout,redirect_stderr
from pathlib import Path,PureWindowsPath

HERE=Path(__file__).resolve().parent
HEX=re.compile(r"[0-9a-f]{64}\Z")
DLL="nsh_platform_windows.dll"
BASELINE_PROPOSAL_SHA256=None
HOSTED_KEYS=("RF_NATIVE_0111","RF_NATIVE_BASELINE_0111","RF_NATIVE_HOST_0111","GITHUB_ACTIONS","RUNNER_ENVIRONMENT","RUNNER_OS","GITHUB_REPOSITORY","GITHUB_EVENT_NAME","GITHUB_RUN_ATTEMPT","GITHUB_REF","GITHUB_WORKFLOW_REF","RF_EXPECTED_RECIPE_SHA","GITHUB_SHA","RF_EXPECTED_RECIPE_TREE","GITHUB_RUN_ID")
CASES={"test-desktop-embed.py":("--expect-d3d11",),"test-desktop-host-r2.py":(),"test-desktop-host-r3.py":()}
def require(ok,message):
    if not ok:raise ValueError(message)
def digest(x):return type(x) is str and HEX.fullmatch(x) is not None
def require_admission():
    owner=runpy.run_path(str(HERE/"windows-0111-native-owner-admission.py"))
    require(owner["POLICY_SHA256"] is not None,"WINDOWS_0111_RESTRICTED_NATIVE_CANDIDATE_NOT_ADMITTED")
    policy=owner["require_hosted"](os.environ)
    return owner["POLICY_SHA256"],policy
def canonical(path):
    p=Path(path)
    require(p.is_absolute() and p.resolve()==p and not any(getattr(x.lstat(),"st_file_attributes",0)&0x400 or x.is_symlink() for x in (p,*p.parents)),"noncanonical candidate path")
    return p
def check_held_rows(rows,expected_roles,token_identity,mapped_readonly):
    require(digest(token_identity) and type(rows) is list and len(rows)==len(expected_roles),"access inventory")
    by={}
    for row in rows:
        require(type(row) is dict and set(row)=={"role","heldIdentitySha256","impersonationIdentitySha256","securityDescriptorSha256","accessCheckApiSuccess","accessStatus","maximumAllowedMappedAccess","readOnlyCandidate"},"access row shape")
        role=row["role"];mask=row["maximumAllowedMappedAccess"]
        require(role in expected_roles and role not in by and row["impersonationIdentitySha256"]==token_identity and digest(row["heldIdentitySha256"]) and digest(row["securityDescriptorSha256"]),"access row identity")
        require(row["accessCheckApiSuccess"] is True and row["accessStatus"] is True and row["readOnlyCandidate"] is True and mapped_readonly(mask),"candidate path not readonly")
        by[role]=row
    require(set(by)==set(expected_roles),"access inventory mismatch")
    return by
def check_child_token(parent,imp,child,api):
    for row,kind in ((parent,1),(imp,2),(child,1)):
        api["validate_token"](row,kind)
        require(api["token_candidate"](row),"restricted token state refused")
    require(parent["effectiveStateSha256"]==imp["effectiveStateSha256"]==child["effectiveStateSha256"],"actual child token differs")
    # CreateProcessAsUser may clone a primary token object. Its actual child
    # token identity is captured, not inferred from the parent token ID.
    require(digest(child["identitySha256"]),"actual child token identity missing")
    return child["identitySha256"]
def check_module(claim,observed):
    require(type(claim) is dict and set(claim)=={"candidatePath","candidateSha256","candidateIdentitySha256","runtimePath","runtimeSha256","runtimeIdentitySha256","childTokenIdentitySha256"},"module claim")
    require(type(observed) is dict and set(observed)==set(claim)|{"moduleHandle","runtimeHandle","candidateDirectoryCollision","defaultSearchSystem32Only","activationContextUnredirected"},"module observation")
    require(all(observed[k]==claim[k] for k in claim),"held module identity/path/token differs")
    require(all(digest(claim[k]) for k in claim if k.endswith("Sha256")),"module digest")
    cp=PureWindowsPath(claim["candidatePath"]);rp=PureWindowsPath(claim["runtimePath"])
    require(cp.is_absolute() and cp.name==DLL and cp.parent.name=="restricted-candidate" and rp.is_absolute() and rp.name.casefold()=="vcruntime140_1.dll" and rp.parent.name.casefold()=="system32" and ".." not in cp.parts+rp.parts,"module canonical scope")
    require(type(observed["moduleHandle"]) is int and observed["moduleHandle"]>0 and type(observed["runtimeHandle"]) is int and observed["runtimeHandle"]>0 and observed["moduleHandle"]!=observed["runtimeHandle"],"module handle invalid")
    require(observed["candidateDirectoryCollision"] is False and observed["defaultSearchSystem32Only"] is True and observed["activationContextUnredirected"] is True,"unsafe loader context")
    return observed["moduleHandle"]
def child_environment_paths(system_root,owned_profile,owned_temp):
    # One exact spelling for producer and validator. System32 is already
    # independently canonical/held; this does not expand search or accept
    # alternate environment paths, even case-only string differences.
    return {"SystemRoot":str(system_root),"WINDIR":str(system_root),"PATH":str(system_root/"System32"),"USERPROFILE":str(owned_profile),"TEMP":str(owned_temp),"TMP":str(owned_temp),"PYTHONNOUSERSITE":"1"}
def check_environment(env,system_root,owned_profile,owned_temp,*,hosted_identity=None,launch_trace=None):
    expected=child_environment_paths(system_root,owned_profile,owned_temp);paths=set(expected)
    launch_mark(launch_trace,"environment-hosted-context")
    require(hosted_identity is None or (type(hosted_identity) is dict and set(hosted_identity)==set(HOSTED_KEYS) and all(type(v) is str and v and "\0" not in v for v in hosted_identity.values())),"explicit hosted child context")
    launch_mark(launch_trace,"environment-key-inventory")
    require(type(env) is dict and set(env)==paths|(set(HOSTED_KEYS) if hosted_identity is not None else set()),"explicit child environment inventory")
    launch_mark(launch_trace,"environment-hosted-values")
    if hosted_identity is not None:require(all(env[k]==hosted_identity[k] for k in HOSTED_KEYS),"child hosted context differs from owner")
    launch_mark(launch_trace,"environment-value-shape")
    require(all(type(v) is str and v and "\0" not in v for v in env.values()),"invalid child environment")
    launch_mark(launch_trace,"environment-path-values")
    require({k:env[k] for k in paths}==expected,"child environment path mismatch")
    launch_mark(launch_trace,"environment-isolation")
    require(not owned_profile.is_relative_to(system_root) and not owned_temp.is_relative_to(system_root) and owned_profile!=owned_temp,"owned child environment isolation")


def require_fixture_capability(case,observed):
    require(case in CASES and type(observed) is dict and set(observed)=={"actualWindowsSession","actualNativeWindowCapability","actualD3dCapability","driverKind"},"native capability receipt")
    require(observed["actualWindowsSession"] is True and observed["actualNativeWindowCapability"] is True and observed["actualD3dCapability"] is True and observed["driverKind"] in ("hardware","warp","unknown"),"native capability unavailable")
    return {"nativeWindow":True,"actualD3d":True,"driverKind":observed["driverKind"],"physicalGpuAcceptance":False}
@contextmanager
def hold_fresh_access(candidate,expected_sha,api,ns):
    # This function is called only AFTER distinct prospective authorization.
    # Keep all roles/parents and restricted primary/impersonation alive through
    # the actual child lifetime. Never reuse the closed v6 observation token.
    require_admission()
    candidate=canonical(candidate)
    require(candidate.name==DLL and candidate.parent.name=="restricted-candidate" and digest(expected_sha),"candidate scope")
    runtime=canonical(api.system_root()/"vcruntime140_1.dll")
    roles=ns["role_plan"](runtime,candidate)
    parents=list(candidate.parent.parents)
    require(0<len(parents)<=16,"candidate parents bound")
    allroles={**roles,**{"candidate-ancestor-"+str(i):p for i,p in enumerate(parents)}}
    with ExitStack() as stack:
        held={role:stack.enter_context(api.held(canonical(p),role not in ("candidate-file","runtime-file"))) for role,p in allroles.items()}
        require(held["candidate-file"][2]==expected_sha and held["runtime-file"][2]==ns["RUNTIME_SHA"],"held candidate/runtime bytes differ")
        primary,imp,state,impstate=stack.enter_context(api.create_candidate_tokens())
        check_child_token(state,impstate,state,ns)
        rows=[{"role":role,"heldIdentitySha256":h[1],"impersonationIdentitySha256":impstate["identitySha256"],**api.effective_access(h[0],imp)} for role,h in held.items()]
        check_held_rows(rows,allroles,impstate["identitySha256"],ns["mapped_readonly"])
        yield primary,imp,state,impstate,held
        # Context exits revalidate physical identity/hash and close all handles.

# Explicit Windows structures for a prospective restricted suspended launch.
# No Windows API is called by import or source tests. No unrestricted fallback.
class SI(C.Structure):
    _fields_=[("cb",W.DWORD),("reserved",W.LPWSTR),("desktop",W.LPWSTR),("title",W.LPWSTR),
              *[(n,W.DWORD) for n in ("x","y","xsize","ysize","xcount","ycount","fill","flags")],
              ("show",W.WORD),("reserved2",W.WORD),("reserved3",C.c_void_p),("stdin",W.HANDLE),("stdout",W.HANDLE),("stderr",W.HANDLE)]
class SIEX(C.Structure):
    _fields_=[("startup",SI),("attributes",C.c_void_p)]
class PI(C.Structure):
    _fields_=[("process",W.HANDLE),("thread",W.HANDLE),("pid",W.DWORD),("tid",W.DWORD)]
class BASIC_LIMITS(C.Structure):
    _fields_=[("processTime",C.c_longlong),("jobTime",C.c_longlong),("flags",W.DWORD),("minWs",C.c_size_t),("maxWs",C.c_size_t),("activeLimit",W.DWORD),("affinity",C.c_size_t),("priority",W.DWORD),("scheduling",W.DWORD)]
class IO(C.Structure):
    _fields_=[(n,C.c_ulonglong) for n in ("readOps","writeOps","otherOps","readBytes","writeBytes","otherBytes")]
class EXT_LIMITS(C.Structure):
    _fields_=[("basic",BASIC_LIMITS),("io",IO),*((n,C.c_size_t) for n in ("processMemory","jobMemory","peakProcess","peakJob"))]
def api_fn(lib,name,ret,args):
    f=getattr(lib,name);f.restype=ret;f.argtypes=args;return f
class JOB_ACCOUNTING(C.Structure):
    _fields_=[(n,C.c_longlong) for n in ("userTime","kernelTime","periodUser","periodKernel")]+[(n,W.DWORD) for n in ("faults","total","active","terminated")]
# Parent-local linear resume capability. Neither JSON nor a plain dict is a
# scope; only launch_suspended registers an object after actual Win32 checks.
# The lock serializes final recheck + single resume against context closure.
_SCOPE_MINT=object()
_SCOPE_LOCK=threading.Lock()
_LIVE_SCOPES={}
_WRITER_TRANSFERRED=weakref.WeakSet()
class _LiveRestrictedChild:
    __slots__=("_creatorThread","__weakref__")
    def __init__(self,mint):
        require(mint is _SCOPE_MINT,"restricted child scope not minted by launcher")
        object.__setattr__(self,"_creatorThread",threading.current_thread())
    def __setattr__(self,name,value):
        raise ValueError("restricted scope identity immutable")
def _require_scope_owner(scope):
    # Reject foreign thread before taking the lock even if the owning thread
    # is presently blocked inside its actual bounded recheck/resume call.
    require(type(scope) is _LiveRestrictedChild and scope._creatorThread is threading.current_thread(),"foreign restricted child scope owner")

def _registered_scope(scope):
    require(type(scope) is _LiveRestrictedChild and scope in _LIVE_SCOPES,"foreign/closed restricted child scope")
    return _LIVE_SCOPES[scope]
def scope_identity(scope):
    _require_scope_owner(scope)
    with _SCOPE_LOCK:
        row=_registered_scope(scope)
        require(row["ownerThread"] is threading.current_thread() and not row["closing"],"foreign/closing scope identity")
        return {k:row[k] for k in ("pid","creation","childTokenIdentitySha256","childEffectiveStateSha256","nonce","candidateIdentitySha256","runtimeIdentitySha256","runtimeSha256")}
def _bind_scope_stage(scope,held):
    _require_scope_owner(scope)
    with _SCOPE_LOCK:
        row=_registered_scope(scope)
        require(row["mode"]=="foreign" and row["ownerThread"] is threading.current_thread() and not row["closing"] and not row["captureActive"] and not row["resumed"] and "candidateIdentitySha256" not in row,"duplicate/foreign child stage binding")
        row.update(candidateIdentitySha256=held["candidate-file"][1],runtimeIdentitySha256=held["runtime-file"][1],runtimeSha256=held["runtime-file"][2])
# Narrow pre-marker Windows startup prerequisites, baseline-only. No
# ACL changes, desktop creation/switch, privilege changes or candidate load.
STARTUP_FILES=("Lib/encodings/__init__.py","Lib/encodings/aliases.py","Lib/encodings/utf_8.py","Lib/encodings/cp1252.py","Lib/codecs.py","Lib/io.py","Lib/abc.py")
STARTUP_OPTIONAL=("python312.zip","python312._pth","python._pth","pyvenv.cfg")
PREREQ_MAX_ROWS=160
PREREQ_ROLES=("module-image","startup-file","helper-source","ancestor","window-station","desktop")
PREREQ_OUTCOMES=("PASS","DENIED","UNVERIFIED")
# No raw path, SID, descriptor, handle or private name is exported.
def prerequisite_row(role,key,*,identity=None,descriptor=None,mask=None,mandatory=None,outcome="UNVERIFIED",error=None,station_visible=None,phase=None):
    require(role in PREREQ_ROLES and digest(key),"bounded prerequisite role")
    file=role not in ("window-station","desktop")
    return {"role":role,"keySha256":key,"identitySha256":identity,"descriptorSha256":descriptor,"requestedMask":mask,"mandatoryLabelSha256":mandatory,"outcome":outcome,"win32Error":error,"stationVisible":station_visible,"phase":phase or ("complete" if outcome=="PASS" else "planned"),"restrictedOpen":False if file else None,"restrictedRead":None if role=="ancestor" or not file else False,"restrictedNativeIdentity":False if file else None,"normalizedAfterRestore":False if file else None,"handleClosed":False if file else None}
def validate_prerequisites(report,*,complete=False,module_pins=None):
    require(type(report) is dict and set(report)=={"schema","rows","tokenIntegritySha256","tokenMandatoryPolicy","tokenIdentitySha256","tokenEffectiveStateSha256","restoredThreadToken","status","tokenInitial","tokenAccess","ownedUI","stationDiagnostics"} and type(report["schema"]) is int and report["schema"]==4,"startup prerequisite report")
    require(report["status"] in ("PASS","NONPASS") and type(report["restoredThreadToken"]) is bool and all(report[k] is None or digest(report[k]) for k in ("tokenIntegritySha256","tokenIdentitySha256","tokenEffectiveStateSha256")),"startup prerequisite token")
    require(report["tokenMandatoryPolicy"] is None or type(report["tokenMandatoryPolicy"]) is int and 0<=report["tokenMandatoryPolicy"]<=3,"startup mandatory policy")
    validate_token_trace(report["tokenInitial"]);validate_token_trace(report["tokenAccess"]);validate_owned_ui(report["ownedUI"])
    rows=report["rows"];require(type(rows) is list and len(rows)<=PREREQ_MAX_ROWS,"startup prerequisite bound")
    keys=set();counts={r:0 for r in PREREQ_ROLES}
    for row in rows:
        require(type(row) is dict and set(row)==set(prerequisite_row("ancestor","a"*64)) and row["role"] in PREREQ_ROLES and digest(row["keySha256"]) and row["keySha256"] not in keys and row["outcome"] in PREREQ_OUTCOMES,"startup prerequisite unique row")
        keys.add(row["keySha256"]);counts[row["role"]]+=1
        require(all(row[k] is None or digest(row[k]) for k in ("identitySha256","descriptorSha256","mandatoryLabelSha256")) and (row["requestedMask"] is None or type(row["requestedMask"]) is int and 0<row["requestedMask"]<=0xffffffff) and (row["win32Error"] is None or type(row["win32Error"]) is int and 0<row["win32Error"]<=0xffffffff),"startup prerequisite raw row")
        require(row["phase"] in ("planned","held","dacl","mandatory-label","object-identity","station-isolation","restricted-open","restricted-read","restricted-native-id","normalized-after-restore","handle-close","complete") and (row["stationVisible"] is None or row["role"]=="window-station" and type(row["stationVisible"]) is bool),"finite startup prerequisite phase")
        checks=("restrictedOpen","restrictedNativeIdentity","normalizedAfterRestore","handleClosed")
        if row["role"] in ("window-station","desktop"):
            require(all(row[k] is None for k in (*checks,"restrictedRead")),"file witness cannot be attached to UI row")
        else:
            require(all(type(row[k]) is bool for k in checks) and (row["restrictedRead"] is None if row["role"]=="ancestor" else type(row["restrictedRead"]) is bool),"exact restricted file stages")
            require(not any(row[k] for k in checks[1:]) or row["restrictedOpen"],"same held file handle relation")
            require(row["restrictedRead"] is not True or row["restrictedOpen"],"actual restricted read requires open")
            require(not row["restrictedNativeIdentity"] or row["restrictedRead"] is not False,"native identity follows actual read")
            require(not row["normalizedAfterRestore"] or row["restrictedNativeIdentity"] and report["tokenAccess"]["restoreStage"]=="restored","normalized path only after same token restore and native identity")
            if row["outcome"]=="PASS":require(all(row[k] is True for k in checks) and row["restrictedRead"] is not False,"all actual same-handle proofs")
        if row["outcome"]=="PASS":
            require(row["phase"]=="complete" and (row["stationVisible"] is False if row["role"]=="window-station" else row["stationVisible"] is None),"startup exact noninteractive station")
            masks={"module-image":0xa0000000,"startup-file":0x80000000,"helper-source":0x80000000,"ancestor":0x1000a0,**UI_MASKS}
            require(row["requestedMask"]==masks[row["role"]],"exact startup access mask")
            require(digest(row["identitySha256"]) and digest(row["descriptorSha256"]) and type(row["requestedMask"]) is int and row["win32Error"] is None and (row["role"] in ("window-station","desktop") or digest(row["mandatoryLabelSha256"])),"startup prerequisite positive witness")
        if row["outcome"]=="DENIED":require(row["win32Error"]==5 and row["phase"]=="restricted-open" and row["restrictedOpen"] in (False,None),"exact Win32 same-token open denial")
        require(row["outcome"]=="PASS" or row["phase"]!="complete","positive startup phase cannot overclaim")
    station_rows=[r for r in rows if r["role"]=="window-station"];desk_rows=[r for r in rows if r["role"]=="desktop"]
    require(len(station_rows)<=1 and len(desk_rows)<=1 and (not desk_rows or desk_rows[0]["phase"] not in ("restricted-open","complete") or len(station_rows)==1 and station_rows[0]["stationVisible"] is False),"desktop only with noninteractive inherited station")
    if report["stationDiagnostics"] is not None:
        require(len(station_rows)==1,"station diagnostic requires exact station row")
        validate_station_diag(report["stationDiagnostics"],station_rows[0],report)
        require(report["ownedUI"]["binding"] is not None and report["ownedUI"]["binding"]["window-station"]=={"identitySha256":station_rows[0]["identitySha256"],"descriptorSha256":station_rows[0]["descriptorSha256"]},"station diagnostic bound to actual owned object")
    passed=(report["tokenInitial"]["verified"] is True and report["tokenInitial"]["restoreStage"]=="restored" and report["tokenAccess"]["verified"] is True and report["tokenAccess"]["restoreStage"]=="restored" and report["ownedUI"]["binding"] is not None and report["restoredThreadToken"] is True and all(digest(report[k]) for k in ("tokenIntegritySha256","tokenIdentitySha256","tokenEffectiveStateSha256")) and type(report["tokenMandatoryPolicy"]) is int and counts["module-image"]==78 and len(STARTUP_FILES)<=counts["startup-file"]<=len(STARTUP_FILES)+len(STARTUP_OPTIONAL) and counts["helper-source"]==8 and counts["ancestor"]>0 and counts["window-station"]==counts["desktop"]==1 and all(r["outcome"]=="PASS" for r in rows))
    if passed:
        require(ui_binding(rows)==report["ownedUI"]["binding"],"exact owned UI same-token rows")
        startup={r["keySha256"] for r in rows if r["role"]=="startup-file"}
        require({sha(n.encode("ascii")) for n in STARTUP_FILES}<=startup<={sha(n.encode("ascii")) for n in STARTUP_FILES+STARTUP_OPTIONAL},"exact startup file set")
        helpers={r["keySha256"] for r in rows if r["role"]=="helper-source"}
        require(helpers=={sha(n.encode("ascii")) for n in SOURCE_NAMES|{"windows-0111-native-owner-policy-proposal.json","windows-0111-baseline-owner-policy-proposal.json"}},"exact startup helper set")
        require({r["keySha256"] for r in rows if r["role"] in ("window-station","desktop")}=={sha(n.encode("ascii")) for n in ("window-station","desktop")},"exact UI object roles")
        if module_pins is not None:
            require({r["keySha256"]:r["identitySha256"] for r in rows if r["role"]=="module-image"}=={sha((r["base"]+"/"+r["relative"]).encode("ascii")):r["identitySha256"] for r in module_pins},"exact startup module pins")
    require((report["status"]=="PASS")==passed and (not complete or passed),"startup prerequisite result not established")
    return report
def startup_paths(exe,source_paths,module_paths,module_pins,stage,profile,temp):
    # Exact CPython 3.12 installation layout used by the immutable interpreter
    # pin. No recursive discovery; optional well-known path files only.
    base=exe.parent;files=[base/Path(r) for r in STARTUP_FILES]
    files.extend(base/n for n in STARTUP_OPTIONAL if (base/n).exists())
    require(len(module_paths)==len(module_pins)==78,"exact startup module inventory")
    groups=[("module-image",p,sha((r["base"]+"/"+r["relative"]).encode("ascii"))) for p,r in zip(module_paths,module_pins)]+[("startup-file",p,sha(p.relative_to(base).as_posix().encode("ascii"))) for p in files]+[("helper-source",p,sha(p.name.encode("ascii"))) for p in source_paths]
    ancestors={p for _,v,_key in groups for p in v.parents}|{p for v in (stage,profile,temp) for p in (v,*v.parents)}
    groups.extend(("ancestor",p,sha(str(p).casefold().encode("utf8"))) for p in sorted(ancestors,key=lambda p:str(p).casefold()))
    require(len(groups)+2<=PREREQ_MAX_ROWS and len({str(p).casefold() for _,p,_key in groups})==len(groups) and len({key for _,_,key in groups})==len(groups),"exact bounded startup filesystem inventory")
    return groups
class StartupProbeFailure(Exception):
    def __init__(self,error=None,open_denied=False):
        self.error=error if type(error) is int and 0<error<=0xffffffff else None
        self.open_denied=(open_denied is True and self.error==5)
def startup_need(ok,error=None,*,open_denied=False):
    if not ok:raise StartupProbeFailure(error,open_denied)
def startup_error():
    return C.get_last_error() or None
class StartupAPIs:
    def __init__(self,a,ns):
        self.a=a;self.ns=ns
        k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);adv=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True);u=C.WinDLL("user32.dll",winmode=0x800,use_last_error=True)
        H=W.HANDLE;D=W.DWORD;B=W.BOOL;P=C.c_void_p
        self.thread=api_fn(k,"GetCurrentThread",H,[])
        self.tid=api_fn(k,"GetCurrentThreadId",D,[])
        self.process_session=api_fn(k,"ProcessIdToSessionId",B,[D,C.POINTER(D)])
        self.open_thread=api_fn(adv,"OpenThreadToken",B,[H,D,B,C.POINTER(H)])
        self.set_thread_token=api_fn(adv,"SetThreadToken",B,[C.POINTER(H),H])
        self.revert=api_fn(adv,"RevertToSelf",B,[])
        self.station=api_fn(u,"GetProcessWindowStation",H,[])
        self.desktop=api_fn(u,"GetThreadDesktop",H,[D])
        self.ui_info=api_fn(u,"GetUserObjectInformationW",B,[H,C.c_int,P,D,C.POINTER(D)])
        self.ui_security=api_fn(u,"GetUserObjectSecurity",B,[H,C.POINTER(D),P,D,C.POINTER(D)])
        self.open_station=api_fn(u,"OpenWindowStationW",H,[W.LPCWSTR,B,D])
        self.open_desktop=api_fn(u,"OpenDesktopW",H,[W.LPCWSTR,D,B,D])
        self.close_station=api_fn(u,"CloseWindowStation",B,[H])
        self.close_desktop=api_fn(u,"CloseDesktop",B,[H])
        self.create_station=api_fn(u,"CreateWindowStationW",H,[W.LPCWSTR,D,D,C.POINTER(UI_SECURITY_ATTRIBUTES)])
        self.create_desktop=api_fn(u,"CreateDesktopW",H,[W.LPCWSTR,W.LPCWSTR,P,D,D,C.POINTER(UI_SECURITY_ATTRIBUTES)])
        self.set_station=api_fn(u,"SetProcessWindowStation",B,[H])
        self.set_desktop=api_fn(u,"SetThreadDesktop",B,[H])
        self.sid_text=api_fn(adv,"ConvertSidToStringSidW",B,[P,C.POINTER(P)])
        self.sddl=api_fn(adv,"ConvertStringSecurityDescriptorToSecurityDescriptorW",B,[W.LPCWSTR,D,C.POINTER(P),C.POINTER(D)])
        self.sd_dacl=api_fn(adv,"GetSecurityDescriptorDacl",B,[P,C.POINTER(B),C.POINTER(P),C.POINTER(B)])
        self.sd_control=api_fn(adv,"GetSecurityDescriptorControl",B,[P,C.POINTER(W.WORD),C.POINTER(D)])
        self.handle_flags=api_fn(k,"GetHandleInformation",B,[H,C.POINTER(D)])

    def no_thread_token(self):
        h=W.HANDLE();C.set_last_error(0)
        if self.open_thread(self.thread(),8,True,C.byref(h)):
            startup_need(self.a.close(h));raise StartupProbeFailure()
        startup_need(startup_error()==1008,startup_error())
    @contextmanager
    def same_impersonation(self,imp,expected,trace):
        # Snapshot only expected SID/LUID identities as the parent. The
        # restricted thread uses GetTokenInformation, not new LSA lookups.
        trace["stage"]="expected-identities"
        with self.a.known_sid("S-1-5-32-544") as admin,self.a.known_sid("S-1-5-32-545") as users:
            admin_hash=self.a.sid_hash(admin);users_hash=self.a.sid_hash(users);dangerous=self.a.dangerous_ids()
        trace["stage"]="preexisting-thread-token"
        try:
            self.no_thread_token();trace["stage"]="set-thread-token"
            C.set_last_error(0);startup_need(self.set_thread_token(None,imp),startup_error())
        except StartupProbeFailure as e:
            trace["errorCode"]=e.error;raise
        trace["assigned"]=True
        try:
            trace["stage"]="actual-thread-token"
            h=W.HANDLE();C.set_last_error(0);startup_need(self.open_thread(self.thread(),8,True,C.byref(h)),startup_error())
            try:
                trace["stage"]="exact-token-state"
                actual=self.a.token_state(h,admin_hash,users_hash,dangerous)
                startup_need(actual==expected)
            finally:startup_need(self.a.close(h))
            trace["stage"]="verified";trace["verified"]=True
            yield
        except StartupProbeFailure as e:
            trace["errorCode"]=e.error;raise
        finally:
            trace["restoreStage"]="revert"
            try:
                C.set_last_error(0);startup_need(self.revert(),startup_error())
                trace["restoreStage"]="no-thread-token";self.no_thread_token()
                trace["restoreStage"]="restored"
            except StartupProbeFailure as e:
                trace["restoreErrorCode"]=e.error;raise
    def token_integrity(self,token):
        buf=self.a.token_info(token,25);startup_need(len(buf)>=C.sizeof(self.ns["SID_ATTR"]))
        row=self.ns["SID_ATTR"].from_buffer(buf);sid=self.a.sid_hash(row.sid)
        policy=self.a.token_info(token,27);startup_need(len(policy)==4 and W.DWORD.from_buffer(policy).value<=3)
        return sid,int(W.DWORD.from_buffer(policy).value)
    def descriptor(self,handle,flags,object_type=1):
        sd=C.c_void_p();err=self.a.security(handle,object_type,flags,None,None,None,None,C.byref(sd))
        startup_need(err==0 and bool(sd),err if err else None)
        try:
            n=self.a.sdlen(sd);startup_need(self.a.validsd(sd) and 0<n<=65536)
            return sha(C.string_at(sd,n))
        finally:startup_need(self.a.free(sd) is None)
    def restricted_file_open(self,path,directory,mask):
        C.set_last_error(0);h=self.a.open(str(path),mask,1,None,3,0x200000|(0x2000000 if directory else 0),None)
        startup_need(h not in (None,C.c_void_p(-1).value),startup_error(),open_denied=True)
        return h
    def restricted_file_read(self,h):
        b=C.create_string_buffer(1);got=W.DWORD();C.set_last_error(0)
        startup_need(self.a.read(h,b,1,C.byref(got),None) and got.value==1,startup_error())
    def restricted_file_identity(self,h,held,directory):
        # Same real opened handle, actual physical native identity. No extra
        # normalized DOS path resolution while restricted.
        C.set_last_error(0)
        try:actual=self.ns["canonical_hash"](self.a.file_identity(h,directory))
        except self.ns["Stop"]:raise StartupProbeFailure(startup_error()) from None
        startup_need(actual==held[1])
    def normalized_file_after_restore(self,h,path,held,directory):
        # This is the SAME restricted-open handle, not a reopened path.
        # Parent canonical ancestors/bytes remain held and rechecked.
        self.no_thread_token()
        buf=C.create_unicode_buffer(32768);C.set_last_error(0)
        startup_need(0<self.a.final(h,buf,len(buf),0)<len(buf) and buf.value.casefold()==(chr(92)*2+"?"+chr(92)+str(path)).casefold(),startup_error())
        self.restricted_file_identity(h,held,directory)
    def close_restricted_file(self,h):
        C.set_last_error(0);startup_need(self.a.close(h),startup_error())
    def ui_name(self,h,kind):
        n=W.DWORD();buf=C.create_unicode_buffer(256);C.set_last_error(0)
        startup_need(self.ui_info(h,kind,buf,C.sizeof(buf),C.byref(n)) and 0<n.value<=C.sizeof(buf) and 0<len(buf.value)<256,startup_error())
        return buf.value
    def ui_snapshot(self,role):
        h=self.station() if role=="window-station" else self.desktop(self.tid())
        return self.ui_handle_snapshot(role,h)
    def ui_handle_snapshot(self,role,h):
        startup_need(bool(h),startup_error())
        name=self.ui_name(h,2);kind=self.ui_name(h,3)
        startup_need(kind.casefold()==("windowstation" if role=="window-station" else "desktop"))
        flags=None
        if role=="window-station":
            data=(W.DWORD*3)();n=W.DWORD();C.set_last_error(0)
            startup_need(self.ui_info(h,1,data,C.sizeof(data),C.byref(n)) and n.value==C.sizeof(data),startup_error())
            flags=int(data[2])
        return h,name,kind,flags
    def ui_dacl(self,h):
        flags=W.DWORD(7);n=W.DWORD();C.set_last_error(0)
        ok=self.ui_security(h,C.byref(flags),None,0,C.byref(n));err=startup_error()
        startup_need(not ok and err==122 and 0<n.value<=65536,err)
        buf=C.create_string_buffer(n.value);C.set_last_error(0)
        startup_need(self.ui_security(h,C.byref(flags),buf,len(buf),C.byref(n)) and 0<n.value<=len(buf) and self.a.validsd(buf),startup_error())
        return buf
    def ui_open(self,role,snapshot,mask,descriptor):
        h,name,kind,flags=snapshot
        C.set_last_error(0)
        actual=self.open_station(name,False,mask) if role=="window-station" else self.open_desktop(name,0,False,mask)
        startup_need(bool(actual),startup_error(),open_denied=True)
        try:
            startup_need(self.ui_name(actual,2)==name and self.ui_name(actual,3)==kind and sha(bytes(self.ui_dacl(actual)))==descriptor)
        finally:startup_need((self.close_station if role=="window-station" else self.close_desktop)(actual))
        startup_need(self.ui_snapshot(role)==snapshot)
    def station_sessions(self,primary,imp):
        def session(token):
            buf=self.a.token_info(token,12);startup_need(len(buf)==4)
            return int(W.DWORD.from_buffer(buf).value)
        with self.a.current_token(query_only=True) as parent:
            result={"parent":session(parent),"primary":session(primary),"impersonation":session(imp)}
        value=W.DWORD();C.set_last_error(0)
        startup_need(self.process_session(os.getpid(),C.byref(value)),startup_error())
        result["process"]=int(value.value)
        return result
    def station_dacl_access(self,descriptor,imp,mask):
        # Documented noninteractive generic mapping; this is DACL AccessCheck,
        # not the actual OpenWindowStation or an independent trust decision.
        mapping=self.ns["MAPPING"](0x20103,0x2000c,0x20060,0xf016f)
        size=W.DWORD(16384);priv=C.create_string_buffer(size.value);allowed=W.DWORD();status=W.BOOL()
        C.set_last_error(0);ok=bool(self.a.access(descriptor,imp,mask,C.byref(mapping),priv,C.byref(size),C.byref(allowed),C.byref(status)))
        err=startup_error() if not ok else None
        return {"requestedMask":mask,"apiSuccess":ok,"accessStatus":bool(status.value) if ok else None,"grantedMask":int(allowed.value) if ok else None,"win32Error":err}
    def station_open_diagnostic(self,snapshot,descriptor_sha,mask):
        # No operational use of a diagnostic handle, regardless of granted
        # rights; exact owned nonce name, no inheritance, no fallback.
        require(mask in STATION_MATRIX_MASKS and self.station()==snapshot[0] and not snapshot[3]&1,"owned noninteractive station diagnostic only")
        row=station_open_row(mask)
        C.set_last_error(0);h=self.open_station(snapshot[1],False,mask)
        if not h:
            row["openErrorCode"]=startup_error();row["openStatus"]="DENIED" if row["openErrorCode"]==5 else "UNVERIFIED"
            return row
        row["openStatus"]="OPENED"
        # Never close a borrowed current station/desktop handle if an
        # impossible alias is returned; such a row is not a complete probe.
        if h in (snapshot[0],self.desktop(self.tid())):return row
        row["ownedHandle"]=True
        try:
            # Only probe metadata when the requested mask explicitly allows
            # it, or MAXIMUM_ALLOWED (which may still deny the metadata).
            if mask&2 or mask==0x02000000:
                try:row["identityMatched"]=self.ui_handle_snapshot("window-station",h)[1:]==snapshot[1:]
                except StartupProbeFailure as e:row["identityErrorCode"]=e.error
            if mask&0x20000 or mask==0x02000000:
                try:row["descriptorMatched"]=sha(bytes(self.ui_dacl(h)))==descriptor_sha
                except StartupProbeFailure as e:row["descriptorErrorCode"]=e.error
        finally:
            C.set_last_error(0);row["closed"]=bool(self.close_station(h));row["closeErrorCode"]=startup_error() if not row["closed"] else None
        require(self.station()==snapshot[0],"station diagnostic changed owner UI")
        return row
# Only the existing dedicated GitHub-hosted owner can create these two new
# noninteractive objects. No owner/group/DACL/mandatory-label edits on any
# existing object, no interactive desktop open or switch outside this process.
# Microsoft noninteractive GENERIC_ALL *specific* station rights:
# ENUMDESKTOPS | READATTRIBUTES | ACCESSCLIPBOARD | CREATEDESKTOP |
# ACCESSGLOBALATOMS | EXITWINDOWS | ENUMERATE. READ_CONTROL is for this
# held descriptor proof; no READSCREEN, WRITEATTRIBUTES, WRITE_DAC/OWNER.
UI_MASKS={"window-station":0x20000|0x1|0x2|0x4|0x8|0x20|0x40|0x100,"desktop":0x201ff}
# Diagnostic-only ordered masks, on the already owned nonce station after
# its full 0x2016f actual open was denied. No row can substitute launch proof.
STATION_MATRIX_MASKS=(1,2,4,8,0x20,0x40,0x100,0x20000,0x20103,0x20123,0x02000000,UI_MASKS["window-station"])
STATION_ACCESSCHECK_MASKS=(UI_MASKS["window-station"],0x02000000)
def station_open_row(mask):
    require(type(mask) is int and mask in STATION_MATRIX_MASKS,"exact station diagnostic mask")
    return {"requestedMask":mask,"openStatus":"UNVERIFIED","openErrorCode":None,"ownedHandle":False,"identityMatched":None,"identityErrorCode":None,"descriptorMatched":None,"descriptorErrorCode":None,"closed":False,"closeErrorCode":None}
def station_diag_empty(row,impstate):
    return {"schema":1,"diagnosticOnly":True,"childLaunchAuthorized":False,"stationIdentitySha256":row["identitySha256"],"stationDescriptorSha256":row["descriptorSha256"],"tokenIdentitySha256":impstate["identitySha256"],"tokenEffectiveStateSha256":impstate["effectiveStateSha256"],"sessionIds":None,"sessionMatch":None,"mandatoryLabelSha256":None,"mandatoryLabelErrorCode":None,"accessChecks":[],"opens":[],"status":"PARTIAL"}
def validate_station_diag(value,station,report):
    require(type(value) is dict and set(value)==set(station_diag_empty(station,{"identitySha256":report["tokenIdentitySha256"],"effectiveStateSha256":report["tokenEffectiveStateSha256"]})) and type(value["schema"]) is int and value["schema"]==1 and value["diagnosticOnly"] is True and value["childLaunchAuthorized"] is False and value["status"] in ("PARTIAL","COMPLETE"),"station diagnostic scope")
    require(station["role"]=="window-station" and station["stationVisible"] is False and station["requestedMask"]==UI_MASKS["window-station"] and station["outcome"]=="DENIED" and station["win32Error"]==5,"station diagnostic only after original full denial")
    require(value["stationIdentitySha256"]==station["identitySha256"] and value["stationDescriptorSha256"]==station["descriptorSha256"] and value["tokenIdentitySha256"]==report["tokenIdentitySha256"] and value["tokenEffectiveStateSha256"]==report["tokenEffectiveStateSha256"] and all(digest(value[k]) for k in ("stationIdentitySha256","stationDescriptorSha256","tokenIdentitySha256","tokenEffectiveStateSha256")),"station diagnostic actual held identity")
    sessions=value["sessionIds"]
    if sessions is None:require(value["sessionMatch"] is None,"unobserved station sessions")
    else:require(type(sessions) is dict and set(sessions)=={"parent","primary","impersonation","process"} and all(type(v) is int and 0<=v<2**32 for v in sessions.values()) and type(value["sessionMatch"]) is bool and value["sessionMatch"]==(len(set(sessions.values()))==1),"actual station session match")
    err=lambda v:v is None or type(v) is int and 0<v<2**32
    require(value["mandatoryLabelSha256"] is None or digest(value["mandatoryLabelSha256"]),"station mandatory label digest")
    require(err(value["mandatoryLabelErrorCode"]) and (value["mandatoryLabelSha256"] is None or value["mandatoryLabelErrorCode"] is None),"station mandatory label result")
    ac=value["accessChecks"];opens=value["opens"]
    require(type(ac) is list and len(ac)<=len(STATION_ACCESSCHECK_MASKS) and type(opens) is list and len(opens)<=len(STATION_MATRIX_MASKS),"bounded station matrix")
    require([r["requestedMask"] for r in ac]==list(STATION_ACCESSCHECK_MASKS[:len(ac)]) and [r["requestedMask"] for r in opens]==list(STATION_MATRIX_MASKS[:len(opens)]),"exact ordered no-repeat station masks")
    require(not (ac or opens) or value["sessionMatch"] is True,"station probes only same observed session")
    require(not opens or len(ac)==len(STATION_ACCESSCHECK_MASKS),"station opens only after exact DACL diagnostic rows")
    for r in ac:
        require(type(r) is dict and set(r)=={"requestedMask","apiSuccess","accessStatus","grantedMask","win32Error"} and type(r["requestedMask"]) is int and type(r["apiSuccess"]) is bool and err(r["win32Error"]),"station DACL AccessCheck row")
        if r["apiSuccess"]:require(type(r["accessStatus"]) is bool and type(r["grantedMask"]) is int and 0<=r["grantedMask"]<2**32 and r["win32Error"] is None,"actual DACL decision")
        else:require(r["accessStatus"] is None and r["grantedMask"] is None,"no forged DACL decision")
    for r in opens:
        require(type(r) is dict and set(r)==set(station_open_row(r["requestedMask"])) and r["openStatus"] in ("OPENED","DENIED","UNVERIFIED") and all(type(r[k]) is bool for k in ("ownedHandle","closed")) and all(r[k] is None or type(r[k]) is bool for k in ("identityMatched","descriptorMatched")) and all(err(r[k]) for k in ("openErrorCode","identityErrorCode","descriptorErrorCode","closeErrorCode")),"station diagnostic open result")
        if r["openStatus"]=="OPENED":
            require(r["openErrorCode"] is None and (not r["closed"] or r["ownedHandle"]) and (not r["closed"] or r["closeErrorCode"] is None),"owned diagnostic handle lifecycle")
            require(all(r[k] is None or r[e] is None for k,e in (("identityMatched","identityErrorCode"),("descriptorMatched","descriptorErrorCode"))),"actual observed metadata cannot have API error")
            require(r["ownedHandle"] or all(r[k] is None for k in ("identityMatched","identityErrorCode","descriptorMatched","descriptorErrorCode","closeErrorCode")),"borrowed alias no metadata or close")
            require((r["requestedMask"]&2 or r["requestedMask"]==0x02000000) or r["identityMatched"] is None and r["identityErrorCode"] is None,"identity query only with documented diagnostic mask")
            require((r["requestedMask"]&0x20000 or r["requestedMask"]==0x02000000) or r["descriptorMatched"] is None and r["descriptorErrorCode"] is None,"descriptor read only with documented diagnostic mask")
        else:require(not r["ownedHandle"] and not r["closed"] and all(r[k] is None for k in ("identityMatched","descriptorMatched","identityErrorCode","descriptorErrorCode","closeErrorCode")) and ((r["openStatus"]=="DENIED")== (r["openErrorCode"]==5)),"failed station open cannot be used")
    complete=(value["sessionMatch"] is True and len(ac)==len(STATION_ACCESSCHECK_MASKS) and len(opens)==len(STATION_MATRIX_MASKS) and all(r["openStatus"]!="OPENED" or r["ownedHandle"] and r["closed"] and r["identityMatched"] is not False and r["descriptorMatched"] is not False for r in opens))
    require((value["status"]=="COMPLETE")==complete,"station matrix complete only actual observed probes")
    return value
def run_station_matrix(probe,imp,snapshot,descriptor,diag,deadline):
    if diag["sessionMatch"] is not True:return
    require(sha(bytes(descriptor))==diag["stationDescriptorSha256"] and probe.station()==snapshot[0] and not snapshot[3]&1,"same held nonce station diagnostic")
    for mask in STATION_ACCESSCHECK_MASKS:
        if time.monotonic()>=deadline:return
        diag["accessChecks"].append(probe.station_dacl_access(descriptor,imp,mask))
    for mask in STATION_MATRIX_MASKS:
        if time.monotonic()>=deadline:return
        r=probe.station_open_diagnostic(snapshot,diag["stationDescriptorSha256"],mask);diag["opens"].append(r)
        # Do not proceed if we cannot prove the returned diagnostic handle
        # closed (or an impossible borrowed/current handle alias).
        if r["openStatus"]=="OPENED" and not (r["ownedHandle"] and r["closed"] and r["identityMatched"] is not False and r["descriptorMatched"] is not False):return
    diag["status"]="COMPLETE"

class UI_SECURITY_ATTRIBUTES(C.Structure):
    _fields_=[("length",W.DWORD),("descriptor",C.c_void_p),("inherit",W.BOOL)]
def station_names(nonce):
    require(type(nonce) is str and NONCE_RE.fullmatch(nonce),"owned UI nonce")
    return "rf0111-"+nonce,"baseline-"+nonce
def exact_ui_sddl(user,role):
    require(type(user) is str and re.fullmatch(r"S-1-(?:[0-9]+-){1,14}[0-9]+",user) and user!="S-1-5-32-545" and role in UI_MASKS,"exact owner user SID")
    mask=UI_MASKS[role]
    return "D:P(A;;0x%08x;;;%s)(A;;0x%08x;;;BU)"%(mask,user,mask)
def empty_token_trace():
    return {"stage":"not-run","assigned":False,"verified":False,"errorCode":None,"restoreStage":"not-run","restoreErrorCode":None}
def validate_token_trace(t):
    require(type(t) is dict and set(t)==set(empty_token_trace()) and t["stage"] in ("not-run","expected-identities","preexisting-thread-token","set-thread-token","actual-thread-token","exact-token-state","verified") and t["restoreStage"] in ("not-run","revert","no-thread-token","restored") and type(t["assigned"]) is bool and type(t["verified"]) is bool and all(t[k] is None or type(t[k]) is int and 0<t[k]<=0xffffffff for k in ("errorCode","restoreErrorCode")),"finite token diagnostic")
    require(not t["verified"] or t["assigned"] and t["stage"]=="verified","actual token verification")
    require((t["restoreStage"]!="not-run")==t["assigned"] and (t["restoreStage"]!="restored" or t["restoreErrorCode"] is None),"token restoration diagnostic")
    return t
def ui_binding(rows):
    out={}
    for r in rows:
        role=r["role"]
        if role not in UI_MASKS:continue
        require(role not in out and digest(r["identitySha256"]) and digest(r["descriptorSha256"]) and r["requestedMask"]==UI_MASKS[role] and r["outcome"]=="PASS" and (role!="window-station" or r["stationVisible"] is False),"exact owned UI prerequisite")
        out[role]={"identitySha256":r["identitySha256"],"descriptorSha256":r["descriptorSha256"]}
    require(set(out)==set(UI_MASKS),"exact owned UI proof")
    return out
def validate_ui_binding(value):
    require(type(value) is dict and set(value)==set(UI_MASKS) and all(type(r) is dict and set(r)=={"identitySha256","descriptorSha256"} and all(digest(v) for v in r.values()) for r in value.values()),"exact owned UI binding")
    return value
def snapshot_binding(probe):
    result={}
    for role in UI_MASKS:
        snap=probe.ui_snapshot(role)
        require(role!="window-station" or not snap[3]&1,"owned station must be noninteractive")
        result[role]={"identitySha256":sha(canonical_json(list(snap[1:]))),"descriptorSha256":sha(bytes(probe.ui_dacl(snap[0])))}
    return validate_ui_binding(result)
def empty_owned_ui():
    return {"stage":"not-run","errorCode":None,"originalStationIdentitySha256":None,"originalDesktopIdentitySha256":None,"originalStationDescriptorSha256":None,"originalDesktopDescriptorSha256":None,"originalStationVisible":None,"stationDaclVerified":False,"desktopDaclVerified":False,"originalRestored":False,"stationClosed":False,"desktopClosed":False,"childStarted":False,"childDrained":False,"binding":None}
def validate_owned_ui(row,complete=False):
    require(type(row) is dict and set(row)==set(empty_owned_ui()) and row["stage"] in ("not-run","original-identity","exact-user-dacl","create-station","station-identity","switch-station","create-desktop","desktop-identity","owned-active","restore-original","job-drain-unverified","close-owned","complete") and (row["errorCode"] is None or type(row["errorCode"]) is int and 0<row["errorCode"]<=0xffffffff),"finite owned UI evidence")
    require(all(row[k] is None or digest(row[k]) for k in ("originalStationIdentitySha256","originalDesktopIdentitySha256","originalStationDescriptorSha256","originalDesktopDescriptorSha256")) and (row["originalStationVisible"] is None or type(row["originalStationVisible"]) is bool) and all(type(row[k]) is bool for k in ("stationDaclVerified","desktopDaclVerified","originalRestored","stationClosed","desktopClosed","childStarted","childDrained")),"owned UI evidence shape")
    if row["binding"] is not None:validate_ui_binding(row["binding"]);require(row["stationDaclVerified"] and row["desktopDaclVerified"],"owned UI exact two DACLs")
    require(not row["stationClosed"] or row["originalRestored"],"station closed only after restoration")
    require(not row["desktopClosed"] or row["originalRestored"],"desktop closed only after restoration")
    require(not row["childDrained"] or row["childStarted"],"owned child drain relation")
    require(not row["childStarted"] or row["childDrained"] or not row["stationClosed"] and not row["desktopClosed"],"owned UI retained until actual child drain")
    done=row["stage"]=="complete" and row["errorCode"] is None and all(row[k] is True for k in ("stationDaclVerified","desktopDaclVerified","originalRestored","stationClosed","desktopClosed")) and digest(row["originalStationIdentitySha256"]) and digest(row["originalDesktopIdentitySha256"]) and digest(row["originalStationDescriptorSha256"]) and digest(row["originalDesktopDescriptorSha256"]) and type(row["originalStationVisible"]) is bool and row["binding"] is not None
    require(not complete or done,"owned UI natural restoration required")
    return row
def token_user(probe,token):
    buf=probe.a.token_info(token,1);startup_need(len(buf)>=C.sizeof(probe.ns["SID_ATTR"]))
    row=probe.ns["SID_ATTR"].from_buffer(buf);sid_hash=probe.a.sid_hash(row.sid)
    text=C.c_void_p();C.set_last_error(0);startup_need(probe.sid_text(row.sid,C.byref(text)) and bool(text),startup_error())
    try:
        value=C.wstring_at(text);startup_need(len(value)<=184 and re.fullmatch(r"S-1-(?:[0-9]+-){1,14}[0-9]+",value) is not None)
        return value,sid_hash
    finally:startup_need(probe.a.free(text) is None)
def protected_dacl_bytes(probe,descriptor):
    present=W.BOOL();defaulted=W.BOOL();acl=C.c_void_p();control=W.WORD();revision=W.DWORD()
    startup_need(probe.sd_control(descriptor,C.byref(control),C.byref(revision)) and control.value&0x1000)
    startup_need(probe.sd_dacl(descriptor,C.byref(present),C.byref(acl),C.byref(defaulted)) and present.value and acl.value and not defaulted.value)
    header=C.string_at(acl,8);size=int.from_bytes(header[2:4],"little");count=int.from_bytes(header[4:6],"little")
    startup_need(8<size<=512 and count==2)
    return C.string_at(acl,size)
@contextmanager
def owned_security(probe,user,role):
    sd=C.c_void_p();size=W.DWORD();C.set_last_error(0)
    startup_need(probe.sddl(exact_ui_sddl(user,role),1,C.byref(sd),C.byref(size)) and bool(sd) and 0<size.value<=2048,startup_error())
    try:
        expected=protected_dacl_bytes(probe,sd)
        attrs=UI_SECURITY_ATTRIBUTES(C.sizeof(UI_SECURITY_ATTRIBUTES),sd,False)
        yield attrs,expected
    finally:startup_need(probe.a.free(sd) is None)
_UI_MINT=object()
_LIVE_UI=weakref.WeakKeyDictionary()
class OwnedUI:
    __slots__=("__weakref__",)
    def __init__(self,mint):
        require(mint is _UI_MINT,"owned UI context only")
    def live_row(self):
        r=_LIVE_UI.get(self)
        require(r is not None and r["owner"] is threading.current_thread(),"closed or foreign owned UI")
        return r
    def checked_name(self):
        r=self.live_row();probe=r["probe"];names=station_names(r["nonce"])
        require(probe.station()==r["station"] and probe.desktop(probe.tid())==r["desktop"] and probe.ui_name(r["station"],2)==names[0] and probe.ui_name(r["desktop"],2)==names[1] and snapshot_binding(probe)==r["binding"],"owned UI identity changed")
        return names[0]+chr(92)+names[1]
    def binding(self):
        r=self.live_row();self.checked_name()
        return exact_json(canonical_json(r["binding"]))
@contextmanager
def owned_noninteractive_ui(probe,primary,imp,impstate,nonce,trace,token_trace):
    # The exact owner is already a dedicated single Python main-thread hosted
    # job process. This process-local station association is not user/global
    # configuration. Do not start a child until all owned object checks pass.
    require_baseline_admission()
    require(os.environ.get("RF_NATIVE_BASELINE_0111")=="true" and threading.current_thread() is threading.main_thread() and threading.active_count()==1,"dedicated baseline-only UI owner")
    probe.no_thread_token()
    validate_token_trace(token_trace)
    require(token_trace["verified"] is True and token_trace["restoreStage"]=="restored","exact restored same-token admission before owned UI")
    with probe.a.known_sid("S-1-5-32-544") as admin,probe.a.known_sid("S-1-5-32-545") as users:
        ah=probe.a.sid_hash(admin);uh=probe.a.sid_hash(users);dangerous=probe.a.dangerous_ids()
        state=probe.a.token_state(primary,ah,uh,dangerous);actual_imp=probe.a.token_state(imp,ah,uh,dangerous)
    require(actual_imp==impstate,"owned UI exact restricted impersonation token")
    check_child_token(state,actual_imp,state,probe.ns)
    names=station_names(nonce);trace["stage"]="original-identity"
    original_station=probe.ui_snapshot("window-station");original_desktop=probe.ui_snapshot("desktop")
    trace["originalStationIdentitySha256"]=sha(canonical_json(list(original_station[1:])))
    trace["originalDesktopIdentitySha256"]=sha(canonical_json(list(original_desktop[1:])))
    trace["originalStationVisible"]=bool(original_station[3]&1)
    trace["originalStationDescriptorSha256"]=sha(bytes(probe.ui_dacl(original_station[0])))
    trace["originalDesktopDescriptorSha256"]=sha(bytes(probe.ui_dacl(original_desktop[0])))
    station=desktop=lease=None
    try:
        trace["stage"]="exact-user-dacl"
        user,user_hash=token_user(probe,primary);startup_need(token_user(probe,imp)==(user,user_hash))
        with probe.a.current_token(query_only=True) as parent:startup_need(token_user(probe,parent)==(user,user_hash))
        with owned_security(probe,user,"window-station") as (attrs,expected):
            trace["stage"]="create-station";C.set_last_error(0)
            station=probe.create_station(names[0],1,UI_MASKS["window-station"],C.byref(attrs))
            startup_need(bool(station),startup_error());startup_need(startup_error()!=183)
            trace["stage"]="station-identity"
            snap=probe.ui_handle_snapshot("window-station",station)
            startup_need(snap[1]==names[0] and not snap[3]&1)
            startup_need(protected_dacl_bytes(probe,probe.ui_dacl(station))==expected)
            hflags=W.DWORD();startup_need(probe.handle_flags(station,C.byref(hflags)) and not hflags.value&1)
            trace["stationDaclVerified"]=True
            trace["stage"]="switch-station"
            startup_need(probe.station() in (original_station[0],station))
            if probe.station()!=station:
                C.set_last_error(0);startup_need(probe.set_station(station),startup_error())
            startup_need(probe.station()==station)
        with owned_security(probe,user,"desktop") as (attrs,expected):
            trace["stage"]="create-desktop";C.set_last_error(0)
            desktop=probe.create_desktop(names[1],None,None,0,UI_MASKS["desktop"],C.byref(attrs))
            startup_need(bool(desktop),startup_error());startup_need(startup_error()!=183)
            trace["stage"]="desktop-identity"
            snap=probe.ui_handle_snapshot("desktop",desktop);startup_need(snap[1]==names[1])
            startup_need(protected_dacl_bytes(probe,probe.ui_dacl(desktop))==expected)
            hflags=W.DWORD();startup_need(probe.handle_flags(desktop,C.byref(hflags)) and not hflags.value&1)
            trace["desktopDaclVerified"]=True
            # Explicitly establish/verify the owner thread's own fresh desktop;
            # CreateDesktop may already have associated it.
            if probe.desktop(probe.tid())!=desktop:
                C.set_last_error(0);startup_need(probe.set_desktop(desktop),startup_error())
            startup_need(probe.desktop(probe.tid())==desktop)
        binding=snapshot_binding(probe);trace["binding"]=binding
        lease=OwnedUI(_UI_MINT);_LIVE_UI[lease]={"owner":threading.current_thread(),"probe":probe,"nonce":nonce,"station":station,"desktop":desktop,"binding":binding,"childStarted":False,"childDrained":False}
        lease.checked_name();trace["stage"]="owned-active"
        yield lease
        lease.checked_name()
    except StartupProbeFailure as e:
        trace["errorCode"]=e.error;raise
    finally:
        if lease is not None:
            row=_LIVE_UI.pop(lease,None)
            # Missing private lease state is not cleanup authority: still
            # restore the original context, but retain handles until process exit.
            trace["childStarted"]=True if row is None else row["childStarted"];trace["childDrained"]=False if row is None else row["childDrained"]
        previous_stage=trace["stage"];trace["stage"]="restore-original"
        restored=False
        try:
            probe.no_thread_token()
            current=probe.station();startup_need(current in tuple(x for x in (original_station[0],station) if x))
            if current!=original_station[0]:
                C.set_last_error(0);startup_need(probe.set_station(original_station[0]),startup_error())
            if probe.desktop(probe.tid())!=original_desktop[0]:
                C.set_last_error(0);startup_need(probe.set_desktop(original_desktop[0]),startup_error())
            startup_need(probe.ui_snapshot("window-station")==original_station and probe.ui_snapshot("desktop")==original_desktop and sha(bytes(probe.ui_dacl(original_station[0])))==trace["originalStationDescriptorSha256"] and sha(bytes(probe.ui_dacl(original_desktop[0])))==trace["originalDesktopDescriptorSha256"])
            restored=True;trace["originalRestored"]=True
        except StartupProbeFailure as e:
            trace["errorCode"]=e.error;raise
        finally:
            if restored:
                if trace["childStarted"] and not trace["childDrained"]:
                    trace["stage"]="job-drain-unverified";raise StartupProbeFailure()
                trace["stage"]="close-owned"
                # Only retained handles returned by these create calls. Never
                # close either borrowed original handle or any current object.
                failures=[]
                if desktop:
                    try:
                        startup_need(desktop!=original_desktop[0] and desktop!=probe.desktop(probe.tid()))
                        C.set_last_error(0);startup_need(probe.close_desktop(desktop),startup_error());trace["desktopClosed"]=True
                    except StartupProbeFailure as e:failures.append(e)
                if station:
                    try:
                        startup_need(station!=original_station[0] and station!=probe.station())
                        C.set_last_error(0);startup_need(probe.close_station(station),startup_error());trace["stationClosed"]=True
                    except StartupProbeFailure as e:failures.append(e)
                if failures:
                    trace["errorCode"]=failures[0].error;raise failures[0]
                trace["stage"]="complete" if previous_stage=="owned-active" and trace["binding"] is not None and trace["stationClosed"] and trace["desktopClosed"] else previous_stage

def probe_startup_prerequisites(a,ns,primary,imp,impstate,groups,held_paths,stack,report,pins,*,probe=None):
    # Keep all new file/dir holds in the same launch lifetime. Probe the exact
    # marked roles with the same restricted impersonation, then revert before
    # any process creation. No filesystem/UI object is created or changed.
    if probe is None:probe=StartupAPIs(a,ns)
    report["tokenIntegritySha256"],report["tokenMandatoryPolicy"]=probe.token_integrity(imp)
    startup_need(probe.token_integrity(primary)==(report["tokenIntegritySha256"],report["tokenMandatoryPolicy"]))
    report["tokenIdentitySha256"]=impstate["identitySha256"];report["tokenEffectiveStateSha256"]=impstate["effectiveStateSha256"]
    prepared=[]
    deadline=time.monotonic()+60
    for role,path,key in groups:
        row=prerequisite_row(role,key)
        report["rows"].append(row);directory=role=="ancestor";row["phase"]="held"
        try:
            startup_need(time.monotonic()<deadline)
            path=canonical(path)
            held=held_paths.get(path)
            if held is None:held=stack.enter_context(a.held(path,directory));held_paths[path]=held
            row["identitySha256"]=held[1]
            row["phase"]="dacl";row["descriptorSha256"]=probe.descriptor(held[0],7)
            # LABEL_SECURITY_INFORMATION: bounded mandatory label descriptor,
            # not SACL audit enumeration. Impersonated open supplies actual enforcement.
            row["phase"]="mandatory-label";row["mandatoryLabelSha256"]=probe.descriptor(held[0],0x10)
            row["requestedMask"]=0x1000a0 if directory else 0xa0000000 if role=="module-image" else 0x80000000
            prepared.append((row,path,held,directory))
        except Exception as e:
            if type(e) is StartupProbeFailure:row["win32Error"]=e.error
    ui=[];station_noninteractive=False;station_preparation=None
    for role,mask in UI_MASKS.items():
        row=prerequisite_row(role,sha(role.encode("ascii")),mask=mask);report["rows"].append(row)
        try:
            row["phase"]="object-identity";snap=probe.ui_snapshot(role);row["identitySha256"]=sha(canonical_json(list(snap[1:])))
            if role=="window-station":row["stationVisible"]=bool(snap[3]&1)
            row["phase"]="dacl";descriptor=probe.ui_dacl(snap[0]);row["descriptorSha256"]=sha(bytes(descriptor))
            # Inherited visible station is NOT an isolated baseline target.
            row["phase"]="station-isolation"
            if role=="window-station":station_noninteractive=(row["stationVisible"] is False)
            startup_need(station_noninteractive)
            ui.append((row,snap))
            if role=="window-station":
                diag=station_diag_empty(row,impstate)
                try:
                    diag["sessionIds"]=probe.station_sessions(primary,imp)
                    diag["sessionMatch"]=len(set(diag["sessionIds"].values()))==1
                except Exception:pass
                try:diag["mandatoryLabelSha256"]=probe.descriptor(snap[0],0x10,7) # SE_WINDOW_OBJECT, LABEL_SECURITY_INFORMATION
                except StartupProbeFailure as e:diag["mandatoryLabelErrorCode"]=e.error
                station_preparation=(snap,descriptor,diag)
        except Exception as e:
            if type(e) is StartupProbeFailure:row["win32Error"]=e.error
    acquired=[]
    try:
        with probe.same_impersonation(imp,impstate,report["tokenAccess"]):
            for row,path,held,directory in prepared:
                try:
                    row["phase"]="restricted-open";startup_need(time.monotonic()<deadline)
                    h=probe.restricted_file_open(path,directory,row["requestedMask"])
                    startup_need(all(h!=old[4] for old in acquired))
                    acquired.append((row,path,held,directory,h));row["restrictedOpen"]=True
                    if not directory:
                        row["phase"]="restricted-read";probe.restricted_file_read(h);row["restrictedRead"]=True
                    row["phase"]="restricted-native-id";probe.restricted_file_identity(h,held,directory);row["restrictedNativeIdentity"]=True
                except StartupProbeFailure as e:
                    row["win32Error"]=e.error;row["outcome"]="DENIED" if e.open_denied else "UNVERIFIED"
            for row,snapshot in ui:
                try:
                    row["phase"]="restricted-open";startup_need(time.monotonic()<deadline);probe.ui_open(row["role"],snapshot,row["requestedMask"],row["descriptorSha256"]);row["outcome"]="PASS";row["phase"]="complete"
                except StartupProbeFailure as e:
                    row["win32Error"]=e.error;row["outcome"]="DENIED" if e.open_denied else "UNVERIFIED"
                    if row["role"]=="window-station" and row["outcome"]=="DENIED":
                        require(station_preparation is not None and station_preparation[0]==snapshot,"exact prepared station diagnostic")
                        ss,sd,diag=station_preparation;report["stationDiagnostics"]=diag
                        run_station_matrix(probe,imp,ss,sd,diag,deadline)
        report["restoredThreadToken"]=True
        if report["stationDiagnostics"] is not None:
            ss,sd,diag=station_preparation
            require(probe.ui_snapshot("window-station")==ss and sha(bytes(probe.ui_dacl(ss[0])))==diag["stationDescriptorSha256"],"same held station after diagnostic restoration")
        for row,path,held,directory,h in acquired:
            if not row["restrictedNativeIdentity"]:continue
            try:
                row["phase"]="normalized-after-restore";startup_need(time.monotonic()<deadline)
                probe.normalized_file_after_restore(h,path,held,directory);row["normalizedAfterRestore"]=True
            except StartupProbeFailure as e:row["win32Error"]=e.error
    finally:
        # Close only retained exact restricted-open handles, even if the token
        # restoration failed; do not normalize without verified restoration.
        for row,path,held,directory,h in acquired:
            try:
                probe.close_restricted_file(h);row["handleClosed"]=True
                if row["normalizedAfterRestore"]:row["phase"]="complete";row["outcome"]="PASS"
            except StartupProbeFailure as e:
                row["phase"]="handle-close";row["win32Error"]=e.error;row["outcome"]="UNVERIFIED"
    report["status"]="PASS" if all(r["outcome"]=="PASS" for r in report["rows"]) else "NONPASS"
    validate_prerequisites(report,complete=True,module_pins=pins)
    return report
def empty_startup_prerequisites():
    return {"schema":4,"rows":[],"tokenIntegritySha256":None,"tokenMandatoryPolicy":None,"tokenIdentitySha256":None,"tokenEffectiveStateSha256":None,"restoredThreadToken":False,"status":"NONPASS","tokenInitial":empty_token_trace(),"tokenAccess":empty_token_trace(),"ownedUI":empty_owned_ui(),"stationDiagnostics":None}

CHILD_BASELINE_STAGES=("owner-admission","inherited-stdio","control-claim","owner-claim-proof","pin-inventory","access-bootstrap","anticipated-imports","control-parent","child-creation","current-token","owned-ui-binding","held-source","held-policy","held-module","loader-search","loader-actctx","candidate-absence","module-enumeration","mapped-path","mapped-backing","child-context-drain","result-output")
CAPTURE_STAGES=("entry","lease-validation","pre-resume-recheck","single-resume","capture-bindings","control-writer-start","capture-deadline","stdout-peek","stderr-peek","stdout-read","stderr-read","job-accounting","root-wait","root-exit-code","control-write-drain","natural-drain-deadline","root-nonzero-exit","receipt-validation")
CAPTURE_APIS={
    "stdout-peek":"PeekNamedPipe","stderr-peek":"PeekNamedPipe",
    "stdout-read":"ReadFile","stderr-read":"ReadFile",
    "job-accounting":"QueryInformationJobObject","root-wait":"WaitForSingleObject",
    "root-exit-code":"GetExitCodeProcess",
}
def child_baseline_marker(stage):
    require(type(stage) is str and stage in CHILD_BASELINE_STAGES,"finite baseline child stage")
    return ("WINDOWS_0111_RESTRICTED_BASELINE_NONPASS:"+stage+"\n").encode("ascii")
def mark_child_baseline(stage_trace,stage):
    if stage_trace is not None:
        require(stage in CHILD_BASELINE_STAGES,"finite baseline child stage")
        stage_trace["stage"]=stage
def uint32_or_none(v):return v is None or type(v) is int and 0<=v<=0xffffffff
def validate_capture_diagnostic(value):
    keys={"substage","api","errorCode","errorSource","resumeResult","resumeLastError","rootExitCode","jobTotalProcesses","jobActiveProcesses","stdoutBytes","stderrBytes","stdoutEof","stderrEof","controlWriteState","controlWriteBytes","controlWriteError","childStage","childMarkerStatus","ownedCleanup","ownedTerminationAttempted","parentPipeCleanup","preResumeDiagnostic"}
    require(type(value) is dict and set(value)==keys and type(value["substage"]) is str and value["substage"] in CAPTURE_STAGES,"finite capture diagnostic shape")
    for k in ("resumeResult","resumeLastError","rootExitCode","jobTotalProcesses","jobActiveProcesses","errorCode","controlWriteError"):require(uint32_or_none(value[k]),"bounded capture diagnostic numeric result")
    for k in ("stdoutBytes","stderrBytes"):require(type(value[k]) is int and 0<=value[k]<=MAX_CAPTURE+1,"bounded capture diagnostic bytes")
    require(value["controlWriteBytes"] is None or type(value["controlWriteBytes"]) is int and 0<=value["controlWriteBytes"]<=MAX_CONTROL,"bounded control write bytes")
    require(type(value["stdoutEof"]) is bool and type(value["stderrEof"]) is bool and value["controlWriteState"] in ("NOT_STARTED","PENDING","COMPLETE","FAILED_OR_UNVERIFIED") and value["childMarkerStatus"] in ("NOT_OBSERVED","VALID_COMPLETE","UNRECOGNIZED_OR_PARTIAL") and value["ownedCleanup"] in ("NOT_REACHED","FAILED_OR_UNVERIFIED","COMPLETED") and type(value["ownedTerminationAttempted"]) is bool and value["parentPipeCleanup"] in ("NOT_REACHED","FAILED_OR_UNVERIFIED","COMPLETED"),"finite capture diagnostic states")
    require((value["resumeResult"]==0xffffffff)==(value["resumeLastError"] is not None),"resume API error relation")
    require((value["jobTotalProcesses"] is None)==(value["jobActiveProcesses"] is None),"capture Job observation pair")
    if value["controlWriteState"] in ("NOT_STARTED","PENDING"):require(value["controlWriteBytes"] is None and value["controlWriteError"] is None,"unobserved control write result")
    if value["controlWriteState"]=="COMPLETE":require(type(value["controlWriteBytes"]) is int and value["controlWriteBytes"]>0 and value["controlWriteError"]==0,"complete control write result")
    if value["ownedTerminationAttempted"]:require(value["ownedCleanup"]!="NOT_REACHED","owned cleanup termination relation")
    if value["api"] is None:require(value["errorCode"] is None and value["errorSource"] is None,"no capture error without actual API observation")
    else:
        require(type(value["api"]) is str and CAPTURE_APIS.get(value["substage"])==value["api"] and value["errorCode"] is not None and value["errorSource"] in ("ctypes-last-error","winapi-return-code","winerror"),"finite capture API error source")
        require(value["errorSource"]=="ctypes-last-error" if value["api"] in ("PeekNamedPipe","QueryInformationJobObject") else value["errorSource"] in ("winapi-return-code","winerror"),"exact capture API error source")
    # Preserve even anomalous observed Job counts as diagnostic data; the
    # actual capture gate independently rejects any non-1/nonzero drain.
    if value["childMarkerStatus"]=="VALID_COMPLETE":
        require(value["stderrEof"] is True and type(value["childStage"]) is str and value["childStage"] in CHILD_BASELINE_STAGES and value["stderrBytes"]==len(child_baseline_marker(value["childStage"])),"complete exact child marker")
    else:require(value["childStage"] is None,"unknown/partial child marker cannot report stage")
    if value["childMarkerStatus"]=="NOT_OBSERVED":require(value["stderrBytes"]==0,"absent child marker bytes")
    else:require(value["stderrBytes"]>0,"observed child marker bytes")
    if value["preResumeDiagnostic"] is not None:
        require(value["substage"]=="pre-resume-recheck","pre-resume capture diagnostic relation")
        d=validate_launch_diagnostic(value["preResumeDiagnostic"]);require(d["substage"].startswith("pre-resume-"),"exact pre-resume launch substage")
    return value
class CaptureDiagnostic:
    def __init__(self):
        self.substage="entry";self.api=None;self.error_code=None;self.error_source=None
        self.resume_result=None;self.resume_error=None;self.root_exit=None;self.job_total=None;self.job_active=None
        self.stdout_bytes=0;self.stderr_bytes=0;self.stdout_eof=False;self.stderr_eof=False
        self.write_state="NOT_STARTED";self.write_bytes=None;self.write_error=None
        self.child_stage=None;self.marker_status="NOT_OBSERVED";self.writer_rows=None;self.parent_pipe_cleanup="NOT_REACHED"
    def mark(self,stage):
        require(stage in CAPTURE_STAGES,"finite capture stage")
        self.substage=stage;self.api=None;self.error_code=None;self.error_source=None
    def api_error(self,name,code,source):
        require(CAPTURE_APIS.get(self.substage)==name and type(code) is int and 0<=code<=0xffffffff,"bounded capture API result")
        self.api=name;self.error_code=code;self.error_source=source
    def observe_io(self,buffers,eof):
        self.stdout_bytes=len(buffers["stdout"]);self.stderr_bytes=len(buffers["stderr"])
        self.stdout_eof=eof["stdout"];self.stderr_eof=eof["stderr"]
        self.child_stage=None;self.marker_status="NOT_OBSERVED" if not self.stderr_bytes else "UNRECOGNIZED_OR_PARTIAL"
        if self.stderr_eof and self.stderr_bytes:
            for stage in CHILD_BASELINE_STAGES:
                if bytes(buffers["stderr"])==child_baseline_marker(stage):
                    self.child_stage=stage;self.marker_status="VALID_COMPLETE";break
    def observe_writer(self,rows):
        if rows:
            require(len(rows)==1,"exact one control writer outcome")
            good,count,error=rows[0];self.write_state="COMPLETE" if good else "FAILED_OR_UNVERIFIED"
            self.write_bytes=count;self.write_error=error
    def receipt(self,launch_trace):
        if self.writer_rows is not None:self.observe_writer(self.writer_rows)
        pre=None
        if self.substage=="pre-resume-recheck" and launch_trace.substage.startswith("pre-resume-"):pre=launch_trace.receipt()
        return validate_capture_diagnostic({"substage":self.substage,"api":self.api,"errorCode":self.error_code,"errorSource":self.error_source,"resumeResult":self.resume_result,"resumeLastError":self.resume_error,"rootExitCode":self.root_exit,"jobTotalProcesses":self.job_total,"jobActiveProcesses":self.job_active,"stdoutBytes":self.stdout_bytes,"stderrBytes":self.stderr_bytes,"stdoutEof":self.stdout_eof,"stderrEof":self.stderr_eof,"controlWriteState":self.write_state,"controlWriteBytes":self.write_bytes,"controlWriteError":self.write_error,"childStage":self.child_stage,"childMarkerStatus":self.marker_status,"ownedCleanup":launch_trace.cleanup,"ownedTerminationAttempted":launch_trace.termination_attempted,"parentPipeCleanup":self.parent_pipe_cleanup,"preResumeDiagnostic":pre})
def capture_mark(trace,stage):
    if trace is not None:trace.mark(stage)
def capture_winerror(trace,name,problem):
    code=getattr(problem,"winerror",None)
    if trace is not None and type(code) is int and 0<=code<=0xffffffff:trace.api_error(name,code,"winerror")

@contextmanager
def _capture_lease(scope,claim,*,baseline=False,capture_trace=None):
    capture_mark(capture_trace,"lease-validation")
    _require_scope_owner(scope)
    with _SCOPE_LOCK:
        row=_registered_scope(scope)
        require(row["mode"]==("baseline" if baseline else "foreign") and row["ownerThread"] is threading.current_thread() and not row["closing"] and not row["captureActive"] and not row["resumed"] and row["writer"] is None and type(claim) is dict and claim.get("nonce")==row["nonce"],"restricted child capture lease unavailable")
        raw=canonical_json(claim);verified=(validate_baseline_claim if baseline else validate_claim)(raw,row["nonce"])
        require(verified["childPid"]==row["pid"] and verified["childCreation"]==row["creation"] and verified["childTokenIdentitySha256"]==row["childTokenIdentitySha256"] and verified["childEffectiveStateSha256"]==row["childEffectiveStateSha256"] and all(verified[k]==row[k] for k in (("proposalSha256","modulePinsSha256","desktopBindingSha256") if baseline else ("candidateIdentitySha256","runtimeIdentitySha256","runtimeSha256"))),"restricted child claim differs")
        # Consume the one-use right and publish the exclusive lease while
        # locked. The owner-bound contexts cannot close while this is active,
        # even on a same-thread callback. Do not hold a non-reentrant lock
        # while calling Windows or any launcher-minted callback.
        row["resumed"]=True;row["captureActive"]=True;row["claimRaw"]=raw
    try:
        capture_mark(capture_trace,"pre-resume-recheck")
        row["recheck"]()
        capture_mark(capture_trace,"single-resume")
        if capture_trace is not None:
            C.set_last_error(0)
            resumed=row["resume"]()
            error=C.get_last_error()&0xffffffff
            capture_trace.resume_result=resumed
            if resumed==0xffffffff:capture_trace.resume_error=error
        else:resumed=row["resume"]()
        require(resumed==1,"owned restricted child resume refused")
        yield row
    finally:
        # Last possible use of numeric pipe/Job/process handles happens before
        # relinquishing this lease. Context exit is forbidden while active.
        with _SCOPE_LOCK:
            require(_LIVE_SCOPES.get(scope) is row and row["captureActive"],"active capture scope lost")
            row["captureActive"]=False

class _OwnerBoundContext:
    """Dedicated parent-thread scope. Reject foreign/reentrant close BEFORE
    advancing the generator, preserving all held executable/stage/token/Job
    resources. No waiting, no abandoned numeric handles, no lock across I/O.
    Both the inner suspended scope and outer held stage use this wrapper.
    """
    def __init__(self,inner):
        self._inner=inner;self._owner=threading.current_thread();self._scope=None;self._closed=False
    def __enter__(self):
        require(threading.current_thread() is self._owner and self._scope is None and not self._closed,"restricted context owner/entry differs")
        self._scope=self._inner.__enter__()
        with _SCOPE_LOCK:
            row=_registered_scope(self._scope);require(row["ownerThread"] is self._owner,"minted scope owner differs")
        return self._scope
    def __exit__(self,*exc):
        # This check must occur before calling the wrapped generator's
        # __exit__, otherwise a foreign thread could unwind held resources.
        require(threading.current_thread() is self._owner and not self._closed and self._scope is not None,"foreign/closed restricted context")
        with _SCOPE_LOCK:
            row=_registered_scope(self._scope)
            require(row["ownerThread"] is self._owner and not row["captureActive"],"capture lease active; close refused")
            row["closing"]=True;self._closed=True
        return self._inner.__exit__(*exc)
def _owner_context(fn):
    inner=contextmanager(fn)
    def owned(*args,**kwargs):return _OwnerBoundContext(inner(*args,**kwargs))
    return owned

def _writer_transferred(scope):
    with _SCOPE_LOCK:return type(scope) is _LiveRestrictedChild and scope in _WRITER_TRANSFERRED

# Bounded diagnostic vocabulary. Never publish exception strings, paths,
# raw environment values, PIDs, tokens, handles, or subprocess output.
LAUNCH_DIAGNOSTIC_APIS={
    "entry":(),"owner-context":(),"executable-context":(),"baseline-binding":(),
    "private-pipe-inventory":(),"environment-inventory":(),"environment-paths":(),
    "environment-hosted-context":(),"environment-key-inventory":(),"environment-hosted-values":(),
    "environment-value-shape":(),"environment-path-values":(),"environment-isolation":(),
    "api-bindings":(),"held-executable":(),
    "child-pipe-flags":("GetHandleInformation",),"child-pipe-type":("GetFileType",),
    "parent-pipe-flags":("GetHandleInformation",),"parent-pipe-type":("GetFileType",),
    "attribute-size":("InitializeProcThreadAttributeList",),
    "attribute-init":("InitializeProcThreadAttributeList",),
    "attribute-handles":("UpdateProcThreadAttribute",),
    "job-create":("CreateJobObjectW",),"job-kill-on-close":("SetInformationJobObject",),
    "command-buffer":(),"create-process-as-user":("CreateProcessAsUserW",),
    "initial-process-identity":(),"job-assign":("AssignProcessToJobObject",),
    "job-membership":("IsProcessInJob",),"child-image":("QueryFullProcessImageNameW",),
    "child-birth":("GetProcessTimes",),"child-token-open":("OpenProcessToken",),
    "child-token-state":(),"thread-birth":("GetThreadTimes","GetProcessTimes"),
    "child-ids":("GetProcessId","GetThreadId","GetProcessIdOfThread"),
    "pre-resume-wait":("WaitForSingleObject",),
    "pre-resume-ids":("GetProcessId","GetThreadId","GetProcessIdOfThread"),
    "pre-resume-birth":("GetProcessTimes","GetThreadTimes"),
    "pre-resume-job":("IsProcessInJob","QueryInformationJobObject"),
    "pre-resume-image":("QueryFullProcessImageNameW",),
    "pre-resume-token-open":("OpenProcessToken",),"pre-resume-token-state":(),
    "pre-resume-pipe-flags":("GetHandleInformation",),"pre-resume-pipe-type":("GetFileType",),
    "scope-mint":(),
}
def validate_launch_diagnostic(value):
    require(type(value) is dict and set(value)=={"substage","api","win32LastError","cleanup"} and type(value["substage"]) is str and value["substage"] in LAUNCH_DIAGNOSTIC_APIS and type(value["cleanup"]) is str and value["cleanup"] in ("NOT_REACHED","FAILED_OR_UNVERIFIED","COMPLETED"),"finite launch diagnostic")
    if value["api"] is None:require(value["win32LastError"] is None,"no API failure code without actual return")
    else:require(type(value["api"]) is str and value["api"] in LAUNCH_DIAGNOSTIC_APIS[value["substage"]] and type(value["win32LastError"]) is int and 0<=value["win32LastError"]<=0xffffffff and (value["api"]!="GetFileType" or value["win32LastError"]!=0),"bounded actual Win32 return failure")
    return value
class LaunchDiagnostic:
    def __init__(self):
        self.substage="entry";self.api=None;self.last_error=None;self.cleanup="NOT_REACHED";self.termination_attempted=False
    def mark(self,stage):
        require(stage in LAUNCH_DIAGNOSTIC_APIS,"finite launch stage")
        self.substage=stage;self.api=None;self.last_error=None
    def fail_return(self,api,error):
        require(api in LAUNCH_DIAGNOSTIC_APIS[self.substage] and type(error) is int and 0<=error<=0xffffffff and (api!="GetFileType" or error!=0),"finite immediate Win32 return")
        self.api=api;self.last_error=error
    def receipt(self):
        return validate_launch_diagnostic({"substage":self.substage,"api":self.api,"win32LastError":self.last_error,"cleanup":self.cleanup})
def launch_mark(trace,stage):
    if trace is not None:trace.mark(stage)
def launch_call(trace,stage,api,fn,*args,failed=None):
    # Diagnostic only. Actual return value and all original admission checks
    # remain unchanged. Capture last-error immediately, before any validation
    # or cleanup Win32 call can replace it; never infer an error from success.
    if trace is None:return fn(*args)
    trace.mark(stage)
    C.set_last_error(0)
    result=fn(*args)
    error=C.get_last_error()&0xffffffff
    # GetFileType can return FILE_TYPE_UNKNOWN(0) without failure when
    # GetLastError is ERROR_SUCCESS(0). The caller still rejects non-PIPE.
    if (failed(result) if failed is not None else not result) and (api!="GetFileType" or error!=0):trace.fail_return(api,error)
    return result

@_owner_context
def launch_suspended(primary,argv,env,cwd,stdio,expected_exe,token_state,imp_state,held_api,token_namespace,owned_profile,owned_temp,exe_sha=None,exe_identity=None,nonce=None,parent_pipes=None,*,mode="foreign",baseline_binding=None,launch_trace=None,desktop_context=None):
    """Prospective mode-specific suspended child API. Both owner pins remain absent."""
    require(mode in ("foreign","baseline"),"exact restricted child mode")
    if mode=="baseline":
        require(type(launch_trace) is LaunchDiagnostic,"exact parent launch diagnostic")
        launch_mark(launch_trace,"owner-context")
        require_baseline_admission()
    else:
        require(launch_trace is None,"foreign launch has no baseline diagnostic")
        require_admission()
    launch_mark(launch_trace,"owner-context")
    # Freeze the exact current owner context; the child cannot supply an
    # alternative hosted identity or inherit any unrelated environment value.
    owner_context={k:os.environ[k] for k in HOSTED_KEYS}
    require(os.name=="nt","Windows required")
    launch_mark(launch_trace,"executable-context")
    exe=canonical(expected_exe)
    require(type(argv) is list and argv and Path(argv[0])==exe and exe.suffix.lower()==".exe","exact executable")
    require(digest(exe_sha) and digest(exe_identity),"exact executable identity required")
    require(mode in ("foreign","baseline") and type(nonce) is str and NONCE_RE.fullmatch(nonce),"exact reserved child nonce")
    require(argv==[str(exe),"-I","-S","-B",str(canonical(HERE/"windows-0111-restricted-native-candidate.py")),"--baseline-child" if mode=="baseline" else "--child",nonce],"exact restricted child argv")
    launch_mark(launch_trace,"baseline-binding")
    if mode=="baseline":
        proposal_raw,_=require_baseline_admission()
        require(type(baseline_binding) is dict and set(baseline_binding)=={"proposalSha256","modulePinsSha256","desktopBindingSha256"} and baseline_binding["proposalSha256"]==sha(proposal_raw) and digest(baseline_binding["modulePinsSha256"]) and type(desktop_context) is OwnedUI and desktop_context.live_row()["nonce"]==nonce and baseline_binding["desktopBindingSha256"]==sha(canonical_json(desktop_context.binding())),"exact baseline launch binding")
    else:require(baseline_binding is None and desktop_context is None,"foreign launcher cannot bind baseline")
    launch_mark(launch_trace,"private-pipe-inventory")
    require(type(parent_pipes) is tuple and len(parent_pipes)==3 and len(set(parent_pipes+stdio))==6 and all(type(h) is int and h>0 for h in parent_pipes),"exact private control/output pipes")
    require(type(stdio) is tuple and len(stdio)==3 and len(set(stdio))==3 and all(type(h) is int and h>0 for h in stdio),"explicit inherited handle inventory")
    launch_mark(launch_trace,"environment-inventory")
    require(type(env) is dict and env and all(type(k) is str and type(v) is str and k and "=" not in k and "\0" not in k+v for k,v in env.items()),"explicit environment")
    require(len({k.casefold() for k in env})==len(env),"environment alias")
    launch_mark(launch_trace,"environment-paths")
    cwd=canonical(cwd)
    check_environment(env,held_api.system_root().parent,canonical(owned_profile),canonical(owned_temp),hosted_identity=owner_context,launch_trace=launch_trace)
    launch_mark(launch_trace,"api-bindings")
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);a=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True)
    ptr=C.c_void_p;H=W.HANDLE;D=W.DWORD;B=W.BOOL
    init=api_fn(k,"InitializeProcThreadAttributeList",B,[ptr,D,D,C.POINTER(C.c_size_t)])
    update=api_fn(k,"UpdateProcThreadAttribute",B,[ptr,D,C.c_size_t,ptr,C.c_size_t,ptr,C.POINTER(C.c_size_t)])
    delete=api_fn(k,"DeleteProcThreadAttributeList",None,[ptr])
    create=api_fn(a,"CreateProcessAsUserW",B,[H,W.LPCWSTR,W.LPWSTR,ptr,ptr,B,D,ptr,W.LPCWSTR,C.POINTER(SI),C.POINTER(PI)])
    createjob=api_fn(k,"CreateJobObjectW",H,[ptr,W.LPCWSTR])
    setjob=api_fn(k,"SetInformationJobObject",B,[H,C.c_int,ptr,D])
    assign=api_fn(k,"AssignProcessToJobObject",B,[H,H])
    in_job=api_fn(k,"IsProcessInJob",B,[H,H,C.POINTER(B)])
    handle_info=api_fn(k,"GetHandleInformation",B,[H,C.POINTER(D)])
    file_type=api_fn(k,"GetFileType",D,[H])
    query_job=api_fn(k,"QueryInformationJobObject",B,[H,C.c_int,ptr,D,C.POINTER(D)])
    terminate=api_fn(k,"TerminateProcess",B,[H,W.UINT])
    killjob=api_fn(k,"TerminateJobObject",B,[H,W.UINT])
    close=api_fn(k,"CloseHandle",B,[H])
    wait=api_fn(k,"WaitForSingleObject",D,[H,D])
    child_image=api_fn(k,"QueryFullProcessImageNameW",B,[H,D,W.LPWSTR,C.POINTER(D)])
    times=api_fn(k,"GetProcessTimes",B,[H,*([C.POINTER(W.FILETIME)]*4)])
    thread_times=api_fn(k,"GetThreadTimes",B,[H,*([C.POINTER(W.FILETIME)]*4)])
    get_pid=api_fn(k,"GetProcessId",D,[H]);get_tid=api_fn(k,"GetThreadId",D,[H])
    owner_pid=api_fn(k,"GetProcessIdOfThread",D,[H]);resume=api_fn(k,"ResumeThread",D,[H])
    job=proc=thread=None;attributes=None;assigned=False;initialized=False;scope=None;scoperow=None
    with ExitStack() as stack:
        # Parent holds exact executable while creating suspended child.
        launch_mark(launch_trace,"held-executable")
        exe_held=stack.enter_context(held_api.held(exe,False))
        require(exe_held[1]==exe_identity and exe_held[2]==exe_sha,"held launcher executable differs")
        # These are ONLY the three handles created by the owning parent scope:
        # one control pipe and two output pipes. Refuse other inherited types.
        for h in stdio:
            flags=D();require(launch_call(launch_trace,"child-pipe-flags","GetHandleInformation",handle_info,h,C.byref(flags)) and flags.value&1 and launch_call(launch_trace,"child-pipe-type","GetFileType",file_type,h)==3,"non-inherited/non-pipe stdio")
        for h in parent_pipes:
            flags=D();require(launch_call(launch_trace,"parent-pipe-flags","GetHandleInformation",handle_info,h,C.byref(flags)) and not flags.value&1 and launch_call(launch_trace,"parent-pipe-type","GetFileType",file_type,h)==3,"unsafe parent pipe inheritance")
        try:
            n=C.c_size_t()
            # Sizing normally returns FALSE/ERROR_INSUFFICIENT_BUFFER; only
            # retain its error if the returned size is unusable.
            launch_call(launch_trace,"attribute-size","InitializeProcThreadAttributeList",init,None,1,0,C.byref(n),failed=lambda r:not r and not 0<n.value<=65536)
            require(0<n.value<=65536,"startup attribute size")
            buf=C.create_string_buffer(n.value);attributes=C.cast(buf,ptr)
            require(launch_call(launch_trace,"attribute-init","InitializeProcThreadAttributeList",init,attributes,1,0,C.byref(n)),"startup attribute init");initialized=True
            handles=(H*3)(*stdio)
            require(launch_call(launch_trace,"attribute-handles","UpdateProcThreadAttribute",update,attributes,0,0x00020002,C.cast(handles,ptr),C.sizeof(handles),None,None),"explicit handle list")
            si=SIEX();si.startup.cb=C.sizeof(si);si.startup.flags=0x100
            if mode=="baseline":si.startup.desktop=desktop_context.checked_name()
            si.startup.stdin,si.startup.stdout,si.startup.stderr=stdio;si.attributes=attributes
            job=launch_call(launch_trace,"job-create","CreateJobObjectW",createjob,None,None);require(bool(job),"owned job")
            limits=EXT_LIMITS();limits.basic.flags=0x2000
            require(launch_call(launch_trace,"job-kill-on-close","SetInformationJobObject",setjob,job,9,C.byref(limits),C.sizeof(limits)),"job kill-on-close")
            launch_mark(launch_trace,"command-buffer")
            envbuf=C.create_unicode_buffer("\0".join(k+"="+env[k] for k in sorted(env,key=str.casefold))+"\0\0")
            command=C.create_unicode_buffer(subprocess.list2cmdline(argv));pi=PI()
            # CREATE_SUSPENDED|CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT
            require(launch_call(launch_trace,"create-process-as-user","CreateProcessAsUserW",create,primary,str(exe),command,None,None,True,0x4|0x08000000|0x00080000|0x400,C.cast(envbuf,ptr),str(cwd),C.byref(si.startup),C.byref(pi)),"restricted CreateProcessAsUserW refused")
            proc,thread=pi.process,pi.thread
            if mode=="baseline":desktop_context.live_row()["childStarted"]=True
            launch_mark(launch_trace,"initial-process-identity")
            require(bool(proc) and bool(thread) and pi.pid>0 and pi.tid>0,"actual child process identity")
            require(launch_call(launch_trace,"job-assign","AssignProcessToJobObject",assign,job,proc),"restricted suspended child job assign");assigned=True
            member=B();require(launch_call(launch_trace,"job-membership","IsProcessInJob",in_job,proc,job,C.byref(member)) and member.value,"actual restricted child not in owned Job")
            path=C.create_unicode_buffer(32768);length=D(len(path))
            require(launch_call(launch_trace,"child-image","QueryFullProcessImageNameW",child_image,proc,0,path,C.byref(length)) and Path(path.value)==exe,"actual child image differs")
            created,exited,kern,user=(W.FILETIME() for _ in range(4))
            require(launch_call(launch_trace,"child-birth","GetProcessTimes",times,proc,*[C.byref(x) for x in (created,exited,kern,user)]),"actual child birth unavailable")
            birth=(created.dwHighDateTime<<32)|created.dwLowDateTime
            actual=H();require(launch_call(launch_trace,"child-token-open","OpenProcessToken",held_api.openToken,proc,0x0008,C.byref(actual)),"actual child token open")
            launch_mark(launch_trace,"child-token-state")
            try:
                with held_api.known_sid("S-1-5-32-544") as admin,held_api.known_sid("S-1-5-32-545") as users:
                    state=held_api.token_state(actual,held_api.sid_hash(admin),held_api.sid_hash(users),held_api.dangerous_ids())
                child_token=check_child_token(token_state,imp_state,state,token_namespace)
            finally:require(close(actual),"child token close")
            def birth_of(fn,handle,stage,name):
                stamps=[W.FILETIME() for _ in range(4)]
                require(launch_call(launch_trace,stage,name,fn,handle,*[C.byref(t) for t in stamps]),"actual suspended creation unavailable")
                return (stamps[0].dwHighDateTime<<32)|stamps[0].dwLowDateTime
            thread_birth=birth_of(thread_times,thread,"thread-birth","GetThreadTimes")
            launch_mark(launch_trace,"child-ids")
            require(birth>0 and thread_birth>0 and launch_call(launch_trace,"child-ids","GetProcessId",get_pid,proc)==pi.pid and launch_call(launch_trace,"child-ids","GetThreadId",get_tid,thread)==pi.tid and launch_call(launch_trace,"child-ids","GetProcessIdOfThread",owner_pid,thread)==pi.pid,"actual child/thread birth or owner invalid")
            def recheck():
                if mode=="baseline":require(sha(canonical_json(desktop_context.binding()))==baseline_binding["desktopBindingSha256"],"owned UI binding before resume")
                require(launch_call(launch_trace,"pre-resume-wait","WaitForSingleObject",wait,proc,0,failed=lambda v:v==0xffffffff)==258 and launch_call(launch_trace,"pre-resume-wait","WaitForSingleObject",wait,thread,0,failed=lambda v:v==0xffffffff)==258 and launch_call(launch_trace,"pre-resume-ids","GetProcessId",get_pid,proc)==pi.pid and launch_call(launch_trace,"pre-resume-ids","GetThreadId",get_tid,thread)==pi.tid and launch_call(launch_trace,"pre-resume-ids","GetProcessIdOfThread",owner_pid,thread)==pi.pid
                        and birth_of(times,proc,"pre-resume-birth","GetProcessTimes")==birth and birth_of(thread_times,thread,"pre-resume-birth","GetThreadTimes")==thread_birth,"actual suspended process/thread identity changed")
                member=B();counts=JOB_ACCOUNTING()
                require(launch_call(launch_trace,"pre-resume-job","IsProcessInJob",in_job,proc,job,C.byref(member)) and member.value and launch_call(launch_trace,"pre-resume-job","QueryInformationJobObject",query_job,job,1,C.byref(counts),C.sizeof(counts),None) and counts.total==1 and counts.active==1,"actual suspended owned Job membership changed")
                path=C.create_unicode_buffer(32768);length=D(len(path))
                require(launch_call(launch_trace,"pre-resume-image","QueryFullProcessImageNameW",child_image,proc,0,path,C.byref(length)) and Path(path.value)==exe,"actual suspended child image differs")
                actual=H();require(launch_call(launch_trace,"pre-resume-token-open","OpenProcessToken",held_api.openToken,proc,0x0008,C.byref(actual)),"actual suspended child token open")
                launch_mark(launch_trace,"pre-resume-token-state")
                try:
                    with held_api.known_sid("S-1-5-32-544") as admin,held_api.known_sid("S-1-5-32-545") as users:
                        newstate=held_api.token_state(actual,held_api.sid_hash(admin),held_api.sid_hash(users),held_api.dangerous_ids())
                    require(check_child_token(token_state,imp_state,newstate,token_namespace)==child_token and newstate["effectiveStateSha256"]==state["effectiveStateSha256"],"actual suspended child token changed")
                finally:require(close(actual),"suspended child token close")
                for h in parent_pipes:
                    flags=D();require(launch_call(launch_trace,"pre-resume-pipe-flags","GetHandleInformation",handle_info,h,C.byref(flags)) and not flags.value&1 and launch_call(launch_trace,"pre-resume-pipe-type","GetFileType",file_type,h)==3,"actual private parent pipe changed")
            recheck()
            launch_mark(launch_trace,"scope-mint")
            scope=_LiveRestrictedChild(_SCOPE_MINT)
            scoperow={"mode":mode,"pid":int(pi.pid),"creation":str(birth),"childTokenIdentitySha256":child_token,"childEffectiveStateSha256":state["effectiveStateSha256"],
                      "nonce":nonce,"job":job,"process":proc,"thread":thread,"threadId":int(pi.tid),"threadCreation":str(thread_birth),"controlWriter":parent_pipes[0],
                      "readers":{"stdout":parent_pipes[1],"stderr":parent_pipes[2]},"writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread(),"recheck":recheck,"resume":lambda:resume(thread)}
            if mode=="baseline":scoperow.update(baseline_binding)
            with _SCOPE_LOCK:_LIVE_SCOPES[scope]=scoperow
            yield scope
        finally:
            # Only the exact owned child/Job. On a naturally drained successful
            # capture no termination API is invoked. Failure remains nonpass.
            if launch_trace is not None:launch_trace.cleanup="FAILED_OR_UNVERIFIED"
            cleanup_ok=True
            if scope is not None:
                with _SCOPE_LOCK:
                    # Ordinary cleanup can only be reached by the owner-bound
                    # wrapper after the exclusive capture lease is relinquished.
                    require(not scoperow["captureActive"] and scoperow["closing"],"active capture cannot close actual handles")
                    cleanup_ok=(_LIVE_SCOPES.pop(scope,None) is scoperow) and cleanup_ok
            if proc:
                if assigned:
                    counts=JOB_ACCOUNTING()
                    queried=bool(query_job(job,1,C.byref(counts),C.sizeof(counts),None))
                    if not queried or counts.active!=0 or wait(proc,0)!=0:
                        if launch_trace is not None:launch_trace.termination_attempted=True
                        cleanup_ok=bool(killjob(job,1)) and cleanup_ok
                elif wait(proc,0)!=0:
                    if launch_trace is not None:launch_trace.termination_attempted=True
                    cleanup_ok=bool(terminate(proc,1)) and cleanup_ok
                signaled=(wait(proc,5000)==0)
                cleanup_ok=signaled and cleanup_ok
                if mode=="baseline":
                    # Before explicit owned UI close, prove the root departed
                    # and the actual owned Job has no active member. If the
                    # suspended child was never assigned, it was never resumed.
                    drained=signaled
                    if assigned:
                        final_counts=JOB_ACCOUNTING()
                        drained=drained and bool(query_job(job,1,C.byref(final_counts),C.sizeof(final_counts),None)) and final_counts.active==0 and final_counts.total==1
                    desktop_context.live_row()["childDrained"]=drained
                    cleanup_ok=drained and cleanup_ok
            for h in (thread,proc,job):
                if h:cleanup_ok=bool(close(h)) and cleanup_ok
            if initialized:delete(attributes)
            if scoperow is not None and scoperow["writer"] is not None:
                scoperow["writer"].join(timeout=5)
                cleanup_ok=not scoperow["writer"].is_alive() and cleanup_ok
            require(cleanup_ok,"restricted child cleanup failed")
            if launch_trace is not None:launch_trace.cleanup="COMPLETED"

def run_foreign_with_verified_handle(case,candidate,bundle,module,claim,observed,capability):
    # Hard-block before even fixture import or capability callbacks. Future
    # child must supply real GetModuleFileName/held identity data; a synthetic
    # dictionary is never authority by itself.
    require_admission()
    require_fixture_capability(case,capability)
    handle=check_module(claim,observed)
    candidate=canonical(candidate);bundle=canonical(bundle)
    require(str(candidate)==claim["candidatePath"] and type(module._handle) is int and module._handle==handle and Path(module._name)==candidate,"candidate module mismatch")
    entry=runpy.run_path(str(HERE/case))["main"]
    entry(verified_module=module,argv=[str(candidate),str(bundle),*CASES[case]])

def check_owned_scope(candidate,cwd,profile,temp,case):
    require(case in CASES and cwd.parent==candidate.parent.parent and cwd.name=="restricted-abi-"+Path(case).stem and profile==cwd/"profile" and temp==cwd/"temp","exact owned ABI stage/profile/temp scope")
    require(candidate.parent.name=="restricted-candidate" and not candidate.is_relative_to(cwd),"candidate/data scope collision")
def check_data_access(row):
    require(type(row) is dict and row.get("accessCheckApiSuccess") is True and row.get("accessStatus") is True and digest(row.get("securityDescriptorSha256")),"owned data access unverified")
    mask=row.get("maximumAllowedMappedAccess")
    require(type(mask) is int and 0<=mask<=0xffffffff and mask&0x27==0x27 and not mask&0xc0000,"owned data write/traverse or security control differs")
@contextmanager
def hold_writable_owned_directory(api,path,imp):
    # Data contents may legitimately change; retain physical directory identity
    # (volume/file ID) and deny delete-sharing. Do not require unchanged mtime
    # on this owned writable directory as for read-only candidate ancestors.
    path=canonical(path);require(path.is_dir(),"owned directory required")
    h=api.open(str(path),0x20000,3,None,3,0x200000|0x2000000,None)
    require(h not in (None,C.c_void_p(-1).value),"owned directory open")
    try:
        def identity():
            buf=C.create_unicode_buffer(32768);n=api.final(h,buf,len(buf),0)
            require(0<n<len(buf) and buf.value.casefold()==("\\\\?\\"+str(path)).casefold(),"owned directory canonical handle")
            return api.file_identity(h,True)[:3]
        before=identity();check_data_access(api.effective_access(h,imp))
        yield before
        require(identity()==before,"owned data directory identity changed")
    finally:require(api.close(h),"owned directory handle close")

def validate_parent_baseline_access(rows,raw):
    """Binding only: exact 78 pre-existing modules, excluding new candidate.
    Caller is the same verified parent and raw is canonical immutable bytes,
    not received from the suspended child or treated as admission authority.
    """
    require(type(rows) is list and len(rows)==79 and type(raw) is bytes and 0<len(raw)<=MAX_CONTROL,"exact baseline access inventory")
    expected={};candidate=0;allkeys=set()
    for r in rows:
        require(type(r) is dict and set(r)=={"path","sha256","identitySha256","role"} and digest(r["sha256"]) and digest(r["identitySha256"]),"exact held module row")
        path=str(strict_path_text(r["path"]));key=path.casefold()
        require(key not in allkeys and r["role"] in ("candidate","runtime","approved-host-module","approved-system-module"),"unique module access role/path")
        allkeys.add(key)
        if r["role"]=="candidate":candidate+=1
        else:expected[key]=r
    require(candidate==1 and len(expected)==78 and sum(r["role"]=="runtime" for r in expected.values())==1,"exact 78 existing module access roles")
    pins=exact_json(raw);require(type(pins) is list and len(pins)==78,"exact parent baseline access pins")
    out={};ordered=[]
    for pin in pins:
        require(type(pin) is dict and set(pin)=={"path","sha256","identitySha256","role","accessMask"} and type(pin["accessMask"]) is int and 0<pin["accessMask"]<=0xffffffff,"baseline access pin shape")
        key=str(strict_path_text(pin["path"])).casefold()
        require(key in expected and key not in out and all(pin[k]==v for k,v in expected[key].items()),"baseline access path/bytes/physical role differs")
        ordered.append(key);out[key]=pin["accessMask"]
    require(ordered==sorted(expected),"exact ordered baseline access closure")
    return out

def check_fresh_module_access(row,access,baseline_access,mapped_readonly):
    mask=access.get("maximumAllowedMappedAccess")
    require(access.get("accessCheckApiSuccess") is True and access.get("accessStatus") is True and access.get("readOnlyCandidate") is True and type(mask) is int and mapped_readonly(mask),"fresh candidate module restricted access differs")
    key=str(strict_path_text(row["path"])).casefold()
    if row["role"]=="candidate":require(key not in baseline_access,"new candidate cannot claim prior access pin")
    else:require(key in baseline_access and mask==baseline_access[key],"fresh existing module effective access mask differs from pre-Cargo baseline")

@_owner_context
def prospective_suspended_scope(candidate,candidate_sha,argv,env,cwd,stdio,exe,owned_profile,owned_temp,exe_sha=None,exe_identity=None,case=None,intent_sha=None,nonce=None,parent_pipes=None,*,module_rows=None,baseline_effective=None,baseline_access_raw=None):
    """Same fresh-token AccessCheck and suspended child scope; admission false."""
    require_admission()
    baseline_access=validate_parent_baseline_access(module_rows,baseline_access_raw)
    ns=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
    a=ns["APIs"]()
    candidate=canonical(candidate);cwd=canonical(cwd);profile=canonical(owned_profile);temp=canonical(owned_temp)
    check_owned_scope(candidate,cwd,profile,temp,case)
    require(digest(intent_sha) and {p.name for p in cwd.iterdir()}=={"profile","temp","intent.json"} and not any(profile.iterdir()) and not any(temp.iterdir()),"owned native data stage not fresh")
    with hold_fresh_access(candidate,candidate_sha,a,ns) as (primary,imp,state,impstate,held),ExitStack() as stack:
        require(digest(baseline_effective) and state["effectiveStateSha256"]==baseline_effective,"fresh candidate restricted effective state differs from pre-Cargo baseline")
        require(type(module_rows) is list and len(module_rows)==79,"exact candidate module closure")
        for r in module_rows:
            h=stack.enter_context(a.held(canonical(Path(r["path"])),False))
            require(h[1]==r["identitySha256"] and h[2]==r["sha256"],"fresh candidate module identity differs")
            access=a.effective_access(h[0],imp)
            check_fresh_module_access(r,access,baseline_access,ns["mapped_readonly"])
        # Parent-prepared owned writable dirs only. Candidate and ancestors
        # stay readonly, with the same fresh restricted impersonation token.
        for data in (cwd,profile,temp):stack.enter_context(hold_writable_owned_directory(a,data,imp))
        intent=stack.enter_context(a.held(canonical(cwd/"intent.json"),False));require(intent[2]==intent_sha,"one-use owned intent mismatch")
        with launch_suspended(primary,argv,env,cwd,stdio,exe,state,impstate,a,ns,profile,temp,exe_sha,exe_identity,nonce,parent_pipes) as scope:
            _bind_scope_stage(scope,held)
            yield scope
# Prospective one-use restricted child bootstrap. All public entries remain
# hard-blocked. This source is not part of the evidence-only v6 workflow.
CLAIM_KEYS={"schema","nonce","recipeHead","recipeTree","runId","case","childPid","childCreation","childTokenIdentitySha256","childEffectiveStateSha256","parentPid","parentCreation","parentImageSha256",
            "candidatePath","candidateSha256","candidateIdentitySha256","runtimePath","runtimeSha256","runtimeIdentitySha256","bundlePath","bundleSha256","bundleIdentitySha256","modulePolicy","modulePolicySha256","sourcePins","proofs"}
REQUIRED_PROOFS={"directLink","stageAccess","runtimeTrust","ownerAdmission"}
SOURCE_NAMES={"windows-0111-restricted-native-candidate.py","windows-0111-restricted-access-observation.py","windows-0111-pe-review.py",*CASES}
MARKERS={"test-desktop-embed.py":"Generic desktop ABI: packaged JS roundtrip, event, bounds and owner/close gates passed",
         "test-desktop-host-r2.py":"R2 desktop ABI: real JS wake/request/post, v2 window options, owner identity and native/ABI close passed",
         "test-desktop-host-r3.py":"R3 desktop ABI: visible owner close, independent wake, hidden evaluation readback and old queries passed"}
MAX_CONTROL=128<<10
MAX_CAPTURE=64<<10
NONCE_RE=re.compile(r"[0-9a-f]{32}\Z")
USED_NONCES=set()
EXPECTED_EXPORTS=tuple(sorted(("nsh_desktop_embed_query_v1","nsh_desktop_embed_query_v2","nsh_desktop_embed_query_v3","nsh_windows_d3d11_target_query_v1","nsh_windows_d3d11_target_query_v2","nsh_windows_desktop_host_query_v1")))

def canonical_json(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def exact_json(raw):
    def pairs(items):
        out={}
        for k,v in items:
            require(k not in out,"duplicate JSON key");out[k]=v
        return out
    obj=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
    require(canonical_json(obj)==raw,"noncanonical JSON")
    return obj
def sha(raw):return hashlib.sha256(raw).hexdigest()
def strict_path_text(value):
    require(type(value) is str and 1<=len(value)<=1024 and not any(ord(c)<32 for c in value),"path text")
    p=PureWindowsPath(value)
    require(p.is_absolute() and ".." not in p.parts and not str(p).startswith("\\\\") and not any(":" in v for v in p.parts[1:]),"path not canonical")
    return p
def check_import_observation(row,expected_sha,old_imports):
    expected=sorted(set(old_imports)|{"vcruntime140_1.dll"})
    require(len(old_imports)==42 and len(expected)==43 and row["sha256"]==expected_sha and row["machine"]=="AMD64" and row["exports"]==list(EXPECTED_EXPORTS) and row["imports"]==expected and row["delayImports"]==[],"exact 43 PE import/export inventory")
    require(row["runtimeImportedSymbols"]==["__CxxFrameHandler4"] and row["importObservation"]=={"required":True,"missingR4":[],"extraR4":["vcruntime140_1.dll"],"delayed":[]},"exact new FH4 only")
def validate_module_policy(rows,claim):
    require(type(rows) is list and 2<=len(rows)<=256 and sha(canonical_json(rows))==claim["modulePolicySha256"],"module policy digest/bound")
    result={}
    for row in rows:
        require(type(row) is dict and set(row)=={"path","sha256","identitySha256","role"} and digest(row["sha256"]) and digest(row["identitySha256"]),"module policy row")
        p=str(strict_path_text(row["path"]));key=p.casefold()
        require(key not in result and row["role"] in ("candidate","runtime","approved-host-module","approved-system-module"),"module policy role/duplicate")
        result[key]=row
    for role in ("candidate","runtime"):
        match=[r for r in rows if r["role"]==role]
        require(len(match)==1 and match[0]=={"path":claim[role+"Path"],"sha256":claim[role+"Sha256"],"identitySha256":claim[role+"IdentitySha256"],"role":role},"exact policy candidate/runtime")
    require(not any(r["role"] not in ("candidate","runtime") and PureWindowsPath(r["path"]).name.casefold() in (DLL,"vcruntime140_1.dll") for r in rows),"module basename collision")
    return result
def validate_claim(raw,nonce,*,consume=False):
    require(type(raw) is bytes and 0<len(raw)<=MAX_CONTROL and type(nonce) is str and NONCE_RE.fullmatch(nonce),"bounded child claim/nonce")
    j=exact_json(raw)
    require(type(j) is dict and set(j)==CLAIM_KEYS and type(j["schema"]) is int and j["schema"]==1 and j["nonce"]==nonce and j["case"] in CASES,"child claim binding")
    require(re.fullmatch(r"[0-9a-f]{40}",j["recipeHead"]) and re.fullmatch(r"[0-9a-f]{40}",j["recipeTree"]) and type(j["runId"]) is int and j["runId"]>0 and type(j["childPid"]) is int and j["childPid"]>0 and type(j["childCreation"]) is str and re.fullmatch(r"[1-9][0-9]{0,19}",j["childCreation"]) and type(j["parentPid"]) is int and j["parentPid"]>0 and j["parentPid"]!=j["childPid"] and type(j["parentCreation"]) is str and re.fullmatch(r"[1-9][0-9]{0,19}",j["parentCreation"]),"child process claim")
    require(all(digest(v) for k,v in j.items() if k.endswith("Sha256")),"child digests")
    for key in ("candidatePath","runtimePath","bundlePath"):strict_path_text(j[key])
    require(type(j["proofs"]) is dict and set(j["proofs"])==REQUIRED_PROOFS and all(digest(v) for v in j["proofs"].values()),"independent native proof inputs")
    require(type(j["sourcePins"]) is dict and set(j["sourcePins"])==SOURCE_NAMES and all(digest(v) for v in j["sourcePins"].values()),"exact helper/fixture source pins")
    validate_module_policy(j["modulePolicy"],j)
    require(nonce not in USED_NONCES,"child nonce already consumed")
    if consume:USED_NONCES.add(nonce)
    return j
def verify_child_identity(claim,pid,creation,token):
    require(type(pid) is int and pid==claim["childPid"] and creation==claim["childCreation"] and token["identitySha256"]==claim["childTokenIdentitySha256"] and token["effectiveStateSha256"]==claim["childEffectiveStateSha256"],"actual child identity/nonce token mismatch")

# Documented Win32 ACTCTX_SECTION_KEYED_DATA layout; requested only absence/
# presence, never dereference redirection data. No RETURN_HACTCTX flag.
class ACTCTX_META(C.Structure):
    _fields_=[("information",C.c_void_p),("sectionBase",C.c_void_p),("sectionLength",W.ULONG),("sectionGlobalDataBase",C.c_void_p),("sectionGlobalDataLength",W.ULONG)]
class ACTCTX_DATA(C.Structure):
    _fields_=[("cbSize",W.ULONG),("formatVersion",W.ULONG),("data",C.c_void_p),("length",W.ULONG),("globalData",C.c_void_p),("globalDataLength",W.ULONG),("sectionBase",C.c_void_p),("sectionTotalLength",W.ULONG),("actctx",W.HANDLE),("rosterIndex",W.ULONG),("flags",W.ULONG),("metadata",ACTCTX_META)]
def check_actctx_absent(find,names):
    for name in names:
        info=ACTCTX_DATA();info.cbSize=C.sizeof(info)
        C.set_last_error(0)
        require(not find(0,None,2,name,C.byref(info)) and C.get_last_error() in (14000,14007),"activation-context DLL redirection or unknown state")

def check_direct_import_paths(import_names,modules,policy,system32,*,complete):
    # API-set contracts are virtual names and need not have their own mapped
    # image. Every concrete direct import must use its exact System32 file.
    direct={n for n in import_names if not n.startswith("api-ms-")}
    expected={str(system32/n).casefold():n for n in direct}
    for path in modules:
        name=PureWindowsPath(path).name.casefold()
        if name in direct:
            require(path in expected and policy[path]["role"] in ("runtime","approved-system-module"),"direct import mapped outside trusted System32")
    if complete:require(set(expected)<=set(modules),"direct mapped import missing")
def actual_child_loader(claim,held_api,held,pe):
    """Actual source only, hardblocked before any load or search mutation."""
    require_admission()
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    H=W.HANDLE;D=W.DWORD;B=W.BOOL;P=C.c_void_p
    set_default=api_fn(k,"SetDefaultDllDirectories",B,[D])
    find=api_fn(k,"FindActCtxSectionStringW",B,[D,P,W.ULONG,W.LPCWSTR,C.POINTER(ACTCTX_DATA)])
    getmod=api_fn(k,"GetModuleHandleW",H,[W.LPCWSTR])
    filename=api_fn(k,"GetModuleFileNameW",D,[H,W.LPWSTR,D])
    load=api_fn(k,"LoadLibraryExW",H,[W.LPCWSTR,H,D])
    enum=api_fn(k,"K32EnumProcessModules",B,[H,C.POINTER(H),D,C.POINTER(D)])
    mapped_path=api_fn(k,"K32GetMappedFileNameW",D,[H,P,W.LPWSTR,D])
    getproc=api_fn(k,"GetCurrentProcess",H,[])
    def module_path(h):
        b=C.create_unicode_buffer(32768);n=filename(h,b,len(b))
        require(0<n<len(b)-1,"mapped module path unavailable/truncated")
        return canonical(Path(b.value))
    policy=validate_module_policy(claim["modulePolicy"],claim)
    candidate=canonical(claim["candidatePath"]);runtime=canonical(claim["runtimePath"])
    require(runtime==held_api.system_root()/"vcruntime140_1.dll","actual System32 runtime path")
    require(set(x.name.casefold() for x in candidate.parent.iterdir())=={DLL},"candidate directory collision/extra file")
    # Read and re-hash exact held DLL; held Api identity has no share-write/delete.
    with candidate.open("rb") as source:raw=source.read((128<<20)+1)
    require(256<=len(raw)<=128<<20,"candidate PE bound")
    imports=pe["inspect"](raw,expected_exports=EXPECTED_EXPORTS,observe_imports=True,observe_runtime_symbols=True)
    check_import_observation(imports,claim["candidateSha256"],pe["IMPORTS"])
    require(set_default(0x800),"System32-only loader defaults refused")
    check_actctx_absent(find,[DLL,*imports["imports"]])
    require(not getmod(DLL),"candidate preloaded unexpectedly")
    pre_runtime=getmod("vcruntime140_1.dll")
    if pre_runtime:require(module_path(pre_runtime)==runtime,"preexisting runtime conflicts")
    def observe_modules():
        modules=(H*256)();n=D()
        require(enum(getproc(),modules,C.sizeof(modules),C.byref(n)) and 0<n.value<=C.sizeof(modules) and n.value%C.sizeof(H)==0,"mapped module inventory unavailable/bounded")
        result={}
        for h in modules[:n.value//C.sizeof(H)]:
            path=module_path(h);key=str(path).casefold()
            require(key in policy and key not in result and key in held,"unreviewed mapped module")
            row=policy[key];hh=held[key]
            require(hh[1]==row["identitySha256"] and hh[2]==row["sha256"],"mapped module held identity differs")
            # Actual image backing NT path must equal the held file handle's
            # VOLUME_NAME_NT form, not merely a current DOS path string.
            mapped=C.create_unicode_buffer(32768);final=C.create_unicode_buffer(32768)
            mn=mapped_path(getproc(),P(h),mapped,len(mapped));fn=held_api.final(hh[0],final,len(final),2)
            require(0<mn<len(mapped)-1 and 0<fn<len(final)-1 and mapped.value.casefold()==final.value.casefold(),"mapped module backing file differs")
            result[key]=int(h)
        return result
    baseline=observe_modules()
    check_direct_import_paths(imports["imports"],baseline,policy,held_api.system_root(),complete=False)
    require(str(candidate).casefold() not in baseline,"candidate preloaded")
    h=load(str(candidate),None,0x900)
    require(bool(h),"controlled candidate LoadLibraryEx failed")
    # Retain module until process exit; fixture does not unload/reload. No
    # force-unload on failure while native objects may still hold references.
    after=observe_modules();check_direct_import_paths(imports["imports"],after,policy,held_api.system_root(),complete=True)
    rh=getmod("vcruntime140_1.dll")
    require(bool(rh) and module_path(h)==candidate and module_path(rh)==runtime,"actual mapped candidate/runtime path mismatch")
    require(after.get(str(candidate).casefold())==int(h) and after.get(str(runtime).casefold())==int(rh),"actual mapped handle inventory mismatch")
    require(all(after.get(p)==handle for p,handle in baseline.items()),"preexisting module mapping changed")
    module=C.CDLL(str(candidate),handle=h) # binds already loaded handle, not another load
    observed={k:claim[k] for k in ("candidatePath","candidateSha256","candidateIdentitySha256","runtimePath","runtimeSha256","runtimeIdentitySha256","childTokenIdentitySha256")}
    observed.update(moduleHandle=int(h),runtimeHandle=int(rh),candidateDirectoryCollision=False,defaultSearchSystem32Only=True,activationContextUnredirected=True)
    check_module({k:claim[k] for k in ("candidatePath","candidateSha256","candidateIdentitySha256","runtimePath","runtimeSha256","runtimeIdentitySha256","childTokenIdentitySha256")},observed)
    def recheck():
        check_actctx_absent(find,[DLL,*imports["imports"]]);final=observe_modules()
        check_direct_import_paths(imports["imports"],final,policy,held_api.system_root(),complete=True)
        require(final.get(str(candidate).casefold())==int(h) and final.get(str(runtime).casefold())==int(rh) and all(final.get(p)==v for p,v in baseline.items()),"candidate/runtime module identity changed")
        require(module_path(h)==candidate and module_path(rh)==runtime,"mapped module final path changed")
        return sha(canonical_json(sorted((sha(p.encode("utf8")),policy[p]["sha256"],policy[p]["identitySha256"]) for p in final)))
    return module,observed,recheck

def verify_control_parent(claim,server_pid,client_pid,parent_creation,parent_image_sha):
    require(server_pid==claim["parentPid"] and client_pid in (claim["parentPid"],claim["childPid"])
            and parent_creation==claim["parentCreation"] and parent_image_sha==claim["parentImageSha256"],"inherited control parent identity mismatch")

def actual_control_parent(claim,api,k):
    # Query the actual inherited pipe endpoint, not a claimed parent PID.
    # Anonymous-pipe implementation support is not assumed: API failure is
    # NONPASS, not fallback to a raw user-supplied PID.
    H=W.HANDLE;D=W.DWORD;B=W.BOOL
    getstd=api_fn(k,"GetStdHandle",H,[D]);ft=api_fn(k,"GetFileType",D,[H])
    server=api_fn(k,"GetNamedPipeServerProcessId",B,[H,C.POINTER(W.ULONG)])
    client=api_fn(k,"GetNamedPipeClientProcessId",B,[H,C.POINTER(W.ULONG)])
    openp=api_fn(k,"OpenProcess",H,[D,B,D])
    qimage=api_fn(k,"QueryFullProcessImageNameW",B,[H,D,W.LPWSTR,C.POINTER(D)])
    times=api_fn(k,"GetProcessTimes",B,[H,*([C.POINTER(W.FILETIME)]*4)])
    pipe=getstd(0xfffffff6);require(bool(pipe) and ft(pipe)==3,"control stdin not pipe")
    sp,cp=W.ULONG(),W.ULONG()
    require(server(pipe,C.byref(sp)) and client(pipe,C.byref(cp)),"inherited pipe endpoint identity unavailable")
    require(sp.value==claim["parentPid"] and cp.value in (claim["parentPid"],claim["childPid"]),"inherited pipe endpoints differ")
    ph=openp(0x1000,False,sp.value);require(bool(ph),"actual parent process unavailable")
    try:
        t=[W.FILETIME() for _ in range(4)];require(times(ph,*[C.byref(x) for x in t]),"actual parent birth unavailable")
        buf=C.create_unicode_buffer(32768);n=D(len(buf));require(qimage(ph,0,buf,C.byref(n)) and 0<n.value<len(buf),"actual parent image unavailable")
        with api.held(canonical(Path(buf.value)),False) as row:
            verify_control_parent(claim,sp.value,cp.value,str(t[0].dwHighDateTime<<32|t[0].dwLowDateTime),row[2])
    finally:require(api.close(ph),"parent process handle close")

class BoundedFixtureText(io.StringIO):
    def write(self,value):
        require(type(value) is str and len(value)<=4096 and len(self.getvalue().encode("utf8"))+len(value.encode("utf8"))<=4096,"fixture Python output cap")
        return super().write(value)
def child_bootstrap(nonce):
    # Refuse BEFORE reading inherited control or opening API/module handles.
    require_admission()
    kernel=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    getstd=api_fn(kernel,"GetStdHandle",W.HANDLE,[W.DWORD]);ft=api_fn(kernel,"GetFileType",W.DWORD,[W.HANDLE])
    stdio=[getstd(n) for n in (0xfffffff6,0xfffffff5,0xfffffff4)]
    require(len(set(stdio))==3 and all(h and ft(h)==3 for h in stdio),"child explicit stdin/stdout/stderr pipe scope")
    claim=validate_claim(sys.stdin.buffer.read(MAX_CONTROL+1),nonce,consume=True)
    owner_sha,policy=require_admission()
    require(claim["proofs"]["ownerAdmission"]==owner_sha and claim["sourcePins"]==policy["restrictedSourcePins"] and claim["recipeHead"]==os.environ["RF_EXPECTED_RECIPE_SHA"] and claim["recipeTree"]==os.environ["RF_EXPECTED_RECIPE_TREE"] and str(claim["runId"])==os.environ["GITHUB_RUN_ID"],"restricted child immutable owner proof")
    ns=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));api=ns["APIs"]()
    pe=runpy.run_path(str(HERE/"windows-0111-pe-review.py"))
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    get_times=api_fn(k,"GetProcessTimes",W.BOOL,[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)])
    actual_control_parent(claim,api,k)
    times=[W.FILETIME() for _ in range(4)]
    require(get_times(api.process(),*[C.byref(x) for x in times]),"actual child process times")
    creation=str(times[0].dwHighDateTime<<32|times[0].dwLowDateTime)
    with api.current_token(query_only=True) as token,api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
        tokenrow=api.token_state(token,api.sid_hash(admin),api.sid_hash(users),api.dangerous_ids())
        ns["validate_token"](tokenrow,1);require(ns["token_candidate"](tokenrow),"actual child token not restricted")
        verify_child_identity(claim,os.getpid(),creation,tokenrow)
    with ExitStack() as stack:
        for n,h in claim["sourcePins"].items():
            item=stack.enter_context(api.held(canonical(HERE/n),False));require(item[2]==h,"held helper/fixture source mismatch")
        bundle=canonical(claim["bundlePath"]);b=stack.enter_context(api.held(bundle,False))
        require(b[1]==claim["bundleIdentitySha256"] and b[2]==claim["bundleSha256"],"held fixture bundle mismatch")
        policy=validate_module_policy(claim["modulePolicy"],claim)
        held={p:stack.enter_context(api.held(canonical(row["path"]),False)) for p,row in policy.items()}
        require(all(held[p][1]==row["identitySha256"] and held[p][2]==row["sha256"] for p,row in policy.items()),"held reviewed module policy differs")
        module,observed,recheck=actual_child_loader(claim,api,held,pe)
        # Existing native fixture itself provides real capability witnesses;
        # no predeclared WARP/hardware success. Failure/skip is never a marker.
        out=BoundedFixtureText();err=BoundedFixtureText()
        with redirect_stdout(out),redirect_stderr(err):
            entry=runpy.run_path(str(HERE/claim["case"]))["main"]
            require(module._handle==observed["moduleHandle"] and Path(module._name)==canonical(claim["candidatePath"]),"fixture module handle mismatch")
            entry(verified_module=module,argv=[claim["candidatePath"],str(bundle),*CASES[claim["case"]]])
        require(out.getvalue().strip()==MARKERS[claim["case"]] and not err.getvalue(),"actual foreign fixture marker mismatch")
        mapped_sha=recheck()
        return {"schema":1,"nonce":nonce,"case":claim["case"],"claimSha256":sha(canonical_json(claim)),"pid":os.getpid(),"creation":creation,"childTokenIdentitySha256":tokenrow["identitySha256"],"candidateSha256":claim["candidateSha256"],"runtimeSha256":claim["runtimeSha256"],"fixtureBundleSha256":claim["bundleSha256"],"actualMappedModulesSha256":mapped_sha,"marker":MARKERS[claim["case"]],"foreignAbiPass":True,"sourceRustTestsExecuted":False,"hardwareAcceptance":False,"driverKind":"unknown","actualHiddenD3dReadback":claim["case"]=="test-desktop-host-r3.py"}
def verify_capture(raw,stderr,claim,job):
    require(type(raw) is bytes and 0<len(raw)<=MAX_CAPTURE and type(stderr) is bytes and not stderr,"bounded exact native stdout/stderr")
    require(type(job) is dict and set(job)=={"rootExitCode","jobTotalProcesses","jobActiveProcesses","stdoutEof","stderrEof","naturalDrain","forcedTermination"},"native Job capture shape")
    require(type(job["rootExitCode"]) is int and job["rootExitCode"]==0 and type(job["jobTotalProcesses"]) is int and job["jobTotalProcesses"]==1 and type(job["jobActiveProcesses"]) is int and job["jobActiveProcesses"]==0 and all(job[k] is True for k in ("stdoutEof","stderrEof","naturalDrain")) and job["forcedTermination"] is False,"native child exit/drain or extra process")
    r=exact_json(raw)
    expected={"schema":1,"nonce":claim["nonce"],"case":claim["case"],"claimSha256":sha(canonical_json(claim)),"pid":claim["childPid"],"creation":claim["childCreation"],"childTokenIdentitySha256":claim["childTokenIdentitySha256"],"candidateSha256":claim["candidateSha256"],"runtimeSha256":claim["runtimeSha256"],"fixtureBundleSha256":claim["bundleSha256"],"marker":MARKERS[claim["case"]],"foreignAbiPass":True,"sourceRustTestsExecuted":False,"hardwareAcceptance":False,"driverKind":"unknown","actualHiddenD3dReadback":claim["case"]=="test-desktop-host-r3.py"}
    require(type(r) is dict and set(r)==set(expected)|{"actualMappedModulesSha256"} and digest(r["actualMappedModulesSha256"]) and type(r["schema"]) is int and type(r["pid"]) is int and all(type(r[k]) is bool for k in ("foreignAbiPass","sourceRustTestsExecuted","hardwareAcceptance","actualHiddenD3dReadback")) and all(r[k]==v for k,v in expected.items()),"native actual child receipt identity/result")
    # Do not expose module handles, raw paths, stdout/stderr or parent control
    # data. Caller still has to witness the owning manager exit externally.
    return {"status":"CANDIDATE_FOREIGN_RESULT_PENDING_CALLER","actualChildReceipt":r,"stdoutBytes":len(raw),"stdoutSha256":sha(raw),"stderrBytes":len(stderr),"stderrSha256":sha(stderr),"job":job,"releaseAuthorized":False}

def capture_own_restricted_child(scope,claim,*,timeout=90):
    require_admission()
    raw,err,job,verified=_capture_scoped_raw(scope,claim,timeout=timeout)
    return verify_capture(raw,err,verified,job)

def _capture_scoped_raw(scope,claim,*,timeout=90,baseline=False,capture_trace=None):
    if baseline:
        require(type(capture_trace) is CaptureDiagnostic,"exact parent capture diagnostic")
        require_baseline_admission()
    else:
        require(capture_trace is None,"foreign capture has no baseline diagnostic")
        require_admission()
    require(type(timeout) is int and 0<timeout<=90,"owned bounded child capture")
    with _capture_lease(scope,claim,baseline=baseline,capture_trace=capture_trace) as child:
        capture_mark(capture_trace,"capture-bindings")
        control_writer=child["controlWriter"];readers=child["readers"]
        import _winapi
        k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);H=W.HANDLE;D=W.DWORD;B=W.BOOL;P=C.c_void_p
        query=api_fn(k,"QueryInformationJobObject",B,[H,C.c_int,P,D,C.POINTER(D)])
        peek=api_fn(k,"PeekNamedPipe",B,[H,P,D,P,C.POINTER(D),P])
        buffers={n:bytearray() for n in readers};eof={n:False for n in readers};write_ok=[];write_rows=[];writer=None
        deadline=time.monotonic()+timeout;root_exit_at=None
        # Only immutable canonical bytes bound before the one-use resume.
        control=child["claimRaw"];claim=exact_json(control)
        def write_control():
            if capture_trace is None:
                # Original foreign capture path unchanged.
                try:
                    count,code=_winapi.WriteFile(control_writer,control)
                    write_ok.append(code==0 and count==len(control))
                except OSError:write_ok.append(False)
                finally:_winapi.CloseHandle(control_writer)
                return
            # Baseline-only: retain bounded numeric result, never emit thread
            # traceback, path, claim bytes or raw exception text.
            count=None;code=None;good=False
            try:
                count,code=_winapi.WriteFile(control_writer,control)
                good=code==0 and count==len(control)
            except Exception as problem:
                e=getattr(problem,"winerror",None);code=e if type(e) is int and 0<=e<=0xffffffff else None
            finally:
                try:_winapi.CloseHandle(control_writer)
                except Exception as problem:
                    good=False;e=getattr(problem,"winerror",None);code=e if type(e) is int and 0<=e<=0xffffffff else None
            count=count if type(count) is int and 0<=count<=MAX_CONTROL else None
            code=code if type(code) is int and 0<=code<=0xffffffff else None
            write_ok.append(good);write_rows.append((good,count,code))
        capture_mark(capture_trace,"control-writer-start")
        with _SCOPE_LOCK:
            require(_registered_scope(scope) is child and child["resumed"] and child["writer"] is None,"scope closed before control writer")
            writer=threading.Thread(target=write_control,daemon=True);writer.start()
            child["writer"]=writer;_WRITER_TRANSFERRED.add(scope)
            if capture_trace is not None:capture_trace.write_state="PENDING";capture_trace.writer_rows=write_rows
        try:
            while True:
                now=time.monotonic()
                if now>=deadline:capture_mark(capture_trace,"capture-deadline")
                require(now<deadline,"restricted child capture deadline")
                for key,h in readers.items():
                    if eof[key]:continue
                    n=D();capture_mark(capture_trace,key+"-peek")
                    if capture_trace is not None:C.set_last_error(0)
                    ok=peek(h,None,0,None,C.byref(n),None)
                    if not ok:
                        error=C.get_last_error()&0xffffffff
                        if capture_trace is not None and error not in (109,232):capture_trace.api_error("PeekNamedPipe",error,"ctypes-last-error")
                        require(error in (109,232),"restricted output pipe failed");eof[key]=True
                    elif n.value:
                        capture_mark(capture_trace,key+"-read")
                        try:chunk,code=_winapi.ReadFile(h,min(n.value,MAX_CAPTURE-len(buffers[key])+1,65536))
                        except OSError as problem:
                            capture_winerror(capture_trace,"ReadFile",problem);raise
                        if capture_trace is not None and type(code) is int and 0<code<=0xffffffff:capture_trace.api_error("ReadFile",code,"winapi-return-code")
                        require(code==0 and bool(chunk),"restricted output read failed")
                        buffers[key].extend(chunk);require(len(buffers[key])<=MAX_CAPTURE,"restricted output cap")
                    if capture_trace is not None:capture_trace.observe_io(buffers,eof)
                capture_mark(capture_trace,"job-accounting")
                info=JOB_ACCOUNTING()
                if capture_trace is not None:C.set_last_error(0)
                queried=query(child["job"],1,C.byref(info),C.sizeof(info),None)
                if capture_trace is not None:
                    if queried:capture_trace.job_total=int(info.total);capture_trace.job_active=int(info.active)
                    else:capture_trace.api_error("QueryInformationJobObject",C.get_last_error()&0xffffffff,"ctypes-last-error")
                require(queried,"restricted Job accounting unavailable")
                require(info.total==1,"unexpected extra process in restricted candidate Job")
                capture_mark(capture_trace,"root-wait")
                try:waited=_winapi.WaitForSingleObject(child["process"],0)
                except OSError as problem:
                    capture_winerror(capture_trace,"WaitForSingleObject",problem);raise
                if capture_trace is not None:require(waited in (_winapi.WAIT_OBJECT_0,258),"baseline owned root wait result")
                if waited==_winapi.WAIT_OBJECT_0:
                    capture_mark(capture_trace,"root-exit-code")
                    try:rc=_winapi.GetExitCodeProcess(child["process"])
                    except OSError as problem:
                        capture_winerror(capture_trace,"GetExitCodeProcess",problem);raise
                    if capture_trace is not None:capture_trace.root_exit=rc
                    else:require(rc==0,"restricted child nonzero exit")
                    # A failed baseline root may emit a finite stage marker
                    # just before exit. Use only the already existing bounded
                    # tail drain; it can NEVER convert a nonzero exit to PASS.
                    if root_exit_at is None:root_exit_at=min(deadline,now+5)
                    if all(eof.values()) and info.active==0:
                        capture_mark(capture_trace,"control-write-drain")
                        writer.join(timeout=max(0,min(1,deadline-time.monotonic())))
                        require(not writer.is_alive() and write_ok==[True],"control pipe write incomplete")
                        capture_mark(capture_trace,"root-nonzero-exit")
                        require(rc==0,"restricted child nonzero exit")
                        return bytes(buffers["stdout"]),bytes(buffers["stderr"]),{"rootExitCode":rc,"jobTotalProcesses":int(info.total),"jobActiveProcesses":int(info.active),"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False},claim
                    if now>=root_exit_at:capture_mark(capture_trace,"natural-drain-deadline")
                    require(now<root_exit_at,"restricted child exited without natural Job and pipe drain")
                time.sleep(.01)
        finally:
            if capture_trace is not None:
                capture_trace.observe_io(buffers,eof);capture_trace.observe_writer(write_rows)


def run_one_candidate(template,expected_exe,exe_sha,exe_identity,env,cwd,owned_profile,owned_temp,*,baseline_effective=None,baseline_access_raw=None):
    """Candidate-only parent entry, source review scaffold; no actual execution."""
    require_admission()
    require(os.name=="nt" and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_RUN_ATTEMPT")=="1" and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and os.environ.get("GITHUB_REF")=="refs/heads/dot/windows-0111-notice-candidate-intake" and os.environ.get("RUNNER_OS")=="Windows" and os.environ.get("GITHUB_WORKFLOW_REF")=="blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","exact hosted only")
    require(template["recipeHead"]==os.environ.get("GITHUB_SHA")==os.environ.get("RF_EXPECTED_RECIPE_SHA") and template["recipeTree"]==os.environ.get("RF_EXPECTED_RECIPE_TREE") and str(template["runId"])==os.environ.get("GITHUB_RUN_ID"),"hosted recipe/run binding")
    # Template has no child identity or nonce before this private parent
    # reserves the one-use channel. Exact proof inputs are externally reviewed
    # in a future version; no Boolean or hash itself self-authorizes.
    dynamic={"nonce","childPid","childCreation","childTokenIdentitySha256","childEffectiveStateSha256","parentPid","parentCreation","parentImageSha256"}
    require(type(template) is dict and set(template)==CLAIM_KEYS-dynamic,"exact parent claim template")
    owner_sha,policy=require_admission()
    require(template["proofs"]["ownerAdmission"]==owner_sha and template["sourcePins"]==policy["restrictedSourcePins"],"restricted parent immutable owner proof")
    nonce=secrets.token_hex(16)
    # Validate all immutable fields before even creating a suspended child;
    # placeholder process state below is only structural, never evidence.
    structural=dict(template,nonce=nonce,childPid=2,childCreation="1",childTokenIdentitySha256="0"*64,childEffectiveStateSha256="0"*64,parentPid=1,parentCreation="1",parentImageSha256="0"*64)
    validate_claim(canonical_json(structural),nonce)
    validate_parent_baseline_access(template["modulePolicy"],baseline_access_raw)
    stage=canonical(cwd);profile=canonical(owned_profile);temp=canonical(owned_temp);candidate=canonical(template["candidatePath"])
    check_owned_scope(candidate,stage,profile,temp,template["case"])
    require({p.name for p in stage.iterdir()}=={"profile","temp"} and not any(profile.iterdir()) and not any(temp.iterdir()),"prior candidate attempt retained; no retry")
    # Durable one-use intent. No overwrite or deletion, including NONPASS.
    intent=canonical_json({"schema":1,"nonce":nonce,"case":template["case"],"candidateSha256":template["candidateSha256"],"templateSha256":sha(canonical_json(template)),"baselineAccessSha256":sha(baseline_access_raw)})
    with (stage/"intent.json").open("xb") as f:f.write(intent)
    intent_sha=sha(intent)
    # A future exact independently reviewed owner must hold this parent
    # bootstrap and API source at entry; hard admission remains refused.
    ns=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));a=ns["APIs"]()
    import _winapi
    require(canonical(sys.executable)==canonical(expected_exe),"actual manager interpreter differs")
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    timestamps=[W.FILETIME() for _ in range(4)]
    require(api_fn(k,"GetProcessTimes",W.BOOL,[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)])(a.process(),*[C.byref(x) for x in timestamps]),"parent creation unavailable")
    parent_creation=str(timestamps[0].dwHighDateTime<<32|timestamps[0].dwLowDateTime)
    handles=set();child_scope=None
    def pipe():
        pair=_winapi.CreatePipe(None,65536);handles.update(pair);return pair
    def inheritable(handle):
        proc=_winapi.GetCurrentProcess();h=_winapi.DuplicateHandle(proc,handle,proc,0,True,_winapi.DUPLICATE_SAME_ACCESS);handles.add(h);return h
    def close_owned(h):
        require(h in handles,"not an owned pipe");handles.remove(h);_winapi.CloseHandle(h)
    try:
        control_r,control_w=pipe();stdout_r,stdout_w=pipe();stderr_r,stderr_w=pipe()
        child_handles=tuple(inheritable(h) for h in (control_r,stdout_w,stderr_w))
        for h in (control_r,stdout_w,stderr_w):close_owned(h)
        argv=[str(canonical(expected_exe)),"-I","-S","-B",str(canonical(HERE/"windows-0111-restricted-native-candidate.py")),"--child",nonce]
        with ExitStack() as stack:
            parent_exe=stack.enter_context(a.held(canonical(expected_exe),False));require(parent_exe[2]==exe_sha and parent_exe[1]==exe_identity,"parent executable identity")
            for n,h in template["sourcePins"].items():
                require(n in SOURCE_NAMES,"unknown source pin")
                src=stack.enter_context(a.held(canonical(HERE/n),False));require(src[2]==h,"parent held source pin mismatch")
            b=stack.enter_context(a.held(canonical(template["bundlePath"]),False))
            require(b[1]==template["bundleIdentitySha256"] and b[2]==template["bundleSha256"],"parent held fixture bundle mismatch")
            for row in validate_module_policy(template["modulePolicy"],template).values():
                h=stack.enter_context(a.held(canonical(row["path"]),False));require(h[1]==row["identitySha256"] and h[2]==row["sha256"],"parent held module policy mismatch")
            with prospective_suspended_scope(template["candidatePath"],template["candidateSha256"],argv,env,cwd,child_handles,expected_exe,owned_profile,owned_temp,exe_sha,exe_identity,template["case"],intent_sha,nonce,(control_w,stdout_r,stderr_r),module_rows=template["modulePolicy"],baseline_effective=baseline_effective,baseline_access_raw=baseline_access_raw) as child_scope:
                child=scope_identity(child_scope)
                require(all(child[k]==template[k] for k in ("candidateIdentitySha256","runtimeIdentitySha256","runtimeSha256")),"same-token stage physical identity changed")
                for h in child_handles:close_owned(h)
                claim=dict(template,nonce=nonce,childPid=child["pid"],childCreation=child["creation"],childTokenIdentitySha256=child["childTokenIdentitySha256"],childEffectiveStateSha256=child["childEffectiveStateSha256"],parentPid=os.getpid(),parentCreation=parent_creation,parentImageSha256=exe_sha)
                validate_claim(canonical_json(claim),nonce)
                # The capture owns control writer after the child is resumed.
                # On early refusal capture must still close its writer.
                result=capture_own_restricted_child(child_scope,claim)
                require(_writer_transferred(child_scope),"control writer not started")
                return result
    finally:
        # Child scope has already drained or terminated ONLY its own Job.
        # If writer started it owns and closes the control handle. Otherwise
        # parent retains it (including pre-resume/early validation failure).
        if _writer_transferred(child_scope):
            handles.discard(control_w)
        cleanup_ok=True
        for h in list(handles):
            try:close_owned(h)
            except OSError:cleanup_ok=False
        require(cleanup_ok,"owned control/output handles failed to close/drain")
# Separate pre-Cargo baseline mode. No candidate path/fixture/module handle
# exists in this claim, and a baseline lease cannot enter the foreign route.
BASELINE_KEYS={"schema","mode","nonce","recipeHead","recipeTree","runId","childPid","childCreation","childTokenIdentitySha256","childEffectiveStateSha256","parentPid","parentCreation","parentImageSha256","ownerAdmissionSha256","proposalSha256","modulePinsSha256","desktopBindingSha256","modulePins","sourcePins"}
def require_baseline_owner():
    if os.environ.get("RF_NATIVE_BASELINE_0111","false")=="true":
        gate=runpy.run_path(str(HERE/"windows-0111-baseline-owner-admission.py"))
        policy=gate["require_hosted"](os.environ)
        return gate["POLICY_SHA256"],policy,HERE/gate["POLICY_FILE"]
    require(os.environ.get("RF_NATIVE_BASELINE_0111","false")=="false","invalid baseline-only option")
    require(BASELINE_PROPOSAL_SHA256 is not None,"RESTRICTED_HELPER_PRE_CARGO_BASELINE_NOT_ADMITTED")
    owner_sha,policy=require_admission()
    return owner_sha,policy,HERE/"windows-0111-native-owner-policy.json"
def require_baseline_admission():
    _,policy,_=require_baseline_owner()
    expected=(policy["proposalSha256"] if os.environ.get("RF_NATIVE_BASELINE_0111","false")=="true" else BASELINE_PROPOSAL_SHA256)
    path=canonical(HERE/"windows-0111-native-owner-policy-proposal.json")
    with path.open("rb") as f:raw=f.read(MAX_CONTROL+1)
    require(0<len(raw)<=MAX_CONTROL and sha(raw)==expected,"exact reviewed baseline proposal")
    proposal=exact_json(raw)
    require(proposal["schema"]=="windows-0111-native-owner-policy-proposal-v1" and proposal["restrictedHelperBaselineRequiredBeforeCargo"] is True and proposal["requiredHelperArgv"]==["-I","-S","-B"] and proposal["nativeLoadAuthorized"] is False,"baseline scope")
    return raw,proposal
def validate_baseline_claim(raw,nonce,*,consume=False):
    require(type(raw) is bytes and 0<len(raw)<=MAX_CONTROL and type(nonce) is str and NONCE_RE.fullmatch(nonce),"bounded baseline claim")
    j=exact_json(raw)
    require(type(j) is dict and set(j)==BASELINE_KEYS and type(j["schema"]) is int and j["schema"]==2 and j["mode"]=="pre-cargo-baseline" and j["nonce"]==nonce,"baseline claim mode")
    require(all(type(j[k]) is str and re.fullmatch("[0-9a-f]{40}",j[k]) for k in ("recipeHead","recipeTree")) and type(j["runId"]) is int and j["runId"]>0 and all(type(j[k]) is int and j[k]>0 for k in ("childPid","parentPid")) and j["childPid"]!=j["parentPid"] and all(type(j[k]) is str and re.fullmatch("[1-9][0-9]{0,19}",j[k]) for k in ("childCreation","parentCreation")),"actual baseline process identity")
    require(all(digest(v) for k,v in j.items() if k.endswith("Sha256")),"baseline claim digests")
    require(type(j["sourcePins"]) is dict and set(j["sourcePins"])==SOURCE_NAMES and all(digest(v) for v in j["sourcePins"].values()),"baseline source pins")
    pins=j["modulePins"];require(type(pins) is list and len(pins)==78 and sha(canonical_json(pins))==j["modulePinsSha256"],"baseline physical module pin inventory")
    keys=set()
    for row in pins:
        require(type(row) is dict and set(row)=={"base","relative","identitySha256","sha256","size","signatureSha256","accessMask"} and row["base"] in ("system32","python") and type(row["relative"]) is str and re.fullmatch("[a-z0-9_.-]+(?:/[a-z0-9_.-]+){0,3}",row["relative"]) and not any(p in (".","..") for p in row["relative"].split("/")) and all(digest(row[k]) for k in ("identitySha256","sha256","signatureSha256")) and type(row["size"]) is int and row["size"]>0 and type(row["accessMask"]) is int and 0<row["accessMask"]<2**32,"baseline module pin")
        key=row["base"],row["relative"];require(key not in keys,"duplicate baseline module pin");keys.add(key)
    require(("python","python.exe") in keys and nonce not in USED_NONCES,"baseline interpreter/nonce")
    if consume:USED_NONCES.add(nonce)
    return j
def baseline_pin_match(proposal,rows):
    pins={(r["base"],r["relative"]):r for r in proposal["staticModulePins"]}
    require(type(rows) is list and len(rows)==len(pins)==78 and len({(r["base"],r["relative"]) for r in rows})==78,"exact baseline pin set")
    for r in rows:
        p=pins.get((r["base"],r["relative"]))
        require(p is not None and all(type(r[k]) is type(p[k]) and r[k]==p[k] for k in ("sha256","size","signatureSha256","accessMask")),"fresh static baseline pin differs")
def baseline_child_bootstrap(nonce,*,child_trace=None):
    # Exact same interpreter/bootstrap dependencies as candidate mode; no
    # candidate DLL path, fixture bundle, candidate load or external process.
    mark_child_baseline(child_trace,"owner-admission")
    proposal_raw,proposal=require_baseline_admission()
    owner_sha,policy,owner_path=require_baseline_owner()
    mark_child_baseline(child_trace,"inherited-stdio")
    kernel=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    getstd=api_fn(kernel,"GetStdHandle",W.HANDLE,[W.DWORD]);ft=api_fn(kernel,"GetFileType",W.DWORD,[W.HANDLE])
    stdio=[getstd(n) for n in (0xfffffff6,0xfffffff5,0xfffffff4)]
    require(len(set(stdio))==3 and all(h and ft(h)==3 for h in stdio),"baseline inherited pipe scope")
    mark_child_baseline(child_trace,"control-claim")
    claim=validate_baseline_claim(sys.stdin.buffer.read(MAX_CONTROL+1),nonce,consume=True)
    mark_child_baseline(child_trace,"owner-claim-proof")
    require(claim["proposalSha256"]==sha(proposal_raw) and claim["ownerAdmissionSha256"]==owner_sha and claim["sourcePins"]==policy["restrictedSourcePins"] and claim["recipeHead"]==os.environ["RF_EXPECTED_RECIPE_SHA"] and claim["recipeTree"]==os.environ["RF_EXPECTED_RECIPE_TREE"] and str(claim["runId"])==os.environ["GITHUB_RUN_ID"],"baseline owner/run proof")
    mark_child_baseline(child_trace,"pin-inventory")
    baseline_pin_match(proposal,claim["modulePins"])
    mark_child_baseline(child_trace,"access-bootstrap")
    ns=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));api=ns["APIs"]()
    pe=runpy.run_path(str(HERE/"windows-0111-pe-review.py"))
    mark_child_baseline(child_trace,"anticipated-imports")
    require(sorted(set(pe["IMPORTS"])|{"vcruntime140_1.dll"})==sorted(proposal["directConcrete"]+proposal["directVirtual"]),"baseline exact anticipated direct imports")
    mark_child_baseline(child_trace,"control-parent")
    actual_control_parent(claim,api,kernel)
    mark_child_baseline(child_trace,"child-creation")
    stamps=[W.FILETIME() for _ in range(4)]
    require(api_fn(kernel,"GetProcessTimes",W.BOOL,[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)])(api.process(),*[C.byref(x) for x in stamps]),"baseline actual child creation")
    creation=str(stamps[0].dwHighDateTime<<32|stamps[0].dwLowDateTime)
    mark_child_baseline(child_trace,"current-token")
    with api.current_token(query_only=True) as token,api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
        tokenrow=api.token_state(token,api.sid_hash(admin),api.sid_hash(users),api.dangerous_ids())
        ns["validate_token"](tokenrow,1);require(ns["token_candidate"](tokenrow),"baseline actual child not restricted")
        verify_child_identity(claim,os.getpid(),creation,tokenrow)
    mark_child_baseline(child_trace,"owned-ui-binding")
    ui_probe=StartupAPIs(api,ns)
    require(sha(canonical_json(snapshot_binding(ui_probe)))==claim["desktopBindingSha256"],"actual restricted child owned UI differs")
    with ExitStack() as stack:
        mark_child_baseline(child_trace,"held-source")
        for n,h in claim["sourcePins"].items():
            item=stack.enter_context(api.held(canonical(HERE/n),False));require(item[2]==h,"baseline held source")
        mark_child_baseline(child_trace,"held-policy")
        pr=stack.enter_context(api.held(canonical(HERE/"windows-0111-native-owner-policy-proposal.json"),False));require(pr[2]==claim["proposalSha256"],"held baseline proposal")
        op=stack.enter_context(api.held(canonical(owner_path),False));require(op[2]==claim["ownerAdmissionSha256"],"held baseline owner policy")
        paths={"system32":api.system_root(),"python":canonical(Path(sys.executable)).parent}
        pinmap={};held={}
        mark_child_baseline(child_trace,"held-module")
        for r in claim["modulePins"]:
            path=canonical(paths[r["base"]]/Path(r["relative"]));key=str(path).casefold()
            require(key not in pinmap,"baseline canonical path collision")
            pinmap[key]=r;h=stack.enter_context(api.held(path,False));require(h[1]==r["identitySha256"] and h[2]==r["sha256"] and api.file_identity(h[0],False)[3]==r["size"],"baseline actual held module identity")
            held[key]=h
        H=W.HANDLE;D=W.DWORD;B=W.BOOL;P=C.c_void_p
        mark_child_baseline(child_trace,"loader-search")
        require(api_fn(kernel,"SetDefaultDllDirectories",B,[D])(0x800),"baseline System32 search")
        find=api_fn(kernel,"FindActCtxSectionStringW",B,[D,P,W.ULONG,W.LPCWSTR,C.POINTER(ACTCTX_DATA)])
        mark_child_baseline(child_trace,"loader-actctx")
        check_actctx_absent(find,[DLL,*proposal["directConcrete"],*proposal["directVirtual"]])
        mark_child_baseline(child_trace,"candidate-absence")
        getmod=api_fn(kernel,"GetModuleHandleW",H,[W.LPCWSTR]);require(not getmod(DLL),"unexpected candidate mapping")
        enum=api_fn(kernel,"K32EnumProcessModules",B,[H,C.POINTER(H),D,C.POINTER(D)])
        filename=api_fn(kernel,"GetModuleFileNameW",D,[H,W.LPWSTR,D])
        backing=api_fn(kernel,"K32GetMappedFileNameW",D,[H,P,W.LPWSTR,D])
        mark_child_baseline(child_trace,"module-enumeration")
        modules=(H*192)();size=D();require(enum(api.process(),modules,C.sizeof(modules),C.byref(size)) and 0<size.value<=C.sizeof(modules) and size.value%C.sizeof(H)==0,"baseline bounded module census")
        result=[];seen=set()
        for h in modules[:size.value//C.sizeof(H)]:
            mark_child_baseline(child_trace,"mapped-path")
            b=C.create_unicode_buffer(32768);n=filename(h,b,len(b));require(0<n<len(b)-1,"baseline mapped path")
            key=str(canonical(Path(b.value))).casefold();require(key not in seen and key in pinmap,"unknown or duplicate baseline mapping")
            seen.add(key);hh=held[key];m=C.create_unicode_buffer(32768);f=C.create_unicode_buffer(32768)
            mark_child_baseline(child_trace,"mapped-backing")
            mn=backing(api.process(),P(h),m,len(m));fn=api.final(hh[0],f,len(f),2)
            require(0<mn<len(m)-1 and 0<fn<len(f)-1 and m.value.casefold()==f.value.casefold(),"baseline mapped NT backing")
            result.append({**pinmap[key],"mappedBackingVerified":True})
        result.sort(key=lambda r:(r["base"],r["relative"]))
        mark_child_baseline(child_trace,"child-context-drain")
    mark_child_baseline(child_trace,"owned-ui-binding")
    require(sha(canonical_json(snapshot_binding(ui_probe)))==claim["desktopBindingSha256"],"actual restricted child owned UI changed")
    return {"schema":2,"desktopBindingSha256":claim["desktopBindingSha256"],"mode":"pre-cargo-baseline","nonce":nonce,"claimSha256":sha(canonical_json(claim)),"pid":os.getpid(),"creation":creation,"childTokenIdentitySha256":tokenrow["identitySha256"],"modules":result,"noCandidateMapped":True}
def verify_baseline_capture(raw,stderr,job,claim):
    require(type(raw) is bytes and 0<len(raw)<=MAX_CAPTURE and stderr==b"" and type(stderr) is bytes,"bounded baseline output")
    require(type(job) is dict and set(job)=={"rootExitCode","jobTotalProcesses","jobActiveProcesses","stdoutEof","stderrEof","naturalDrain","forcedTermination"} and all(type(job[k]) is int and job[k]==v for k,v in (("rootExitCode",0),("jobTotalProcesses",1),("jobActiveProcesses",0))) and all(job[k] is True for k in ("stdoutEof","stderrEof","naturalDrain")) and job["forcedTermination"] is False,"baseline actual natural Job/pipe drain")
    r=exact_json(raw)
    expected={"schema":2,"desktopBindingSha256":claim["desktopBindingSha256"],"mode":"pre-cargo-baseline","nonce":claim["nonce"],"claimSha256":sha(canonical_json(claim)),"pid":claim["childPid"],"creation":claim["childCreation"],"childTokenIdentitySha256":claim["childTokenIdentitySha256"],"noCandidateMapped":True}
    require(type(r) is dict and set(r)==set(expected)|{"modules"} and type(r["schema"]) is int and type(r["pid"]) is int and r["noCandidateMapped"] is True and all(r[k]==v for k,v in expected.items()),"actual baseline child receipt identity")
    pins={(x["base"],x["relative"]):x for x in claim["modulePins"]}
    rows=r["modules"];require(type(rows) is list and 0<len(rows)<=len(pins),"baseline actual mapped rows")
    keys=[]
    for x in rows:
        require(type(x) is dict and x.get("mappedBackingVerified") is True,"baseline actual backing")
        key=x["base"],x["relative"];require(key in pins and key not in keys and canonical_json(x)==canonical_json({**pins[key],"mappedBackingVerified":True}),"baseline actual mapped held row")
        keys.append(key)
    require(keys==sorted(keys) and ("python","python.exe") in keys,"baseline exact ordered interpreter census")
    return {"schema":1,"status":"RESTRICTED_BASELINE_PENDING_OWNER_COMPLETION","child":r,"job":job,"stdoutSha256":sha(raw),"stdoutBytes":len(raw),"stderrSha256":sha(stderr),"stderrBytes":len(stderr),"candidateLoaded":False,"releaseAuthorized":False}
BASELINE_STAGES=("owner-preflight","fresh-scratch","static-tool-probes","held-inputs","fresh-module-trust","startup-prerequisites","restricted-child-launch","restricted-child-capture","candidate-collision-verdict","owned-context-drain")
class BaselineNonpass(ValueError):
    def __init__(self,stage,launch_diagnostic=None,capture_diagnostic=None,prerequisites=None):
        require(stage in BASELINE_STAGES,"baseline finite stage")
        require((stage=="restricted-child-launch")==(launch_diagnostic is not None),"baseline launch diagnostic stage")
        require((stage=="restricted-child-capture")==(capture_diagnostic is not None),"baseline capture diagnostic stage")
        self.stage=stage;self.launch_diagnostic=validate_launch_diagnostic(launch_diagnostic) if launch_diagnostic is not None else None
        self.capture_diagnostic=validate_capture_diagnostic(capture_diagnostic) if capture_diagnostic is not None else None
        self.prerequisites=validate_prerequisites(prerequisites) if prerequisites is not None else None
        require((stage!="startup-prerequisites" or self.prerequisites is not None) and (self.prerequisites is None or stage=="startup-prerequisites" or self.prerequisites["status"]=="PASS"),"startup prerequisite stage")
        super().__init__("RESTRICTED_BASELINE_NONPASS_"+stage)
def run_pre_cargo_baseline(work,identity,policy):
    # No mutable failure text leaves the boundary; exact finite stage only.
    progress={"stage":"owner-preflight","launchTrace":None,"captureTrace":None,"prerequisites":None}
    try:return _run_pre_cargo_baseline(work,identity,policy,progress)
    except Exception:
        diagnostic=progress["launchTrace"].receipt() if progress["stage"]=="restricted-child-launch" else None
        capture_diagnostic=progress["captureTrace"].receipt(progress["launchTrace"]) if progress["stage"]=="restricted-child-capture" else None
        raise BaselineNonpass(progress["stage"],diagnostic,capture_diagnostic,progress["prerequisites"]) from None
def _run_pre_cargo_baseline(work,identity,policy,progress):
    """Prospective separate owned baseline. No Cargo, fixture or candidate DLL.
    Caller must persist the returned sanitized receipt AFTER all contexts drain.
    """
    proposal_raw,proposal=require_baseline_admission()
    owner_sha,actual_policy,owner_path=require_baseline_owner()
    require(policy==actual_policy and identity["recipeHeadSha"]==os.environ["GITHUB_SHA"]==os.environ["RF_EXPECTED_RECIPE_SHA"] and identity["recipeTree"]==os.environ["RF_EXPECTED_RECIPE_TREE"] and str(identity["runId"])==os.environ["GITHUB_RUN_ID"] and identity["runAttempt"]==1,"baseline actual owner/recipe identity")
    progress["stage"]="fresh-scratch"
    root=canonical(work)
    ns=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));a=ns["APIs"]()
    nmod=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
    stage=nmod["make_baseline_stage"](root,a);profile=stage/"profile";temp=stage/"temp"
    nonce=secrets.token_hex(16)
    source=policy["restrictedSourcePins"]
    require(type(source) is dict and set(source)==SOURCE_NAMES and all(digest(v) for v in source.values()),"baseline exact helper source pins")
    intent=canonical_json({"schema":1,"mode":"pre-cargo-baseline","nonce":nonce,"proposalSha256":sha(proposal_raw),"ownerAdmissionSha256":owner_sha,"recipeHead":identity["recipeHeadSha"],"recipeTree":identity["recipeTree"],"runId":identity["runId"]})
    intent_path=stage/"intent.json"
    with intent_path.open("xb") as f:f.write(intent)
    hmod=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
    pmod=runpy.run_path(str(HERE/"windows-0111-native-host-policy-candidate.py"))
    require(pmod["validate_proposal"](proposal_raw)==proposal,"baseline immutable policy projection")
    progress["stage"]="static-tool-probes"
    probe=root/"restricted-helper-tool-probes";probe.mkdir(exist_ok=False)
    tool_paths,toolchain=hmod["TOOL"]["discover"](probe,dict(os.environ))
    require(hmod["stable_toolchain_projection"](toolchain)==proposal["stableToolchain"],"fresh stable build toolchain differs")
    for name,row in toolchain["tools"].items():
        b=proposal["bannerObservation"]["tools"][name]
        require(row["bannerSha256"] in (b["priorSha256"],b["observedSha256"]),"unreviewed fresh compiler banner drift")
    trust=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"))["APIs"]()
    exe=canonical(Path(sys.executable));system=a.system_root()
    require(exe.name.casefold()=="python.exe","baseline interpreter")
    cargo=canonical(Path(shutil.which("cargo",path=os.environ["PATH"])))
    rustc=canonical(Path(os.environ["RUSTC"]))
    buildtools={**tool_paths,"cargoProxy":cargo,"cargoActual":canonical(rustc.parent/"cargo.exe"),"rustc":rustc,"python":exe}
    require(set(buildtools)==set(proposal["tools"]),"fresh exact tool role inventory")
    import _winapi
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    stamps=[W.FILETIME() for _ in range(4)]
    require(api_fn(k,"GetProcessTimes",W.BOOL,[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)])(a.process(),*[C.byref(x) for x in stamps]),"baseline manager creation")
    parent_creation=str(stamps[0].dwHighDateTime<<32|stamps[0].dwLowDateTime)
    handles=set();scope=None
    def pipe():
        pair=_winapi.CreatePipe(None,65536);handles.update(pair);return pair
    def dup(h):
        proc=_winapi.GetCurrentProcess();v=_winapi.DuplicateHandle(proc,h,proc,0,True,_winapi.DUPLICATE_SAME_ACCESS);handles.add(v);return v
    def close(h):
        require(h in handles,"baseline not owned pipe");handles.remove(h);_winapi.CloseHandle(h)
    try:
        cr,cw=pipe();orr,ow=pipe();er,ew=pipe()
        stdio=tuple(dup(h) for h in (cr,ow,ew))
        for h in (cr,ow,ew):close(h)
        paths={"system32":system,"python":exe.parent}
        progress["stage"]="held-inputs"
        with ExitStack() as stack:
            toolrows={}
            for n,p in sorted(buildtools.items()):
                h=stack.enter_context(a.held(canonical(p),False));t=proposal["tools"][n]
                require(h[2]==t["sha256"] and a.file_identity(h[0],False)[3]==t["size"],"fresh held exact build/helper tool bytes")
                toolrows[n]={"sha256":h[2],"size":t["size"],"identitySha256":h[1],"scope":t["scope"]}
            primary,imp,state,impstate=stack.enter_context(a.create_candidate_tokens())
            check_child_token(state,impstate,state,ns)
            for d in (stage,profile,temp):stack.enter_context(hold_writable_owned_directory(a,canonical(d),imp))
            # Exact held source/proposal/owner and private intent; no ambient
            # path or executable lookup in the restricted child.
            source_inputs=[(HERE/n,v) for n,v in source.items()]+[(HERE/"windows-0111-native-owner-policy-proposal.json",sha(proposal_raw)),(owner_path,owner_sha)]
            startup_held={}
            for path,expected in source_inputs+[(intent_path,sha(intent))]:
                h=stack.enter_context(a.held(canonical(path),False));require(h[2]==expected,"baseline immutable held input")
                startup_held[canonical(path)]=h
                if path!=intent_path:
                    access=a.effective_access(h[0],imp)
                    require(access["accessCheckApiSuccess"] is True and access["accessStatus"] is True and access["readOnlyCandidate"] is True,"baseline helper source not readonly")
            module_paths=[canonical(paths[r["base"]]/Path(r["relative"])) for r in proposal["staticModulePins"]]
            # Retain ordinary canonical parent directories while modules are
            # held. File handles deny write/delete and all contexts rehash.
            ancestors={q for p in module_paths for q in p.parents}
            for d in sorted(ancestors,key=lambda x:(len(x.parts),str(x).casefold())):
                startup_held[canonical(d)]=stack.enter_context(a.held(canonical(d),True))
            progress["stage"]="fresh-module-trust"
            pins=[];deadline=time.monotonic()+180
            for pin,path in zip(proposal["staticModulePins"],module_paths):
                require(time.monotonic()<deadline,"baseline fresh trust deadline")
                held=stack.enter_context(a.held(path,False));startup_held[path]=held
                obs=hmod["held_observe"](path,a,trust,imp,system=pin["base"]=="system32")
                require(held[1]==obs["identitySha256"] and held[2]==obs["sha256"] and obs["sha256"]==pin["sha256"] and obs["size"]==pin["size"] and hmod["coherent_signature"](obs["signature"]) and sha(canonical_json(obs["signature"]))==pin["signatureSha256"] and obs["restrictedAccess"]["readOnlyCandidate"] is True and obs["restrictedAccess"]["maximumAllowedMappedAccess"]==pin["accessMask"],"fresh held baseline signature/access/pin differs")
                pins.append({**{n:pin[n] for n in ("base","relative","sha256","size","signatureSha256","accessMask")},"identitySha256":held[1]})
            baseline_pin_match(proposal,pins)
            py=[r for r in pins if (r["base"],r["relative"])==("python","python.exe")];require(len(py)==1 and py[0]["sha256"]==proposal["tools"]["python"]["sha256"],"baseline exact interpreter image")
            py=py[0]
            env={**{n:os.environ[n] for n in HOSTED_KEYS},**child_environment_paths(system.parent,profile,temp)}
            progress["stage"]="startup-prerequisites";prerequisites=empty_startup_prerequisites();progress["prerequisites"]=prerequisites
            require(policy["scope"]=="windows-0111-hosted-restricted-helper-baseline-only","owned UI proof baseline-only")
            probe=StartupAPIs(a,ns)
            with probe.same_impersonation(imp,impstate,prerequisites["tokenInitial"]):pass
            owned_ui=stack.enter_context(owned_noninteractive_ui(probe,primary,imp,impstate,nonce,prerequisites["ownedUI"],prerequisites["tokenInitial"]))
            groups=startup_paths(exe,[canonical(p) for p,_ in source_inputs],module_paths,pins,stage,profile,temp)
            probe_startup_prerequisites(a,ns,primary,imp,impstate,groups,startup_held,stack,prerequisites,pins,probe=probe)
            binding={"proposalSha256":sha(proposal_raw),"modulePinsSha256":sha(canonical_json(pins)),"desktopBindingSha256":sha(canonical_json(owned_ui.binding()))}
            argv=[str(exe),"-I","-S","-B",str(canonical(HERE/"windows-0111-restricted-native-candidate.py")),"--baseline-child",nonce]
            trace=LaunchDiagnostic();progress["launchTrace"]=trace
            progress["stage"]="restricted-child-launch"
            with launch_suspended(primary,argv,env,stage,stdio,exe,state,impstate,a,ns,profile,temp,py["sha256"],py["identitySha256"],nonce,(cw,orr,er),mode="baseline",baseline_binding=binding,launch_trace=trace,desktop_context=owned_ui) as scope:
                with _SCOPE_LOCK:
                    row=_registered_scope(scope)
                    child={n:row[n] for n in ("pid","creation","childTokenIdentitySha256","childEffectiveStateSha256")}
                for h in stdio:close(h)
                claim={"schema":2,"mode":"pre-cargo-baseline","nonce":nonce,"recipeHead":identity["recipeHeadSha"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"childPid":child["pid"],"childCreation":child["creation"],"childTokenIdentitySha256":child["childTokenIdentitySha256"],"childEffectiveStateSha256":child["childEffectiveStateSha256"],"parentPid":os.getpid(),"parentCreation":parent_creation,"parentImageSha256":py["sha256"],"ownerAdmissionSha256":owner_sha,**binding,"modulePins":pins,"sourcePins":source}
                validate_baseline_claim(canonical_json(claim),nonce)
                capture_trace=CaptureDiagnostic();progress["captureTrace"]=capture_trace
                progress["stage"]="restricted-child-capture"
                raw,err,job,verified=_capture_scoped_raw(scope,claim,timeout=60,baseline=True,capture_trace=capture_trace)
                capture_mark(capture_trace,"receipt-validation")
                receipt=verify_baseline_capture(raw,err,job,verified)
                require(_writer_transferred(scope),"baseline writer not transferred")
            progress["stage"]="candidate-collision-verdict"
            verdict=pmod["baseline_verdict"](proposal,receipt["child"]["modules"])
            progress["stage"]="owned-context-drain"
        # Only after all token/held file/Job contexts successfully closed.
        validate_owned_ui(prerequisites["ownedUI"],complete=True)
        result={"schema":5,"startupPrerequisites":prerequisites,"mode":"pre-cargo-restricted-helper-baseline","status":"OWNED_BASELINE_COLLISION" if verdict["collisions"] else "OWNED_BASELINE_COMPATIBLE_PENDING_EXTERNAL_CALLER","recipeHead":identity["recipeHeadSha"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"runAttempt":1,"proposalSha256":sha(proposal_raw),"ownerAdmissionSha256":owner_sha,"claim":verified,"capture":receipt,"collisionVerdict":verdict,"toolchainObservation":toolchain,"heldToolRows":toolrows,"ownerScope":policy["scope"],"setupActionProbeScope":hmod["SETUP_PROBE_SCOPE"],"actualRestrictedChildCaptured":True,"cargoInvokedBeforeBaseline":False,"nativeLoadAuthorized":False,"candidateLoaded":False,"releaseAuthorized":False,"retentionAuthorized":False}
    finally:
        if _writer_transferred(scope):handles.discard(cw)
        capture_trace=progress["captureTrace"]
        if capture_trace is not None:capture_trace.parent_pipe_cleanup="FAILED_OR_UNVERIFIED"
        cleanup_ok=True
        for h in list(handles):
            try:close(h)
            except OSError:cleanup_ok=False
        require(cleanup_ok,"baseline owned pipe cleanup")
        if capture_trace is not None:capture_trace.parent_pipe_cleanup="COMPLETED"
    return result
if __name__=="__main__":
    child_trace=None
    try:
        require(len(sys.argv)==3 and sys.argv[1] in ("--child","--baseline-child"),"exact dedicated child invocation")
        if sys.argv[1]=="--baseline-child":
            child_trace={"stage":"owner-admission"};require_baseline_admission()
            result=baseline_child_bootstrap(sys.argv[2],child_trace=child_trace)
            mark_child_baseline(child_trace,"result-output")
        else:
            require_admission();result=child_bootstrap(sys.argv[2])
        sys.stdout.buffer.write(canonical_json(result));sys.stdout.buffer.flush()
    except Exception:
        # Exact whitelist-only phase marker for baseline mode, never
        # exception data, paths, credentials, control or raw stderr.
        if child_trace is not None:
            try:sys.stderr.buffer.write(child_baseline_marker(child_trace["stage"]));sys.stderr.buffer.flush()
            except Exception:pass
        else:print("WINDOWS_0111_RESTRICTED_CHILD_NONPASS",file=sys.stderr)
        sys.exit(2)
