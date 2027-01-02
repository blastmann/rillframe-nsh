"""Dormant exact system locale API-set loader-only observation adapter.

No caller/workflow admission yet. Must be wired only in the separately
reviewed fresh CPWL standard-user child, after its real harmless proof.
LoadLibraryEx can initialize an unexpected OS module before returning;
this is NOT metadata-only or a no-native-operation guarantee.
"""
import hashlib,json,os,runpy,ctypes as C,time
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
G=N["G"]
POLICY_SHA256="344d12295e7bd34e3b7c09b7e36e040b10211f7dbcb2a54eead3383a18c0a3fb" # exact isolated locale capture diagnostic only
MODE="RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111"
SHARED_PINS={"windows-0111-standard-user-cpwl.py":"8e626e38f7da600bd2577027db61841b835ea77a6320e0bb3b6b434a8b71e84c"}
CONTRACT="api-ms-win-crt-locale-l1-1-0.dll"
HOST="ucrtbase.dll"
def need(ok):
    if not ok:raise ValueError("EXACT_LOCALE_LOADER_ONLY_NONPASS")
def canonical(x):return G["canonical"](x)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def policy():
    pin=next(r for r in N["layout_pins"]() if r["base"]=="system32" and r["relative"]==HOST)
    return {"schema":1,"scope":"EXACT_CPWL_SYSTEM_LOADER_ONLY","contract":CONTRACT,"expectedExistingSystemHost":pin,"loadFlags":0x800,"maxSeconds":30,"diagnosticExitCodes":EXIT_CODES,"captureDiagnostic":{"schema":1,"absoluteJobSecondsUnchanged":30,"safeSubphases":list(CAPTURE_PHASES),"separateCleanupAuthority":False},"directCurrentTokenRecheck":True,"previousActualNonpassSha256":PREVIOUS_NONPASS_SHA256,"historicalCpwlPolicySha256":"d13427972ab22982abe6dc7ec8caecbdd3d242d4381f82781f6a520fb5a941f5","exactSharedSourcePins":SHARED_PINS,"targetExportsCalled":False,"candidateLoaded":False,"nativeProductAuthorized":False,"runtimeTrustAuthorized":False,"releaseAuthorized":False}
def require_admission(env,*,internal=False):
    need(POLICY_SHA256 is not None and sha(canonical(policy()))==POLICY_SHA256)
    need(type(internal) is bool and env.get(MODE)=="true" and env.get("RF_STANDARD_USER_NATIVE_0111","false")==("true" if internal else "false") and all(env.get(k,"false")=="false" for k in ("RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")))
    if env.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="true":
        need(internal and env.get("RF_EXACT_SOURCE_FIRST_LAYOUT_0111")=="true")
        runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))["require"](env,internal=True)
    G["require_context"]({**env,"RF_STANDARD_USER_NATIVE_0111":"true"})
def material(raw,current,env):
    require_admission(env,internal=True)
    need(type(raw) is bytes and sha(raw)==policy()["historicalCpwlPolicySha256"])
    old=json.loads(raw);need(raw==canonical(old) and old["scope"]=="windows-0111-hosted-standard-user-cpwl-harmless-preflight-only")
    need(set(SHARED_PINS)=={"windows-0111-standard-user-cpwl.py"})
    expected={**old,"sourcePins":{**old["sourcePins"],**SHARED_PINS}}
    need(current==expected and all((HERE/k).is_file() and sha((HERE/k).read_bytes())==v for k,v in SHARED_PINS.items()))
    return expected
# Exact reserved diagnostic-only child exits, never acceptance.
EXIT_CODES={"pre-probe":139,"pre-identity":140,"load-null":141,"unexpected-handle":142,"during-backing":143,"during-inventory-token":144,"release":145,"post-backing":146,"post-inventory-token":147,"deadline":148}
class ProbeFailure(ValueError):
    def __init__(self,stage):self.code=EXIT_CODES[stage];super().__init__("EXACT_LOCALE_LOADER_ONLY_NONPASS")
def observe_exact(win,host_path,held,host_handle,inventory,token_check,clock,env):
    # Adapter receives only an already admitted and held current standard
    # child scope. Future caller must own the Job and external 30s bound.
    require_admission(env,internal=True)
    stage="pre-identity"
    try:
        deadline=clock()+30;need(type(host_handle) is int and host_handle>0 and token_check() is True)
        before=inventory();win.verify_backing(host_handle,host_path,held)
        stage="deadline";need(clock()<deadline)
        stage="load-null";loaded=win.load(CONTRACT,None,0x800)
        need(type(loaded) is int and loaded>0)
        try:
            stage="unexpected-handle";need(loaded==host_handle)
            stage="during-backing";win.verify_backing(loaded,host_path,held)
            stage="during-inventory-token";need(inventory()==before and token_check() is True)
            stage="deadline";need(clock()<deadline)
        finally:
            try:need(bool(win.release(loaded)))
            except Exception:raise ProbeFailure("release") from None
        stage="post-backing";win.verify_backing(host_handle,host_path,held)
        stage="post-inventory-token";need(inventory()==before and token_check() is True)
        stage="deadline";need(clock()<deadline)
    except ProbeFailure:raise
    except Exception:raise ProbeFailure(stage) from None
    return {"schema":1,"scope":"EXACT_CPWL_SYSTEM_LOADER_ONLY","status":"SYSTEM_LOADER_ONLY_REVIEW_REQUIRED","contract":CONTRACT,"observedHost":HOST,"samePreviouslyMappedHost":True,"sameInventory":True,"acquiredReferenceReleased":True,"hostPinSha256":sha(canonical(policy()["expectedExistingSystemHost"])),"targetExportsCalled":False,"candidateLoaded":False,"nativeProductAuthorized":False,"runtimeTrustAuthorized":False,"releaseAuthorized":False}

PREVIOUS_NONPASS_SHA256="8f848155a02600b382bdf194263a41894769db611202f14eb5b15535af983b27"
CAPTURE_PHASES=("deadline","result-size","completion-poll","root-wait","root-count","root-exit","completion-finish","root-qualified","owned-result")
OBSERVER_REASONS=("PORT_ERROR","MEMBER_CAP","EVENT_CAP","UNRESOLVED_MEMBER","DUPLICATE_NEW","FOREIGN_EVENT","INCOMPLETE_COVERAGE","DRAIN_UNPROVEN","CLEANUP_UNVERIFIED")
def capture_start(root_identity):
    need(G["digest"](root_identity))
    return {"schema":1,"rootIdentitySha256":root_identity,"lastPhase":"deadline","firstFailure":None,"elapsedMs":0,"elapsedCapped":False,"lastResultSize":None,"beforeCleanup":None,"afterCleanup":None,"forcedCleanupAttempted":False,"childPhase":None,"authority":False}
def capture_mark(row,phase,elapsed_seconds):
    need(phase in CAPTURE_PHASES and isinstance(elapsed_seconds,(int,float)) and 0<=elapsed_seconds)
    ms=int(elapsed_seconds*1000);row.update(lastPhase=phase,elapsedMs=min(ms,600000),elapsedCapped=ms>600000)
def capture_failure(row,problem,elapsed_seconds,error):
    capture_mark(row,row["lastPhase"],elapsed_seconds)
    if row["firstFailure"] is None:
        kind="CTYPES" if isinstance(problem,C.ArgumentError) else "OS" if isinstance(problem,OSError) else "VALIDATION" if isinstance(problem,ValueError) else "OTHER"
        row["firstFailure"]={"phase":row["lastPhase"],"kind":kind,"win32Error":error if type(error) is int and 0<error<=0xffffffff and kind!="CTYPES" else None}
def observer_facts(observer):
    if observer is None:return None
    return {"eventCount":observer.count,"heldMembers":len(observer.entries),"newCount":len(observer.new),"exitCount":len(observer.exits),"reasons":sorted(observer.reasons)}
def capture_snapshot(wait,exit_code,counts,observer):
    # Read-only bounded best effort, not an admission or cleanup proof.
    row={"rootWait":None,"rootExit":None,"total":None,"active":None,"observer":None}
    try:
        w=wait();need(type(w) is int and w in (0,258,0xffffffff));row["rootWait"]=w
        if w==0:
            ec=exit_code()
            if type(ec) is int and 0<=ec<=0xffffffff:row["rootExit"]=ec
    except Exception:pass
    try:
        z=counts();need(type(z) is tuple and len(z)==2 and all(type(x) is int and 0<=x<=4096 for x in z) and z[0]>=z[1]);row["total"],row["active"]=z
    except Exception:pass
    try:row["observer"]=observer_facts(observer)
    except Exception:pass
    return row
def finish_capture_diagnostic(row):
    # Existing owned root exit is descriptive only; never a natural Job
    # or member proof. Do not decode a code observed after forced cleanup.
    before=row["beforeCleanup"];after=row["afterCleanup"]
    ec=before["rootExit"] if before and before["rootExit"] is not None else after["rootExit"] if after and not row["forcedCleanupAttempted"] else None
    row["childPhase"]=next((k for k,v in EXIT_CODES.items() if v==ec),None)
    return validate_capture_diagnostic(row)
def validate_capture_diagnostic(row):
    need(G["exact"](row,"schema rootIdentitySha256 lastPhase firstFailure elapsedMs elapsedCapped lastResultSize beforeCleanup afterCleanup forcedCleanupAttempted childPhase authority") and type(row["schema"]) is int and row["schema"]==1 and G["digest"](row["rootIdentitySha256"]) and row["lastPhase"] in CAPTURE_PHASES and G["uint"](row["elapsedMs"],600000) and all(type(row[k]) is bool for k in ("elapsedCapped","forcedCleanupAttempted")) and row["authority"] is False and (row["lastResultSize"] is None or G["uint"](row["lastResultSize"],4096)))
    f=row["firstFailure"];need(G["exact"](f,"phase kind win32Error") and f["phase"] in CAPTURE_PHASES and f["kind"] in ("CTYPES","OS","VALIDATION","OTHER") and (f["win32Error"] is None or G["uint"](f["win32Error"]) and f["win32Error"]>0 and f["kind"]!="CTYPES"))
    need(not row["elapsedCapped"] or row["elapsedMs"]==600000)
    if f["phase"]=="deadline":need(row["elapsedMs"]>=30000)
    for k in ("beforeCleanup","afterCleanup"):
        x=row[k]
        if x is None:continue
        need(G["exact"](x,"rootWait rootExit total active observer") and x["rootWait"] in (None,0,258,0xffffffff) and (x["rootWait"] is None or type(x["rootWait"]) is int) and (x["rootExit"] is None or x["rootWait"]==0 and G["uint"](x["rootExit"])) and (x["total"] is None)==(x["active"] is None) and (x["total"] is None or G["uint"](x["total"],4096) and G["uint"](x["active"],4096) and x["total"]>=x["active"]))
        o=x["observer"]
        if o is not None:need(G["exact"](o,"eventCount heldMembers newCount exitCount reasons") and all(G["uint"](o[k],512) for k in ("eventCount","heldMembers","newCount","exitCount")) and type(o["reasons"]) is list and o["reasons"]==sorted(set(o["reasons"])) and set(o["reasons"])<=set(OBSERVER_REASONS))
    b=row["beforeCleanup"];a=row["afterCleanup"];ec=b["rootExit"] if b and b["rootExit"] is not None else a["rootExit"] if a and not row["forcedCleanupAttempted"] else None
    need(row["childPhase"]==next((k for k,v in EXIT_CODES.items() if v==ec),None));return row
def exact_token(expected,actual):
    G["validate_token"](expected,expected["userSidSha256"]);G["validate_token"](actual,expected["userSidSha256"])
    return actual==expected
def current_token_matches(api,claim):
    # Same token query, SID conversion, privileges, session and exact row
    # as standard-user-child.collect_proof. No repeated profile/source or
    # admission-policy projection; that complete baseline already passed.
    R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));A=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"));bind=A["bind"];adv=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True)
    ss=bind(adv,"ConvertSidToStringSidW",W.BOOL,[C.c_void_p,C.POINTER(C.c_void_p)])
    lookup=bind(adv,"LookupPrivilegeValueW",W.BOOL,[W.LPCWSTR,W.LPCWSTR,C.POINTER(R["LUID"])])
    lookup_name=bind(adv,"LookupPrivilegeNameW",W.BOOL,[W.LPCWSTR,C.POINTER(R["LUID"]),W.LPWSTR,C.POINTER(W.DWORD)])
    def sid_text(sid):
        p=C.c_void_p();need(api.validsid(sid) and ss(sid,C.byref(p)) and bool(p.value))
        try:return C.wstring_at(p),api.sid_hash(sid)
        finally:need(api.free(p) is None)
    expected=claim["token"];need(claim["privilegeNames"]==list(A["PRIVILEGE_NAMES"]))
    N["U"]["StartupAPIs"](api,R).no_thread_token()
    with api.current_token(query_only=True) as tok:
        t=api.token_info(tok,1);need(len(t)>=C.sizeof(R["SID_ATTR"]));own=sid_text(R["SID_ATTR"].from_buffer(t).sid);need(own[1]==expected["userSidSha256"])
        actual=A["read_token_row"](api,R,lookup,lookup_name,sid_text,tok,own,tuple(claim["privilegeNames"]),expected["sessionId"])
        return exact_token(expected,actual)
class Win:
    def __init__(self,api):
        self.api=api;R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));b=R["api"];k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
        self.get=b(k,"GetModuleHandleW",W.HANDLE,[W.LPCWSTR]);self.file=b(k,"GetModuleFileNameW",W.DWORD,[W.HANDLE,W.LPWSTR,W.DWORD]);self.mapped=b(k,"K32GetMappedFileNameW",W.DWORD,[W.HANDLE,C.c_void_p,W.LPWSTR,W.DWORD])
        self.load=b(k,"LoadLibraryExW",W.HANDLE,[W.LPCWSTR,W.HANDLE,W.DWORD]);self.release=b(k,"FreeLibrary",W.BOOL,[W.HANDLE])
    def verify_backing(self,module,path,held):
        b=C.create_unicode_buffer(32768);nt=C.create_unicode_buffer(32768);h=C.create_unicode_buffer(32768)
        need(0<self.file(module,b,len(b))<len(b)-1 and N["U"]["canonical"](Path(b.value))==path and 0<self.mapped(self.api.process(),C.c_void_p(module),nt,len(nt))<len(nt)-1 and 0<self.api.final(held[0],h,len(h),2)<len(h)-1 and nt.value.casefold()==h.value.casefold())
def exact_inventory(expected,observed):
    need(observed==expected);return observed
def actual_child(api,claim,baseline):
    require_admission(os.environ,internal=True)
    need(G["nonce"](claim["nonce"]) and baseline["nonce"]==claim["nonce"] and baseline["token"]==claim["token"]);G["validate_token"](baseline["token"],claim["token"]["userSidSha256"])
    pins=N["layout_pins"]();pin=policy()["expectedExistingSystemHost"]
    need(pin in N["selected_rows"](pins,baseline["moduleSubset"]))
    system=N["U"]["canonical"](api.system_root());path=N["U"]["canonical"](system/HOST);need(path.parent==system and path.name.casefold()==HOST)
    win=Win(api);host=win.get(HOST);need(type(host) is int and host>0)
    runtime=N["runtime"]()
    def inventory():return exact_inventory(baseline["moduleSubset"],runtime["module_subset"](api,Path(os.sys.executable).parent,system,pins,native_layout=True))
    def token_check():return current_token_matches(api,claim)
    with api.held(path,False) as held:
        need(held[2]==pin["sha256"] and api.file_identity(held[0],False)[3]==pin["size"] and inventory()==baseline["moduleSubset"])
        row=observe_exact(win,path,held,host,inventory,token_check,time.monotonic,os.environ)
        need(held[2]==pin["sha256"] and api.file_identity(held[0],False)[3]==pin["size"] and G["digest"](held[1]));host_identity=held[1]
    row.update(hostIdentitySha256=host_identity,nonce=claim["nonce"],baselineSha256=sha(canonical(baseline)),hostPinSha256=sha(canonical(pin)),moduleSubsetSha256=baseline["moduleSubset"]["sha256"],tokenSha256=sha(canonical(baseline["token"])))
    return validate_result(row,claim,baseline)
def validate_result(row,claim,baseline):
    need(G["digest"](row.get("hostIdentitySha256")) and policy()["expectedExistingSystemHost"] in N["selected_rows"](N["layout_pins"](),baseline["moduleSubset"]))
    want={"schema":1,"scope":"EXACT_CPWL_SYSTEM_LOADER_ONLY","status":"SYSTEM_LOADER_ONLY_REVIEW_REQUIRED","contract":CONTRACT,"observedHost":HOST,"samePreviouslyMappedHost":True,"sameInventory":True,"acquiredReferenceReleased":True,"hostPinSha256":sha(canonical(policy()["expectedExistingSystemHost"])),"targetExportsCalled":False,"candidateLoaded":False,"nativeProductAuthorized":False,"runtimeTrustAuthorized":False,"releaseAuthorized":False,"nonce":claim["nonce"],"baselineSha256":sha(canonical(baseline)),"moduleSubsetSha256":baseline["moduleSubset"]["sha256"],"tokenSha256":sha(canonical(baseline["token"])),"hostIdentitySha256":row["hostIdentitySha256"]}
    need(row==want and all(type(row[k]) is type(v) for k,v in want.items()));return row
