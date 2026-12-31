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
POLICY_SHA256="64f28717fb6bcc4dd9f50bba5b04c62ce6a82282d032ec26074ea8acde2bc8fe" # exact isolated locale-only admission
MODE="RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111"
SHARED_PINS={"windows-0111-standard-user-cpwl.py":"30f56cb71d1c985c12906ed8df8a386281713d2ca2925023d992460af4576795"}
CONTRACT="api-ms-win-crt-locale-l1-1-0.dll"
HOST="ucrtbase.dll"
def need(ok):
    if not ok:raise ValueError("EXACT_LOCALE_LOADER_ONLY_NONPASS")
def canonical(x):return G["canonical"](x)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def policy():
    pin=next(r for r in N["layout_pins"]() if r["base"]=="system32" and r["relative"]==HOST)
    return {"schema":1,"scope":"EXACT_CPWL_SYSTEM_LOADER_ONLY","contract":CONTRACT,"expectedExistingSystemHost":pin,"loadFlags":0x800,"maxSeconds":30,"diagnosticExitCodes":EXIT_CODES,"historicalCpwlPolicySha256":"d13427972ab22982abe6dc7ec8caecbdd3d242d4381f82781f6a520fb5a941f5","exactSharedSourcePins":SHARED_PINS,"targetExportsCalled":False,"candidateLoaded":False,"nativeProductAuthorized":False,"runtimeTrustAuthorized":False,"releaseAuthorized":False}
def require_admission(env,*,internal=False):
    need(POLICY_SHA256 is not None and sha(canonical(policy()))==POLICY_SHA256)
    need(type(internal) is bool and env.get(MODE)=="true" and env.get("RF_STANDARD_USER_NATIVE_0111","false")==("true" if internal else "false") and all(env.get(k,"false")=="false" for k in ("RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")))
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

class Win:
    def __init__(self,api):
        self.api=api;R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));b=R["api"];k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
        self.get=b(k,"GetModuleHandleW",W.HANDLE,[W.LPCWSTR]);self.file=b(k,"GetModuleFileNameW",W.DWORD,[W.HANDLE,W.LPWSTR,W.DWORD]);self.mapped=b(k,"K32GetMappedFileNameW",W.DWORD,[W.HANDLE,C.c_void_p,W.LPWSTR,W.DWORD])
        self.load=b(k,"LoadLibraryExW",W.HANDLE,[W.LPCWSTR,W.HANDLE,W.DWORD]);self.release=b(k,"FreeLibrary",W.BOOL,[W.HANDLE])
    def verify_backing(self,module,path,held):
        b=C.create_unicode_buffer(32768);nt=C.create_unicode_buffer(32768);h=C.create_unicode_buffer(32768)
        need(0<self.file(module,b,len(b))<len(b)-1 and N["U"]["canonical"](Path(b.value))==path and 0<self.mapped(self.api.process(),C.c_void_p(module),nt,len(nt))<len(nt)-1 and 0<self.api.final(held[0],h,len(h),2)<len(h)-1 and nt.value.casefold()==h.value.casefold())
def actual_child(api,claim,baseline,collect):
    require_admission(os.environ,internal=True)
    need(G["nonce"](claim["nonce"]) and baseline["nonce"]==claim["nonce"] and baseline["token"]==claim["token"]);G["validate_token"](baseline["token"],claim["token"]["userSidSha256"])
    pins=N["layout_pins"]();pin=policy()["expectedExistingSystemHost"]
    need(pin in N["selected_rows"](pins,baseline["moduleSubset"]))
    system=N["U"]["canonical"](api.system_root());path=N["U"]["canonical"](system/HOST);need(path.parent==system and path.name.casefold()==HOST)
    win=Win(api);host=win.get(HOST);need(type(host) is int and host>0)
    runtime=N["runtime"]()
    def inventory():return runtime["module_subset"](api,Path(os.sys.executable).parent,system,pins,native_layout=True)
    def token_check():
        current=json.loads(collect(canonical(claim),claim["nonce"],verify_profile=True,native_layout=True))
        return current["token"]==baseline["token"] and current["moduleSubset"]==baseline["moduleSubset"] and current["runtimeManifestSha256"]==baseline["runtimeManifestSha256"] and current["sourceMaterialSha256"]==baseline["sourceMaterialSha256"]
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
