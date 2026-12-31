"""Dormant exact system locale API-set loader-only observation adapter.

No caller/workflow admission yet. Must be wired only in the separately
reviewed fresh CPWL standard-user child, after its real harmless proof.
LoadLibraryEx can initialize an unexpected OS module before returning;
this is NOT metadata-only or a no-native-operation guarantee.
"""
import hashlib,runpy
from pathlib import Path
HERE=Path(__file__).resolve().parent
S=runpy.run_path(str(HERE/"windows-0111-source-system-module-observation.py"))
N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
G=N["G"]
POLICY_SHA256=None
MODE="RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111"
CONTRACT="api-ms-win-crt-locale-l1-1-0.dll"
HOST="ucrtbase.dll"
def need(ok):
    if not ok:raise ValueError("EXACT_LOCALE_LOADER_ONLY_NONPASS")
def canonical(x):return G["canonical"](x)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def policy():
    pin=S["policy"]()["knownHostPins"][HOST]
    return {"schema":1,"scope":"EXACT_CPWL_SYSTEM_LOADER_ONLY","contract":CONTRACT,"expectedExistingSystemHost":pin,"loadFlags":0x800,"maxSeconds":30,"targetExportsCalled":False,"candidateLoaded":False,"nativeProductAuthorized":False,"runtimeTrustAuthorized":False,"releaseAuthorized":False}
def require_admission(env):
    need(POLICY_SHA256 is not None and sha(canonical(policy()))==POLICY_SHA256)
    G["require_context"](env)
    need(env.get(MODE)=="true" and all(env.get(k,"false")=="false" for k in ("RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_STANDARD_USER_NATIVE_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")))
def observe_exact(win,host_path,held,host_handle,inventory,token_check,clock,env):
    # Adapter receives only an already admitted and held current standard
    # child scope. Future caller must own the Job and external 30s bound.
    require_admission(env)
    deadline=clock()+30;need(type(host_handle) is int and host_handle>0 and token_check() is True)
    before=inventory();win.verify_backing(host_handle,host_path,held)
    need(clock()<deadline)
    loaded=win.load(CONTRACT,None,0x800)
    need(type(loaded) is int and loaded>0)
    try:
        need(loaded==host_handle);win.verify_backing(loaded,host_path,held)
        need(inventory()==before and token_check() is True and clock()<deadline)
    finally:
        released=win.release(loaded)
        need(bool(released))
    win.verify_backing(host_handle,host_path,held)
    need(inventory()==before and token_check() is True and clock()<deadline)
    return {"schema":1,"scope":"EXACT_CPWL_SYSTEM_LOADER_ONLY","status":"SYSTEM_LOADER_ONLY_REVIEW_REQUIRED","contract":CONTRACT,"observedHost":HOST,"samePreviouslyMappedHost":True,"sameInventory":True,"acquiredReferenceReleased":True,"hostPinSha256":sha(canonical(policy()["expectedExistingSystemHost"])),"targetExportsCalled":False,"candidateLoaded":False,"nativeProductAuthorized":False,"runtimeTrustAuthorized":False,"releaseAuthorized":False}
