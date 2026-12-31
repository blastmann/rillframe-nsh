"""Dormant exact combined source-first role; no independent build/load authority."""
from contextlib import contextmanager
import ctypes as C,hashlib,json,os,runpy,time
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
POLICY_SHA256="5a0b9c2c40f2d8a6d1ab303341be85da8cffcc1c78184e5819b236ed624c5837"
LOCALE_PRIOR="windows-0111-locale-loader-actual-pass-52885954049.json"
LOCALE_PRIOR_SHA="9106b80ce4cdd4d5540021e178430ad459f3b0f73b2bccd0d955c6d1492e1ed3"
OFFICIAL_WITNESS="windows-0111-locale-loader-official-witness-52885954049.json"
OFFICIAL_WITNESS_SHA="5e3e8c20b3d4f3bd2101a27fe3e34c1be8b0a052de11dfce22e353410b4aef24"
LOCALE_POLICY_SHA="344d12295e7bd34e3b7c09b7e36e040b10211f7dbcb2a54eead3383a18c0a3fb"
MODE="RF_STANDARD_USER_NATIVE_0111"
INTERNAL="RF_EXACT_SOURCE_FIRST_LAYOUT_0111"
STATIC_POLICY_SHA="6c59a614b6eafb1090556c4985a0a129517ab1c1324c53bc2fd1d4c941e5aead"
DIRECT_PINS={'oleacc.dll': {'relative': 'oleacc.dll', 'size': 491520, 'sha256': '957915a0b89517a6b5ccac4aaa1b1305b0d525917fa57e2ca6f56b8037628d78', 'signatureSha256': '9aa104c677b88e894fc1fd0fd60be0a4c9e445bc6fa799378f61b17a664c231a'}, 'propsys.dll': {'relative': 'propsys.dll', 'size': 1095384, 'sha256': 'ddc4ec5f2915efbbbccd8e3c47c790bde2a214977b55bd6e5a26630cd4d57368', 'signatureSha256': 'e342353786eed68afeb1aa326360a71496934f9a80b9cc1cb03a9810bd2b8c04'}}
SHARED_PINS={'windows-0111-standard-user-cpwl.py':'b849cf44b524071cd0e84f4a972da781d2839ce4ec988836582c8976b9b0f908'}
LOCALE="RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111"
OTHERS=("RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")
def need(ok):
    if not ok:raise ValueError("EXACT_COMPOSITE_SOURCE_FIRST_NONPASS")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def policy():
    raw=(HERE/LOCALE_PRIOR).read_bytes();need(sha(raw)==LOCALE_PRIOR_SHA)
    old=json.loads(raw);need(old["status"]=="PENDING_EXTERNAL_CALLER" and old["recipe"]["runId"]==52885954049 and old["localePolicySha256"]==LOCALE_POLICY_SHA and old["externalCallerVerified"] is False and old["owned"]["job"]["naturalDrain"] is True and old["owned"]["localeLoader"]["observedHost"]=="ucrtbase.dll")
    wraw=(HERE/OFFICIAL_WITNESS).read_bytes();need(sha(wraw)==OFFICIAL_WITNESS_SHA)
    w=json.loads(wraw);need(w["runId"]==old["recipe"]["runId"] and w["recipeHead"]==old["recipe"]["recipeHead"] and w["recipeTree"]==old["recipe"]["recipeTree"] and w["runAttempt"]==1 and w["workflowId"]==470318517 and w["jobId"]==163726038563 and w["jobConclusion"]==w["runConclusion"]=="success" and w["artifact"]["receiptSha256"]==LOCALE_PRIOR_SHA and len(w["steps"])==24 and all(r["conclusion"]==("success" if r["number"]<=5 else "skipped") for r in w["steps"]))
    return {"schema":1,"scope":"EXACT_SAME_RUN_SOURCE_FIRST_CANDIDATE_ONLY","historicalLocaleOfficialWitnessSha256":OFFICIAL_WITNESS_SHA,"historicalLocaleRawSha256":LOCALE_PRIOR_SHA,"historicalLocaleRunId":52885954049,"historicalLocaleJobId":163726038563,"historicalLocaleExternalStep":"success","freshLocalePolicySha256":LOCALE_POLICY_SHA,"staticImportPolicySha256":STATIC_POLICY_SHA,"directSystemPins":DIRECT_PINS,"sharedSourcePins":SHARED_PINS,"currentLocaleRequired":True,"productBuildAuthorizedByThisGate":False,"nativeLoadAuthorizedByThisGate":False,"releaseAuthorized":False}
def require(env,*,internal=False):
    need(POLICY_SHA256 is not None and sha(canonical(policy()))==POLICY_SHA256)
    need(env.get(MODE)=="true" and env.get(LOCALE,"false")==("true" if internal else "false") and env.get(INTERNAL,"false")==("true" if internal else "false") and all(env.get(k,"false")=="false" for k in OTHERS))
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));G["require_context"](env)
    return policy()
@contextmanager
def locale_context():
    # Internal scoped submode for the exact reviewed loader in this hosted
    # owner; no workflow flag change, no product/Cargo in this context.
    require(os.environ)
    previous=os.environ.get(LOCALE);previous_internal=os.environ.get(INTERNAL);os.environ[LOCALE]="true";os.environ[INTERNAL]="true"
    try:yield
    finally:
        if previous is None:os.environ.pop(LOCALE,None)
        else:os.environ[LOCALE]=previous
        if previous_internal is None:os.environ.pop(INTERNAL,None)
        else:os.environ[INTERNAL]=previous_internal
def material(raw,current,env):
    # Historical CPWL proposal remains byte-exact. Only current explicitly
    # admitted composite lane can use the exact reviewed changed shared pin.
    require(env,internal=env.get(INTERNAL)=="true")
    need(type(raw) is bytes and sha(raw)=="d13427972ab22982abe6dc7ec8caecbdd3d242d4381f82781f6a520fb5a941f5")
    old=json.loads(raw);need(raw==canonical(old)+b"\n")
    expected={**old,"sourcePins":{**old["sourcePins"],**SHARED_PINS}}
    need(current==expected and all((HERE/k).is_file() and sha((HERE/k).read_bytes())==v for k,v in SHARED_PINS.items()))
    return expected
def validate_layout(row,scope):
    P=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl.py"))
    with locale_context():P["validate_locale_pending"](row,scope)
    L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))
    ui=row["ownedUI"]
    claim={"nonce":scope["nonce"],"token":row["actualChildToken"],"profileIdentitySha256":row["profileIdentitySha256"],**{k:ui[k] for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256")}}
    L["validate_result"](row["localeLoader"],claim,row["childProof"])
    validate_direct(row["sourceDirectSystemProof"],row["actualChildToken"]);return row


def validate_direct(row,actual):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
    need(G["exact"](row,"schema scope tokenSha256 rows sameTokenNonmutatingOpenVerified normalizedAfterRestoreVerified postDrainRechecked targetModuleLoaded runtimeTrustAuthorized") and type(row["schema"]) is int and row["schema"]==1 and row["scope"]=="EXACT_SUSPENDED_ORDINARY_SOURCE_SYSTEM_FILES_ONLY")
    need(row["tokenSha256"]==sha(G["canonical"](actual)) and all(row[k] is True for k in ("sameTokenNonmutatingOpenVerified","normalizedAfterRestoreVerified","postDrainRechecked")) and row["targetModuleLoaded"] is row["runtimeTrustAuthorized"] is False)
    need(type(row["rows"]) is list and [r["relative"] for r in row["rows"]]==list(DIRECT_PINS))
    for r in row["rows"]:
        pin=DIRECT_PINS[r["relative"]];need(G["exact"](r,"relative size sha256 signatureSha256 identitySha256 maximumAllowedMappedAccess") and all(r[k]==v and type(r[k]) is type(v) for k,v in pin.items()) and G["digest"](r["identitySha256"]) and type(r["maximumAllowedMappedAccess"]) is int and r["maximumAllowedMappedAccess"]&0x120089==0x120089 and r["maximumAllowedMappedAccess"]&~0x1200a9==0)
    return row

def held_direct(api,primary,actual,stack):
    require(os.environ,internal=True)
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"));R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));T=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"));H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"));rt=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
    system=U["canonical"](api.system_root());need(system.name.casefold()=="system32")
    probe=U["StartupAPIs"](api,R);trust=T["APIs"]();imp=W.HANDLE();need(api.duplicate(primary,0x8|0x4,None,2,2,C.byref(imp)) and imp.value);stack.callback(lambda:need(api.close(imp)))
    with api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
        ah=api.sid_hash(admin);uh=api.sid_hash(users);dangerous=api.dangerous_ids();state=api.token_state(primary,ah,uh,dangerous);istate=api.token_state(imp,ah,uh,dangerous)
    need(state["tokenType"]==1 and istate["tokenType"]==2 and state["restricted"] is istate["restricted"] is False and state["adminEnabled"] is istate["adminEnabled"] is False and state["effectiveStateSha256"]==istate["effectiveStateSha256"])
    held={}
    for name,pin in DIRECT_PINS.items():
        path=U["canonical"](system/name);need(path.parent==system and path.name.casefold()==name)
        for q in reversed((path.parent,*path.parent.parents)):stack.enter_context(api.held(U["canonical"](q),True))
        h=stack.enter_context(api.held(path,False));need(h[2]==pin["sha256"] and api.file_identity(h[0],False)[3]==pin["size"])
        it=T["FILE_INFO"](C.sizeof(T["FILE_INFO"]),str(path),h[0],None);sig=trust.verify(1,it)
        if sig["winVerifyTrustStatus"]==T["NOSIG"]:sig=trust.catalog(path,h[0])
        projected=H["signature_projection"](sig);need(H["coherent_signature"](projected) and sha(H["canonical"](projected))==pin["signatureSha256"])
        held[name]=(path,h)
    def observe():
        with api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
            need(api.token_state(primary,api.sid_hash(admin),api.sid_hash(users),api.dangerous_ids())==state and api.token_state(imp,api.sid_hash(admin),api.sid_hash(users),api.dangerous_ids())==istate)
        rows=[];opened=[];thread_trace=U["empty_token_trace"]()
        for name,(p,h) in held.items():
            pin=DIRECT_PINS[name];identity=api.file_identity(h[0],False);need(identity[3]==pin["size"] and h[2]==pin["sha256"] and api.file_hash(h[0],identity[3])==pin["sha256"] and R["canonical_hash"](identity)==h[1])
            access=api.effective_access(h[0],imp);need(rt["read_only_mask"](access,False))
            rows.append({**pin,"identitySha256":h[1],"maximumAllowedMappedAccess":access["maximumAllowedMappedAccess"]})
        try:
            with probe.same_impersonation(imp,istate,thread_trace):
                for p,h in held.values():
                    opened_h=probe.restricted_file_open(p,False,0x80000000);opened.append((p,h,opened_h));probe.restricted_file_read(opened_h);probe.restricted_file_identity(opened_h,h,False)
            need(thread_trace["verified"] is True and thread_trace["restoreStage"]=="restored")
            for p,h,opened_h in opened:probe.normalized_file_after_restore(opened_h,p,h,False)
        finally:
            for _,_,opened_h in reversed(opened):probe.close_restricted_file(opened_h)
        return rows
    first=observe()
    def after():
        need(observe()==first)
        return validate_direct({"schema":1,"scope":"EXACT_SUSPENDED_ORDINARY_SOURCE_SYSTEM_FILES_ONLY","tokenSha256":sha(G["canonical"](actual)),"rows":first,"sameTokenNonmutatingOpenVerified":True,"normalizedAfterRestoreVerified":True,"postDrainRechecked":True,"targetModuleLoaded":False,"runtimeTrustAuthorized":False},actual)
    return after

def source_runtime_observer(api,layout,stack):
    """Only the exact three relevant mapped system files, under live owned
    source-test root (not a claim of complete runtime module inventory)."""
    require(os.environ)
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"));R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))
    validate_direct(layout["sourceDirectSystemProof"],layout["actualChildToken"])
    direct={r["relative"]:r for r in layout["sourceDirectSystemProof"]["rows"]};pin=L["policy"]()["expectedExistingSystemHost"]
    expected={**direct,"ucrtbase.dll":{**pin,"identitySha256":layout["localeLoader"]["hostIdentitySha256"]}}
    system=U["canonical"](api.system_root());need(system.name.casefold()=="system32");held={}
    for name,pin in expected.items():
        p=U["canonical"](system/name);need(p.parent==system and p.name.casefold()==name)
        h=stack.enter_context(api.held(p,False));need(h[2]==pin["sha256"] and h[1]==pin["identitySha256"] and api.file_identity(h[0],False)[3]==pin["size"])
        held[name]=(p,h)
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);bind=R["api"]
    enum=bind(k,"K32EnumProcessModulesEx",W.BOOL,[W.HANDLE,C.POINTER(W.HANDLE),W.DWORD,C.POINTER(W.DWORD),W.DWORD])
    filename=bind(k,"K32GetModuleFileNameExW",W.DWORD,[W.HANDLE,W.HANDLE,W.LPWSTR,W.DWORD])
    mapped=bind(k,"K32GetMappedFileNameW",W.DWORD,[W.HANDLE,C.c_void_p,W.LPWSTR,W.DWORD])
    found=None
    def sample(process,pid,creation):
        nonlocal found
        if found is not None:return
        modules=(W.HANDLE*512)();count=W.DWORD()
        if not enum(process,modules,C.sizeof(modules),C.byref(count),3):return
        need(count.value<=C.sizeof(modules) and count.value%C.sizeof(W.HANDLE)==0)
        rows={}
        for hmod in modules[:count.value//C.sizeof(W.HANDLE)]:
            if not hmod:continue
            buf=C.create_unicode_buffer(32768)
            n=filename(process,hmod,buf,len(buf))
            if not 0<n<len(buf)-1:return
            name=Path(buf.value).name.casefold()
            if name not in held:continue
            need(name not in rows)
            p,h=held[name];need(U["canonical"](Path(buf.value))==p)
            nt=C.create_unicode_buffer(32768);final=C.create_unicode_buffer(32768)
            if not 0<mapped(process,C.c_void_p(hmod),nt,len(nt))<len(nt)-1:return
            need(0<api.final(h[0],final,len(final),2)<len(final)-1 and nt.value.casefold()==final.value.casefold())
            rows[name]={"relative":name,"sha256":h[2],"identitySha256":h[1],"size":api.file_identity(h[0],False)[3]}
        if set(rows)==set(held):
            found={"schema":1,"scope":"OWNED_SOURCE_ROOT_RELEVANT_SYSTEM_MODULES_ONLY","rootIdentitySha256":sha(G["canonical"]([pid,creation])),"rows":[rows[n] for n in sorted(rows)],"completeRelevantSubsetObserved":True,"completeModuleInventoryClaimed":False,"candidateLoaded":False,"runtimeTrustAuthorized":False}
    def finish(capture):
        need(found is not None and capture["rootExitCode"]==0 and capture["naturalDrain"] is True and found["rootIdentitySha256"]==sha(G["canonical"]([capture["rootPid"],capture["rootCreation"]])))
        return found
    return sample,finish

def validate_source_runtime(row,root_identity):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))
    need(G["exact"](row,"schema scope rootIdentitySha256 rows completeRelevantSubsetObserved completeModuleInventoryClaimed candidateLoaded runtimeTrustAuthorized") and type(row["schema"]) is int and row["schema"]==1 and row["scope"]=="OWNED_SOURCE_ROOT_RELEVANT_SYSTEM_MODULES_ONLY" and row["rootIdentitySha256"]==root_identity and G["digest"](root_identity) and row["completeRelevantSubsetObserved"] is True and row["completeModuleInventoryClaimed"] is row["candidateLoaded"] is row["runtimeTrustAuthorized"] is False)
    expected={**DIRECT_PINS,"ucrtbase.dll":L["policy"]()["expectedExistingSystemHost"]}
    need(type(row["rows"]) is list and [r["relative"] for r in row["rows"]]==sorted(expected))
    for r in row["rows"]:
        pin=expected[r["relative"]];need(G["exact"](r,"relative sha256 identitySha256 size") and G["digest"](r["identitySha256"]) and all(r[k]==pin[k] and type(r[k]) is type(pin[k]) for k in ("relative","sha256","size")))
    return row
