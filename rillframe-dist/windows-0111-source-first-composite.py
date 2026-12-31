"""Dormant exact combined source-first role; no independent build/load authority."""
from contextlib import contextmanager
import ctypes as C,hashlib,json,os,runpy,time
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
POLICY_SHA256="3f4c987b5aac779b226fc42890b9673ab4526746e9ca343b3e4acb55ab9bc5fd" # dormant product/managed union; ordinary historical evidence retained
PROBE_POLICY_SHA256=None # historical actual A completed; ordinary role source review only
LOCALE_PRIOR="windows-0111-locale-loader-actual-pass-52885954049.json"
LOCALE_PRIOR_SHA="9106b80ce4cdd4d5540021e178430ad459f3b0f73b2bccd0d955c6d1492e1ed3"
OFFICIAL_WITNESS="windows-0111-locale-loader-official-witness-52885954049.json"
OFFICIAL_WITNESS_SHA="5e3e8c20b3d4f3bd2101a27fe3e34c1be8b0a052de11dfce22e353410b4aef24"
LOCALE_POLICY_SHA="344d12295e7bd34e3b7c09b7e36e040b10211f7dbcb2a54eead3383a18c0a3fb"
MODE="RF_STANDARD_USER_NATIVE_0111"
INTERNAL="RF_EXACT_SOURCE_FIRST_LAYOUT_0111"
PROBE_MODE="RF_COMPOSITE_LAYOUT_PROBE_0111"
CLAIM_NONPASS="windows-0111-composite-layout-actual-nonpass-52892490624.json"
CLAIM_NONPASS_SHA="b9c83019d25145fe8a55b0cbe71ff525fe7f07bda55c448cfc5e7cccc83f11f2"
SELF_NONPASS="windows-0111-composite-layout-probe-actual-nonpass-52898163801.json"
SELF_NONPASS_SHA="a9dbfce90dc6de654bb2e790dd5a8a00686234f3c8331556b8dbb1687f485ecf"
PREREAD_NONPASS="windows-0111-self-primary-preread-actual-nonpass-52902317030.json"
PREREAD_NONPASS_SHA="2754a07b3fe1a1d8a9b7eab8cb6e343976846dfc5f0c03170fed362800b2b74a"
READ_NO_RESULT_PRIOR="windows-0111-self-primary-preread-no-result-actual-nonpass-52907851854.json"
READ_NO_RESULT_PRIOR_SHA="6e0e020fb6fa26304c6ab12f42f47139683e298d67f758ab3af0816b41d255b2"
LOCALE_BOUNDARY_PRIOR="windows-0111-composite-locale-boundary-actual-nonpass-52912299902.json"
LOCALE_BOUNDARY_PRIOR_SHA="cd12f2f2e5650afcb7ff2282f54227f58aa1fb797abfe17bdf1572af17b2f45d"
LOCALE_BOUNDARY_SOURCE="windows-0111-composite-locale-boundaries.py"
LOCALE_BOUNDARY_SOURCE_SHA="dc70e3a6e355380a34d8b935aa4a1630cdfc17d33f3b866b537443945b04028a"
LOCALE_INVENTORY_PRIOR="windows-0111-composite-locale-inventory-actual-nonpass-52915834110.json"
LOCALE_INVENTORY_PRIOR_SHA="88e45ad4364186f4494707181f7639aeffc6e53b2fdeb7b9ddca5858545dfde8"
LOCALE_TIMEOUT_PRIOR="windows-0111-composite-locale-phase-bound-timeout-actual-nonpass-52920243842.json"
LOCALE_TIMEOUT_PRIOR_SHA="bf41ce4b949585bd312b8814be93f5249f933eba56cca03f79d45e12689a5c0e"
STATIC_POLICY_SHA="6c59a614b6eafb1090556c4985a0a129517ab1c1324c53bc2fd1d4c941e5aead"
DIRECT_PINS={'oleacc.dll': {'relative': 'oleacc.dll', 'size': 491520, 'sha256': '957915a0b89517a6b5ccac4aaa1b1305b0d525917fa57e2ca6f56b8037628d78', 'signatureSha256': '9aa104c677b88e894fc1fd0fd60be0a4c9e445bc6fa799378f61b17a664c231a'}, 'propsys.dll': {'relative': 'propsys.dll', 'size': 1095384, 'sha256': 'ddc4ec5f2915efbbbccd8e3c47c790bde2a214977b55bd6e5a26630cd4d57368', 'signatureSha256': 'e342353786eed68afeb1aa326360a71496934f9a80b9cc1cb03a9810bd2b8c04'}}
SHARED_PINS={'windows-0111-standard-user-cpwl-child.py': 'd8f807873d66f1f23bc82e4c44eb553f507bb3ec4c342e95fa5bf9cdeff34016', 'windows-0111-standard-user-cpwl.py': 'c6a7f0a2c5a322e1783cd59e27596d74b5a347e83f23b68fb503ba633b358747'}
EXTRA_PINS={'windows-0111-standard-user-native-caller.py': '5a143f7d4a2160ae20d9a93de28faf92dc88570b31768092b75ad2907905145e', 'windows-0111-standard-user-native-child.py': 'f3595a1713a51f0596c667a03ba3e2143112234a2e0a7f77922c6907eba7f7e0', 'windows-0111-standard-user-native-runtime.py': '7ba0cf1649ab0442b471a8e377b1d3313a91b747672f9270a1cfc690869d24d5'}
LOCALE="RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111"
OTHERS=("RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")
def need(ok):
    if not ok:raise ValueError("EXACT_COMPOSITE_SOURCE_FIRST_NONPASS")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def locale_boundary_module():
    p=HERE/LOCALE_BOUNDARY_SOURCE;need(sha(p.read_bytes())==LOCALE_BOUNDARY_SOURCE_SHA)
    return runpy.run_path(str(p))
def locale_boundary_native():
    return runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
def locale_boundary_code(code):return locale_boundary_module()["decode"](code)
def policy():
    raw=(HERE/LOCALE_PRIOR).read_bytes();need(sha(raw)==LOCALE_PRIOR_SHA)
    old=json.loads(raw);need(old["status"]=="PENDING_EXTERNAL_CALLER" and old["recipe"]["runId"]==52885954049 and old["localePolicySha256"]==LOCALE_POLICY_SHA and old["externalCallerVerified"] is False and old["owned"]["job"]["naturalDrain"] is True and old["owned"]["localeLoader"]["observedHost"]=="ucrtbase.dll")
    wraw=(HERE/OFFICIAL_WITNESS).read_bytes();need(sha(wraw)==OFFICIAL_WITNESS_SHA)
    w=json.loads(wraw);need(w["runId"]==old["recipe"]["runId"] and w["recipeHead"]==old["recipe"]["recipeHead"] and w["recipeTree"]==old["recipe"]["recipeTree"] and w["runAttempt"]==1 and w["workflowId"]==470318517 and w["jobId"]==163726038563 and w["jobConclusion"]==w["runConclusion"]=="success" and w["artifact"]["receiptSha256"]==LOCALE_PRIOR_SHA and len(w["steps"])==24 and all(r["conclusion"]==("success" if r["number"]<=5 else "skipped") for r in w["steps"]))
    nonpass=(HERE/CLAIM_NONPASS).read_bytes();need(sha(nonpass)==CLAIM_NONPASS_SHA);failure=json.loads(nonpass);j=failure["jobDiagnostic"];need(failure["runId"]==52892490624 and failure["status"]=="STANDARD_USER_CPWL_NONPASS" and failure["accountCleanupVerified"] is False and j["firstFailure"]=={"phase":"claim-bind","errorCode":None,"ctypesArgumentError":False} and j["assigned"] and not j["resumed"] and j["cleanupDrainVerified"] and j["totalProcesses"]==1 and j["activeProcesses"]==0)
    observed=(HERE/SELF_NONPASS).read_bytes();need(sha(observed)==SELF_NONPASS_SHA);actual=json.loads(observed);need(actual["status"]=="NONPASS" and actual["directClaimDiagnostic"]["firstFailure"]=={"apiStage":None,"kind":"VALIDATION","phase":"primary-open","role":None,"round":"pre","win32Error":5} and actual["owned"]["jobDiagnostic"]["resumed"] is False)
    observed=(HERE/PREREAD_NONPASS).read_bytes();need(sha(observed)==PREREAD_NONPASS_SHA);actual=json.loads(observed);job=actual["owned"]["jobDiagnostic"];d=actual["directClaimDiagnostic"]
    need(actual["status"]=="NONPASS" and actual["recipe"]["runId"]==52902317030 and d["firstFailure"]["phase"]=="child-own-pre-read" and d["readyToResume"] is True and job["rootExit"]==154 and job["totalProcesses"]==2 and job["activeProcesses"]==0 and job["cleanupDrainVerified"] is True and actual["owned"]["accountCleanupVerified"] is True)
    no_result=(HERE/READ_NO_RESULT_PRIOR).read_bytes();need(sha(no_result)==READ_NO_RESULT_PRIOR_SHA);previous=json.loads(no_result);previous_job=previous["owned"]["jobDiagnostic"];previous_direct=previous["directClaimDiagnostic"]
    need(previous["status"]=="NONPASS" and previous["recipe"]["runId"]==52907851854 and previous_direct["schema"]==2 and previous_direct["childReadBinding"] is not None and previous_direct["childReadCapture"] is None and previous_job["rootExit"]==154 and previous_job["totalProcesses"]==2 and previous_job["activeProcesses"]==0 and previous_job["cleanupDrainVerified"] is True and previous["owned"]["accountCleanupVerified"] is True)
    prior=(HERE/LOCALE_BOUNDARY_PRIOR).read_bytes();need(sha(prior)==LOCALE_BOUNDARY_PRIOR_SHA);old_boundary=json.loads(prior);old_job=old_boundary["owned"]["jobDiagnostic"];old_diag=old_boundary["directClaimDiagnostic"]
    need(old_boundary["status"]=="NONPASS" and old_boundary["recipe"]["runId"]==52912299902 and old_job["rootExit"]==157 and old_job["totalProcesses"]==2 and old_job["activeProcesses"]==0 and old_job["cleanupDrainVerified"] is True and old_diag["schema"]==3 and old_diag["firstFailure"]["phase"]=="child-own-locale" and old_boundary["owned"]["accountCleanupVerified"] is True)
    inventory=(HERE/LOCALE_INVENTORY_PRIOR).read_bytes();need(sha(inventory)==LOCALE_INVENTORY_PRIOR_SHA);old_inventory=json.loads(inventory);job2=old_inventory["owned"]["jobDiagnostic"];capture=old_inventory["directClaimDiagnostic"]["localeBoundaryCapture"];delta=capture["ownedResult"]["proof"]["inventoryDelta"]
    need(old_inventory["status"]=="NONPASS" and old_inventory["recipe"]["runId"]==52915834110 and job2["rootExit"]==capture["rootExit"]==168 and job2["cleanupDrainVerified"] is True and job2["totalProcesses"]==2 and job2["activeProcesses"]==0 and old_inventory["owned"]["accountCleanupVerified"] is True and delta["childReportedSubsetOnly"] is True and delta["baselineIndependentlyVerified"] is delta["observedIndependentlyVerified"] is False and delta["expected"]["count"]==34 and delta["observed"]["count"]==35 and set(delta["observed"]["indexes"])-set(delta["expected"]["indexes"])=={48} and not(set(delta["expected"]["indexes"])-set(delta["observed"]["indexes"])))
    timeout=(HERE/LOCALE_TIMEOUT_PRIOR).read_bytes();need(sha(timeout)==LOCALE_TIMEOUT_PRIOR_SHA)
    timed=json.loads(timeout);capture=timed["localeCaptureDiagnostic"];j=timed["owned"]["jobDiagnostic"]
    need(timed["status"]=="NONPASS" and timed["recipe"]["runId"]==52920243842 and capture["firstFailure"]["phase"]=="deadline" and capture["elapsedMs"]==30015 and capture["beforeCleanup"]["active"]==2 and capture["beforeCleanup"]["rootExit"] is None and capture["afterCleanup"]["active"]==0 and capture["afterCleanup"]["rootExit"]==125 and capture["forcedCleanupAttempted"] is True and capture["lastResultSize"]==0 and capture["childPhase"] is None and j["cleanupDrainVerified"] is j["ledgerClosed"] is timed["owned"]["accountCleanupVerified"] is False)
    B=locale_boundary_module()
    return {"schema":6,"localeTimeoutPriorSha256":LOCALE_TIMEOUT_PRIOR_SHA,"compositeCaptureBudget":{"nonLoaderSeconds":30,"loaderSeconds":30,"absoluteSecondsFromResume":60,"cleanupSecondsUnchanged":5,"refreshAllowed":False},"forcedDrainEvidenceDiagnosticOnly":True,"scope":"EXACT_SAME_RUN_SOURCE_FIRST_CANDIDATE_ONLY","localeInventoryPriorSha256":LOCALE_INVENTORY_PRIOR_SHA,"localeBoundaryPriorSha256":LOCALE_BOUNDARY_PRIOR_SHA,"localeBoundarySourceSha256":LOCALE_BOUNDARY_SOURCE_SHA,"localeBoundaryPolicy":B["policy"](),"selfPrimaryNoResultNonpassSha256":READ_NO_RESULT_PRIOR_SHA,"finiteExitFallbackOnly":True,"selfPrimaryPreReadNonpassSha256":PREREAD_NONPASS_SHA,"selfPrimaryPreReadDiagnosticOnly":True,"crossAccountDuplicateNonpassSha256":SELF_NONPASS_SHA,"directProofMeaning":"SELF_PRIMARY_READ_BEFORE_AFTER_PARENT_POSTDRAIN_HOLD","selfChildExitCodes":SELF_EXIT,"historicalCompositeClaimNonpassSha256":CLAIM_NONPASS_SHA,"historicalLocaleOfficialWitnessSha256":OFFICIAL_WITNESS_SHA,"historicalLocaleRawSha256":LOCALE_PRIOR_SHA,"historicalLocaleRunId":52885954049,"historicalLocaleJobId":163726038563,"historicalLocaleExternalStep":"success","freshLocalePolicySha256":LOCALE_POLICY_SHA,"staticImportPolicySha256":STATIC_POLICY_SHA,"directSystemPins":DIRECT_PINS,"sharedSourcePins":SHARED_PINS,"exactExtraSourcePins":EXTRA_PINS,"currentLocaleRequired":True,"productBuildAuthorizedByThisGate":False,"nativeLoadAuthorizedByThisGate":False,"releaseAuthorized":False}
def probe_policy():
    return {"schema":1,"scope":"EXACT_COMPOSITE_LAYOUT_CLAIM_DIAGNOSTIC_ONLY","compositePolicy":policy(),"fullNativeWorkflowInput":False,"currentSameJobLocaleAndDirectPair":True,"outerSourceFinalization":{"outerSeconds":1500,"prePostFullAttestation":True,"pendingEvidenceNonpassOnly":True,"priorOuterTimeoutRunId":52924818778,"priorOuterTimeoutLogSha256":"766f2a9ae40d3357a4b81b23a26c329045b51eec3ff3d49036772bbec02bc618"},"cargoAuthorized":False,"productBuildAuthorized":False,"candidateLoadAuthorized":False,"releaseAuthorized":False}
def require_probe_external(env):
    need(PROBE_POLICY_SHA256 is not None and sha(canonical(probe_policy()))==PROBE_POLICY_SHA256)
    need(env.get(PROBE_MODE)=="true" and env.get(MODE,"false")=="false" and env.get(LOCALE,"false")=="false" and env.get(INTERNAL,"false")=="false" and all(env.get(k,"false")=="false" for k in OTHERS))
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));G["require_context"]({**env,MODE:"true"})
    return probe_policy()
def require(env,*,internal=False):
    probe=env.get(PROBE_MODE,"false");need(probe in ("true","false"))
    if probe=="true":need(PROBE_POLICY_SHA256 is not None and sha(canonical(probe_policy()))==PROBE_POLICY_SHA256)
    else:need(POLICY_SHA256 is not None and sha(canonical(policy()))==POLICY_SHA256)
    need(env.get(MODE)=="true" and env.get(LOCALE,"false")==("true" if internal else "false") and env.get(INTERNAL,"false")==("true" if internal else "false") and all(env.get(k,"false")=="false" for k in OTHERS))
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));G["require_context"](env)
    return probe_policy() if probe=="true" else policy()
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
    need(current==expected and all((HERE/k).is_file() and sha((HERE/k).read_bytes())==v for k,v in {**SHARED_PINS,**EXTRA_PINS}.items()))
    return expected
def validate_layout(row,scope):
    P=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl.py"))
    with locale_context():P["validate_locale_pending"](row,scope)
    L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))
    ui=row["ownedUI"]
    claim={"nonce":scope["nonce"],"token":row["actualChildToken"],"profileIdentitySha256":row["profileIdentitySha256"],**{k:ui[k] for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256")}}
    direct=current_direct(row["sourceDirectSystemProof"],row["actualChildToken"],row["job"]["rootIdentitySha256"])
    current=locale_baseline_from_direct(row["childProof"],direct["childProof"],direct["parentClaim"],claim["token"])
    L["validate_result"](row["localeLoader"],claim,current);return row


def validate_direct(row,actual):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
    need(G["exact"](row,"schema scope tokenSha256 rows sameTokenNonmutatingOpenVerified normalizedAfterRestoreVerified postDrainRechecked targetModuleLoaded runtimeTrustAuthorized") and type(row["schema"]) is int and row["schema"]==1 and row["scope"]=="EXACT_SUSPENDED_ORDINARY_SOURCE_SYSTEM_FILES_ONLY")
    need(row["tokenSha256"]==sha(G["canonical"](actual)) and all(row[k] is True for k in ("sameTokenNonmutatingOpenVerified","normalizedAfterRestoreVerified","postDrainRechecked")) and row["targetModuleLoaded"] is row["runtimeTrustAuthorized"] is False)
    need(type(row["rows"]) is list and [r["relative"] for r in row["rows"]]==list(DIRECT_PINS))
    for r in row["rows"]:
        pin=DIRECT_PINS[r["relative"]];need(G["exact"](r,"relative size sha256 signatureSha256 identitySha256 maximumAllowedMappedAccess") and all(r[k]==v and type(r[k]) is type(v) for k,v in pin.items()) and G["digest"](r["identitySha256"]) and type(r["maximumAllowedMappedAccess"]) is int and r["maximumAllowedMappedAccess"]&0x120089==0x120089 and r["maximumAllowedMappedAccess"]&~0x1200a9==0)
    return row

DIRECT_PHASES=("child-own-locale","child-own-root","child-own-token","child-own-duplicate","child-own-state","child-own-pre-read","child-own-post-read","child-own-close","claim-start","primary-open","primary-token-recheck","direct-admission","api-setup","system-directory","duplicate-impersonation","effective-token-state","ancestor-hold","file-hold","file-meta","signature","effective-access","impersonation","file-open","file-read","file-identity","restore","normalized","file-close","direct-pre-ready","claim-write","root-recheck","ready-to-resume","post-drain-token","post-drain-recheck","complete")
ROLES=tuple(DIRECT_PINS)
ROLE_PHASES=frozenset(("ancestor-hold","file-hold","file-meta","signature","effective-access","file-open","file-read","file-identity","normalized","file-close"))
API_STAGES=frozenset(("held-open","held-path","held-canonical","held-changed","file-identity","file-read","handle-close","system-dir","token-info-size","token-info","known-sid","sid-free","sid-state","privilege-query","access-security","access-check","security-descriptor","group-count","group-size","privilege-count","privilege-identity","privilege-lookup","sid-size","descriptor-free","held-hash","identity","catalog-admin","catalog-changed","catalog-close","catalog-identity","catalog-info","catalog-member-hash","catalog-not-found","catalog-open","catalog-path","catalog-read","catalog-release-admin","catalog-release-context","cert-chain","cert-der","cert-eku","cert-name","counter-signer-count","multiple-signers","provider-state","signer","simple-chain","simple-chain-der","state-close"))
def claim_diagnostic():
    return {"schema":4,"scope":"EXACT_COMPOSITE_CLAIM_DIAGNOSTIC_ONLY","localeBoundaryCapture":None,"childReadBinding":None,"childReadCapture":None,"childReadExitFallback":None,"phase":"claim-start","role":None,"round":"pre","firstFailure":None,"restoreFailure":None,"impersonationTrace":None,"immediateWin32Error":None,"rows":{n:{"observedSize":None,"observedSha256":None,"signatureStatus":None,"signatureSha256":None,"accessCheckApiSuccess":None,"accessStatus":None,"maximumAllowedMappedAccess":None} for n in ROLES},"readyToResume":False,"postDrainRechecked":False,"authority":False}
def mark_claim(d,phase,role=None,*,round=None):
    need(phase in DIRECT_PHASES and role in (None,*ROLES) and (role is not None)==(phase in ROLE_PHASES) and (round is None or round in ("pre","post")))
    d["phase"]=phase;d["role"]=role;d["immediateWin32Error"]=None
    if round is not None:d["round"]=round
def note_claim_error(d,error):
    if type(error) is int and 0<error<=0xffffffff:d["immediateWin32Error"]=error
def fail_claim(d,problem):
    if d["firstFailure"] is not None:return
    kind="CTYPES_ARGUMENT" if isinstance(problem,C.ArgumentError) else "OS_ERROR" if isinstance(problem,OSError) else "STARTUP_PROBE" if type(problem).__name__=="StartupProbeFailure" else "API_VALIDATION" if type(problem).__name__=="Stop" and getattr(problem,"stage",None) in API_STAGES else "VALIDATION" if isinstance(problem,(ValueError,RuntimeError)) else "UNCLASSIFIED"
    if kind=="STARTUP_PROBE":note_claim_error(d,getattr(problem,"error",None))
    if kind=="OS_ERROR":note_claim_error(d,getattr(problem,"winerror",None))
    d["firstFailure"]={"phase":d["phase"],"role":d["role"],"round":d["round"],"kind":kind,"apiStage":getattr(problem,"stage",None) if kind=="API_VALIDATION" else None,"win32Error":None if kind=="CTYPES_ARGUMENT" else d["immediateWin32Error"]}
def fail_impersonation(d,problem,trace):
    U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"));U["validate_token_trace"](trace)
    d["impersonationTrace"]=dict(trace)
    restore_failed=trace["assigned"] is True and trace["restoreStage"]!="restored"
    if d["firstFailure"] is None:
        if restore_failed and not trace["verified"]:
            # A restoration exception can replace the original Python
            # exception from the context manager. Exact native trace retains
            # the first observed pre-yield stage/error; do not relabel it.
            mark_claim(d,"impersonation");first=trace["errorCode"]
            d["firstFailure"]={"phase":"impersonation","role":None,"round":d["round"],"kind":"STARTUP_PROBE" if first is not None else "UNCLASSIFIED","apiStage":None,"win32Error":first}
        else:
            if restore_failed:mark_claim(d,"restore");note_claim_error(d,trace["restoreErrorCode"])
            fail_claim(d,problem)
    if restore_failed:d["restoreFailure"]={"round":d["round"],"stage":trace["restoreStage"],"win32Error":trace["restoreErrorCode"]}

def validate_claim_diagnostic(d):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
    need(type(d) is dict and type(d.get("schema")) is int and d["schema"] in (1,2,3,4))
    need(G["exact"](d,"schema scope phase role round firstFailure restoreFailure impersonationTrace immediateWin32Error rows readyToResume postDrainRechecked authority"+(" childReadBinding childReadCapture" if d["schema"] in (2,3,4) else "")+(" childReadExitFallback" if d["schema"] in (3,4) else "")+(" localeBoundaryCapture" if d["schema"]==4 else "")) and d["scope"]=="EXACT_COMPOSITE_CLAIM_DIAGNOSTIC_ONLY")
    if d["schema"] in (2,3,4):
        if d["childReadBinding"] is not None:validate_read_binding(d["childReadBinding"])
        if d["childReadCapture"] is not None:
            need(d["childReadBinding"] is not None and d["readyToResume"] is True and type(d["firstFailure"]) is dict and d["firstFailure"].get("phase")=="child-own-pre-read")
            validate_read_capture(d["childReadCapture"],d["childReadBinding"])
    if d["schema"] in (3,4) and d["childReadExitFallback"] is not None:
        need(d["childReadBinding"] is not None and d["readyToResume"] is True and type(d["firstFailure"]) is dict and d["firstFailure"].get("phase")=="child-own-pre-read")
        check_exit_fallback(d["childReadExitFallback"],d["childReadBinding"])
        if d["childReadCapture"] is not None:
            observed=d["childReadCapture"];fb=d["childReadExitFallback"];need(fb["projection"]["disposition"]=="WRITER_RETURNED" and fallback_projection(observed["proof"])=={k:v for k,v in fb["projection"].items() if k!="disposition"} and observed["claimSha256"]==fb["claimSha256"] and observed["claimBytes"]==fb["claimBytes"] and observed["claimIdentitySha256"]==fb["claimIdentitySha256"] and observed["resultIdentitySha256"]==fb["resultIdentitySha256"])
    if d["schema"] in (3,4) and d["childReadCapture"] is not None:need(d["childReadExitFallback"] is not None)
    if d["schema"]==4 and d["localeBoundaryCapture"] is not None:
        q=d["localeBoundaryCapture"];need(d["childReadBinding"] is not None and d["readyToResume"] is True and type(d["firstFailure"]) is dict and d["firstFailure"].get("phase")=="child-own-locale" and d["childReadCapture"] is None and d["childReadExitFallback"] is None and type(q) is dict and q.get("binding")==d["childReadBinding"] and q.get("authority") is False)
    if d["schema"] not in (3,4):need(d["phase"]!="child-own-locale" and (d["firstFailure"] is None or d["firstFailure"].get("phase")!="child-own-locale"))
    need(d["phase"] in DIRECT_PHASES and d["role"] in (None,*ROLES) and (d["role"] is not None)==(d["phase"] in ROLE_PHASES) and d["round"] in ("pre","post") and d["authority"] is False and all(type(d[k]) is bool for k in ("readyToResume","postDrainRechecked")) and (not d["postDrainRechecked"] or d["readyToResume"]))
    need(d["immediateWin32Error"] is None or type(d["immediateWin32Error"]) is int and 0<d["immediateWin32Error"]<=0xffffffff)
    first=d["firstFailure"]
    if first is not None:
        need(G["exact"](first,"phase role round kind apiStage win32Error") and first["phase"] in DIRECT_PHASES and first["role"] in (None,*ROLES) and (first["role"] is not None)==(first["phase"] in ROLE_PHASES) and first["round"] in ("pre","post") and first["kind"] in ("CTYPES_ARGUMENT","OS_ERROR","STARTUP_PROBE","API_VALIDATION","VALIDATION","UNCLASSIFIED") and (first["apiStage"] in API_STAGES if first["kind"]=="API_VALIDATION" else first["apiStage"] is None) and (first["win32Error"] is None or type(first["win32Error"]) is int and 0<first["win32Error"]<=0xffffffff) and (first["kind"]!="CTYPES_ARGUMENT" or first["win32Error"] is None))
    token_trace=d["impersonationTrace"];restore=d["restoreFailure"]
    if token_trace is not None:
        U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"));U["validate_token_trace"](token_trace)
        failed=token_trace["assigned"] is True and token_trace["restoreStage"]!="restored"
        need((restore is not None)==failed and first is not None)
        if failed:
            need(restore=={"round":first["round"],"stage":token_trace["restoreStage"],"win32Error":token_trace["restoreErrorCode"]})
            if not token_trace["verified"]:need(first["phase"]=="impersonation" and first["role"] is None and first["win32Error"]==token_trace["errorCode"])
    else:need(restore is None)
    need(type(d["rows"]) is dict and set(d["rows"])==set(ROLES))
    for r in d["rows"].values():
        need(G["exact"](r,"observedSize observedSha256 signatureStatus signatureSha256 accessCheckApiSuccess accessStatus maximumAllowedMappedAccess"))
        for k in ("observedSha256","signatureSha256"):need(r[k] is None or G["digest"](r[k]))
        need(r["observedSize"] is None or type(r["observedSize"]) is int and 0<=r["observedSize"]<=128<<20)
        need(r["signatureStatus"] is None or type(r["signatureStatus"]) is int and -2**31<=r["signatureStatus"]<=0xffffffff)
        for k in ("accessCheckApiSuccess","accessStatus"):need(r[k] is None or type(r[k]) is bool)
        need(r["maximumAllowedMappedAccess"] is None or type(r["maximumAllowedMappedAccess"]) is int and 0<=r["maximumAllowedMappedAccess"]<=0xffffffff)
    return d

# Parent QUERY identity remains authoritative for the exact suspended root.
# The parent must not request TOKEN_DUPLICATE on a different account's process.
def hold_direct_parent(api,stack,diagnostic,root_identity):
    mark_claim(diagnostic,"direct-admission");require(os.environ,internal=True)
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"));R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));T=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"));H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
    need(G["digest"](root_identity));mark_claim(diagnostic,"system-directory");system=U["canonical"](api.system_root());need(system.name.casefold()=="system32")
    mark_claim(diagnostic,"api-setup");trust=T["APIs"]();held={};rows=[]
    for name,pin in DIRECT_PINS.items():
        mark_claim(diagnostic,"ancestor-hold",name);path=U["canonical"](system/name);need(path.parent==system and path.name.casefold()==name)
        for q in reversed((path.parent,*path.parent.parents)):stack.enter_context(api.held(U["canonical"](q),True))
        mark_claim(diagnostic,"file-hold",name);h=stack.enter_context(api.held(path,False))
        mark_claim(diagnostic,"file-meta",name);size=api.file_identity(h[0],False)[3];diagnostic["rows"][name].update(observedSha256=h[2],observedSize=size);need(h[2]==pin["sha256"] and size==pin["size"])
        mark_claim(diagnostic,"signature",name);it=T["FILE_INFO"](C.sizeof(T["FILE_INFO"]),str(path),h[0],None);sig=trust.verify(1,it)
        if sig["winVerifyTrustStatus"]==T["NOSIG"]:sig=trust.catalog(path,h[0])
        projected=H["signature_projection"](sig);digest=sha(H["canonical"](projected));diagnostic["rows"][name].update(signatureStatus=sig["winVerifyTrustStatus"],signatureSha256=digest);need(H["coherent_signature"](projected) and digest==pin["signatureSha256"])
        held[name]=h;rows.append({**pin,"identitySha256":h[1]})
    claim={"schema":2,"rootIdentitySha256":root_identity,"rows":rows};validate_parent_claim(claim)
    def after():
        for name,h in held.items():
            mark_claim(diagnostic,"file-meta",name,round="post");pin=DIRECT_PINS[name];identity=api.file_identity(h[0],False);need(identity[3]==pin["size"] and api.file_hash(h[0],identity[3])==pin["sha256"] and R["canonical_hash"](identity)==h[1])
        mark_claim(diagnostic,"post-drain-recheck",round="post")
    return claim,after

def validate_parent_claim(row):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
    need(G["exact"](row,"schema rootIdentitySha256 rows") and type(row["schema"]) is int and row["schema"]==2 and G["digest"](row["rootIdentitySha256"]))
    need(type(row["rows"]) is list and [r["relative"] for r in row["rows"]]==list(DIRECT_PINS))
    for r in row["rows"]:
        pin=DIRECT_PINS[r["relative"]];need(G["exact"](r,"relative size sha256 signatureSha256 identitySha256") and all(r[k]==v and type(r[k]) is type(v) for k,v in pin.items()) and G["digest"](r["identitySha256"]))
    return row

def locale_baseline_from_direct(baseline,row,parent,actual):
    validate_self_child(row,parent,actual);need(row["schema"]==3)
    B=locale_boundary_module();N=locale_boundary_native()
    return B["validate_locale_baseline"](N,N["layout_pins"](),baseline,row["localeBaselineAddedIndex"])
def validate_self_child(row,parent,actual):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));validate_parent_claim(parent)
    need(G["exact"](row,"schema rootIdentitySha256 tokenSha256 rows currentPrimaryBeforeAfter noThreadImpersonation readBeforeAfter normalizedBeforeAfter targetModuleLoaded runtimeTrustAuthorized"+(" localeBaselineAddedIndex" if row.get("schema")==3 else "")) and type(row["schema"]) is int and row["schema"] in (2,3) and row["rootIdentitySha256"]==parent["rootIdentitySha256"] and row["tokenSha256"]==sha(canonical(actual)))
    if row["schema"]==3:need(row["localeBaselineAddedIndex"] is None or type(row["localeBaselineAddedIndex"]) is int and row["localeBaselineAddedIndex"]==48)
    need(all(row[k] is True for k in ("currentPrimaryBeforeAfter","noThreadImpersonation","readBeforeAfter","normalizedBeforeAfter")) and row["targetModuleLoaded"] is row["runtimeTrustAuthorized"] is False)
    need(type(row["rows"]) is list and len(row["rows"])==len(parent["rows"]))
    for r,p in zip(row["rows"],parent["rows"]):
        need(G["exact"](r,"relative size sha256 signatureSha256 identitySha256 maximumAllowedMappedAccess") and all(r[k]==v and type(r[k]) is type(v) for k,v in p.items()) and type(r["maximumAllowedMappedAccess"]) is int and r["maximumAllowedMappedAccess"]&0x120089==0x120089 and r["maximumAllowedMappedAccess"]&~0x1200a9==0)
    return row

def current_direct(row,actual,root_identity):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
    need(G["exact"](row,"schema scope parentClaim childProof parentPostDrainRechecked rows") and type(row["schema"]) is int and row["schema"]==2 and row["scope"]=="EXACT_SELF_PRIMARY_SOURCE_SYSTEM_FILES_ONLY" and row["parentPostDrainRechecked"] is True)
    validate_parent_claim(row["parentClaim"]);need(row["parentClaim"]["rootIdentitySha256"]==root_identity)
    validate_self_child(row["childProof"],row["parentClaim"],actual);need(row["rows"]==row["childProof"]["rows"]);return row

# Finite root exit codes can describe this child-only proof, not admission.
SELF_EXIT={"child-own-root":150,"child-own-token":151,"child-own-duplicate":152,"child-own-state":153,"child-own-pre-read":154,"child-own-post-read":155,"child-own-close":156,"child-own-locale":157}
READ_PHASES=("token-before","thread-before","primary-state","duplicate-state","system-directory","path","held-open","file-size","file-identity","held-hash","file-rehash","effective-access","access-mask","held-release","token-after","thread-after")
READ_ROLE_PHASES=frozenset(("path","held-open","file-size","file-identity","held-hash","file-rehash","effective-access","access-mask","held-release"))
READ_KINDS=("CTYPES_ARGUMENT","OS_ERROR","STARTUP_PROBE","API_VALIDATION","VALIDATION","UNCLASSIFIED")
READ_API_STAGES=API_STAGES|{"open-token"} # exact R.current_token failing stage
READ_CAP=4096

def read_binding(claim,parent):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));validate_parent_claim(parent)
    return validate_read_binding({"nonce":claim["nonce"],"rootIdentitySha256":parent["rootIdentitySha256"],"tokenSha256":sha(G["canonical"](claim["token"])),"parentClaimSha256":sha(G["canonical"](parent))})

def validate_read_binding(row):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
    need(G["exact"](row,"nonce rootIdentitySha256 tokenSha256 parentClaimSha256") and G["nonce"](row["nonce"]) and all(G["digest"](row[k]) for k in ("rootIdentitySha256","tokenSha256","parentClaimSha256")))
    return row

def read_diagnostic(claim,parent):
    return {"schema":1,"scope":"EXACT_COMPOSITE_CHILD_SELF_PRE_READ_NONPASS","binding":read_binding(claim,parent),"firstFailure":None,"phase":"token-before","role":None,"rows":{n:dict.fromkeys(("observedSize","identityMatched","heldHashMatched","rehashedMatched","accessCheckApiSuccess","accessStatus","maximumAllowedMappedAccess"),None) for n in ROLES},"authority":False}

def mark_read(d,phase,role=None):
    if d is None or d["firstFailure"] is not None:return
    need(phase in READ_PHASES and role in (None,*ROLES) and (role is not None)==(phase in READ_ROLE_PHASES))
    d["phase"]=phase;d["role"]=role

def fail_read(d,problem):
    if d is None or d["firstFailure"] is not None:return
    # No exception text, raw path, SID, token or caller-supplied error labels.
    kind="CTYPES_ARGUMENT" if isinstance(problem,C.ArgumentError) else "OS_ERROR" if isinstance(problem,OSError) else "STARTUP_PROBE" if type(problem).__name__=="StartupProbeFailure" else "API_VALIDATION" if type(problem).__name__=="Stop" and getattr(problem,"stage",None) in READ_API_STAGES else "VALIDATION" if isinstance(problem,(ValueError,RuntimeError)) else "UNCLASSIFIED"
    error=getattr(problem,"error",None) if kind=="STARTUP_PROBE" else getattr(problem,"winerror",None) if kind=="OS_ERROR" else None
    d["firstFailure"]={"phase":d["phase"],"role":d["role"],"kind":kind,"apiStage":getattr(problem,"stage",None) if kind=="API_VALIDATION" else None,"win32Error":error if type(error) is int and 0<error<=0xffffffff else None}

def validate_read_failure(row,binding):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));validate_read_binding(binding)
    need(G["exact"](row,"schema scope binding firstFailure phase role rows authority") and type(row["schema"]) is int and row["schema"]==1 and row["scope"]=="EXACT_COMPOSITE_CHILD_SELF_PRE_READ_NONPASS" and row["binding"]==binding and row["authority"] is False)
    f=row["firstFailure"];need(G["exact"](f,"phase role kind apiStage win32Error") and f["phase"]==row["phase"] and f["role"]==row["role"] and f["phase"] in READ_PHASES and f["role"] in (None,*ROLES) and (f["role"] is not None)==(f["phase"] in READ_ROLE_PHASES) and f["kind"] in READ_KINDS and (f["apiStage"] in READ_API_STAGES if f["kind"]=="API_VALIDATION" else f["apiStage"] is None))
    need(f["win32Error"] is None or (f["kind"] in ("OS_ERROR","STARTUP_PROBE") and type(f["win32Error"]) is int and 0<f["win32Error"]<=0xffffffff))
    need(type(row["rows"]) is dict and set(row["rows"])==set(ROLES))
    for name,r in row["rows"].items():
        need(G["exact"](r,"observedSize identityMatched heldHashMatched rehashedMatched accessCheckApiSuccess accessStatus maximumAllowedMappedAccess"))
        need(r["observedSize"] is None or type(r["observedSize"]) is int and 0<=r["observedSize"]<=128<<20)
        need(r["maximumAllowedMappedAccess"] is None or type(r["maximumAllowedMappedAccess"]) is int and 0<=r["maximumAllowedMappedAccess"]<=0xffffffff)
        need(all(r[k] is None or type(r[k]) is bool for k in ("identityMatched","heldHashMatched","rehashedMatched","accessCheckApiSuccess","accessStatus")))
        need((r["identityMatched"] is None or r["observedSize"]==DIRECT_PINS[name]["size"]) and (r["heldHashMatched"] is None or r["identityMatched"] is True) and (r["rehashedMatched"] is None or r["heldHashMatched"] is True))
        fields=("accessCheckApiSuccess","accessStatus","maximumAllowedMappedAccess")
        need(all(r[k] is None for k in fields) or r["rehashedMatched"] is True and all(r[k] is not None for k in fields))
    first,second=(row["rows"][name] for name in ROLES)
    if any(v is not None for v in second.values()):
        mask=first["maximumAllowedMappedAccess"];need(first["accessCheckApiSuccess"] is True and first["accessStatus"] is True and type(mask) is int and mask&0x120089==0x120089 and mask&~0x1200a9==0)
    if f["role"]==ROLES[0] or f["phase"] in ("token-before","thread-before","primary-state","duplicate-state","system-directory"):
        need(all(v is None for v in second.values()))
    if f["phase"] in ("token-before","thread-before","primary-state","duplicate-state","system-directory"):
        need(all(v is None for v in first.values()))
    return row

def validate_read_capture(row,binding):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
    need(G["exact"](row,"proof bytes sha256 claimBytes claimSha256 claimIdentitySha256 resultIdentitySha256 heldClaimUnchanged") and row["heldClaimUnchanged"] is True and type(row["claimBytes"]) is int and 0<row["claimBytes"]<=READ_CAP and all(G["digest"](row[k]) for k in ("claimSha256","claimIdentitySha256","resultIdentitySha256")) and row["claimIdentitySha256"]!=row["resultIdentitySha256"])
    proof=validate_read_failure(row["proof"],binding);raw=G["canonical"](proof)
    need(type(row["bytes"]) is int and 0<row["bytes"]==len(raw)<=READ_CAP and row["sha256"]==sha(raw))
    return row

def read_capture(raw,held_claim,expected_claim,binding,job,member,*,root_exit=154):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))
    need(type(raw) is type(held_claim) is type(expected_claim) is bytes and 0<len(raw)<=READ_CAP and 0<len(held_claim)<=READ_CAP and held_claim==expected_claim)
    envelope=json.loads(held_claim);need(held_claim==G["canonical"](envelope) and G["exact"](envelope,"schema claim claimIdentitySha256 resultIdentitySha256") and type(envelope["schema"]) is int and envelope["schema"]==1 and all(G["digest"](envelope[k]) for k in ("claimIdentitySha256","resultIdentitySha256")) and envelope["claimIdentitySha256"]!=envelope["resultIdentitySha256"] and G["exact"](envelope["claim"],"harmlessClaim directClaim"))
    need(read_binding(envelope["claim"]["harmlessClaim"],envelope["claim"]["directClaim"])==binding)
    need(job["rootSignaled"] is True and job["assigned"] is True and job["resumed"] is True and job["rootExit"]==root_exit and job["totalProcesses"]==2 and job["activeProcesses"]==0)
    need(root_exit==154 or decode_exit_projection(root_exit) is not None)
    M["exact_two_drained"](member,root_exit);root=next(r for r in member["members"] if r["role"]=="ROOT");need(root["identitySha256"]==binding["rootIdentitySha256"])
    proof=json.loads(raw);need(raw==G["canonical"](proof));validate_read_failure(proof,binding)
    if root_exit!=154:need(decode_exit_projection(root_exit)=={**fallback_projection(proof),"disposition":"WRITER_RETURNED"})
    return validate_read_capture({"proof":proof,"bytes":len(raw),"sha256":sha(raw),"claimBytes":len(held_claim),"claimSha256":sha(held_claim),"claimIdentitySha256":envelope["claimIdentitySha256"],"resultIdentitySha256":envelope["resultIdentitySha256"],"heldClaimUnchanged":True},binding)

# Reserved nonzero process exits describe only this fixed read attempt.
# The finite code contains no arbitrary number, path, token or error string.
EXIT_BASE=16000
EXIT_SLOTS=((None,None),)+tuple((phase,role) for phase in READ_PHASES for role in (ROLES if phase in READ_ROLE_PHASES else (None,)))
EXIT_KINDS=("UNCLASSIFIED",)+tuple(k for k in READ_KINDS if k!="UNCLASSIFIED")
EXIT_ERRORS=("NONE","ACCESS_DENIED","INVALID_PARAMETER","OTHER")
EXIT_ACCESS=("NOT_OBSERVED","API_FALSE","DENIED","ALLOWED_MASK_REJECTED","ALLOWED")
EXIT_DISPOSITIONS=("CONSTRUCTION_FAILED","VALIDATION_FAILED","WRITER_FAILED","WRITER_RETURNED")

def fallback_projection(d):
    unknown={"phase":None,"role":None,"kind":"UNCLASSIFIED","error":"NONE","access":"NOT_OBSERVED"}
    if type(d) is not dict:return unknown
    try:
        f=d.get("firstFailure") or {"phase":d["phase"],"role":d["role"],"kind":"UNCLASSIFIED","win32Error":None}
        slot=(f["phase"],f["role"]);kind=f["kind"]
        if slot not in EXIT_SLOTS or slot==(None,None) or kind not in EXIT_KINDS:return unknown
        error=f.get("win32Error") if kind in ("OS_ERROR","STARTUP_PROBE") else None;error="NONE" if type(error) is not int or error<=0 else "ACCESS_DENIED" if error==5 else "INVALID_PARAMETER" if error==87 else "OTHER"
        access="NOT_OBSERVED"
        if f["role"] in ROLES and slot[0] in ("effective-access","access-mask","held-release"):
            row=d["rows"][f["role"]]
            if row["accessCheckApiSuccess"] is False:access="API_FALSE"
            elif row["accessCheckApiSuccess"] is True and row["accessStatus"] is False:access="DENIED"
            elif row["accessCheckApiSuccess"] is True and row["accessStatus"] is True:access="ALLOWED_MASK_REJECTED" if slot[0]=="access-mask" else "ALLOWED"
        return {"phase":slot[0],"role":slot[1],"kind":kind,"error":error,"access":access}
    except Exception:return unknown

def encode_exit_projection(projection,disposition):
    slot=EXIT_SLOTS.index((projection["phase"],projection["role"]))
    kind=EXIT_KINDS.index(projection["kind"]);error=EXIT_ERRORS.index(projection["error"]);access=EXIT_ACCESS.index(projection["access"]);status=EXIT_DISPOSITIONS.index(disposition)
    need(slot!=0 or (kind==error==access==0 and status==0))
    need(slot==0 or status!=0)
    need(error==0 or projection["kind"] in ("OS_ERROR","STARTUP_PROBE"))
    need(access==0 or EXIT_SLOTS[slot][0] in ("effective-access","access-mask","held-release"))
    return EXIT_BASE+((((slot*len(EXIT_KINDS)+kind)*len(EXIT_ERRORS)+error)*len(EXIT_ACCESS)+access)*len(EXIT_DISPOSITIONS)+status)

def decode_exit_projection(code):
    if type(code) is not int or code<EXIT_BASE:return None
    try:
        n=code-EXIT_BASE;n,s=divmod(n,len(EXIT_DISPOSITIONS));n,a=divmod(n,len(EXIT_ACCESS));n,e=divmod(n,len(EXIT_ERRORS));n,k=divmod(n,len(EXIT_KINDS))
        phase,role=EXIT_SLOTS[n];p={"phase":phase,"role":role,"kind":EXIT_KINDS[k],"error":EXIT_ERRORS[e],"access":EXIT_ACCESS[a]}
        status=EXIT_DISPOSITIONS[s]
        return {**p,"disposition":status} if encode_exit_projection(p,status)==code else None
    except (IndexError,ValueError):return None

def emit_read_failure(problem,binding,writer):
    # The first projection exists before validation or writing. Even a
    # missing result file retains finite stage/disposition in the root exit.
    p=problem.fallback
    if p["phase"] is None:return encode_exit_projection(p,"CONSTRUCTION_FAILED")
    code=encode_exit_projection(p,"VALIDATION_FAILED")
    try:
        proof=validate_read_failure(problem.diagnostic,binding());G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));raw=G["canonical"](proof)
        need(0<len(raw)<=READ_CAP and fallback_projection(proof)==p)
    except Exception:return code
    code=encode_exit_projection(p,"WRITER_FAILED")
    try:writer(raw)
    except Exception:return code
    return encode_exit_projection(p,"WRITER_RETURNED")

def check_exit_fallback(row,binding):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));validate_read_binding(binding)
    need(G["exact"](row,"rootExit projection binding claimBytes claimSha256 claimIdentitySha256 resultIdentitySha256 heldClaimUnchanged authority") and row["binding"]==binding and row["authority"] is False and row["heldClaimUnchanged"] is True)
    need(decode_exit_projection(row["rootExit"]) is not None and row["projection"]==decode_exit_projection(row["rootExit"]))
    need(type(row["claimBytes"]) is int and 0<row["claimBytes"]<=READ_CAP and all(G["digest"](row[k]) for k in ("claimSha256","claimIdentitySha256","resultIdentitySha256")) and row["claimIdentitySha256"]!=row["resultIdentitySha256"])
    return row

def read_exit_fallback(code,held_claim,expected_claim,binding,job,member):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"));projection=decode_exit_projection(code);need(projection is not None)
    need(type(held_claim) is type(expected_claim) is bytes and 0<len(held_claim)<=READ_CAP and held_claim==expected_claim)
    envelope=json.loads(held_claim);need(held_claim==G["canonical"](envelope) and G["exact"](envelope,"schema claim claimIdentitySha256 resultIdentitySha256") and type(envelope["schema"]) is int and envelope["schema"]==1 and G["exact"](envelope["claim"],"harmlessClaim directClaim"))
    need(read_binding(envelope["claim"]["harmlessClaim"],envelope["claim"]["directClaim"])==binding)
    need(job["rootSignaled"] is True and job["assigned"] is True and job["resumed"] is True and job["rootExit"]==code and job["totalProcesses"]==2 and job["activeProcesses"]==0)
    M["exact_two_drained"](member,code);root=next(r for r in member["members"] if r["role"]=="ROOT");need(root["identitySha256"]==binding["rootIdentitySha256"])
    return check_exit_fallback({"rootExit":code,"projection":projection,"binding":binding,"claimBytes":len(held_claim),"claimSha256":sha(held_claim),"claimIdentitySha256":envelope["claimIdentitySha256"],"resultIdentitySha256":envelope["resultIdentitySha256"],"heldClaimUnchanged":True,"authority":False},binding)

class SelfFailure(ValueError):
    def __init__(self,stage,diagnostic=None):self.code=SELF_EXIT[stage];self.diagnostic=diagnostic;self.fallback=fallback_projection(diagnostic) if stage=="child-own-pre-read" else None;super().__init__("EXACT_CHILD_SELF_ACCESS_NONPASS")
class CompositeLocaleFailure(ValueError):
    def __init__(self,code):self.code=code;super().__init__("EXACT_LOCALE_LOADER_ONLY_NONPASS")
class CompositeLocaleBoundaryFailure(ValueError):
    def __init__(self,problem):self.problem=problem;self.code=problem.code;super().__init__("EXACT_LOCALE_BOUNDARY_NONPASS")
def emit_locale_boundary(problem,binding,writer):
    # Finite code is already chosen by the exact child boundary. Even
    # reimport, inventory-pin projection or optional emission failure must
    # preserve it. No optional result is presumed on this path.
    code=problem.code;need(type(code) is int and 158<=code<=173)
    try:
        B=locale_boundary_module();N=locale_boundary_native()
        need(B["emit_failure"](problem.problem,binding,writer,N,N["layout_pins"]())==code)
    except Exception:pass
    return code
def read_locale_boundary(code,raw,held_claim,expected_claim,binding,job,member):
    B=locale_boundary_module();N=locale_boundary_native();M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))
    q=B["parent_capture"](code,raw,held_claim,expected_claim,binding,job,member,{"read_binding":read_binding},M,N,N["layout_pins"]())
    return B["validate_parent_projection"](q,binding,job,member,M,N,N["layout_pins"]())


def self_child(api,claim,parent,baseline):
    require(os.environ,internal=True);validate_parent_claim(parent)
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"));R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"));rt=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
    stage="child-own-root";diagnostic=None
    try:
        need(baseline["nonce"]==claim["nonce"] and baseline["token"]==claim["token"])
        k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);get_times=R["api"](k,"GetProcessTimes",W.BOOL,[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)])
        times=[W.FILETIME() for _ in range(4)];need(get_times(api.process(),*[C.byref(t) for t in times]));birth=int(times[0].dwHighDateTime)<<32|int(times[0].dwLowDateTime);need(birth>0 and parent["rootIdentitySha256"]==sha(G["canonical"]([os.getpid(),str(birth)])))
        stage="child-own-token";need(L["current_token_matches"](api,claim));probe=U["StartupAPIs"](api,R);probe.no_thread_token()
        with _own_read_handles(api) as (primary,imp,phase):
            stage=phase
            with api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
                ah=api.sid_hash(admin);uh=api.sid_hash(users);dangerous=api.dangerous_ids();state=api.token_state(primary,ah,uh,dangerous);istate=api.token_state(imp,ah,uh,dangerous)
            need(state["tokenType"]==1 and istate["tokenType"]==2 and state["restricted"] is istate["restricted"] is False and state["adminEnabled"] is istate["adminEnabled"] is False and state["effectiveStateSha256"]==istate["effectiveStateSha256"])
            def observe(d=None):
                try:
                    mark_read(d,"token-before");need(L["current_token_matches"](api,claim))
                    mark_read(d,"thread-before");probe.no_thread_token()
                    mark_read(d,"primary-state");need(api.token_state(primary,ah,uh,dangerous)==state)
                    mark_read(d,"duplicate-state");need(api.token_state(imp,ah,uh,dangerous)==istate)
                    mark_read(d,"system-directory");rows=[];system=U["canonical"](api.system_root())
                    for p in parent["rows"]:
                        role=p["relative"];out=None if d is None else d["rows"][role]
                        mark_read(d,"path",role);path=U["canonical"](system/role);need(path.parent==system and path.name.casefold()==role)
                        mark_read(d,"held-open",role)
                        with api.held(path,False) as h:
                            try:
                                mark_read(d,"file-size",role);size=api.file_identity(h[0],False)[3]
                                if out is not None:out["observedSize"]=size
                                need(size==p["size"])
                                mark_read(d,"file-identity",role);match=h[1]==p["identitySha256"]
                                if out is not None:out["identityMatched"]=match
                                need(match)
                                mark_read(d,"held-hash",role);match=h[2]==p["sha256"]
                                if out is not None:out["heldHashMatched"]=match
                                need(match)
                                mark_read(d,"file-rehash",role);match=api.file_hash(h[0],size)==p["sha256"]
                                if out is not None:out["rehashedMatched"]=match
                                need(match)
                                mark_read(d,"effective-access",role);access=api.effective_access(h[0],imp)
                                if out is not None:out.update({k:access[k] for k in ("accessCheckApiSuccess","accessStatus","maximumAllowedMappedAccess")})
                                mark_read(d,"access-mask",role);need(rt["read_only_mask"](access,False))
                                rows.append({**p,"maximumAllowedMappedAccess":access["maximumAllowedMappedAccess"]})
                            except Exception as e:fail_read(d,e);raise
                            mark_read(d,"held-release",role)
                    mark_read(d,"token-after");need(L["current_token_matches"](api,claim))
                    mark_read(d,"thread-after");probe.no_thread_token()
                    return rows
                except Exception as e:fail_read(d,e);raise
            stage="child-own-pre-read";diagnostic=read_diagnostic(claim,parent);first=observe(diagnostic);diagnostic=None
            stage="child-own-locale";B=locale_boundary_module()
            try:result,transition=B["actual_child"](L,api,claim,baseline)
            except B["BoundaryFailure"] as problem:raise CompositeLocaleBoundaryFailure(problem) from None
            stage="child-own-post-read";need(observe()==first)
            stage="child-own-close"
        raw={"schema":3,"localeBaselineAddedIndex":transition,"rootIdentitySha256":parent["rootIdentitySha256"],"tokenSha256":sha(canonical(claim["token"])),"rows":first,"currentPrimaryBeforeAfter":True,"noThreadImpersonation":True,"readBeforeAfter":True,"normalizedBeforeAfter":True,"targetModuleLoaded":False,"runtimeTrustAuthorized":False}
        return result,validate_self_child(raw,parent,claim["token"])
    except L["ProbeFailure"] as problem:raise CompositeLocaleFailure(problem.code) from None
    except (SelfFailure,CompositeLocaleBoundaryFailure):raise
    except Exception:
        raise SelfFailure(stage,diagnostic if stage=="child-own-pre-read" else None) from None


@contextmanager
def _own_read_handles(api):
    require(os.environ,internal=True)
    primary=W.HANDLE();imp=W.HANDLE()
    if not api.openToken(api.process(),0x8|0x2,C.byref(primary)) or not primary.value:raise SelfFailure("child-own-token")
    try:
        # AccessCheck needs an impersonation token, but no thread assignment.
        if not api.duplicate(primary,0x8,None,2,2,C.byref(imp)) or not imp.value:raise SelfFailure("child-own-duplicate")
        try:yield primary,imp,"child-own-state"
        finally:need(api.close(imp))
    finally:need(api.close(primary))


def source_runtime_observer(api,layout,stack):
    """Only the exact three relevant mapped system files, under live owned
    source-test root (not a claim of complete runtime module inventory)."""
    require(os.environ)
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"));R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))
    current_direct(layout["sourceDirectSystemProof"],layout["actualChildToken"],layout["job"]["rootIdentitySha256"])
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


def validate_layout_report(row,scope):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));P=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl.py"))
    need(G["exact"](row,"schema scope status recipe probePolicySha256 owned directClaimDiagnostic localeCaptureDiagnostic externalCallerVerified cargoInvoked candidateLoaded nativeProductAuthorized releaseAuthorized retentionAuthorized") and type(row["schema"]) is int and row["schema"]==1 and row["scope"] in ("EXACT_COMPOSITE_LAYOUT_PROBE_ONLY","EXACT_COMPOSITE_LAYOUT_NONPASS_ONLY") and row["status"] in ("PENDING_EXTERNAL_CALLER","NONPASS"))
    need(row["recipe"]=={k:scope[k] for k in ("recipeHead","recipeTree","runId")} and all(row[k] is False for k in ("externalCallerVerified","cargoInvoked","candidateLoaded","nativeProductAuthorized","releaseAuthorized","retentionAuthorized")))
    if row["scope"]=="EXACT_COMPOSITE_LAYOUT_PROBE_ONLY":need(PROBE_POLICY_SHA256 is not None and row["probePolicySha256"]==PROBE_POLICY_SHA256)
    else:need(row["probePolicySha256"] is None and row["status"]=="NONPASS")
    owned=row["owned"];d=row["directClaimDiagnostic"]
    if row["status"]=="PENDING_EXTERNAL_CALLER":
        need(row["scope"]=="EXACT_COMPOSITE_LAYOUT_PROBE_ONLY" and d is None and row["localeCaptureDiagnostic"] is None);validate_layout(owned,scope)
    else:
        P["validate_failure"](owned,scope)
        j=owned["jobDiagnostic"]
        if d is not None:
            validate_claim_diagnostic(d)
            need(j["assigned"] is True and j["processCreated"] is True and (not d["readyToResume"] or j["firstFailure"] is not None) and (not d["postDrainRechecked"] or j["resumed"] is True))
            if d["firstFailure"] is not None and d["firstFailure"]["phase"] in SELF_EXIT:
                phase=d["firstFailure"]["phase"];need(j["resumed"] is True and j["activeProcesses"]==0 and d["readyToResume"] is True and ((j["rootExit"]==SELF_EXIT[phase] or d["schema"]==4 and phase=="child-own-locale" and locale_boundary_code(j["rootExit"]) is not None) if d["schema"] not in (3,4) or phase!="child-own-pre-read" else (decode_exit_projection(j["rootExit"]) is not None or j["rootExit"]==154 and d["childReadExitFallback"] is None and d["childReadCapture"] is None)))
            if d["schema"] in (2,3,4) and d["childReadCapture"] is not None:
                binding=d["childReadBinding"];root_exit=154 if d["schema"]==2 else j["rootExit"];need(binding["nonce"]==scope["nonce"] and j["rootExit"]==root_exit and j["totalProcesses"]==2 and j["activeProcesses"]==0 and j["rootSignaled"] is True)
                M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"));M["exact_two_drained"](j["memberDiagnostic"],root_exit)
                root=next(r for r in j["memberDiagnostic"]["members"] if r["role"]=="ROOT");need(root["identitySha256"]==binding["rootIdentitySha256"])
            if d["schema"] in (3,4) and d["childReadExitFallback"] is not None:
                fb=d["childReadExitFallback"];binding=d["childReadBinding"];need(binding["nonce"]==scope["nonce"] and fb["rootExit"]==j["rootExit"] and j["cleanupDrainVerified"] is True and j["totalProcesses"]==2 and j["activeProcesses"]==0 and j["rootSignaled"] is True and j["resumed"] is True)
                M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"));M["exact_two_drained"](j["memberDiagnostic"],j["rootExit"]);root=next(r for r in j["memberDiagnostic"]["members"] if r["role"]=="ROOT");need(root["identitySha256"]==binding["rootIdentitySha256"])
            if d["schema"]==4 and d["localeBoundaryCapture"] is not None:
                q=d["localeBoundaryCapture"];binding=d["childReadBinding"];need(binding["nonce"]==scope["nonce"] and j["cleanupDrainVerified"] is True)
                B=locale_boundary_module();N=locale_boundary_native();M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))
                B["validate_parent_projection"](q,binding,j,j["memberDiagnostic"],M,N,N["layout_pins"]())
            if d["firstFailure"] is not None and d["firstFailure"]["phase"] not in SELF_EXIT and d["firstFailure"]["round"]=="pre":need(j["resumed"] is False and j["firstFailure"]["phase"]=="claim-bind")
        if row["localeCaptureDiagnostic"] is not None:
            capture=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))["validate_capture_diagnostic"](row["localeCaptureDiagnostic"])
            # Current composite cap is 60s; historical 30s raw remains
            # independently replayable under its exact old policy pin.
            if row["probePolicySha256"]==sha(canonical(probe_policy())) and capture["firstFailure"]["phase"]=="deadline":need(capture["elapsedMs"]>=60000)
            if capture["forcedCleanupAttempted"]:need(j["cleanupDrainVerified"] is j["ledgerClosed"] is owned["accountCleanupVerified"] is False)
    return row
