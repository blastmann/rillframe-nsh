"""Dormant exact combined source-first role; no independent build/load authority."""
from contextlib import contextmanager
import ctypes as C,hashlib,json,os,runpy,time
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
POLICY_SHA256=None # parked after current composite claim-bind NONPASS
PROBE_POLICY_SHA256=None # parked for isolated tiny fullpath diagnostic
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
STATIC_POLICY_SHA="6c59a614b6eafb1090556c4985a0a129517ab1c1324c53bc2fd1d4c941e5aead"
DIRECT_PINS={'oleacc.dll': {'relative': 'oleacc.dll', 'size': 491520, 'sha256': '957915a0b89517a6b5ccac4aaa1b1305b0d525917fa57e2ca6f56b8037628d78', 'signatureSha256': '9aa104c677b88e894fc1fd0fd60be0a4c9e445bc6fa799378f61b17a664c231a'}, 'propsys.dll': {'relative': 'propsys.dll', 'size': 1095384, 'sha256': 'ddc4ec5f2915efbbbccd8e3c47c790bde2a214977b55bd6e5a26630cd4d57368', 'signatureSha256': 'e342353786eed68afeb1aa326360a71496934f9a80b9cc1cb03a9810bd2b8c04'}}
SHARED_PINS={'windows-0111-standard-user-cpwl-child.py': 'd8f807873d66f1f23bc82e4c44eb553f507bb3ec4c342e95fa5bf9cdeff34016', 'windows-0111-standard-user-cpwl.py': 'fba71ce713f78bc7145893704e88d6647c85d477939f34c9a0ed9129f5a6f665'}
EXTRA_PINS={'windows-0111-standard-user-native-caller.py': '361144e053829fe342cdc5849cb6c5643ba6b9e0fb38fcd73b870386e8fd66e1', 'windows-0111-standard-user-native-child.py': '9f110d32073ddbcc8a473d5a644d7963609156af89d3a7c36d6fb42da41a706b', 'windows-0111-standard-user-native-runtime.py': '3a768e6049ffb00ea9750d659220f392b121a6833858271d1622379dafef0ced'}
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
    nonpass=(HERE/CLAIM_NONPASS).read_bytes();need(sha(nonpass)==CLAIM_NONPASS_SHA);failure=json.loads(nonpass);j=failure["jobDiagnostic"];need(failure["runId"]==52892490624 and failure["status"]=="STANDARD_USER_CPWL_NONPASS" and failure["accountCleanupVerified"] is False and j["firstFailure"]=={"phase":"claim-bind","errorCode":None,"ctypesArgumentError":False} and j["assigned"] and not j["resumed"] and j["cleanupDrainVerified"] and j["totalProcesses"]==1 and j["activeProcesses"]==0)
    observed=(HERE/SELF_NONPASS).read_bytes();need(sha(observed)==SELF_NONPASS_SHA);actual=json.loads(observed);need(actual["status"]=="NONPASS" and actual["directClaimDiagnostic"]["firstFailure"]=={"apiStage":None,"kind":"VALIDATION","phase":"primary-open","role":None,"round":"pre","win32Error":5} and actual["owned"]["jobDiagnostic"]["resumed"] is False)
    return {"schema":2,"scope":"EXACT_SAME_RUN_SOURCE_FIRST_CANDIDATE_ONLY","crossAccountDuplicateNonpassSha256":SELF_NONPASS_SHA,"directProofMeaning":"SELF_PRIMARY_READ_BEFORE_AFTER_PARENT_POSTDRAIN_HOLD","selfChildExitCodes":SELF_EXIT,"historicalCompositeClaimNonpassSha256":CLAIM_NONPASS_SHA,"historicalLocaleOfficialWitnessSha256":OFFICIAL_WITNESS_SHA,"historicalLocaleRawSha256":LOCALE_PRIOR_SHA,"historicalLocaleRunId":52885954049,"historicalLocaleJobId":163726038563,"historicalLocaleExternalStep":"success","freshLocalePolicySha256":LOCALE_POLICY_SHA,"staticImportPolicySha256":STATIC_POLICY_SHA,"directSystemPins":DIRECT_PINS,"sharedSourcePins":SHARED_PINS,"exactExtraSourcePins":EXTRA_PINS,"currentLocaleRequired":True,"productBuildAuthorizedByThisGate":False,"nativeLoadAuthorizedByThisGate":False,"releaseAuthorized":False}
def probe_policy():
    return {"schema":1,"scope":"EXACT_COMPOSITE_LAYOUT_CLAIM_DIAGNOSTIC_ONLY","compositePolicy":policy(),"fullNativeWorkflowInput":False,"currentSameJobLocaleAndDirectPair":True,"cargoAuthorized":False,"productBuildAuthorized":False,"candidateLoadAuthorized":False,"releaseAuthorized":False}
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
    L["validate_result"](row["localeLoader"],claim,row["childProof"])
    current_direct(row["sourceDirectSystemProof"],row["actualChildToken"],row["job"]["rootIdentitySha256"]);return row


def validate_direct(row,actual):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
    need(G["exact"](row,"schema scope tokenSha256 rows sameTokenNonmutatingOpenVerified normalizedAfterRestoreVerified postDrainRechecked targetModuleLoaded runtimeTrustAuthorized") and type(row["schema"]) is int and row["schema"]==1 and row["scope"]=="EXACT_SUSPENDED_ORDINARY_SOURCE_SYSTEM_FILES_ONLY")
    need(row["tokenSha256"]==sha(G["canonical"](actual)) and all(row[k] is True for k in ("sameTokenNonmutatingOpenVerified","normalizedAfterRestoreVerified","postDrainRechecked")) and row["targetModuleLoaded"] is row["runtimeTrustAuthorized"] is False)
    need(type(row["rows"]) is list and [r["relative"] for r in row["rows"]]==list(DIRECT_PINS))
    for r in row["rows"]:
        pin=DIRECT_PINS[r["relative"]];need(G["exact"](r,"relative size sha256 signatureSha256 identitySha256 maximumAllowedMappedAccess") and all(r[k]==v and type(r[k]) is type(v) for k,v in pin.items()) and G["digest"](r["identitySha256"]) and type(r["maximumAllowedMappedAccess"]) is int and r["maximumAllowedMappedAccess"]&0x120089==0x120089 and r["maximumAllowedMappedAccess"]&~0x1200a9==0)
    return row

DIRECT_PHASES=("child-own-root","child-own-token","child-own-duplicate","child-own-state","child-own-pre-read","child-own-post-read","child-own-close","claim-start","primary-open","primary-token-recheck","direct-admission","api-setup","system-directory","duplicate-impersonation","effective-token-state","ancestor-hold","file-hold","file-meta","signature","effective-access","impersonation","file-open","file-read","file-identity","restore","normalized","file-close","direct-pre-ready","claim-write","root-recheck","ready-to-resume","post-drain-token","post-drain-recheck","complete")
ROLES=tuple(DIRECT_PINS)
ROLE_PHASES=frozenset(("ancestor-hold","file-hold","file-meta","signature","effective-access","file-open","file-read","file-identity","normalized","file-close"))
API_STAGES=frozenset(("held-open","held-path","held-canonical","held-changed","file-identity","file-read","handle-close","system-dir","token-info-size","token-info","known-sid","sid-free","sid-state","privilege-query","access-security","access-check","security-descriptor","group-count","group-size","privilege-count","privilege-identity","privilege-lookup","sid-size","descriptor-free","held-hash","identity","catalog-admin","catalog-changed","catalog-close","catalog-identity","catalog-info","catalog-member-hash","catalog-not-found","catalog-open","catalog-path","catalog-read","catalog-release-admin","catalog-release-context","cert-chain","cert-der","cert-eku","cert-name","counter-signer-count","multiple-signers","provider-state","signer","simple-chain","simple-chain-der","state-close"))
def claim_diagnostic():
    return {"schema":1,"scope":"EXACT_COMPOSITE_CLAIM_DIAGNOSTIC_ONLY","phase":"claim-start","role":None,"round":"pre","firstFailure":None,"restoreFailure":None,"impersonationTrace":None,"immediateWin32Error":None,"rows":{n:{"observedSize":None,"observedSha256":None,"signatureStatus":None,"signatureSha256":None,"accessCheckApiSuccess":None,"accessStatus":None,"maximumAllowedMappedAccess":None} for n in ROLES},"readyToResume":False,"postDrainRechecked":False,"authority":False}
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
    need(G["exact"](d,"schema scope phase role round firstFailure restoreFailure impersonationTrace immediateWin32Error rows readyToResume postDrainRechecked authority") and type(d["schema"]) is int and d["schema"]==1 and d["scope"]=="EXACT_COMPOSITE_CLAIM_DIAGNOSTIC_ONLY")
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

def validate_self_child(row,parent,actual):
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));validate_parent_claim(parent)
    need(G["exact"](row,"schema rootIdentitySha256 tokenSha256 rows currentPrimaryBeforeAfter noThreadImpersonation readBeforeAfter normalizedBeforeAfter targetModuleLoaded runtimeTrustAuthorized") and type(row["schema"]) is int and row["schema"]==2 and row["rootIdentitySha256"]==parent["rootIdentitySha256"] and row["tokenSha256"]==sha(canonical(actual)))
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
SELF_EXIT={"child-own-root":150,"child-own-token":151,"child-own-duplicate":152,"child-own-state":153,"child-own-pre-read":154,"child-own-post-read":155,"child-own-close":156}
class SelfFailure(ValueError):
    def __init__(self,stage):self.code=SELF_EXIT[stage];super().__init__("EXACT_CHILD_SELF_ACCESS_NONPASS")
class CompositeLocaleFailure(ValueError):
    def __init__(self,code):self.code=code;super().__init__("EXACT_LOCALE_LOADER_ONLY_NONPASS")

def self_child(api,claim,parent,baseline):
    require(os.environ,internal=True);validate_parent_claim(parent)
    G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"));U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"));R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"));rt=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
    stage="child-own-root"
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
            def observe():
                need(L["current_token_matches"](api,claim));probe.no_thread_token()
                need(api.token_state(primary,ah,uh,dangerous)==state and api.token_state(imp,ah,uh,dangerous)==istate)
                rows=[];system=U["canonical"](api.system_root())
                for p in parent["rows"]:
                    path=U["canonical"](system/p["relative"]);need(path.parent==system and path.name.casefold()==p["relative"])
                    with api.held(path,False) as h:
                        size=api.file_identity(h[0],False)[3];need(size==p["size"] and h[1]==p["identitySha256"] and h[2]==p["sha256"] and api.file_hash(h[0],size)==p["sha256"])
                        access=api.effective_access(h[0],imp);need(rt["read_only_mask"](access,False))
                        rows.append({**p,"maximumAllowedMappedAccess":access["maximumAllowedMappedAccess"]})
                need(L["current_token_matches"](api,claim));probe.no_thread_token()
                return rows
            stage="child-own-pre-read";first=observe()
            result=L["actual_child"](api,claim,baseline)
            stage="child-own-post-read";need(observe()==first)
            stage="child-own-close"
        raw={"schema":2,"rootIdentitySha256":parent["rootIdentitySha256"],"tokenSha256":sha(canonical(claim["token"])),"rows":first,"currentPrimaryBeforeAfter":True,"noThreadImpersonation":True,"readBeforeAfter":True,"normalizedBeforeAfter":True,"targetModuleLoaded":False,"runtimeTrustAuthorized":False}
        return result,validate_self_child(raw,parent,claim["token"])
    except L["ProbeFailure"] as problem:raise CompositeLocaleFailure(problem.code) from None
    except SelfFailure:raise
    except Exception:raise SelfFailure(stage) from None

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
            if d["firstFailure"] is not None and d["firstFailure"]["phase"] in SELF_EXIT:need(j["resumed"] is True and j["rootExit"]==SELF_EXIT[d["firstFailure"]["phase"]] and j["activeProcesses"]==0 and d["readyToResume"] is True)
            elif d["firstFailure"] is not None and d["firstFailure"]["round"]=="pre":need(j["resumed"] is False and j["firstFailure"]["phase"]=="claim-bind")
        if row["localeCaptureDiagnostic"] is not None:runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))["validate_capture_diagnostic"](row["localeCaptureDiagnostic"])
    return row
