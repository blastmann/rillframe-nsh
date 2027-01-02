"""Separate standard-user validation receipt contract; no Win32 backend or admission.

Never interpret a restricted-history failure as successful or as permission
to execute. This module contains only pure validation of prospective sanitized
evidence. Source review is not actual account provisioning approval.
"""
import hashlib,json,re
from pathlib import Path
HERE=Path(__file__).resolve().parent
REPO="blastmann/rillframe-nsh"
REF="refs/heads/dot/windows-0111-notice-candidate-intake"
WORKFLOW=REPO+"/.github/workflows/rillframe-windows-desktop-release-r2.yml@"+REF
RESTRICTED_RUN=52721133852
RESTRICTED_JOB=163166940429
RESTRICTED_ARTIFACT=18228860828
RESTRICTED_RECEIPT="c1ca846f57d407190a0c025caa546e4064b6656ca15a326d5c775ba4134c6e5c"
REVIEWED_BASE="8e1dc257e3af6e660ac711a0a2e9c0f3a4a2e8a6"
REVIEWED_TREE="29c18151c8d056b18f2da27df736f7b33b5e5d65"
SOURCE="fdb1e991146ce5cd8cdb0c43b82997183abb104a"
SOURCE_TREE="0ac582c5ae91db5cd29ac6fc92043eeb9ca89f7c"
LOCK="4417a2b850fec4fea659715cbe6a492040fde86a2d882fb7d459cb4b383f9a9f"
NATIVE_POLICY_SHA256=None
# Prospective exact lower-privilege hosted profile observed in run 52731874708.
PRIVILEGE_ROWS=(("SeChangeNotifyPrivilege",3),("SeIncreaseWorkingSetPrivilege",0))

def need(ok,reason):
    if not ok:raise ValueError(reason)
def digest(s):return type(s) is str and re.fullmatch("[0-9a-f]{64}",s) is not None
def commit(s):return type(s) is str and re.fullmatch("[0-9a-f]{40}",s) is not None
def nonce(s):return type(s) is str and re.fullmatch("[0-9a-f]{32}",s) is not None
def uint(s,maxvalue=0xffffffff):return type(s) is int and 0<=s<=maxvalue
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def exact(x,keys):return type(x) is dict and set(x)==set(keys.split())
def require_context(env):
    need(env.get("RF_LINK_FORMAT_FIXTURE_0111","false")=="false","Separate tiny fixture is not a standard-user mode")
    expect={"RF_NATIVE_HOST_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_BASELINE_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":REPO,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":REF,"GITHUB_WORKFLOW_REF":WORKFLOW}
    old=env.get("RF_STANDARD_USER_PREFLIGHT_0111","false");new=env.get("RF_STANDARD_USER_CPWL_0111","false")
    native=env.get("RF_STANDARD_USER_NATIVE_0111","false")
    need((old,new,native) in (("true","false","false"),("false","true","false"),("false","false","true")),"exact exclusive standard-user mode")
    need(all(env.get(k)==v for k,v in expect.items()) and commit(env.get("RF_EXPECTED_RECIPE_SHA")) and env.get("RF_EXPECTED_RECIPE_SHA")==env.get("GITHUB_SHA") and commit(env.get("RF_EXPECTED_RECIPE_TREE")) and re.fullmatch("[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID","")) is not None,"exact independent hosted standard-user context")
def require_cpas_admission(env):
    # Prior CPAS returned 1314; no shared CPWL permit ever reactivates it.
    require_context(env)
    need(False,"STANDARD_USER_CPAS_RETIRED_NOT_ADMITTED")
def require_cpwl_admission(env):
    need(env.get("RF_STANDARD_USER_CPWL_0111")=="true" and env.get("RF_STANDARD_USER_PREFLIGHT_0111")=="false","STANDARD_USER_CPWL_NOT_ADMITTED")
    require_context(env)
    import runpy
    return runpy.run_path(str(HERE/"windows-0111-standard-user-admission.py"))["require_cpwl_hosted"](env)
def require_cpwl_compatible_admission(env):
    # Only the two exact independent CPWL-compatible scopes. The old CPAS
    # owner and default/no-mode are never admitted by a shared helper.
    need(env.get("RF_STANDARD_USER_CPWL_0111")=="true" or env.get("RF_STANDARD_USER_NATIVE_0111")=="true","STANDARD_USER_CPWL_NOT_ADMITTED")
    require_context(env)
    if env.get("RF_STANDARD_USER_NATIVE_0111")=="true":return require_native_admission(env)
    return require_cpwl_admission(env)
def validate_child_profile_mode(env,verify_profile,native_layout):
    require_context(env)
    native=env.get("RF_STANDARD_USER_NATIVE_0111")=="true"
    cpwl=env.get("RF_STANDARD_USER_CPWL_0111")=="true"
    need(type(native_layout) is bool and native_layout is native and type(verify_profile) is bool and verify_profile is (cpwl or native),"exact child profile and runtime layout mode")
def require_preflight_admission(env):
    # Shared material/account/profile/UI helpers only. The old entry and
    # old CPAS launcher independently demand retired CPAS admission.
    require_context(env)
    if env.get("RF_STANDARD_USER_NATIVE_0111")=="true":return require_native_admission(env)
    if env.get("RF_STANDARD_USER_CPWL_0111")=="true":return require_cpwl_admission(env)
    return require_cpas_admission(env)
def require_native_admission(env):
    require_context(env)
    need(env.get("RF_STANDARD_USER_NATIVE_0111")=="true","STANDARD_USER_NATIVE_BACKEND_NOT_ADMITTED")
    import runpy
    runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_admission"](env)
    return runpy.run_path(str(HERE/"windows-0111-standard-user-admission.py"))["require_cpwl_material"]()

def validate_token(row,account_sid_hash):
    # Values MUST originate from the token HANDLE of the actual suspended
    # process, not merely the intended logon handle or a child assertion.
    # Medium RID=0x2000; ordinary newly created Users-only account; no
    # restricting SIDs, elevated token, admin group (even deny-only), token
    # session mismatch, or privileges beyond explicit reviewed baseline.
    need(exact(row,"userSidSha256 logonSidSha256 sessionId tokenType integrityRid elevationType elevated administratorsPresent administratorsEnabled administratorsDenyOnly builtinUsersEnabled restrictingSidCount privilegeRowsSha256 privilegePolicyVerified"),"token row shape")
    need(row["userSidSha256"]==account_sid_hash and digest(account_sid_hash) and digest(row["logonSidSha256"]) and row["logonSidSha256"]!=account_sid_hash and uint(row["sessionId"]) and row["sessionId"]>0,"token SID/session")
    need(type(row["tokenType"]) is int and row["tokenType"]==1 and type(row["integrityRid"]) is int and row["integrityRid"]==0x2000 and type(row["elevationType"]) is int and row["elevationType"]==1,"ordinary full standard token only")
    need(all(row[k] is False for k in ("elevated","administratorsPresent","administratorsEnabled","administratorsDenyOnly")) and row["builtinUsersEnabled"] is True and type(row["restrictingSidCount"]) is int and row["restrictingSidCount"]==0 and row["privilegeRowsSha256"]==hashlib.sha256(canonical(PRIVILEGE_ROWS)).hexdigest() and row["privilegePolicyVerified"] is True,"actual nonadmin ordinary token required")
    return row

def validate_preflight(row,expected):
    # Pure receipt validation only, not independent verifier of Win32 APIs.
    # A pending result must still bind actual trusted external caller/exit.
    need(exact(expected,"recipeHead recipeTree runId nonce policySha256") and commit(expected["recipeHead"]) and commit(expected["recipeTree"]) and uint(expected["runId"],10**19-1) and expected["runId"]>0 and nonce(expected["nonce"]) and digest(expected["policySha256"]),"expected immutable preflight scope")
    need(exact(row,"schema status recipeHead recipeTree runId nonce policySha256 restrictedBaseline account token actualChildToken membershipProvisioning ownedUI profileIdentitySha256 runtimeManifest job outputs childProof cleanup externalCallerVerified cargoInvoked candidateLoaded nativeLoadAuthorized releaseAuthorized retentionAuthorized"),"preflight receipt shape")
    need(type(row["schema"]) is int and row["schema"]==2 and all(type(row[k]) is type(v) and row[k]==v for k,v in expected.items()),"preflight receipt exact identity")
    need(row["status"]=="STANDARD_USER_PREFLIGHT_PENDING_EXTERNAL_CALLER" and all(row[k] is False for k in ("externalCallerVerified","cargoInvoked","candidateLoaded","nativeLoadAuthorized","releaseAuthorized","retentionAuthorized")),"preflight only; no authority")
    need(row["restrictedBaseline"]=={"status":"NOT_PASS","runId":RESTRICTED_RUN,"jobId":RESTRICTED_JOB,"artifactId":RESTRICTED_ARTIFACT,"receiptSha256":RESTRICTED_RECEIPT},"immutable restricted history")
    a=row["account"];need(exact(a,"newAccount createdByOwner userSidSha256 localAccount nonexistingBefore builtinUsersOnly credentialRedacted") and all(a[k] is True for k in ("newAccount","createdByOwner","localAccount","nonexistingBefore","builtinUsersOnly","credentialRedacted")) and digest(a["userSidSha256"]),"fresh local test account")
    import runpy
    account_api=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
    try:account_api["validate_provisioning"](row["membershipProvisioning"],complete=True)
    except Exception:raise ValueError("exact owned Users provisioning and cleanup required") from None
    t=validate_token(row["token"],a["userSidSha256"]);child=validate_token(row["actualChildToken"],a["userSidSha256"]);need(t==child,"actual child token differs from intended token")
    u=row["ownedUI"];need(exact(u,"stationIdentitySha256 desktopIdentitySha256 stationDescriptorSha256 desktopDescriptorSha256 childStationIdentitySha256 childDesktopIdentitySha256 ownedNonceMatched noninteractive explicitDesktop originalUnchanged") and all(digest(u[k]) for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256","childStationIdentitySha256","childDesktopIdentitySha256")) and u["stationIdentitySha256"]==u["childStationIdentitySha256"] and u["desktopIdentitySha256"]==u["childDesktopIdentitySha256"] and all(u[k] is True for k in ("ownedNonceMatched","noninteractive","explicitDesktop","originalUnchanged")),"fresh owned UI only")
    j=row["job"];need(exact(j,"rootIdentitySha256 executableSha256 assignedBeforeResume rootExit totalProcesses activeProcesses naturalDrain timeout forcedTermination stdoutEof stderrEof") and digest(j["rootIdentitySha256"]) and digest(j["executableSha256"]) and j["assignedBeforeResume"] is True and type(j["rootExit"]) is int and j["rootExit"]==0 and type(j["totalProcesses"]) is int and j["totalProcesses"]==1 and type(j["activeProcesses"]) is int and j["activeProcesses"]==0 and all(j[k] is True for k in ("naturalDrain","stdoutEof","stderrEof")) and j["timeout"] is False and j["forcedTermination"] is False,"harmless single child drain")
    proof=row["childProof"]
    need(exact(proof,"marker nonce token stationIdentitySha256 desktopIdentitySha256 stationDescriptorSha256 desktopDescriptorSha256 profileIdentitySha256 profileEnvironmentMatched runtimeManifestSha256 stdlibSubset moduleSubset sourceMaterialSha256") and proof["marker"]=="STANDARD_USER_PREFLIGHT_CHILD" and proof["nonce"]==expected["nonce"] and proof["token"]==child and proof["stationIdentitySha256"]==u["stationIdentitySha256"] and proof["desktopIdentitySha256"]==u["desktopIdentitySha256"] and proof["stationDescriptorSha256"]==u["stationDescriptorSha256"] and proof["desktopDescriptorSha256"]==u["desktopDescriptorSha256"] and digest(row["profileIdentitySha256"]) and proof["profileIdentitySha256"]==row["profileIdentitySha256"] and proof["profileEnvironmentMatched"] is True,"actual child proof")
    import runpy
    runtime=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
    manifest=runtime["validate_manifest"](row["runtimeManifest"])
    need(proof["runtimeManifestSha256"]==hashlib.sha256(canonical(manifest)).hexdigest() and proof["sourceMaterialSha256"]==hashlib.sha256(canonical(manifest["sources"])).hexdigest(),"actual staged runtime and source manifest binding")
    runtime["verify_subset"](manifest["stdlib"],proof["stdlibSubset"]);runtime["verify_subset"](manifest["modules"],proof["moduleSubset"])
    o=row["outputs"];marker=canonical(proof);empty=hashlib.sha256(b"").hexdigest()
    need(len(marker)<=4096,"bounded actual child proof")
    need(exact(o,"stdoutSize stdoutSha256 stderrSize stderrSha256") and type(o["stdoutSize"]) is int and o["stdoutSize"]==len(marker) and o["stdoutSha256"]==hashlib.sha256(marker).hexdigest() and type(o["stderrSize"]) is int and o["stderrSize"]==0 and o["stderrSha256"]==empty,"exact harmless output")
    c=row["cleanup"];need(exact(c,"accountDeletedExactSid accountAbsent profileOwned profileRemoved stageOwned stageRemoved stationClosed desktopClosed originalStationRestored originalDesktopRestored allHandlesClosed") and all(v is True for v in c.values()),"owned cleanup completed")
    return row
