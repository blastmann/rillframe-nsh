"""Separate same-run native receipt: validated pending evidence, no release."""
import hashlib,json,re,runpy
from pathlib import Path
HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
def need(v,msg):
    if not v:raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def digest(v):return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None
def pending_job(j,single):
    need(type(j) is dict and j["rootExitCode"]==0 and j["jobActiveProcesses"]==0 and type(j["jobTotalProcesses"]) is int and 1<=j["jobTotalProcesses"]<=4096 and (not single or j["jobTotalProcesses"]==1) and all(j[k] is True for k in ("stdoutEof","stderrEof","naturalDrain")) and j["forcedTermination"] is False,"bad actual job")
def source_capture(c,single=True):
    need(set(c)=={"status","stdoutSha256","stdoutBytes","stderrSha256","stderrBytes","rootPid","rootCreation","rootExitCode","jobTotalProcesses","jobActiveProcesses","stdoutEof","stderrEof","naturalDrain","forcedTermination"} and c["status"]=="SOURCE_OWNED_CAPTURE_PENDING_EXTERNAL_CALLER" and digest(c["stdoutSha256"]) and 0<c["stdoutBytes"]<=16<<20 and c["stderrBytes"]==0 and c["stderrSha256"]==sha(b"") and type(c["rootPid"]) is int and c["rootPid"]>0 and re.fullmatch("[1-9][0-9]{0,19}",c["rootCreation"]),"source capture shape")
    pending_job(c,single)
def test_result(r,names,capture):
    need(r=={"passed":len(names),"failed":0,"ignored":0,"names":list(names),"stdoutSha256":capture["stdoutSha256"],"scope":"SOURCE_TEST_EXECUTABLE_NOT_CANDIDATE_DLL"},"source result identity")
def foreign_result(r,case,plan,runtime_sha):
    need(set(r)=={"status","actualChildReceipt","stdoutBytes","stdoutSha256","stderrBytes","stderrSha256","job","releaseAuthorized"} and r["status"]=="CANDIDATE_FOREIGN_RESULT_PENDING_CALLER" and r["releaseAuthorized"] is False and r["stderrBytes"]==0 and r["stderrSha256"]==sha(b"") and digest(r["stdoutSha256"]),"foreign result shape")
    pending_job(r["job"],True);c=r["actualChildReceipt"]
    need(set(c)=={"schema","nonce","case","claimSha256","pid","creation","childTokenIdentitySha256","candidateSha256","runtimeSha256","fixtureBundleSha256","actualMappedModulesSha256","marker","foreignAbiPass","sourceRustTestsExecuted","hardwareAcceptance","driverKind","actualHiddenD3dReadback"} and c["schema"]==1 and re.fullmatch("[0-9a-f]{32}",c["nonce"]) and c["case"]==case and c["candidateSha256"]==plan["dll"]["sha256"] and c["runtimeSha256"]==runtime_sha and c["fixtureBundleSha256"]==plan["fixtures"]["generic"]["sha256"] and c["marker"]==M["MARKERS"][case] and c["foreignAbiPass"] is True and c["sourceRustTestsExecuted"] is False and c["hardwareAcceptance"] is False and c["driverKind"]=="unknown" and c["actualHiddenD3dReadback"]==(case=="test-desktop-host-r3.py") and all(digest(c[k]) for k in ("claimSha256","childTokenIdentitySha256","actualMappedModulesSha256")) and type(c["pid"]) is int and c["pid"]>0 and re.fullmatch("[1-9][0-9]{0,19}",c["creation"]),"foreign child receipt identity")
    raw=M["canonical"](c)
    need(len(raw)==r["stdoutBytes"] and sha(raw)==r["stdoutSha256"],"foreign stdout identity")
    return c["nonce"],(c["pid"],c["creation"])
def validate_result(r,plan,policy):
    need(r["schema"]==1 and r["planSha256"]==sha(M["canonical"](plan)) and r["actualCandidateDllSha256"]==plan["dll"]["sha256"] and all(r[k] is False for k in ("hardwareAcceptance","releaseAuthorized","retentionAuthorized")),"same-run result identity/authority")
    if r["status"]=="NONPASS_SOURCE_NATIVE_STAGE":
        # Partial results remain explicitly nonpass; only output a single bounded
        # stage classification rather than unreviewed incomplete capture fields.
        need(r["failedStage"] in ("source-compile-prepare","source-test-executable-compile","source-test-executable-admission","source-test-listing","source-native-27","source-native-d3d-capability","source-native-d3d-fixture") and r["foreign"]=={case:{"status":"NOT_RUN_AFTER_PREVIOUS_GATE"} for case in M["FOREIGN"]},"source failure shape")
        need(set(r)=={"schema","status","planSha256","failedStage","completed","foreign","actualCandidateDllSha256","hardwareAcceptance","releaseAuthorized","retentionAuthorized"} and type(r["completed"]) is dict and set(r["completed"])<={"compileCapture","actualTestExe","sourceImports","listing","sourceCapture","sourceTests","d3dCapability","d3dCapabilityCapture"},"partial source evidence shape")
        completed=r["completed"]
        for k in ("compileCapture","listing","sourceCapture","d3dCapabilityCapture"):
            if k in completed:source_capture(completed[k],k!="compileCapture")
        if "actualTestExe" in completed:need(M["exact_meta"](completed["actualTestExe"]),"partial source exe")
        if "sourceImports" in completed:need(completed["sourceImports"]==sorted(set(completed["sourceImports"])) and set(completed["sourceImports"])<=set(policy["sourceExeAllowedImports"]),"partial imports")
        if "sourceTests" in completed:test_result(completed["sourceTests"],M["CASES"],completed["sourceCapture"])
        if "d3dCapability" in completed:
            c=completed["d3dCapability"];need(set(c)=={"status","featureLevel","windowStationObserved","hardwareAcceptance"} and c["status"]=="ACTUAL_HOSTED_WARP_CAPABILITY" and type(c["featureLevel"]) is int and c["featureLevel"]>0 and c["windowStationObserved"] is True and c["hardwareAcceptance"] is False and sha(M["canonical"](c))==completed["d3dCapabilityCapture"]["stdoutSha256"],"partial capability")
        return False
    need(set(r)=={"schema","status","planSha256","source","foreign","actualCandidateDllSha256","hardwareAcceptance","releaseAuthorized","retentionAuthorized"} and r["status"]=="SAME_RUN_NATIVE_RESULT_PENDING_EXTERNAL_CALLER","result shape")
    s=r["source"];need(set(s)=={"sourceCompile","actualTestExe","sourceImports","listing","sourceCapture","sourceTests","d3d","nativeCandidateDllUsedBySourceTests"} and M["exact_meta"](s["actualTestExe"]) and type(s["sourceImports"]) is list and s["sourceImports"]==sorted(set(s["sourceImports"])) and set(s["sourceImports"])<=set(policy["sourceExeAllowedImports"]) and s["nativeCandidateDllUsedBySourceTests"] is False,"source scope")
    source_capture(s["sourceCompile"],False);source_capture(s["listing"]);source_capture(s["sourceCapture"]);test_result(s["sourceTests"],M["CASES"],s["sourceCapture"])
    d=s["d3d"];f=r["foreign"];need(set(f)==set(M["FOREIGN"]),"foreign inventory")
    if d["status"]!="ACTUAL_SOURCE_D3D_FIXTURE_PENDING_CALLER":
        need(set(d)=={"status","hardwareAcceptance"} and d["status"] in ("NOT_RUN_HOSTED_CAPABILITY_NOT_ADMITTED","NONPASS_HOSTED_D3D_FIXTURE") and d["hardwareAcceptance"] is False and all(v=={"status":"NOT_RUN_AFTER_PREVIOUS_GATE"} for v in f.values()),"D3D nonpass shape")
        return False
    need(set(d)=={"status","driverKind","hardwareAcceptance","capability","capabilityCapture","capture","result"} and policy["allowHostedD3dFixture"] is True and d["driverKind"]=="unknown" and d["hardwareAcceptance"] is False,"actual D3D scope")
    c=d["capability"];need(set(c)=={"status","featureLevel","windowStationObserved","hardwareAcceptance"} and c["status"]=="ACTUAL_HOSTED_WARP_CAPABILITY" and type(c["featureLevel"]) is int and c["featureLevel"]>0 and c["windowStationObserved"] is True and c["hardwareAcceptance"] is False,"D3D capability")
    source_capture(d["capabilityCapture"]);need(sha(M["canonical"](c))==d["capabilityCapture"]["stdoutSha256"],"D3D capability stdout identity")
    source_capture(d["capture"]);test_result(d["result"],[M["D3D"]],d["capture"])
    identities=[];failed=False
    for case in M["FOREIGN"]:
        v=f[case]
        if failed:need(v=={"status":"NOT_RUN_AFTER_PREVIOUS_GATE"},"later foreign execution after nonpass")
        elif v=={"status":"NONPASS_RESTRICTED_CANDIDATE"}:failed=True
        else:identities.append(foreign_result(v,case,plan,policy["runtimeTrust"]["runtimeSha256"]))
    need(len({x[0] for x in identities})==len(identities) and len({x[1] for x in identities})==len(identities),"foreign one-use nonce/process reuse")
    return not failed
def envelope(receipt,raw_graph,policy,result):
    plan=M["build_same_run_plan"](receipt,raw_graph)
    ok=validate_result(result,plan,policy)
    # Explicitly pending even for all markers. No workflow step self-asserts
    # the later external caller/independent actual job outcome.
    return {"schema":"windows-0111-same-run-native-v1","recipeHead":receipt["recipeHeadSha"],"recipeTree":receipt["recipeTree"],"runId":receipt["runId"],"runAttempt":1,"historicalV6CanonicalSha256":sha(M["canonical"](receipt)),"graphSha256":sha(raw_graph),"ownerPolicySha256":sha(M["canonical"](policy)),"status":"NATIVE_RESULTS_PENDING_EXTERNAL_CALLER" if ok else "NATIVE_NONPASS","externalCallerVerified":False,"releaseAuthorized":False,"rawRetentionAuthorized":False,"nativeResult":result}

def failed_envelope(receipt,raw_graph,policy):
    need(receipt["status"] in ("IMPORT_REVIEW_REQUIRED","PROVENANCE_REVIEW_REQUIRED") and receipt["failedStage"] is None and receipt["cargoReviewSha256"]==sha(raw_graph),"completed prior metadata required")
    return {"schema":"windows-0111-same-run-native-v1","recipeHead":receipt["recipeHeadSha"],"recipeTree":receipt["recipeTree"],"runId":receipt["runId"],"runAttempt":1,"historicalV6CanonicalSha256":sha(M["canonical"](receipt)),"graphSha256":sha(raw_graph),"ownerPolicySha256":sha(M["canonical"](policy)),"status":"NATIVE_NONPASS","externalCallerVerified":False,"releaseAuthorized":False,"rawRetentionAuthorized":False,"nativeResult":None,"failure":"NATIVE_ADMISSION_OR_CAPTURE_NONPASS"}
def verify_envelope(doc,receipt_raw,graph_raw,policy):
    receipt=M["strict_json"](receipt_raw)
    expected=failed_envelope(receipt,graph_raw,policy) if doc.get("nativeResult") is None else envelope(receipt,graph_raw,policy,doc["nativeResult"])
    expected["historicalV6RawSha256"]=sha(receipt_raw)
    need(doc==expected,"same-run native envelope differs")
    return doc["status"]
