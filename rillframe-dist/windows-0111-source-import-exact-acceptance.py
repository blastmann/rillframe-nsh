"""Dormant exact source import structural qualification; no execution authority."""
import hashlib,json,runpy
from pathlib import Path
HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
S=runpy.run_path(str(HERE/"windows-0111-source-pe-structural-proof.py"))
PRIOR="windows-0111-source-pe-structural-actual-nonpass-52870602348.json"
PRIOR_SHA256="8cb3058d5e4c377a5df7ba97c093b5e3726b36a6f2ea23bf73276224c148bb10"
POLICY_SHA256="6c59a614b6eafb1090556c4985a0a129517ab1c1324c53bc2fd1d4c941e5aead" # exact static structure only; no runtime or release trust
def need(ok):
    if not ok:raise ValueError("SOURCE_EXACT_IMPORT_STRUCTURE_NONPASS")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(x):return S["canonical"](x)
def projection(diag,proof):
    need(diag["terminated"] is True and diag["firstFailure"]=={"classification":"DUPLICATE_NAME","descriptorIndex":35})
    need(proof["status"]=="STATIC_EXACT_CASE_ALIAS_THUNKS_REVIEW_REQUIRED" and proof["failureReason"] is None and proof["descriptorCount"]==49 and proof["totalThunks"]==612 and proof["tablesDisjoint"] is proof["namesDisjointFromTables"] is True)
    need(all(proof[k] is False for k in ("duplicateAcceptanceAuthorized","moduleTrustAuthorized","nativeLoadAuthorized")))
    need(len(diag["rows"])==len(proof["rows"])==49)
    iat=proof["iatDirectory"];need(iat["completeZeroOnlyGaps"] is True and iat["zeroPaddingBytes"]==0 and iat["rawRange"][1]-iat["rawRange"][0]==iat["rvaRange"][1]-iat["rvaRange"][0]==5288)
    rows=[]
    for i,(d,t) in enumerate(zip(diag["rows"],proof["rows"])):
        need(d["descriptorIndex"]==t["descriptorIndex"]==i and d["nameSha256"]==t["nameSha256"] and d["timeDateStamp"]==d["forwarderChain"]==0 and t["ordinalCount"]==0 and t["numThunks"]==t["namedCount"]>0)
        need(d["classification"] in ("KNOWN_ALLOWED","DUPLICATE_NAME","UNREVIEWED_NAME"))
        rows.append({**{k:d[k] for k in ("descriptorIndex","nameSha256","nameBytes","classification","knownAllowedName","duplicateOf")},**{k:t[k] for k in ("numThunks","ordinalCount","namedCount","importSymbolProjectionSha256")}})
    return {"rows":rows,"aliasGroups":proof["aliasGroups"],"candidateNames":proof["candidateNames"],"iatBytes":5288}
def historical_projection():
    raw=(HERE/PRIOR).read_bytes();need(sha(raw)==PRIOR_SHA256)
    d=json.loads(raw);need(d["runId"]==52870602348 and d["runAttempt"]==1 and d["status"]=="NONPASS" and d["failedStage"]=="source-compile-executable-pe" and d["failureReason"]=="PE_DUPLICATE_NAME")
    need(d["capture"]["naturalDrain"] is True and d["capture"]["rootExitCode"]==0 and d["compile"]["cargoExit"]==0 and d["compile"]["cargoMessages"]["buildFinished"]==[True])
    p=d["postCompileProgress"];return projection(p["peDescriptorDiagnostic"],p["peThunkProof"])
def policy():
    return {"schema":1,"scope":"EXACT_SOURCE_IMPORT_STATIC_ONLY","priorReceiptSha256":PRIOR_SHA256,"exactProjectionSha256":sha(canonical(historical_projection())),"relocationIndependent":True,"descriptorCount":49,"totalThunks":612,"iatBytes":5288,"nativeLoadAuthorized":False,"testExecutionAuthorized":False,"productBuildAuthorized":False,"runtimeTrustAuthorized":False,"releaseAuthorized":False}
def require_admission():
    need(POLICY_SHA256 is not None and sha(canonical(policy()))==POLICY_SHA256)
def current_details(raw,allowed_imports,expected_sha,*,progress=None):
    require_admission()
    need(type(raw) is bytes and sha(raw)==expected_sha)
    diag={}
    if progress is not None:
        need(type(progress) is dict and "peDescriptorDiagnostic" in progress and "peThunkProof" in progress)
        progress["peDescriptorDiagnostic"]=diag
    try:
        try:M["source_exe_imports"](raw,diagnostic=diag,allowed_imports=allowed_imports)
        except ValueError as e:need(str(e)=="test PE duplicate DLL import name")
        else:need(False)
    finally:
        proof=S["observe"](raw,diag)
        if progress is not None:progress["peThunkProof"]=proof
    p=projection(diag,proof);need(p==historical_projection())
    observation={"schema":1,"scope":"EXACT_SOURCE_IMPORT_STATIC_ONLY","status":"STATIC_EXACT_STRUCTURE_REVIEW_REQUIRED","exeSha256":expected_sha,"descriptorProjectionSha256":sha(canonical(p)),"currentStructuralProofSha256":sha(canonical(proof)),"runtimeTrustAuthorized":False,"nativeLoadAuthorized":False,"testExecutionAuthorized":False,"productBuildAuthorized":False,"releaseAuthorized":False}
    return diag,proof,observation,exact_imports(diag,proof)

def exact_imports(diag,proof):
    # Reconstruct canonical imports only from the exact independently reviewed
    # raw ordered descriptors and the complete bounded INT/IAT projection.
    p=projection(diag,proof);need(p==historical_projection())
    known={r["knownAllowedName"] for r in p["rows"] if r["knownAllowedName"] is not None}
    candidates={r["publicName"] for r in p["candidateNames"]}
    need(candidates=={"oleacc.dll","propsys.dll","api-ms-win-crt-locale-l1-1-0.dll"} and len(known)==44 and not known&candidates)
    return sorted(known|candidates)

def current_proof(raw,allowed_imports,expected_sha):
    return current_details(raw,allowed_imports,expected_sha)[2]

def validate_current(diag,proof,observation,expected_sha):
    require_admission()
    imports=exact_imports(diag,proof)
    expected={"schema":1,"scope":"EXACT_SOURCE_IMPORT_STATIC_ONLY","status":"STATIC_EXACT_STRUCTURE_REVIEW_REQUIRED","exeSha256":expected_sha,"descriptorProjectionSha256":sha(canonical(historical_projection())),"currentStructuralProofSha256":sha(canonical(proof)),"runtimeTrustAuthorized":False,"nativeLoadAuthorized":False,"testExecutionAuthorized":False,"productBuildAuthorized":False,"releaseAuthorized":False}
    need(observation==expected)
    return imports
