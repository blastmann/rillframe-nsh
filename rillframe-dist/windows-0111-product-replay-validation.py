"""Dormant product-specific replay receipt consumer, never legacy v6 admission.
Sanitized receipt equality is not independent process, source, relink or rights proof.
"""
import hashlib,json,re,runpy
from pathlib import Path
HERE=Path(__file__).resolve().parent
PRODUCT_REVIEW_POLICY_SHA256=None
PINS={
    "windows-0111-v6-validation.py":"83b6d99ca985da2f2ca56c4cc60ccedc30a91a1710ab792b21c6e9aa25abeba5",
    "windows-0111-product-fullpath-seam.py":"428dc85514dcc6dc86622a4edb8d30ddbc4c2cd32e7e58b57a84a02164a59119",
    "windows-0111-source-compile-diagnostic.py":"ca1480b93b749a7e8a12406a97523a4fc30ca3af3ecad00abcbad272e99d30a0",
    "windows-0111-product-root-route.py":"4e7a708cc9f8b44b2c334889a3652de5667ab753a1881dec249d5648ff5d218c",
}
CAP=4<<20;MAX_FILES=1056;MAX_ROWS=16384
NEGATIVE=("actualProcessProofVerified","nativeOwnerAdmissionVerified","firstImplicitPreheld","rawNamesIncluded","completeLinkedClosureVerified","sourceCorrespondenceVerified","cleanRelinkVerified","rightsApproved","retentionAuthorized","releaseAuthorized")
SIDECAR_KEYS="schema scope firstRsp secondRsp firstDll secondDll inputRows uniqueInputCount unattributedInputCount strictBinaryBytesEqual firstImplicitPreheld rawNamesIncluded completeLinkedClosureVerified sourceCorrespondenceVerified cleanRelinkVerified rightsApproved retentionAuthorized releaseAuthorized firstArgumentBinding secondArgumentResponse tinyWitness firstManagedClaim secondManagedClaim actualProcessProofVerified nativeOwnerAdmissionVerified firstMap secondMap firstMembers secondMembers actualOwnerRouteObserved sourceFirst"
MEMBER_KEYS="identitySha256 role imageSha256 size signatureSha256 exitCode newObserved"
JOB_KEYS="scope argvSha256 executionContextSha256 linker rootIdentitySha256 assignedBeforeResume rootExitCode jobTotal jobActive allLifetimeMembersObserved stdoutEof stderrEof stdout stderr naturalDrain forcedTermination controlledAuxiliaryDrain authority"

def need(ok,why):
    if not ok:raise ValueError(why)
def body(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def digest(row):return type(row) is str and re.fullmatch(r"[0-9a-f]{64}",row) is not None
def exact(row,keys):return type(row) is dict and set(row)==set(keys.split())
def uint(v,lo,hi):return type(v) is int and lo<=v<=hi
def meta(row,cap,empty=False):return exact(row,"bytes sha256") and uint(row["bytes"],0 if empty else 1,cap) and digest(row["sha256"]) and (row["bytes"]!=0 or row["sha256"]==sha(b""))
def raw_meta(raw):return {"bytes":len(raw),"sha256":sha(raw)}
def canonical_receipt(raw,cap):
    need(type(raw) is bytes and 0<len(raw)<=cap,"bounded canonical product evidence")
    row=json.loads(raw);need(raw==body(row)+b"\n","canonical unique product receipt");return row

def policy():return {"schema":1,"scope":"DORMANT_EXACT_PRODUCT_REPLAY_REVIEW_ONLY","dependencies":PINS,"productSchema":"windows-0111-direct-root-link-product-v2","maxReceiptBytes":CAP,"completeLinkedClosureVerified":False,"actualProcessProofVerified":False,"rightsApproved":False,"releaseAuthorized":False}
def admit():
    need(PRODUCT_REVIEW_POLICY_SHA256 is not None and sha(body(policy()))==PRODUCT_REVIEW_POLICY_SHA256,"PRODUCT_REVIEW_DORMANT")
    out={}
    for name,pin in PINS.items():
        p=HERE/name;need(sha(p.read_bytes())==pin,"exact product consumer dependency");out[name]=runpy.run_path(str(p))
    return out

def checked_job(row,members,linker):
    need(exact(row,JOB_KEYS) and row["scope"]=="EXACT_PRODUCT_ROOT_MANAGED_LINK_ONLY" and row["linker"]==linker and all(digest(row[k]) for k in ("argvSha256","executionContextSha256","rootIdentitySha256")),"current product managed Job shape")
    need(type(row["rootExitCode"]) is int and row["rootExitCode"]==0 and uint(row["jobTotal"],1,64) and type(row["jobActive"]) is int and row["jobActive"]==0,"current natural product Job accounting")
    need(all(row[k] is True for k in ("assignedBeforeResume","allLifetimeMembersObserved","stdoutEof","stderrEof","naturalDrain")) and all(row[k] is False for k in ("forcedTermination","controlledAuxiliaryDrain","authority")) and meta(row["stdout"],16<<20,True) and meta(row["stderr"],16<<20,True) and row["stderr"]["bytes"]==0,"current product natural Job projection")
    need(type(members) is list and len(members)==row["jobTotal"],"exact product member count")
    for m in members:
        need(exact(m,MEMBER_KEYS) and m["role"] in ("ROOT","TOOLSET_SIBLING") and all(digest(m[k]) for k in ("identitySha256","imageSha256","signatureSha256")) and uint(m["size"],1,128<<20) and type(m["exitCode"]) is int and m["exitCode"]==0 and m["newObserved"] is True,"exact product member projection")
    roots=[m for m in members if m["role"]=="ROOT"]
    need(len(roots)==1 and roots[0]["identitySha256"]==row["rootIdentitySha256"] and roots[0]["imageSha256"]==linker["sha256"] and roots[0]["size"]==linker["bytes"] and len({m["identitySha256"] for m in members})==len(members),"exact product root/member identity")
    return {m["identitySha256"] for m in members}

def project(receipt,sidecar_raw,source_raw,graph_raw,layout_raw,step_raw,V,S,D,R):
    # Pure structural review only, not actual authority, even with a caller's
    # synthetic inputs. Actual admitted wrapper below supplies pinned modules.
    need(type(sidecar_raw) is bytes and 0<len(sidecar_raw)<=CAP,"bounded product replay sidecar")
    direct=receipt["directRootLink"];tools=receipt["toolchainPreflight"];dll=receipt["dll"]
    need(type(dll) is dict and direct["schema"]=="windows-0111-direct-root-link-product-v2" and direct["productReplay"]==raw_meta(sidecar_raw),"exact current product PE/direct/sidecar digest")
    V["validate_product_direct_projection"](direct,tools,dll)
    side=canonical_receipt(sidecar_raw,CAP);need(exact(side,SIDECAR_KEYS) and side["schema"]==1 and side["scope"]=="REVIEW_REQUIRED_SECOND_HELD_INPUT_PROJECTION_NOT_RELEASE" and side["strictBinaryBytesEqual"] is side["actualOwnerRouteObserved"] is True and all(side[k] is False for k in NEGATIVE),"exact product replay projection, no authority")
    need(side["firstDll"]==side["secondDll"]==direct["rootDll"]=={"bytes":dll["size"],"sha256":dll["sha256"]} and side["firstMap"]==direct["map"] and meta(side["secondMap"],64<<20) and meta(side["firstRsp"],16<<20) and meta(side["secondRsp"],16<<20),"same product PE/map/response digest")
    tiny=S["tiny_witness"]((HERE/S["TINY_FILE"]).read_bytes());need(side["tinyWitness"]==tiny,"exact limited tiny capability")
    link=tools["tools"]["link.exe"];linker={"bytes":link["size"],"sha256":link["sha256"],"version":link["version"]};need(linker==tiny["linker"],"current exact tiny-supported linker")
    a,b=side["firstManagedClaim"],side["secondManagedClaim"];members1=checked_job(a,side["firstMembers"],linker);members2=checked_job(b,side["secondMembers"],linker)
    need(members1.isdisjoint(members2) and a["executionContextSha256"]==b["executionContextSha256"] and a["argvSha256"]!=b["argvSha256"] and a["stdout"]==direct["linkerDiagnostic"],"two distinct exact product Job contexts")
    args=side["firstArgumentBinding"];observed=direct["arguments"]
    need(exact(args,"argvSha256 expandedSha256 responseRows") and args["argvSha256"]==observed["argumentSha256"] and args["expandedSha256"]==direct["expandedArgumentSha256"] and type(args["responseRows"]) is list and len(args["responseRows"])==len(observed["responseFiles"])<=32,"same canonical original ordered argv/expanded response")
    for x,y in zip(args["responseRows"],observed["responseFiles"]):
        need(exact(x,"pathSha256 identitySha256 bytes sha256") and digest(x["pathSha256"]) and digest(x["identitySha256"]) and {k:x[k] for k in ("bytes","sha256")}=={k:y[k] for k in ("bytes","sha256")},"same ordered original response bytes")
    need(len({x["pathSha256"] for x in args["responseRows"]})==len(args["responseRows"]) and exact(side["secondArgumentResponse"],"bytes sha256 identitySha256") and meta({k:side["secondArgumentResponse"][k] for k in ("bytes","sha256")},16<<20) and digest(side["secondArgumentResponse"]["identitySha256"]),"exact second argument response projection")
    roles=S["P"]["F"]["ROLES"];suffixes=S["P"]["F"]["SUFFIXES"];rows=side["inputRows"];seen={};total=0
    need(type(rows) is list and 1<=len(rows)<=MAX_ROWS,"bounded ordered recovered input rows")
    for i,x in enumerate(rows):
        need(exact(x,"ordinal pathSha256 role suffix bytes sha256 physicalIdentitySha256 sourceEvidenceSha256") and type(x["ordinal"]) is int and x["ordinal"]==i and x["role"] in roles and x["suffix"] in suffixes and digest(x["pathSha256"]) and digest(x["physicalIdentitySha256"]) and meta({k:x[k] for k in ("bytes","sha256")},512<<20) and x["sourceEvidenceSha256"] is None,"ordered recovered input evidence without source inference")
        item={k:v for k,v in x.items() if k!="ordinal"};key=x["pathSha256"]
        if key in seen:need(seen[key]==item,"duplicate input occurrence changed identity")
        else:seen[key]=item;total+=x["bytes"]
    need(uint(side["uniqueInputCount"],1,MAX_FILES) and side["uniqueInputCount"]==len(seen) and side["unattributedInputCount"]==len(rows) and type(side["unattributedInputCount"]) is int and total<=4<<30,"exact bounded recovered input counts")
    need(type(graph_raw) is bytes and 0<len(graph_raw)<=D["O"]["MAX_JSON"] and type(layout_raw) is bytes and 0<len(layout_raw)<=4<<20,"bounded same-run source material")
    source=canonical_receipt(source_raw,256<<10);step=canonical_receipt(step_raw,256<<10);graph=D["O"]["exact_json"](graph_raw);M=D["M"]
    identity={"recipeHead":receipt["recipeHeadSha"],"recipeTree":receipt["recipeTree"],"runId":receipt["runId"],"runAttempt":receipt["runAttempt"]}
    need(type(identity["runId"]) is int and identity["runId"]>0 and type(identity["runAttempt"]) is int and identity["runAttempt"]==1 and graph["sourceRevision"]==identity["recipeHead"] and graph["sourceTree"]==identity["recipeTree"] and graph["cargoLockSha256"]==M["LOCK"] and receipt["cargoReviewSha256"]==sha(graph_raw),"same current producer graph identity")
    M["verify_graph"](graph_raw,{"cargoReviewSha256":sha(graph_raw)})
    need(step["receiptSha256"]==sha(layout_raw),"same external layout step receipt")
    binding={"currentSameRun":{"candidatePlan":{"recipeHead":identity["recipeHead"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"source":M["SOURCE"],"tree":M["TREE"],"lockSha256":M["LOCK"]},"exactGraphSha256":sha(graph_raw),"currentLayoutReceiptSha256":sha(layout_raw),"currentLayoutExternalStepSha256":sha(step_raw)}}
    D["validate_source_first_receipt"](source,binding);need(source["schema"]==2,"same current source-first schema")
    proof={"receiptSha256":sha(source_raw),"graphSha256":sha(graph_raw),"layoutReceiptSha256":sha(layout_raw),"layoutStepSha256":sha(step_raw),**identity}
    need(side["sourceFirst"]==proof,"exact same-source product replay binding")
    R["verify_local_receipt"](sidecar_raw,direct["rootDll"],direct["map"],direct["linkerDiagnostic"],{R["SOURCE_SHA_ENV"]:proof["receiptSha256"],"RF_EXPECTED_RECIPE_SHA":identity["recipeHead"],"RF_EXPECTED_RECIPE_TREE":identity["recipeTree"],"GITHUB_RUN_ID":str(identity["runId"])})
    return {"schema":1,"scope":"PRODUCT_REPLAY_STRUCTURAL_REVIEW_REQUIRED","sourceFirst":proof,"sidecar":raw_meta(sidecar_raw),"directRootDll":direct["rootDll"],"firstMap":direct["map"],"secondMap":side["secondMap"],"orderedInputRows":len(rows),"uniqueInputs":len(seen),"originalArgumentDigestMatched":True,"rawArgumentsRecomputed":False,**dict.fromkeys(NEGATIVE,False)}

def verify(receipt,sidecar_raw,source_raw,graph_raw,layout_raw,step_raw):
    deps=admit();return project(receipt,sidecar_raw,source_raw,graph_raw,layout_raw,step_raw,deps["windows-0111-v6-validation.py"],deps["windows-0111-product-fullpath-seam.py"],deps["windows-0111-source-compile-diagnostic.py"],deps["windows-0111-product-root-route.py"])
