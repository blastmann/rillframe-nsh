"""Dormant product-specific replay receipt consumer, never legacy v6 admission.
Sanitized receipt equality is not independent process, source, relink or rights proof.
"""
import hashlib,json,re,runpy
from pathlib import Path
HERE=Path(__file__).resolve().parent
PRODUCT_REVIEW_POLICY_SHA256="19a8debb05c564302dba09427af31d79eae3bba82a2d39ba2f5a414bf8333f29"
CONTROLLED_LEAF_SHA="957e73ffbced5789acea845100939a972ab735f66348d59580542a8d20bd6ccc"
DEBUG_PLAN_SHA="c339da90611b9f9975528432586b025448d3772f6e83c618e96aa8d99c8de1f1"
DEBUG_VALIDATION_SHA="d3ec9f38e8ce7e56ffc684fb15bfe2f6830a13c52504c8615bde52587755c479"
PINS={
    "windows-0111-product-debug-plan.py":DEBUG_PLAN_SHA,
    "windows-0111-product-debug-validation.py":DEBUG_VALIDATION_SHA,
    "windows-0111-product-controlled-evidence.py":"957e73ffbced5789acea845100939a972ab735f66348d59580542a8d20bd6ccc",
    "windows-0111-v6-validation.py":"83b6d99ca985da2f2ca56c4cc60ccedc30a91a1710ab792b21c6e9aa25abeba5",
    "windows-0111-product-fullpath-seam.py":"2f1b8042f9068257385e354925cca6487d0fc256a14e4a8edf85fb4da40226c6",
    "windows-0111-source-compile-diagnostic.py":"668a6a724f37b0aca97f901abd88a07516898c76c592df206b7625ca07399693",
    "windows-0111-product-root-route.py":"43d8bab1dafc903a0ec8a182ab9e8a2738af8df7a59bedb430edd52dbf9b2253",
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

def policy():return {"schema":1,"scope":"DORMANT_EXACT_PRODUCT_REPLAY_REVIEW_ONLY","dependencies":PINS,"productSchema":"windows-0111-direct-root-link-product-v2","sidecarSchema":2,"debugPlanSha256":DEBUG_PLAN_SHA,"maxReceiptBytes":CAP,"completeLinkedClosureVerified":False,"actualProcessProofVerified":False,"rightsApproved":False,"releaseAuthorized":False}
def admit():
    need(PRODUCT_REVIEW_POLICY_SHA256 is not None and sha(body(policy()))==PRODUCT_REVIEW_POLICY_SHA256,"PRODUCT_REVIEW_DORMANT")
    out={}
    for name,pin in PINS.items():
        p=HERE/name;need(sha(p.read_bytes())==pin,"exact product consumer dependency");out[name]=runpy.run_path(str(p))
    return out

def controlled_leaf():
    p=HERE/"windows-0111-product-controlled-evidence.py";need(sha(p.read_bytes())==CONTROLLED_LEAF_SHA,"exact product controlled leaf");return runpy.run_path(str(p))
def checked_job(row,members,linker,*,debug=False):
    controlled=row.get("controlledAuxiliaryDrain") is True
    basis="productControlledBasisSha256" in row
    if basis:need(row["productControlledBasisSha256"]==controlled_leaf()["RECEIPT_SHA"],"exact product controlled basis")
    need(not controlled or basis,"controlled product requires exact reviewed basis")
    need(exact(row,JOB_KEYS+(" controlledAuxiliaryProof" if controlled else "")+(" productControlledBasisSha256" if basis else "")) and row["scope"]=="EXACT_PRODUCT_ROOT_MANAGED_LINK_ONLY" and row["linker"]==linker and all(digest(row[k]) for k in ("argvSha256","executionContextSha256","rootIdentitySha256")),"current product managed Job shape")
    need(type(row["rootExitCode"]) is int and row["rootExitCode"]==0 and uint(row["jobTotal"],1,64) and type(row["jobActive"]) is int and row["jobActive"]==0,"current natural product Job accounting")
    need(all(row[k] is True for k in ("assignedBeforeResume","allLifetimeMembersObserved","stdoutEof","stderrEof")) and row["authority"] is False and meta(row["stdout"],16<<20,True) and meta(row["stderr"],16<<20,True) and row["stderr"]["bytes"]==0,"current product complete Job projection")
    if controlled:
        need(row["naturalDrain"] is False and row["forcedTermination"] is True,"distinct controlled product drain")
        controlled_leaf()["product_members"](row,members,linker,debug=debug)
        return {m["identitySha256"] for m in members}
    need(row["naturalDrain"] is True and row["forcedTermination"] is row["controlledAuxiliaryDrain"] is False,"strict natural product drain")
    need(type(members) is list and len(members)==row["jobTotal"],"exact product member count")
    for m in members:
        need(exact(m,MEMBER_KEYS) and m["role"] in ("ROOT","TOOLSET_SIBLING","SYSTEM32_CONHOST") and all(digest(m[k]) for k in ("identitySha256","imageSha256","signatureSha256")) and uint(m["size"],1,128<<20) and type(m["exitCode"]) is int and m["exitCode"]==0 and m["newObserved"] is True,"exact product member projection")
    if basis or any(m["role"]=="SYSTEM32_CONHOST" for m in members):
        Ctl=controlled_leaf();pins=Ctl["actual_basis"]();roles=Ctl["ROLES"];seen={m["role"] for m in members}
        need(len(seen)==len(members) and "ROOT" in seen and seen<=set(roles)
             and all({"bytes":m["size"],"sha256":m["imageSha256"],"signatureSha256":m["signatureSha256"]}==pins[roles[m["role"]]] for m in members),"exact natural product console image pins")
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
    side=canonical_receipt(sidecar_raw,CAP);debug=side.get("schema")==2
    need(exact(side,SIDECAR_KEYS+(" debugPlanSha256 debugObservation debuggerRows typedRows preheldDefaultLibrary registryMaterials" if debug else "")) and side["schema"]==(2 if debug else 1) and side["scope"]=="REVIEW_REQUIRED_SECOND_HELD_INPUT_PROJECTION_NOT_RELEASE" and side["strictBinaryBytesEqual"] is side["actualOwnerRouteObserved"] is True and all(side[k] is False for k in NEGATIVE),"exact product replay projection, no authority")
    if debug:
        dp=HERE/"windows-0111-product-debug-plan.py";dv=HERE/"windows-0111-product-debug-validation.py"
        need(sha(dp.read_bytes())==DEBUG_PLAN_SHA and sha(dv.read_bytes())==DEBUG_VALIDATION_SHA,"exact debug replay validation dependencies")
        need(runpy.run_path(str(dv))["validate_debug"](side,runpy.run_path(str(dp))),"exact debug replay sidecar")
    need(side["firstDll"]==side["secondDll"]==direct["rootDll"]=={"bytes":dll["size"],"sha256":dll["sha256"]} and side["firstMap"]==direct["map"] and meta(side["secondMap"],64<<20) and meta(side["firstRsp"],16<<20) and meta(side["secondRsp"],16<<20),"same product PE/map/response digest")
    tiny=S["tiny_witness"]((HERE/S["TINY_FILE"]).read_bytes());need(side["tinyWitness"]==tiny,"exact limited tiny capability")
    link=tools["tools"]["link.exe"];linker={"bytes":link["size"],"sha256":link["sha256"],"version":link["version"]};need(linker==tiny["linker"],"current exact tiny-supported linker")
    a,b=side["firstManagedClaim"],side["secondManagedClaim"];members1=checked_job(a,side["firstMembers"],linker,debug=debug);members2=checked_job(b,side["secondMembers"],linker,debug=debug)
    need(a.get("productControlledBasisSha256")==b.get("productControlledBasisSha256"),"same reviewed product controlled basis")
    for claim,tag in ((a,"first"),(b,"second")):
        if claim["controlledAuxiliaryDrain"]:
            output=claim["controlledAuxiliaryProof"]["postOutput"]
            need(all(output[k]==side[tag+suffix] for k,suffix in (("dll","Dll"),("map","Map"),("rsp","Rsp"))),"controlled product output/sidecar binding")
    need(members1.isdisjoint(members2) and a["executionContextSha256"]==b["executionContextSha256"] and a["argvSha256"]!=b["argvSha256"] and a["stdout"]==direct["linkerDiagnostic"],"two distinct exact product Job contexts")
    args=side["firstArgumentBinding"];observed=direct["arguments"]
    need(exact(args,"argvSha256 expandedSha256 responseRows") and args["argvSha256"]==observed["argumentSha256"] and args["expandedSha256"]==direct["expandedArgumentSha256"] and type(args["responseRows"]) is list and len(args["responseRows"])==len(observed["responseFiles"])<=32,"same canonical original ordered argv/expanded response")
    for x,y in zip(args["responseRows"],observed["responseFiles"]):
        need(exact(x,"pathSha256 identitySha256 bytes sha256") and digest(x["pathSha256"]) and digest(x["identitySha256"]) and {k:x[k] for k in ("bytes","sha256")}=={k:y[k] for k in ("bytes","sha256")},"same ordered original response bytes")
    need(len({x["pathSha256"] for x in args["responseRows"]})==len(args["responseRows"]) and exact(side["secondArgumentResponse"],"bytes sha256 identitySha256") and meta({k:side["secondArgumentResponse"][k] for k in ("bytes","sha256")},16<<20) and digest(side["secondArgumentResponse"]["identitySha256"]),"exact second argument response projection")
    roles=S["P"]["F"]["ROLES"]|({"msvc-atlmfc-lib","registry-windows-msvc-052","registry-windows-msvc-053"} if debug else set());suffixes=S["P"]["F"]["SUFFIXES"];rows=side["inputRows"];seen={};total=0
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
    if debug:
        debug_plan=runpy.run_path(str(dp));need(debug_plan["source_debugger_basis"](graph) and debug_plan["registry_graph_basis"](graph),"exact current debug and registry source archive basis")
    need(step["receiptSha256"]==sha(layout_raw),"same external layout step receipt")
    binding={"currentSameRun":{"candidatePlan":{"recipeHead":identity["recipeHead"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"source":M["SOURCE"],"tree":M["TREE"],"lockSha256":M["LOCK"]},"exactGraphSha256":sha(graph_raw),"currentLayoutReceiptSha256":sha(layout_raw),"currentLayoutExternalStepSha256":sha(step_raw)}}
    D["validate_source_first_receipt"](source,binding);need(source["schema"]==2,"same current source-first schema")
    proof={"receiptSha256":sha(source_raw),"graphSha256":sha(graph_raw),"layoutReceiptSha256":sha(layout_raw),"layoutStepSha256":sha(step_raw),**identity}
    need(side["sourceFirst"]==proof,"exact same-source product replay binding")
    R["verify_local_receipt"](sidecar_raw,direct["rootDll"],direct["map"],direct["linkerDiagnostic"],{R["SOURCE_SHA_ENV"]:proof["receiptSha256"],"RF_EXPECTED_RECIPE_SHA":identity["recipeHead"],"RF_EXPECTED_RECIPE_TREE":identity["recipeTree"],"GITHUB_RUN_ID":str(identity["runId"])})
    result={"schema":1,"scope":"PRODUCT_REPLAY_STRUCTURAL_REVIEW_REQUIRED","sourceFirst":proof,"sidecar":raw_meta(sidecar_raw),"directRootDll":direct["rootDll"],"firstMap":direct["map"],"secondMap":side["secondMap"],"orderedInputRows":len(rows),"uniqueInputs":len(seen),"originalArgumentDigestMatched":True,"rawArgumentsRecomputed":False,**dict.fromkeys(NEGATIVE,False)}
    if debug:result.update(schema=2,debugObservationSha256=sha(body(side["debugObservation"])),debugRawByteEquality=side["debugObservation"]["rawByteEquality"],debugProductReplayQualified=False)
    return result

def verify(receipt,sidecar_raw,source_raw,graph_raw,layout_raw,step_raw):
    deps=admit();side=canonical_receipt(sidecar_raw,CAP);need(side.get("schema")==2,"exact V2 replay consumer, no fallback");basis=controlled_leaf()["RECEIPT_SHA"];need(all(side[k].get("productControlledBasisSha256")==basis for k in ("firstManagedClaim","secondManagedClaim")),"current admitted product must carry exact controlled basis")
    return project(receipt,sidecar_raw,source_raw,graph_raw,layout_raw,step_raw,deps["windows-0111-v6-validation.py"],deps["windows-0111-product-fullpath-seam.py"],deps["windows-0111-source-compile-diagnostic.py"],deps["windows-0111-product-root-route.py"])
