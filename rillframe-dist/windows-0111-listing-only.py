"""Pre-product hosted source inventory. Never run a test body or build a product."""
import os
from pathlib import Path
import runpy

HERE=Path(__file__).resolve().parent
MODE="RF_SOURCE_LISTING_ONLY_0111"
SCOPE="SOURCE_FIRST_EXACT_LISTING_ONLY"
OTHERS=("RF_FULL_NATIVE_REQUEST_0111","RF_PRODUCT_FULLPATH_REPLAY_0111",
        "RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111",
        "RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111",
        "RF_LINK_FORMAT_FIXTURE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111",
        "RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_COMPOSITE_LAYOUT_PROBE_0111")

def load(name):
    return runpy.run_path(str(HERE/("windows-0111-"+name+".py")))

def need(ok):
    if not ok:raise ValueError("Source listing only guard failed")

def selected(env):
    flag=env.get(MODE,"false")
    need(flag in ("true","false"))
    if flag=="false":return False
    need(env.get("RF_STANDARD_USER_NATIVE_0111")=="true"
         and env.get("RF_PRODUCT_MANAGED_LINK_PROBE_0111")=="off"
         and "RF_PRODUCT_LINK_JOB_POLICY_JSON" not in env
         and all(env.get(k)=="false" for k in OTHERS))
    return True

def check_route(D,argv,exe,work,receipt,timeout,observer,context):
    need(selected(os.environ) and context is not None and timeout==90 and observer is None)
    M=D["M"]
    need(argv==[str(exe),"--list","--exact",*M["CASES"],M["D3D"]])
    mapping=load("source-listing-mapping")["selected"](os.environ)
    need(type(context) is tuple and len(context)==(3 if mapping else 2))
    if mapping:need(type(context[2]) is dict and not context[2])
    lease,binding=context[:2]
    D["validate_source_first_receipt"](receipt,binding)
    original,current,_=lease.verify(binding,HERE.parent,work/"cargo",work,os.environ)
    need(current==receipt and exe.name==original.name and exe!=original)

def observe(lease,env,identity,work):
    need(selected(env) and selected(os.environ) and lease is not None)
    D=load("source-compile-diagnostic")
    policy,current,_,_=D["require_source_first_admission"](env)
    need(current==identity and work==Path(env["RUNNER_TEMP"]).resolve(strict=True)/f"nsh-0111-producer-{current['runId']}")
    M=D["M"]
    row={"schema":1,"scope":SCOPE,**identity,"status":"NONPASS","failedStage":"held-source",
         "testBodiesExecuted":False,"productBuildAuthorized":False,"candidateDllLoaded":False,
         "foreignExecuted":False,"releaseAuthorized":False,"externalCallerVerified":False}
    progress={}
    try:
        F=load("final-link-proof")
        with load("product-root-route")["held_source_first"](F,env,work,F["api_scope"]()) as held:
            binding=held["binding"]
            args=(binding,HERE.parent,work/"cargo",work,env)
            exe,receipt,imports=lease.verify(*args)
            need(receipt==held["receipt"])
            meta=receipt["compile"]["actualTestExe"]
            row.update(sourceFirstSha256=held["proof"]["receiptSha256"],testExe=meta,failedStage="held-pe")
            raw=b"".join(lease.hold["chunks"]())
            need(len(raw)==meta["bytes"] and M["sha"](raw)==meta["sha256"])
            _,_,_,actual=load("source-import-exact-acceptance")["current_details"](
                raw,M["approved_source_vocabulary"](),meta["sha256"])
            need(actual==imports and set(actual)<=set(policy["sourceExeAllowedImports"]))
            del raw
            row["failedStage"]="copy"
            cwd=work/"source-native-tests"
            copy=M["copy_exact_source_exe"](exe,cwd,meta,standard=True)
            for name in ("profile","temp","d3d-data"):(cwd/name).mkdir()
            child=M["source_test_environment"](env,cwd)
            listing=M["commands_for"](copy)[0]
            row["failedStage"]="listing"
            mapping=load("source-listing-mapping")
            enabled=mapping["selected"](os.environ)
            detail={}
            context=(lease,binding,detail) if enabled else (lease,binding)
            capture=M["capture_listing"](listing,cwd,child,meta,progress,listing_context=context)
            if enabled:
                row["failedStage"]="mapping"
                mapping["validate"](detail,capture)
                row.update(mapping=detail,listing=capture)
                need(detail["mappedIndexes"] and not detail["missingRequiredIndexes"] and not detail["unknownPathDigests"])
            row["failedStage"]="recheck"
            need(lease.verify(*args)==(exe,receipt,imports) and M["file_meta"](copy)==meta)
        row.update(status="ACTUAL_SOURCE_LISTING_ONLY_REVIEW_REQUIRED",failedStage=None,
                   listing=capture,reviewedCount=28,inventorySha256=M["sha"](M["canonical"](listing[3:])))
    except (OSError,ValueError,KeyError,RuntimeError):
        if "listingDiagnostic" in progress:
            row["listingDiagnostic"]=M["listing_failure"](progress["listingDiagnostic"])
    return row

def validate(row,identity,M):
    negative={"testBodiesExecuted","productBuildAuthorized","candidateDllLoaded",
              "foreignExecuted","releaseAuthorized","externalCallerVerified"}
    common=set(identity)|negative|{"schema","scope","status","failedStage"}
    evidence={"sourceFirstSha256","testExe"}
    need(type(row["schema"]) is int and row["schema"]==1 and row["scope"]==SCOPE
         and all(row[k] is False for k in negative)
         and all(type(row[k]) is type(v) and row[k]==v for k,v in identity.items()))
    if evidence&set(row):
        need(M["digest"](row["sourceFirstSha256"]) and M["exact_meta"](row["testExe"]))
    enabled=load("source-listing-mapping")["selected"](os.environ)
    if "mapping" in row:
        need(enabled and row["failedStage"] in (None,"mapping","recheck"))
        common.update(("mapping","listing"))
        load("native-evidence")["source_capture"](row["listing"])
        need(0<row["listing"]["stdoutBytes"]<=65536)
        load("source-listing-mapping")["validate"](row["mapping"],row["listing"])
    if row["failedStage"] is None:
        need(("mapping" in row)==enabled)
        if enabled:
            detail=row["mapping"]
            need(detail["mappedIndexes"] and not detail["missingRequiredIndexes"] and not detail["unknownPathDigests"])
        need(set(row)==common|evidence|{"listing","reviewedCount","inventorySha256"}
             and row["status"]=="ACTUAL_SOURCE_LISTING_ONLY_REVIEW_REQUIRED"
             and row["reviewedCount"]==len(M["CASES"])+1==28
             and row["inventorySha256"]==M["sha"](M["canonical"]([*M["CASES"],M["D3D"]])))
        load("native-evidence")["source_capture"](row["listing"])
        need(0<row["listing"]["stdoutBytes"]<=65536)
    else:
        need(row["status"]=="NONPASS" and row["failedStage"] in ("held-source","held-pe","copy","listing","mapping","recheck"))
        if row["failedStage"]=="mapping":need(enabled)
        if row["failedStage"]!="held-source":common|=evidence
        if row["failedStage"]=="listing":
            common.add("listingDiagnostic")
            M["listing_failure"](row["listingDiagnostic"])
        need(set(row)==common)

def publish(row):
    # Called after the original EXE and its ancestor lease have closed.
    need(selected(os.environ))
    D=load("source-compile-diagnostic")
    _,identity,_,_=D["require_source_first_admission"](os.environ)
    validate(row,identity,D["M"])
    work=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)/f"nsh-0111-producer-{identity['runId']}"
    if row["failedStage"] is None:
        need(row["sourceFirstSha256"]==D["sha"](D["O"]["ordinary"](work/"standard-source-first.json",256<<10)))
    path=work/"source-listing-only.json"
    load("final-link-proof")["exact_new_path"](path)
    load("standard-user-native-caller")["save"](path,row)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a",encoding="ascii",newline="\n") as f:
        f.write("listing_evidence_ready=true\n")
    need(row["failedStage"] is None)
