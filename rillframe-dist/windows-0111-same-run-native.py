"""Same-build NSH 0.11.1 Windows native candidate orchestration.

Not wired into or admitted by the historical v6 evidence-only recipe.
The single insertion point is after current C-header/native-hold verdict and
before post-observation-integrity/receipt finalization. No binary retention.
"""
import ctypes as C,ctypes.wintypes as W,hashlib,json,os,re,runpy,shutil,struct,subprocess,sys,time
from contextlib import ExitStack
from pathlib import Path,PureWindowsPath

HERE=Path(__file__).resolve().parent
SOURCE="fdb1e991146ce5cd8cdb0c43b82997183abb104a"
TREE="0ac582c5ae91db5cd29ac6fc92043eeb9ca89f7c"
LOCK="4417a2b850fec4fea659715cbe6a492040fde86a2d882fb7d459cb4b383f9a9f"
TARGET="x86_64-pc-windows-msvc"
RUST="1.99.1"
FEATURES="desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib"
SOURCE_TESTS=runpy.run_path(str(HERE/"check-windows-0111-source.py"))
CASES=tuple(SOURCE_TESTS["TESTS"]); D3D=SOURCE_TESTS["D3D_FIXTURE_TEST"]
RESTRICT=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
FOREIGN=tuple(RESTRICT["CASES"]);MARKERS=RESTRICT["MARKERS"]
AUTH_FIELDS=("publishEligible","noticePolicyApproved","linkedBomVerified","releaseAuthorized","sourceCompletenessVerified","sourceCorrespondenceVerified","relinkVerified","promotionAuthorized","completeToolchainIdentityVerified")
HEX=re.compile(r"[0-9a-f]{64}\Z")
MAX_CARGO_JSON=16<<20
MAX_EXE=256<<20
OWNER=runpy.run_path(str(HERE/"windows-0111-native-owner-admission.py"))
NATIVE_POLICY_SHA256=OWNER["POLICY_SHA256"]
NATIVE_REVIEWED_PLAN_BASE=OWNER["REVIEWED_PLAN_BASE"]
RETENTION_POLICY_SHA256=None

def need(ok,label):
    if not ok:raise ValueError(label)
def digest(x):return type(x) is str and HEX.fullmatch(x) is not None
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def sha(x):return hashlib.sha256(x).hexdigest()
def strict_json(raw):
    def pairs(rows):
        d={}
        for k,v in rows:need(k not in d,"duplicate JSON key");d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
def exact_meta(x):
    return type(x) is dict and set(x)=={"sha256","bytes"} and digest(x["sha256"]) and type(x["bytes"]) is int and 0<x["bytes"]<=MAX_EXE
def recipe_file(path):
    p=Path(path);need(p.is_absolute() and p.resolve()==p and p.is_file() and not any(x.is_symlink() or getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (p,*p.parents)),"noncanonical recipe input")
    return p
def file_meta(path,cap=MAX_EXE):
    p=recipe_file(path);n=p.stat().st_size;need(0<n<=cap,"file bound")
    with p.open("rb") as f:h=hashlib.file_digest(f,"sha256").hexdigest()
    need(p.stat().st_size==n,"recipe file changed")
    return {"sha256":h,"bytes":n}
def receipt_meta(x):return {"sha256":x["sha256"],"bytes":x["size"]}
def source_commands(cargo):
    return [str(cargo),"test","--locked","--offline","--release","--target",TARGET,"-p","nsh-platform-windows","--lib","--no-default-features","--features",FEATURES,"--no-run","--message-format=json"]
def commands_for(exe):
    # The full crate exceeds the owned 64 KiB stdout budget. Rust libtest
    # accepts multiple exact filters, including ignored tests in --list.
    return ([str(exe),"--list","--exact",*CASES,D3D],[str(exe),"--exact","--test-threads=1",*CASES],[str(exe),D3D,"--exact","--ignored","--test-threads=1"])

def verify_graph(raw,receipt):
    need(type(raw) is bytes and 0<len(raw)<=4<<20 and sha(raw)==receipt["cargoReviewSha256"],"same-run actual graph digest")
    graph=strict_json(raw)
    need(graph["normalCount"]==418 and graph["normalAndBuildCount"]==441 and graph["target"]==TARGET and graph["features"]==FEATURES.split(",") and len(graph["packages"])==441,"actual selected graph scope")
    rows=graph["packages"];need(len({(r["name"],r["version"]) for r in rows})==441,"actual duplicate graph row")
    selected=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))["expected_selected"]()
    need(sorted([[r["name"],r["version"],r["scope"]] for r in rows])==selected,"actual selected graph identity differs")
    registries=[r for r in rows if r.get("source")=="registry+https://github.com/rust-lang/crates.io-index"]
    need(len(registries)==431 and sum(r.get("source") is None for r in rows)==10,"actual source registry/workspace scope")
    need(all(r.get("sourceArchiveVerified") is True and digest(r.get("sourceArchiveSha256")) for r in registries),"same-run selected archive verification incomplete")
    return {"registryArchiveCount":431,"workspaceCount":10,"actualGraphSha256":sha(raw),"availabilityReference":{"selected431ReceiptSha256":"c00aa044426349d3d0e9758aa1dbc8d9bf31b2252a79b6b9f1a8dd308b519e69","selectedArchiveBytes":58204881,"scope":"prior public archive availability only"},"linkedMaterialComplete":False,"rightsApproved":False}

def build_same_run_plan(receipt,graph_raw,*,product=False,product_inputs=None):
    """Pure metadata contract; cannot grant native, release or retention authority."""
    need(receipt["schema"]=="nsh-windows-0111-producer-observation-v6" and receipt["status"]=="IMPORT_REVIEW_REQUIRED" and receipt["failedStage"] is None and receipt["combinedSourceRevision"]==SOURCE and receipt["combinedSourceTree"]==TREE and receipt["cargoLockSha256"]==LOCK and receipt["target"]==TARGET and receipt["features"]==FEATURES.split(",") and receipt["cHeaderChecks"]=="3/3 passed","exact completed v6 candidate metadata")
    need(all(receipt[k] is False for k in AUTH_FIELDS),"historical v6 authority changed")
    need(receipt["runAttempt"]==1 and type(receipt["runId"]) is int and receipt["runId"]>0 and re.fullmatch(r"[0-9a-f]{40}",receipt["recipeHeadSha"]) and re.fullmatch(r"[0-9a-f]{40}",receipt["recipeTree"]),"exact v6 run identity")
    need(receipt["recipeRef"]=="refs/heads/dot/windows-0111-notice-candidate-intake" and receipt["repository"]=="blastmann/rillframe-nsh","exact hosted recipe")
    need(set(receipt["nativeRust"])==set(CASES)|{D3D} and set(receipt["foreignAbi"])==set(FOREIGN) and all(v=="NOT_RUN_UNREVIEWED_IMPORTS" for v in (*receipt["nativeRust"].values(),*receipt["foreignAbi"].values())),"no historical false native PASS")
    cli=receipt_meta(receipt["cli"]);dll=receipt_meta(receipt["dll"])
    fixtures={name:receipt_meta(row) for name,row in receipt["fixtureBundles"].items()}
    need(exact_meta(cli) and exact_meta(dll) and set(fixtures)=={"generic","d3d11"} and all(exact_meta(m) and m["bytes"]<=16<<20 for m in fixtures.values()) and receipt["cli"]["version"]=="nsh 0.11.1 ("+receipt["recipeHeadSha"][:7]+")","same-run compiler/fixture metadata")
    need(receipt["dllSha256"]==dll["sha256"],"same-run DLL SHA")
    graph=verify_graph(graph_raw,receipt)
    v6=runpy.run_path(str(HERE/"windows-0111-v6-validation.py"))
    product_review_sha=None
    if product:
        need(type(product_inputs) is tuple and len(product_inputs)==6 and product_inputs[2]==graph_raw,"exact product plan graph")
        product_review_sha=runpy.run_path(str(HERE/"windows-0111-product-evidence-transport.py"))["verify"](receipt,product=True,inputs=product_inputs)
    else:
        need(product_inputs is None,"Unexpected product proof for historical plan")
        v6["validate_v6"](receipt)
    need(receipt["directRootLink"]["rootDll"]==dll and receipt_meta(receipt["stagedCandidate"])==dll,"direct/Cargo/staged exact same DLL")
    pe=runpy.run_path(str(HERE/"windows-0111-pe-review.py"))
    detailed={**receipt["dll"],"runtimeImportedSymbols":receipt["runtimeObservation"]["symbols"]}
    RESTRICT["check_import_observation"](detailed,dll["sha256"],pe["IMPORTS"])
    tool=receipt["toolchainObservation"];direct=receipt["directRootLink"]
    link=receipt["linkedMaterialObservation"]["receipt"]
    sig=receipt["heldSignatureObservation"]["receipt"];access=receipt["restrictedAccessObservation"]["receipt"]
    need(all(receipt[k]["status"]=="REVIEW_REQUIRED" for k in ("heldSignatureObservation","restrictedAccessObservation","linkedMaterialObservation")),"actual same-run proof envelope absent")
    # Explicit missing proof stops native admission, without changing the
    # evidence-only v6 history or deciding distribution rights.
    blockers=[]
    if not all(tool[k] is True for k in ("actualLinkerInvocationObserved","archiveMemberObserved","objectUndefinedFh4","archiveUndefinedFh4","finalDumpbinFh4","peIntFh4")) or tool["verboseCausalRows"]<1:blockers.append("DIRECT_FH4_CAUSAL_PROOF")
    if link["truncated"] or link["loadedRows"]<1 or link["unparsedLoadedRows"]!=0:blockers.append("LINKED_MATERIAL_OBSERVATION")
    v6["validate_stage_access"](access,receipt["recipeHeadSha"],str(receipt["runId"]),receipt["dllSha256"])
    old=access["access"];parents=access["stageParents"]
    if old["stage"]!="complete" or len(old["access"])!=5 or not all(r["readOnlyCandidate"] is True for r in old["access"]) or not parents or parents["allReadOnlyCandidate"] is not True:blockers.append("SAME_RUN_READONLY_STAGE")
    if sig["stage"]!="complete" or sig["signature"]["winVerifyTrustStatus"]!=0 or sig["signature"]["signer"]["chainErrorStatus"]!=0 or sig["signature"]["signer"]["policyError"]!=0:blockers.append("HELD_RUNTIME_SIGNATURE")
    if sig["runtimeSha256"]!=receipt["runtimeObservation"]["systemRuntime"]["sha256"]:blockers.append("RUNTIME_HELD_BYTES")
    return {"schema":1,"status":"PLAN_ONLY_NOT_ADMITTED","recipeHead":receipt["recipeHeadSha"],"recipeTree":receipt["recipeTree"],"runId":receipt["runId"],"producerReceiptSha256":sha(canonical(receipt)),
            "source":SOURCE,"tree":TREE,"lockSha256":LOCK,"cli":cli,"dll":dll,"fixtures":fixtures,"graph":graph,
            "proofDigests":{"directLink":sha(canonical(direct)),"stageAccess":sha(canonical(access)),"runtimeTrust":sha(canonical(sig)),"linkedObservation":sha(canonical(link)),**({"productStructuralReview":product_review_sha} if product else {})},
            "sourceTestCount":27,"d3dFixtureCount":1,"foreignCount":3,"nativeAdmissionBlockers":blockers,
            "nativeLoadAuthorized":False,"actualRustTests":False,"actualD3dFixture":False,"actualForeignAbi":False,"hardwareAcceptance":False,"releaseAuthorized":False,"retentionAuthorized":False}

def require_native_admission(policy,plan):
    # Exact reviewed policy must replace this absent immutable pin, not use
    # an env flag, caller Boolean, or dynamic input hash as self-authorization.
    need(NATIVE_POLICY_SHA256 is not None,"SAME_RUN_NATIVE_OWNER_POLICY_NOT_ADMITTED")
    need(sha(canonical(policy))==NATIVE_POLICY_SHA256 and plan["nativeAdmissionBlockers"]==[],"owner policy or same-run native prerequisites differ")
    need(NATIVE_REVIEWED_PLAN_BASE is not None and policy["scope"]=="windows-0111-hosted-synthetic-native-only" and policy["source"]==SOURCE and policy["tree"]==TREE and policy["lockSha256"]==LOCK and policy["reviewedPlanBase"]==NATIVE_REVIEWED_PLAN_BASE and policy["releaseAuthorized"] is False and policy["retentionAuthorized"] is False,"exact owner policy scope")
    # The final recipe commit is independently bound by the existing hosted
    # expected head/tree gate; no hash-of-self reference in pinned policy.
    need(plan["recipeHead"]==os.environ.get("RF_EXPECTED_RECIPE_SHA")==os.environ.get("GITHUB_SHA") and plan["recipeTree"]==os.environ.get("RF_EXPECTED_RECIPE_TREE") and str(plan["runId"])==os.environ.get("GITHUB_RUN_ID"),"exact hosted native run identity")
    return sha(canonical(policy))
def require_retention_admission(policy,plan):
    # Raw DLL/Release retention intentionally independent of native synthetic
    # tests. Current source cannot admit package or retention even if tests pass.
    need(RETENTION_POLICY_SHA256 is not None,"SAME_RUN_RAW_RETENTION_NOT_ADMITTED")
    raise ValueError("SEPARATE_MATERIAL_RIGHTS_SOURCE_RELINK_RELEASE_REVIEW_REQUIRED")

def validate_runtime_owner_policy(policy,receipt):
    # Review actual signer and timestamp chains by exact DER identities, WVT
    # statuses and byte identity, never subject text or prior proof alone.
    expected=policy["runtimeTrust"]
    sig=receipt["heldSignatureObservation"]["receipt"];s=sig["signature"]
    need(expected=={"runtimeSha256":sig["runtimeSha256"],"runtimeSize":sig["runtimeSize"],"signerDerSha256":[x["derSha256"] for x in s["signer"]["certs"]],"timestampDerSha256":[[x["derSha256"] for x in y["certs"]] for y in s["counterSigners"]],"subjectMode":s["subjectMode"]},"owner runtime exact certificate policy")
    need(s["winVerifyTrustStatus"]==0 and s["wholeChainRevocationRequested"] is True and s["noUI"] is True and all(c["chainElementErrorStatus"]==0 and c["providerError"]==0 and c["revokedReason"]==0 for chain in [s["signer"],*s["counterSigners"]] for c in chain["certs"]) and all(chain["chainErrorStatus"]==0 and chain["policyError"]==0 and chain["providerError"]==0 and chain["policyApiSuccess"] is True for chain in [s["signer"],*s["counterSigners"]]),"actual runtime trust checks incomplete")
    return expected

def source_package_id(value,root):
    # Cargo's official path package spec may omit the package name when its
    # directory already is that name. Bind the exact manifest directory URI
    # and exact version, never a suffix of an unrelated package ID.
    prefix="path+"+(Path(root)/"crates/nsh-platform-windows").as_uri()+"#"
    return type(value) is str and value in (prefix+"0.11.1",prefix+"nsh-platform-windows@0.11.1")

def parse_cargo_test_artifact(raw,root,target):
    """Bounded actual Cargo JSON records. One reviewed source test executable."""
    need(type(raw) is bytes and 0<len(raw)<=MAX_CARGO_JSON,"source compile output bound")
    root=Path(root);target=Path(target);matches=[];finished=[]
    for line in raw.splitlines():
        need(0<len(line)<=1<<20,"source compile JSON line bound")
        row=strict_json(line)
        reason=row.get("reason")
        if reason=="build-finished":finished.append(row.get("success"));continue
        if reason!="compiler-artifact" or row.get("executable") is None:continue
        if Path(row.get("manifest_path",""))!=root/"crates/nsh-platform-windows/Cargo.toml":continue
        t=row["target"];profile=row["profile"]
        need(t["name"]=="nsh_platform_windows" and t["kind"]==["lib"] and Path(t["src_path"])==root/"crates/nsh-platform-windows/src/lib.rs" and profile["test"] is True and source_package_id(row["package_id"],root),"source test executable target/profile differs")
        exe=Path(row["executable"]);deps=target/TARGET/"release/deps"
        need(exe.parent==deps and re.fullmatch(r"nsh_platform_windows-[0-9a-f]{16}\.exe",exe.name),"source test executable path differs")
        matches.append(exe)
    need(finished==[True] and len(matches)==1,"source compilation did not produce unique reviewed executable")
    return matches[0]

def verify_source_results(raw,names):
    need(type(raw) is str and 0<len(raw)<=64<<10,"source test result bounds")
    tests=[l for l in raw.splitlines() if l.startswith("test ") and not l.startswith("test result:")]
    summaries=[l for l in raw.splitlines() if l.startswith("test result:")]
    expected={f"test {n} ... ok" for n in names}
    need(len(tests)==len(expected) and set(tests)==expected and len(summaries)==1 and re.fullmatch(rf"test result: ok\. {len(names)} passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9]+(?:\.[0-9]+)?s",summaries[0]),"actual source native exact test results differ")
    return {"passed":len(names),"failed":0,"ignored":0,"names":list(names),"stdoutSha256":sha(raw.encode()),"scope":"SOURCE_TEST_EXECUTABLE_NOT_CANDIDATE_DLL"}

def verify_listing(raw,diagnostic=None):
    required=(*CASES,D3D)
    need(len(CASES)==27 and len(set(required))==28,"reviewed source test count")
    need(type(raw) is str and 0<len(raw.encode())<=64<<10,"listing bounds")
    # Normalize only the parser view. The owned receipt hashes the original bytes.
    text=raw.replace("\r\n","\n")
    endings=("bare-cr" if "\r" in text else "mixed" if "\r\n" in raw and "\n" in raw.replace("\r\n","")
             else "crlf" if "\r\n" in raw else "lf" if "\n" in raw else "none")
    if diagnostic is not None:diagnostic["lineEndings"]=endings
    need(endings in ("lf","crlf"),"listing line endings")
    rows=text.split("\n")
    need(len(rows)>=3 and rows[-1]==rows[-3]=="" and re.fullmatch(r"[0-9]{1,5} tests?, 0 benchmarks",rows[-2]),"listing summary")
    tests=rows[:-3]
    need(all(re.fullmatch(r"[\w:]+: test",line,re.ASCII) for line in tests),"listing malformed")
    names=[line[:-6] for line in tests]
    missing=[name for name in required if name not in names]
    if diagnostic is not None:diagnostic["missing"]=missing
    need(len(names)==len(set(names)),"listing duplicate")
    need(set(names)<=set(required),"listing unknown")
    need(not missing,"listing missing")
    need(rows[-2]=="28 tests, 0 benchmarks","listing count")
    SOURCE_TESTS["verify_listing"](text)

LISTING_FAILURES={
    **{key:key for key in ("mapping-inventory","mapping-token","mapping-sample","mapping-recheck")},
    **{f"mapping-pin-{i}":f"mapping-pin-{i}" for i in range(70)},
    "native regression stdout oversized":"stdout-limit","native regression stderr oversized":"stderr-limit",
    "native regression command failed":"exit","native regression stdout absent":"empty-stdout",
    "native observed capture scope":"stderr-or-accounting","native regression deadline":"deadline",
    "native root exited without full owned job and pipe drain":"drain-timeout",
    "native stdout pipe failed":"stdout-pipe","native stderr pipe failed":"stderr-pipe",
    "native stdout read failed":"stdout-read","native stderr read failed":"stderr-read",
    "cannot create owned native job":"job-create","cannot bind owned native job limits":"job-limits",
    "cannot assign suspended native root to owned job":"job-assign","cannot resume owned native root":"resume",
    "actual native root/job identity":"root-identity","owned job accounting failed":"job-accounting",
    "native executable identity":"exe","exact approved source fixture command":"argv",
    "exact source fixture environment":"environment","exact source copy held through observed root":"copy-hold",
    "exact observed source root scope":"scope","exact held source executable":"source-meta",
    "bounded current source-first receipt":"receipt-size","current source-first executable binding":"receipt",
    "bounded current product plan":"plan-size","canonical current product plan":"plan",
    "held-open":"held-open","held-changed":"held-changed","held-canonical":"held-canonical",
    "source owned capture/drain":"owned-drain","source stdout identity":"stdout-identity",
    "listing single process":"process-count","reviewed source test count":"policy-count",
    **{"listing "+name:name for name in ("bounds","summary","malformed","duplicate","unknown","missing","count")},
    "listing line endings":"line-endings",
}

def listing_failure(detail):
    # Fail closed on unexpected keys or values before writing public evidence.
    need(type(detail) is dict and set(detail)<= {"checkpoint","reason","missing","lineEndings","capture"}
         and detail["checkpoint"] in ("capture","ownership","inventory")
         and detail["reason"] in set(LISTING_FAILURES.values())|{"utf8","os-error","route-or-contract"}
         and detail.get("lineEndings") in (None,"lf","crlf","mixed","bare-cr","none"),"listing diagnostic")
    missing=detail.get("missing",[])
    need(type(missing) is list and missing==[n for n in (*CASES,D3D) if n in missing],"listing missing scope")
    stats=detail["capture"]
    need(type(stats) is dict,"listing capture diagnostic")
    if stats:
        need(set(stats)=={"rootExitCode","stdoutEof","stderrEof","naturalDrain","jobTotalProcesses","jobActiveProcesses",
                          "stdoutBytes","stdoutSha256","stderrBytes","stderrSha256"}
             and all(type(stats[k]) is bool for k in ("stdoutEof","stderrEof","naturalDrain"))
             and all(stats[k] is None or type(stats[k]) is int and 0<=stats[k]<=0xffffffff
                     for k in ("rootExitCode","jobTotalProcesses","jobActiveProcesses"))
             and all(type(stats[k+"Bytes"]) is int and 0<=stats[k+"Bytes"]<=65537 and digest(stats[k+"Sha256"])
                     for k in ("stdout","stderr")),"listing capture fields")
    return detail

def capture_listing(cmd,cwd,env,meta,progress,*,listing_context=None):
    detail=progress["listingDiagnostic"]={"checkpoint":"capture"}
    stats={}
    try:
        supervisor=runpy.run_path(str(HERE/"windows-0111-owned-source-runtime.py"))
        obs=supervisor["capture_source_runtime_proof"](cmd,cwd,env,timeout=90,root_observer=None,
                                                       source_meta=meta,listing_stats=stats,listing_context=listing_context)
        detail["checkpoint"]="ownership"
        need(obs["jobTotalProcesses"]==1,"listing single process")
        receipt=validate_owned_capture(obs,single=True)
        detail["checkpoint"]="inventory"
        verify_listing(obs["stdout"],detail)
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        # Never include exception text, arbitrary test names, paths or stream contents.
        detail["reason"]=("utf8" if isinstance(exc,UnicodeDecodeError) else "os-error" if isinstance(exc,OSError)
                          else LISTING_FAILURES.get(str(exc),"route-or-contract"))
        detail["capture"]=stats
        raise
    del progress["listingDiagnostic"]
    return receipt

def read_canonical(path,cap=1<<20):
    p=recipe_file(path)
    with p.open("rb") as f:b=f.read(cap+1)
    need(0<len(b)<=cap,"bounded canonical input")
    value=strict_json(b);need(canonical(value)==b,"noncanonical input")
    return value
def exclusive_json(path,value):
    with Path(path).open("xb") as f:f.write(canonical(value))

def approved_source_vocabulary():
    N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
    return N["native_policy"]()["sourceExeAllowedImports"]

def require_standard_source_policy(policy,plan):
    need(os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="false" and os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="false", "Separate layout/locale loader cannot run source fixtures")
    # Distinct dormant standard-user owner admission; never reactivate the
    # historical restricted owner pin or treat old restricted baseline as pass.
    N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));approved=N["require_admission"]();N["require_current_map"](plan)
    need(plan["status"]=="PLAN_ONLY_NOT_ADMITTED" and N["standard_nonstage_blockers"](plan)==[] and all(plan[k]==approved[k] for k in ("source","tree","lockSha256")),"exact same-source standard native plan")
    tools=approved["tools"];d3d=next(r for r in N["layout_pins"]() if r["base"]=="system32" and r["relative"]=="d3d11.dll")
    expected={"scope":"STANDARD_USER_NATIVE_SOURCE_FIXTURE_ONLY","cargoSha256":tools["cargoProxy"]["sha256"],"pythonSha256":tools["python"]["sha256"],"linkerSha256":tools["link.exe"]["sha256"],"d3d11Sha256":d3d["sha256"],"sourceExeAllowedImports":sorted(set(approved["sourceExeAllowedImports"])|{"oleacc.dll","propsys.dll","api-ms-win-crt-locale-l1-1-0.dll"}),"allowHostedD3dFixture":approved["sourceFixtureRequired"],"releaseAuthorized":False,"retentionAuthorized":False}
    need(policy==expected and plan["recipeHead"]==os.environ["GITHUB_SHA"]==os.environ["RF_EXPECTED_RECIPE_SHA"] and plan["recipeTree"]==os.environ["RF_EXPECTED_RECIPE_TREE"] and plan["runId"]==int(os.environ["GITHUB_RUN_ID"]),"exact current standard source policy")
    return expected
def compile_source_child(plan_path,policy_path,root,target,cargo,work,*,standard=False):
    """Actual future child is itself in existing parent's owned Job."""
    # Retired standard standalone entry cannot trigger a duplicate compile.
    # The separate exact pre-product source-first child is the only route.
    need(not standard,"STANDARD_SOURCE_COMPILE_RETIRED_USE_SOURCE_FIRST")
    need(NATIVE_POLICY_SHA256 is not None,"SAME_RUN_NATIVE_OWNER_POLICY_NOT_ADMITTED")
    plan=read_canonical(plan_path);policy=read_canonical(policy_path)
    require_native_admission(policy,plan);need(OWNER["require_hosted"](os.environ)==policy,"held source child owner policy")
    root=Path(root);target=Path(target);work=Path(work);cargo=recipe_file(cargo)
    need(Path(os.environ["CARGO_TARGET_DIR"])==target and target==work/"cargo" and file_meta(cargo)["sha256"]==policy["cargoSha256"],"source compile pinned target/tool")
    need(sha((root/"Cargo.lock").read_bytes().replace(b"\r\n",b"\n"))==LOCK,"source compile immutable lock")
    # Parent owned Job supervises this process AND Cargo/compiler descendants.
    # Never perform taskkill or a new resolver; failure leaves only bounded
    # local scratch and the parent kills its own Job.
    stage=work/"source-native-compile";stage.mkdir(exist_ok=False)
    stdout,stderr=stage/"cargo-json.log",stage/"cargo-stderr.log"
    with stdout.open("xb") as out,stderr.open("xb") as err:
        proc=subprocess.Popen(source_commands(cargo),cwd=root,env=os.environ.copy(),stdout=out,stderr=err)
        deadline=time.monotonic()+870
        while proc.poll() is None:
            need(stdout.stat().st_size<=MAX_CARGO_JSON and stderr.stat().st_size<=4<<20 and time.monotonic()<deadline,"source compile bounded child")
            time.sleep(.2)
        need(proc.returncode==0,"source compile child failed")
    need(stderr.stat().st_size<=4<<20,"source compile stderr bound")
    with stdout.open("rb") as f:raw=f.read(MAX_CARGO_JSON+1)
    exe=parse_cargo_test_artifact(raw,root,target);meta=file_meta(exe)
    return {"relativeExe":exe.relative_to(target).as_posix(),"testExe":meta,"cargoJsonSha256":sha(raw),"cargoStderrSha256":file_meta(stderr,4<<20)["sha256"] if stderr.stat().st_size else sha(b""),"actualSourceCompileExit":0}

def source_exe_imports(raw,*,diagnostic=None,allowed_imports=None):
    # Narrow PE32+ executable import inspection. Source-test executable is
    # built from pinned source, not the candidate DLL; never use DLL approval.
    def rd(fmt,off):
        need(type(off) is int and 0<=off<=len(raw)-struct.calcsize(fmt),"test PE bounds");return struct.unpack_from(fmt,raw,off)
    need(256<=len(raw)<=MAX_EXE and raw[:2]==b"MZ","test PE DOS")
    p=rd("<I",0x3c)[0];need(raw[p:p+4]==b"PE\0\0","test PE signature")
    machine,sections,_,_,_,opt_size,flags=rd("<HHIIIHH",p+4);opt=p+24
    need(machine==0x8664 and not flags&0x2000 and 0<sections<=96 and rd("<H",opt)[0]==0x20b and opt_size>=112+14*8 and rd("<I",opt+108)[0]>=14,"test PE executable architecture")
    rows=[]
    for i in range(sections):
        vsize,rva,psize,off=rd("<IIII",opt+opt_size+i*40+8)
        need(not psize or 0<off<=len(raw)-psize,"test PE section bytes")
        rows.append((rva,max(vsize,psize),off,psize))
    def maprva(addr,n):
        hits=[off+addr-rva for rva,span,off,psize in rows if rva<=addr and addr+n<=rva+span and addr+n-rva<=psize]
        need(addr>0 and len(hits)==1,"test PE import RVA")
        return hits[0]
    rva,size=rd("<II",opt+112+8);delay=rd("<II",opt+112+13*8)
    need(delay==(0,0) and 20<=size<=20*512,"test PE delay/import inventory bound")
    names=[];seen={};ended=False;first_failure=None
    if diagnostic is not None:
        need(type(diagnostic) is dict and not diagnostic,"test PE diagnostic fresh")
        need(type(allowed_imports) is list and allowed_imports==sorted(set(allowed_imports)) and all(re.fullmatch(r"[a-z0-9_.-]+\.dll",x) for x in allowed_imports),"test PE diagnostic vocabulary")
        diagnostic.update(rows=[],terminated=False,firstFailure=None)
    for i in range(size//20):
        item=rd("<IIIII",maprva(rva+i*20,20))
        if not any(item):ended=True;break
        addr=item[3];name=[]
        for j in range(251):
            b=raw[maprva(addr+j,1)]
            if b==0:break
            name.append(b)
        else:raise ValueError("test PE import name cap")
        rawname=bytes(name)
        if diagnostic is None:
            text=rawname.decode("ascii").lower()
            need(re.fullmatch(r"[a-z0-9_.-]+\.dll",text) and text not in names and text!="nsh_platform_windows.dll","test PE duplicate or candidate DLL import")
            names.append(text);continue
        try:text=rawname.decode("ascii").lower()
        except UnicodeDecodeError:text=None
        valid=text is not None and re.fullmatch(r"[a-z0-9_.-]+\.dll",text) is not None
        duplicate=seen.get(text) if valid else None
        candidate=valid and text=="nsh_platform_windows.dll"
        classification=("INVALID_NAME" if not valid else "CANDIDATE_IMPORT" if candidate else "DUPLICATE_NAME" if duplicate is not None else "KNOWN_ALLOWED" if text in allowed_imports else "UNREVIEWED_NAME")
        row={"descriptorIndex":i,"nameBytes":len(rawname),"nameSha256":sha(rawname),"knownAllowedName":text if valid and text in allowed_imports else None,"classification":classification,"duplicateOf":duplicate,"lookupRva":item[0],"timeDateStamp":item[1],"forwarderChain":item[2],"nameRva":item[3],"addressRva":item[4]}
        diagnostic["rows"].append(row)
        if valid and duplicate is None:seen[text]=i
        if classification in ("INVALID_NAME","CANDIDATE_IMPORT","DUPLICATE_NAME") and first_failure is None:
            first_failure=classification;diagnostic["firstFailure"]={"descriptorIndex":i,"classification":classification}
        if valid and not candidate and duplicate is None:names.append(text)
    if diagnostic is not None:diagnostic["terminated"]=ended
    # The diagnostic enumerates structurally reachable descriptors, but
    # never relaxes invalid/candidate/duplicate rejection. A missing
    # terminal entry is still hard NONPASS; no thunk/IAT validation claim.
    need(ended,"test PE import termination")
    if first_failure is not None:raise ValueError({"INVALID_NAME":"test PE invalid DLL import name","CANDIDATE_IMPORT":"test PE candidate DLL import","DUPLICATE_NAME":"test PE duplicate DLL import name"}[first_failure])
    need(bool(names),"test PE import termination")
    return sorted(names)

def validate_owned_capture(obs,*,single):
    need(obs["rootExitCode"]==0 and obs["jobActiveProcesses"]==0 and type(obs["jobTotalProcesses"]) is int and 1<=obs["jobTotalProcesses"]<=4096 and (not single or obs["jobTotalProcesses"]==1) and obs["stdoutEof"] is True and obs["stderrEof"] is True and obs["naturalDrain"] is True and obs["forcedTermination"] is False and obs["stderrBytes"]==0 and obs["stderrSha256"]==sha(b"") and type(obs["rootPid"]) is int and obs["rootPid"]>0 and re.fullmatch(r"[1-9][0-9]{0,19}",obs["rootCreation"]),"source owned capture/drain")
    need(obs["stdoutBytes"]==len(obs["stdout"].encode("utf8")) and obs["stdoutSha256"]==sha(obs["stdout"].encode("utf8")),"source stdout identity")
    return {k:v for k,v in obs.items() if k!="stdout"}|{"status":"SOURCE_OWNED_CAPTURE_PENDING_EXTERNAL_CALLER"}

def copy_exact_source_exe(source,stage,expected,*,standard=False):
    if standard:runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_admission"]()
    else:need(NATIVE_POLICY_SHA256 is not None,"SAME_RUN_NATIVE_OWNER_POLICY_NOT_ADMITTED")
    stage.mkdir(exist_ok=False);dest=stage/source.name
    with source.open("rb") as src,dest.open("xb") as out:shutil.copyfileobj(src,out,1<<20)
    need(file_meta(dest)==expected==file_meta(source),"source test executable copy differs")
    return dest

def make_foreign_stage(work,case,api):
    """Create only fresh owned data dirs with protected DACL. No host ACL edit."""
    need(NATIVE_POLICY_SHA256 is not None,"SAME_RUN_NATIVE_OWNER_POLICY_NOT_ADMITTED")
    need(case in FOREIGN,"foreign case scope")
    return _make_owned_restricted_data_stage(work,"restricted-abi-"+Path(case).stem,api)

def make_baseline_stage(work,api):
    RESTRICT["require_baseline_admission"]()
    return _make_owned_restricted_data_stage(work,"restricted-helper-baseline",api)

def _make_owned_restricted_data_stage(work,name,api):
    need(name=="restricted-helper-baseline" or name in {"restricted-abi-"+Path(case).stem for case in FOREIGN},"exact owned restricted stage role")
    stage=work/name
    class SA(C.Structure):_fields_=[("length",W.DWORD),("descriptor",C.c_void_p),("inherit",W.BOOL)]
    class TU(C.Structure):_fields_=[("sid",C.c_void_p),("attributes",W.DWORD)]
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);a=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True)
    fn=RESTRICT["api_fn"];P=C.c_void_p;D=W.DWORD;B=W.BOOL
    conv=fn(a,"ConvertSidToStringSidW",B,[P,C.POINTER(P)]);sd=fn(a,"ConvertStringSecurityDescriptorToSecurityDescriptorW",B,[W.LPCWSTR,D,C.POINTER(P),C.POINTER(D)])
    create=fn(k,"CreateDirectoryW",B,[W.LPCWSTR,C.POINTER(SA)]);free=fn(k,"LocalFree",P,[P])
    with api.current_token(query_only=True) as tok:
        raw=api.token_info(tok,1);need(len(raw)>=C.sizeof(TU),"actual owned data SID")
        u=TU.from_buffer_copy(raw);need(api.validsid(u.sid),"actual valid data SID")
        p=P();need(conv(u.sid,C.byref(p)) and bool(p.value),"actual data owner SID")
        try:sid=C.wstring_at(p);need(re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",sid),"actual data SID form")
        finally:need(free(p) is None,"data SID free")
    # Parent exact user and SYSTEM full, restricting Users data-only modify;
    # owner rights RC suppresses implicit owner control. AccessCheck follows
    # in the same fresh restricted token scope before actual child.
    sddl=f"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid})(A;OICI;0x1301bf;;;BU)(A;OICI;RC;;;OW)"
    desc=P();n=D();need(sd(sddl,1,C.byref(desc),C.byref(n)) and 0<n.value<=65536,"fresh data descriptor")
    try:
        attrs=SA(C.sizeof(SA),desc,False)
        for p in (stage,stage/"profile",stage/"temp"):
            need(not p.exists() and not p.is_symlink() and create(str(p),C.byref(attrs)),"fresh owned data directory refused")
    finally:need(free(desc) is None,"data descriptor free")
    return stage

def module_policy_for_case(policy,plan,api,staged,python,baseline):
    need(NATIVE_POLICY_SHA256 is not None,"SAME_RUN_NATIVE_OWNER_POLICY_NOT_ADMITTED")
    runtime=api.system_root()/"vcruntime140_1.dll";expected=policy["runtimeTrust"]["runtimeSha256"]
    paths={"system32":api.system_root(),"python":python.parent}
    baseline_pins={(r["base"],r["relative"]):r for r in baseline["claim"]["modulePins"]}
    expected_pins={k for k in baseline_pins if k!=("system32","vcruntime140_1.dll")}
    need(len(expected_pins)==77 and {(r["base"],r["relative"]) for r in policy["modulePins"]}==expected_pins and len(policy["modulePins"])==77,"exact baseline-derived candidate module policy")
    rows=[];access_pins=[]
    with ExitStack() as stack:
        for p,role,h in ((staged,"candidate",plan["dll"]["sha256"]),(runtime,"runtime",expected)):
            held=stack.enter_context(api.held(p,False));need(held[2]==h,"same-run candidate/runtime held bytes")
            row={"path":str(p),"sha256":h,"identitySha256":held[1],"role":role}
            if role=="runtime":
                old=baseline_pins[("system32","vcruntime140_1.dll")]
                need(held[1]==old["identitySha256"] and held[2]==old["sha256"] and api.file_identity(held[0],False)[3]==old["size"],"same-run runtime physical identity/bytes differs from baseline")
                access_pins.append({**row,"accessMask":old["accessMask"]})
            rows.append(row)
        for pin in policy["modulePins"]:
            need(set(pin)=={"base","relative","sha256","role"} and pin["base"] in paths and digest(pin["sha256"]) and pin["role"]==("approved-system-module" if pin["base"]=="system32" else "approved-host-module"),"exact module policy pin")
            rel=PureWindowsPath(pin["relative"]);need(not rel.is_absolute() and not rel.drive and ".." not in rel.parts,"unsafe module pin path")
            p=recipe_file(paths[pin["base"]]/Path(pin["relative"]));held=stack.enter_context(api.held(p,False));old=baseline_pins[(pin["base"],pin["relative"])]
            need(held[2]==pin["sha256"]==old["sha256"] and held[1]==old["identitySha256"] and api.file_identity(held[0],False)[3]==old["size"],"same-run module pin bytes/identity differs from baseline")
            row={"path":str(p),"sha256":pin["sha256"],"identitySha256":held[1],"role":pin["role"]}
            rows.append(row);access_pins.append({**row,"accessMask":old["accessMask"]})
    # Parent-only canonical immutable bytes, not a child-supplied claim.
    raw=canonical(sorted(access_pins,key=lambda r:r["path"].casefold()))
    RESTRICT["validate_parent_baseline_access"](rows,raw)
    return rows,raw

def hosted_d3d_capability_child(plan_path,policy_path,*,standard=False):
    """Future isolated source-hosted WARP capability, not hardware proof."""
    if standard:runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_admission"]()
    else:need(NATIVE_POLICY_SHA256 is not None,"SAME_RUN_NATIVE_OWNER_POLICY_NOT_ADMITTED")
    plan=read_canonical(plan_path);policy=read_canonical(policy_path)
    if standard:require_standard_source_policy(policy,plan)
    else:
        require_native_admission(policy,plan);need(OWNER["require_hosted"](os.environ)==policy,"held source child owner policy")
    need(policy["allowHostedD3dFixture"] is True and digest(policy["d3d11Sha256"]),"exact hosted D3D capability policy")
    a=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))["APIs"]()
    d3d=a.system_root()/"d3d11.dll"
    with a.held(recipe_file(d3d),False) as held:
        need(held[2]==policy["d3d11Sha256"],"trusted System32 D3D bytes")
        k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
        api=RESTRICT["api_fn"]
        need(api(k,"SetDefaultDllDirectories",W.BOOL,[W.DWORD])(0x800),"source D3D System32-only search")
        user=C.WinDLL(str(a.system_root()/"user32.dll"),winmode=0x800)
        getstation=api(user,"GetProcessWindowStation",W.HANDLE,[])
        gettid=api(k,"GetCurrentThreadId",W.DWORD,[])
        getdesktop=api(user,"GetThreadDesktop",W.HANDLE,[W.DWORD])
        need(bool(getstation()) and bool(getdesktop(gettid())),"hosted window station/desktop unavailable")
        lib=C.WinDLL(str(d3d),winmode=0x800);P=C.c_void_p;D=W.DWORD
        create=api(lib,"D3D11CreateDevice",C.c_long,[P,D,W.HMODULE,D,P,D,D,C.POINTER(P),C.POINTER(D),C.POINTER(P)])
        device,ctx,level=P(),P(),D()
        def release(p):
            if p.value:
                vtable=C.cast(p,C.POINTER(C.POINTER(P))).contents
                C.WINFUNCTYPE(W.ULONG,P)(vtable[2])(p)
        try:
            # Actual software WARP D3D11 driver, no video, no UI or media.
            rc=create(None,5,None,0x20,None,0,7,C.byref(device),C.byref(level),C.byref(ctx))
            need(rc>=0 and bool(device.value) and bool(ctx.value),"hosted actual WARP not available")
            return {"status":"ACTUAL_HOSTED_WARP_CAPABILITY","featureLevel":int(level.value),"windowStationObserved":True,"hardwareAcceptance":False}
        finally:release(ctx);release(device)

def source_test_environment(env,testroot):
    # The producer snapshots Windows os.environ into a case-sensitive dict.
    need([k for k in env if k.upper()=="SYSTEMROOT"]==["SYSTEMROOT"] and
         env["SYSTEMROOT"] and env["SYSTEMROOT"]==os.environ["SYSTEMROOT"],
         "exact producer system root")
    sysroot=Path(env["SYSTEMROOT"])
    return {"SystemRoot":str(sysroot),"WINDIR":str(sysroot),"PATH":str(sysroot/"System32"),"USERPROFILE":str(testroot/"profile"),"TEMP":str(testroot/"temp"),"TMP":str(testroot/"temp")}

class SourceStageFailure(ValueError):
    def __init__(self,stage,completed,checkpoint=None):
        super().__init__("source native stage nonpass")
        self.stage=stage;self.completed=completed;self.checkpoint=checkpoint

def source_capture_commands(policy,plan,root,target,work,env,tool_paths,*,standard=False,precompiled=None,full_plan=None):
    if standard:require_standard_source_policy(policy,plan)
    else:need(NATIVE_POLICY_SHA256 is not None,"SAME_RUN_NATIVE_OWNER_POLICY_NOT_ADMITTED")
    progress={"stage":"source-compile-prepare","completed":{}}
    try:return _source_capture_commands(policy,plan,root,target,work,env,tool_paths,progress,standard=standard,precompiled=precompiled,full_plan=full_plan)
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        failure=SourceStageFailure(progress["stage"],progress["completed"],progress.get("checkpoint"))
        failure.listing=progress.get("listingDiagnostic")
        raise failure from None

def _source_capture_commands(policy,plan,root,target,work,env,tool_paths,progress,*,standard=False,precompiled=None,full_plan=None):
    # Existing reviewed owned Job helper with prospective structured receipt.
    capture=runpy.run_path(str(HERE/"windows-0111-owned-native.py"))["capture_native_proof"]
    cargo=recipe_file(Path(shutil.which("cargo",path=env["PATH"])))
    python=recipe_file(Path(sys.executable))
    need(file_meta(cargo)["sha256"]==policy["cargoSha256"] and file_meta(python)["sha256"]==policy["pythonSha256"],"exact source compile interpreter/tools")
    need(file_meta(Path(tool_paths["link.exe"]))["sha256"]==policy["linkerSha256"],"exact observed linker")
    # No root cdylib compilation here. Restore pinned linker only; keep exact
    # target, release features, lock, remap flags and existing dependency path.
    compile_env=dict(env,CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=str(tool_paths["link.exe"]))
    stage=work/"same-run-native-inputs";stage.mkdir(exist_ok=False)
    plan_path=stage/"plan.json";policy_path=stage/"policy.json"
    exclusive_json(plan_path,plan);exclusive_json(policy_path,policy)
    api=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))["APIs"]()
    if standard:
        # Standard lane must reuse the current pre-product live held lease;
        # no fallback to a second cargo test --no-run.
        progress["stage"]="source-test-executable-admission"
        progress["checkpoint"]="lease-plan"
        need(precompiled is not None and type(full_plan) is dict and full_plan["currentSameRun"]["candidatePlan"]==plan,"same-job source-first lease required")
        progress["checkpoint"]="lease-verify"
        exe,compile_capture,source_first_imports=precompiled.verify(full_plan,root,target,work,env)
        progress["checkpoint"]="receipt"
        D=runpy.run_path(str(HERE/"windows-0111-source-compile-diagnostic.py"));D["validate_source_first_receipt"](compile_capture,full_plan)
        progress["checkpoint"]="relative-path"
        result={"relativeExe":exe.relative_to(target).as_posix(),"testExe":compile_capture["compile"]["actualTestExe"],"cargoJsonSha256":compile_capture["compile"]["cargoJson"]["sha256"],"cargoStderrSha256":compile_capture["compile"]["cargoStderr"]["sha256"],"actualSourceCompileExit":0}
        progress["completed"]["compileCapture"]=compile_capture
    else:
        need(precompiled is None and full_plan is None,"restricted source lane cannot reuse standard source-first")
        progress["stage"]="source-test-executable-compile"
        with ExitStack() as held:
            for p,h in ((cargo,policy["cargoSha256"]),(python,policy["pythonSha256"]),(Path(tool_paths["link.exe"]),policy["linkerSha256"])):
                f=held.enter_context(api.held(recipe_file(p),False));need(f[2]==h,"held exact source compile tool")
            for p,value in ((plan_path,plan),(policy_path,policy)):
                f=held.enter_context(api.held(p,False));need(f[2]==sha(canonical(value)),"held source compile input")
            obs=capture([str(python),"-I","-S","-B",str(HERE/"windows-0111-same-run-native.py"),"--compile-source",str(plan_path),str(policy_path),str(root),str(target),str(cargo),str(work)],work,compile_env,timeout=900,observed=True)
        compile_capture=validate_owned_capture(obs,single=False)
        progress["completed"]["compileCapture"]=compile_capture
        result=strict_json(obs["stdout"].encode())
    progress["stage"]="source-test-executable-admission"
    progress["checkpoint"]="compile-result"
    need(set(result)=={"relativeExe","testExe","cargoJsonSha256","cargoStderrSha256","actualSourceCompileExit"} and result["actualSourceCompileExit"]==0 and exact_meta(result["testExe"]) and digest(result["cargoJsonSha256"]) and digest(result["cargoStderrSha256"]),"actual source compile result")
    progress["checkpoint"]="path"
    rel=PureWindowsPath(result["relativeExe"]);need(not rel.is_absolute() and ".." not in rel.parts,"source executable path")
    progress["checkpoint"]="metadata"
    exe=recipe_file(target/Path(result["relativeExe"]));need(file_meta(exe)==result["testExe"],"actual source executable metadata")
    progress["checkpoint"]="read"
    with exe.open("rb") as f:raw=f.read(MAX_EXE+1)
    if standard:
        progress["checkpoint"]="pe-proof"
        A=runpy.run_path(str(HERE/"windows-0111-source-import-exact-acceptance.py"))
        _,_,_,imports=A["current_details"](raw,approved_source_vocabulary(),result["testExe"]["sha256"])
        progress["checkpoint"]="pe-match"
        need(imports==source_first_imports,"same-job source-first PE imports changed")
    else:imports=source_exe_imports(raw)
    progress["checkpoint"]="import-policy"
    allowed=policy["sourceExeAllowedImports"]
    need(type(allowed) is list and allowed==sorted(set(allowed)) and all(re.fullmatch(r"[a-z0-9_.-]+\.dll",x) for x in allowed) and set(imports)<=set(allowed),"source test executable unreviewed imports")
    progress["checkpoint"]="copy"
    testroot=work/"source-native-tests";testexe=copy_exact_source_exe(exe,testroot,result["testExe"],standard=standard)
    progress["completed"]["actualTestExe"]=result["testExe"];progress["completed"]["sourceImports"]=imports
    progress["checkpoint"]="directories"
    for name in ("profile","temp","d3d-data"):(testroot/name).mkdir()
    progress["checkpoint"]="environment"
    testenv=source_test_environment(env,testroot)
    with ExitStack() as held:
        for p in (exe,testexe):
            progress["checkpoint"]="hold-source" if p==exe else "hold-copy"
            f=held.enter_context(api.held(p,False));need(f[2]==result["testExe"]["sha256"],"held source test executable bytes")
        for p,value in ((plan_path,plan),(policy_path,policy)):
            progress["checkpoint"]="hold-plan" if p==plan_path else "hold-policy"
            f=held.enter_context(api.held(p,False));need(f[2]==sha(canonical(value)),"held source test input")
        progress["checkpoint"]="commands"
        listcmd,testcmd,d3dcmd=commands_for(testexe)
        progress.pop("checkpoint",None)
        progress["stage"]="source-test-listing"
        if standard:
            listing=capture_listing(listcmd,testroot,testenv,result["testExe"],progress)
        else:
            listed=capture(listcmd,testroot,testenv,timeout=90,observed=True)
            listing=validate_owned_capture(listed,single=True);verify_listing(listed["stdout"])
        progress["completed"]["listing"]=listing;progress["stage"]="source-native-27"
        source_runtime={}
        def run_source_root(cmd,e,timeout,role):
            if not standard:return capture(cmd,testroot,e,timeout=timeout,observed=True)
            D=runpy.run_path(str(HERE/"windows-0111-source-compile-diagnostic.py"));_,_,layout_raw,_=D["require_source_first_admission"](env)
            layout=strict_json(layout_raw);F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))
            sample,finish=F["source_runtime_observer"](api,layout,held)
            capture_source=runpy.run_path(str(HERE/"windows-0111-owned-source-runtime.py"))["capture_source_runtime_proof"]
            obs=capture_source(cmd,testroot,e,timeout=timeout,root_observer=sample,source_meta=result["testExe"]);source_runtime[role]=finish(obs);return obs
        tested=run_source_root(testcmd,testenv,180,"source27");tests=validate_owned_capture(tested,single=True);source=verify_source_results(tested["stdout"],CASES)
        progress["completed"]["sourceCapture"]=tests;progress["completed"]["sourceTests"]=source
        # Conditional actual native fixture; policy permits only an actual hosted
        # D3D capability, not software/hardware performance. An unavailable or
        # failed fixture remains NONPASS, no fake helper success.
        progress["stage"]="source-native-d3d-capability"
        d3d={"status":"NOT_RUN_HOSTED_CAPABILITY_NOT_ADMITTED","hardwareAcceptance":False}
        if policy["allowHostedD3dFixture"] is True:
            try:
                # Separate bounded real capability probe within owned hosted Job;
                # no real device or hardware acceptance inferred.
                probed=capture([str(python),"-I","-S","-B",str(HERE/"windows-0111-same-run-native.py"),("--probe-standard-d3d" if standard else "--probe-d3d"),str(plan_path),str(policy_path)],work,compile_env,timeout=45,observed=True)
                capability_capture=validate_owned_capture(probed,single=True)
                capability=strict_json(probed["stdout"].encode())
                need(set(capability)=={"status","featureLevel","windowStationObserved","hardwareAcceptance"} and capability["status"]=="ACTUAL_HOSTED_WARP_CAPABILITY" and type(capability["featureLevel"]) is int and capability["featureLevel"]>0 and capability["windowStationObserved"] is True and capability["hardwareAcceptance"] is False,"actual hosted WARP capability missing")
                progress["completed"]["d3dCapability"]=capability;progress["completed"]["d3dCapabilityCapture"]=capability_capture;progress["stage"]="source-native-d3d-fixture"
                denv=dict(testenv,NSH_D3D11_FIXTURE_BUNDLE=str(work/"d3d11/bundle.nshc"),NSH_D3D11_FIXTURE_DATA=str(testroot/"d3d-data"))
                dtested=run_source_root(d3dcmd,denv,120,"warp")
                dproof=validate_owned_capture(dtested,single=True);dr=verify_source_results(dtested["stdout"],[D3D])
                d3d={"status":"ACTUAL_SOURCE_D3D_FIXTURE_PENDING_CALLER","driverKind":"unknown","hardwareAcceptance":False,"capability":capability,"capabilityCapture":capability_capture,"capture":dproof,"result":dr}
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
                d3d={"status":"NONPASS_HOSTED_D3D_FIXTURE","hardwareAcceptance":False}
        need(file_meta(testexe)==result["testExe"]==file_meta(exe),"source test executable bytes changed")
        if standard:need(precompiled.verify(full_plan,root,target,work,env)==(exe,compile_capture,imports),"same-job source-first live lease final recheck")
        return {"sourceCompile":compile_capture,"actualTestExe":result["testExe"],"sourceImports":imports,"listing":listing,"sourceCapture":tests,"sourceTests":source,"d3d":d3d,"nativeCandidateDllUsedBySourceTests":False,**({"sourceRuntimeObservation":source_runtime} if standard else {})}

def run_same_run_native(receipt,graph_raw,policy,*,root,work,target,dll,staged,cli,bundles,env,tool_paths,baseline=None):
    """Prospective exact insertion in same existing observer; no second DLL link."""
    need(NATIVE_POLICY_SHA256 is not None,"SAME_RUN_NATIVE_OWNER_POLICY_NOT_ADMITTED")
    need(OWNER["require_hosted"](os.environ)==policy,"exact immutable native owner policy")
    plan=build_same_run_plan(receipt,graph_raw);owner_sha=require_native_admission(policy,plan)
    validate_runtime_owner_policy(policy,receipt)
    bm=runpy.run_path(str(HERE/"windows-0111-native-host-policy-candidate.py"))
    proposal=bm["require_pre_cargo_baseline"](policy)
    verdict=bm["verify_owned_receipt"](baseline,proposal,receipt,owner_sha,policy)
    need(not verdict["collisions"] and baseline["status"]=="OWNED_BASELINE_COMPATIBLE_PENDING_EXTERNAL_CALLER" and read_canonical(Path(work)/"native-baseline-evidence"/"native-baseline-evidence.json")==baseline,"same-run actual owned pre-Cargo baseline absent")
    bm["verify_current_toolchain"](receipt["toolchainPreflight"],proposal)
    need(bm["H"]["stable_toolchain_projection"](baseline["toolchainObservation"])==bm["H"]["stable_toolchain_projection"](receipt["toolchainPreflight"]),"same-run stable baseline and build toolchain differ")
    need(policy["linkerSha256"]==receipt["toolchainPreflight"]["tools"]["link.exe"]["sha256"],"owner policy exact observed linker")
    api=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))["APIs"]()
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    stamps=[W.FILETIME() for _ in range(4)]
    need(RESTRICT["api_fn"](k,"GetProcessTimes",W.BOOL,[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)])(api.process(),*[C.byref(x) for x in stamps]),"same-run baseline owner creation unavailable")
    need(baseline["claim"]["parentPid"]==os.getpid() and baseline["claim"]["parentCreation"]==str(stamps[0].dwHighDateTime<<32|stamps[0].dwLowDateTime),"same-run baseline owner identity differs")
    root=Path(root);work=Path(work);target=Path(target);dll=recipe_file(dll);staged=recipe_file(staged);cli=recipe_file(cli)
    need(target==work/"cargo" and dll==target/TARGET/"release/nsh_platform_windows.dll" and staged==work/"restricted-candidate/nsh_platform_windows.dll" and cli==target/TARGET/"release/nsh.exe" and set(bundles)=={"generic","d3d11"} and all(Path(bundles[n])==work/n/"bundle.nshc" for n in bundles),"single same-run candidate filesystem layout")
    python=recipe_file(Path(sys.executable))
    need(file_meta(python)["sha256"]==policy["pythonSha256"],"exact parent interpreter")
    with ExitStack() as stack:
        baseline_path=recipe_file(work/"native-baseline-evidence"/"native-baseline-evidence.json")
        bh=stack.enter_context(api.held(baseline_path,False))
        need(bh[2]==sha(canonical(baseline)) and read_canonical(baseline_path)==baseline,"same-run held baseline receipt changed")
        # Hold both copies, CLI and fixture inputs across all source, D3D and
        # candidate ABI cases; the candidate DLL is never linked again.
        for p,m in [(dll,plan["dll"]),(staged,plan["dll"]),(cli,plan["cli"]),*((Path(bundles[n]),plan["fixtures"][n]) for n in bundles)]:
            held=stack.enter_context(api.held(recipe_file(p),False));need(held[2]==m["sha256"] and file_meta(p)==m,"same-run held candidate input differs")
        py=stack.enter_context(api.held(python,False))
        need(py[1]==baseline["heldToolRows"]["python"]["identitySha256"] and py[2]==baseline["claim"]["parentImageSha256"],"same-run baseline parent image differs")
        try:source=source_capture_commands(policy,plan,root,target,work,env,tool_paths)
        except SourceStageFailure as failure:
            return {"schema":1,"status":"NONPASS_SOURCE_NATIVE_STAGE","planSha256":sha(canonical(plan)),"failedStage":failure.stage,"completed":failure.completed,"foreign":{case:{"status":"NOT_RUN_AFTER_PREVIOUS_GATE"} for case in FOREIGN},"actualCandidateDllSha256":plan["dll"]["sha256"],"hardwareAcceptance":False,"releaseAuthorized":False,"retentionAuthorized":False}
        # Do not attempt foreign ABI after any source/D3D NONPASS. Keep actual
        # source receipts and explicit NOT_RUN foreign verdicts.
        results={}
        if source["d3d"]["status"]=="ACTUAL_SOURCE_D3D_FIXTURE_PENDING_CALLER":
            for case in FOREIGN:
                try:
                    data=make_foreign_stage(work,case,api)
                    profile,temp=data/"profile",data/"temp";system=api.system_root().parent
                    child_env={**{k:os.environ[k] for k in RESTRICT["HOSTED_KEYS"]},**RESTRICT["child_environment_paths"](system,profile,temp)}
                    rows,baseline_access_raw=module_policy_for_case(policy,plan,api,staged,python,baseline)
                    role_rows={r["role"]:r for r in rows if r["role"] in ("candidate","runtime")}
                    with api.held(Path(bundles["generic"]),False) as generic:
                        template={"schema":1,"recipeHead":plan["recipeHead"],"recipeTree":plan["recipeTree"],"runId":plan["runId"],"case":case,
                            "candidatePath":str(staged),"candidateSha256":plan["dll"]["sha256"],"candidateIdentitySha256":role_rows["candidate"]["identitySha256"],
                            "runtimePath":role_rows["runtime"]["path"],"runtimeSha256":role_rows["runtime"]["sha256"],"runtimeIdentitySha256":role_rows["runtime"]["identitySha256"],
                            "bundlePath":str(bundles["generic"]),"bundleSha256":plan["fixtures"]["generic"]["sha256"],"bundleIdentitySha256":generic[1],
                            "modulePolicy":rows,"modulePolicySha256":sha(canonical(rows)),"sourcePins":policy["restrictedSourcePins"],
                            "proofs":{**{k:plan["proofDigests"][k] for k in ("directLink","stageAccess","runtimeTrust")},"ownerAdmission":owner_sha}}
                        results[case]=RESTRICT["run_one_candidate"](template,python,py[2],py[1],child_env,data,profile,temp,baseline_effective=baseline["claim"]["childEffectiveStateSha256"],baseline_access_raw=baseline_access_raw)
                except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError):
                    results[case]={"status":"NONPASS_RESTRICTED_CANDIDATE"}
                    break
        for case in FOREIGN:results.setdefault(case,{"status":"NOT_RUN_AFTER_PREVIOUS_GATE"})
        need(file_meta(dll)==file_meta(staged)==plan["dll"] and file_meta(cli)==plan["cli"] and all(file_meta(bundles[n])==plan["fixtures"][n] for n in bundles),"candidate source/fixture bytes drift")
    return {"schema":1,"status":"SAME_RUN_NATIVE_RESULT_PENDING_EXTERNAL_CALLER","planSha256":sha(canonical(plan)),"source":source,"foreign":results,"actualCandidateDllSha256":plan["dll"]["sha256"],"hardwareAcceptance":False,"releaseAuthorized":False,"retentionAuthorized":False}
if __name__=="__main__":
    try:
        if len(sys.argv)==8 and sys.argv[1] in ("--compile-source","--compile-standard-source"):result=compile_source_child(*sys.argv[2:],standard=sys.argv[1]=="--compile-standard-source")
        elif len(sys.argv)==4 and sys.argv[1] in ("--probe-d3d","--probe-standard-d3d"):result=hosted_d3d_capability_child(*sys.argv[2:],standard=sys.argv[1]=="--probe-standard-d3d")
        else:raise ValueError("exact source child invocation")
        sys.stdout.buffer.write(canonical(result));sys.stdout.buffer.flush()
    except Exception:
        print("SAME_RUN_NATIVE_SOURCE_CHILD_NONPASS",file=sys.stderr)
        sys.exit(2)
