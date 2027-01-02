"""Separate default-false hosted source-test compile diagnostics, never product/native."""
import hashlib,json,os,re,runpy,shutil,subprocess,sys,time,tomllib
from contextlib import ExitStack,contextmanager
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parent
M=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
O=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
T=runpy.run_path(str(HERE/"windows-0111-toolchain-observation.py"))
POLICY_SHA256="1dd756904cbeb6ed380fbc792ceb87d3ee3451b26d95b1847473f15381fb19ae" # exact isolated static diagnostic only
SOURCE_FIRST_POLICY_SHA256="5a05d3e91c3a781cefd94c0c77b36a517cb00e8565165da7e51afee6ea9a678e" # parked after current composite claim-bind NONPASS
MODE="RF_SOURCE_COMPILE_DIAGNOSTIC_0111"
OTHERS=("RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_STANDARD_USER_NATIVE_0111","RF_LINK_FORMAT_FIXTURE_0111")
CARGO_STDERR_MAX=4<<20
def need(ok):M["need"](ok,"SOURCE_COMPILE_DIAGNOSTIC_NONPASS")
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return M["canonical"](x)
def policy():
    n=N["native_policy"]();tools=n["tools"]
    return {"schema":1,"scope":"HOSTED_SOURCE_TEST_COMPILE_ONLY","source":M["SOURCE"],"tree":M["TREE"],"lockSha256":M["LOCK"],"features":M["FEATURES"].split(","),"target":M["TARGET"],"rustc":M["RUST"],"coldOwnedJobSeconds":3600,"cargoChildSeconds":3500,"cargoJsonCap":M["MAX_CARGO_JSON"],"cargoStderrCap":CARGO_STDERR_MAX,"pkgidRequired":True,"peDescriptorDiagnostic":{"schema":1,"maxDescriptors":512,"maxNameBytes":250,"knownVocabularySha256":sha(canonical(n["sourceExeAllowedImports"])),"invalidCandidateDuplicateRemainNonpass":True,"rawUnknownNamesExported":False},"peThunkDiagnostic":{"schema":1,"maxDescriptors":512,"maxThunksPerDescriptor":4096,"maxThunksTotal":32768,"maxSymbolBytes":512,"maxProjectionBytes":48<<10,"declaredIatDirectoryRequired":True,"zeroOnlyIatGaps":True,"exactAliasRawSha256":{"kernel32.dll":[sha(b"KERNEL32.dll"),sha(b"kernel32.dll")],"advapi32.dll":[sha(b"advapi32.dll"),sha(b"ADVAPI32.dll")]},"publicCandidateNameSha256":{n:sha(n.encode("ascii")) for n in ("oleacc.dll","propsys.dll","api-ms-win-crt-locale-l1-1-0.dll")},"duplicateAcceptanceAuthorized":False},"systemModuleObservationPolicy":runpy.run_path(str(HERE/"windows-0111-source-system-module-observation.py"))["policy"](),"toolPins":{k:{"sha256":tools[k]["sha256"],"size":tools[k]["size"]} for k in ("cargoProxy","cargoActual","python","rustc","cl.exe","dumpbin.exe","link.exe")},"stableToolchain":n["stableToolchain"],"command":M["source_commands"]("cargo.exe")[1:],"productBuildAuthorized":False,"nativeLoadAuthorized":False,"testExecutionAuthorized":False,"releaseAuthorized":False}
def require_admission(env):
    need(POLICY_SHA256 is not None and sha(canonical(policy()))==POLICY_SHA256 and env.get(MODE)=="true" and all(env.get(k,"false")=="false" for k in OTHERS))
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("RUNNER_OS")=="Windows" and env.get("GITHUB_REPOSITORY")==O["REPO"] and env.get("GITHUB_REF")==O["COMBINED_REF"] and env.get("GITHUB_WORKFLOW_REF")==O["REPO"]+"/"+O["WORKFLOW"]+"@"+O["COMBINED_REF"] and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_RUN_ATTEMPT")=="1" and env.get("GITHUB_SHA")==env.get("RF_EXPECTED_RECIPE_SHA") and re.fullmatch("[0-9a-f]{40}",env.get("GITHUB_SHA","")) and re.fullmatch("[0-9a-f]{40}",env.get("RF_EXPECTED_RECIPE_TREE","")) and re.fullmatch("[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID","")))
    return policy()
def source_first_policy():
    native=N["native_policy"]()
    A=runpy.run_path(str(HERE/"windows-0111-source-import-exact-acceptance.py"));F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))
    return {"schema":1,"scope":"STANDARD_NATIVE_SOURCE_FIRST_ONLY","compilePolicy":policy(),"nativePolicySha256":N["POLICY_SHA256"],"layoutRequired":True,"sameTargetOneCompile":True,"noAmbientWrappersOrAlternateBuildLayout":True,"sourceExeAllowedImports":sorted(set(native["sourceExeAllowedImports"])|{"oleacc.dll","propsys.dll","api-ms-win-crt-locale-l1-1-0.dll"}),"exactStaticImportPolicy":A["policy"](),"compositePolicySha256":F["sha"](F["canonical"](F["policy"]())),"heldThroughProduct":True,"productBuildAuthorizedByThisGate":False,"testExecutionAuthorizedByThisGate":False,"nativeLoadAuthorized":False,"releaseAuthorized":False}
def reject_ambient_source_first(env):
    # Keep exact real toolchain and canonical layout. Empty/alias keys
    # are rejected too: environment names on Windows are case-insensitive.
    forbidden={"RF_NSH_SOURCE_LIBTEST_MANIFEST_V1","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","__CARGO_DEFAULT_LIB_METADATA","CARGO_BUILD_BUILD_DIR","CARGO_UNSTABLE_BUILD_DIR_NEW_LAYOUT"}
    need(not any(k.upper() in forbidden for k in env))
def variant_module():
    return runpy.run_path(str(HERE/"windows-0111-source-test-manifest-variant.py"))
def variant_for_source(env,root,*,lineage=True,mark=None):
    if mark is not None:mark("VARIANT_SOURCE")
    V=variant_module();build=(root/V["BUILD_PATH"]).read_bytes()
    if not V["source_mode"](build,env):return None
    if lineage:
        if mark is not None:mark("VARIANT_LINEAGE")
        O["attest_source_paths"]()
    if mark is not None:mark("VARIANT_PROJECTION")
    def git(args):return subprocess.check_output(["git",*args],cwd=root,timeout=30)
    return V["verify_recipe_variant"](git,env,build,(root/V["HOST_MANIFEST"]).read_bytes())
def require_source_first_pins(prospective):
    # Every separate literal must qualify before any source/Cargo work.
    # Historical isolated diagnostic pin never authorizes the full route.
    need(SOURCE_FIRST_POLICY_SHA256 is not None and sha(canonical(prospective))==SOURCE_FIRST_POLICY_SHA256)
    A=runpy.run_path(str(HERE/"windows-0111-source-import-exact-acceptance.py"));F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))
    A["require_admission"]()
    need(A["POLICY_SHA256"]==F["STATIC_POLICY_SHA"]==A["sha"](A["canonical"](prospective["exactStaticImportPolicy"])) and F["POLICY_SHA256"] is not None and F["POLICY_SHA256"]==F["sha"](F["canonical"](F["policy"]()))==prospective["compositePolicySha256"])

def require_source_first_admission(env):
    prospective=source_first_policy()
    need(SOURCE_FIRST_POLICY_SHA256 is not None and sha(canonical(prospective))==SOURCE_FIRST_POLICY_SHA256 and env.get(MODE,"false")=="false" and env.get("RF_STANDARD_USER_NATIVE_0111")=="true" and all(env.get(k,"false")=="false" for k in OTHERS if k!="RF_STANDARD_USER_NATIVE_0111"))
    reject_ambient_source_first(env);require_source_first_pins(prospective)
    N["require_admission"](env);identity=O["hosted_identity"](env,env.get("GITHUB_SHA",""),env.get("RF_EXPECTED_RECIPE_TREE",""))
    runner=Path(env["RUNNER_TEMP"]).resolve(strict=True)
    C=runpy.run_path(str(HERE/"windows-0111-standard-user-native-caller.py"))
    raw,step=C["layout_step"]({"recipeHead":identity["recipeHeadSha"],"recipeTree":identity["recipeTree"],"runId":identity["runId"]},runner,env)
    need(type(raw) is bytes and step["receiptSha256"]==sha(raw))
    return prospective,identity,raw,step
def file_summary(path,cap):
    if not path.exists():return {"present":False,"full":False,"bytes":0,"capturedBytes":0,"sha256":None},b""
    p=M["recipe_file"](path);before=p.stat().st_size
    with p.open("rb") as f:b=f.read(cap)
    need(p.stat().st_size==before and len(b)==min(before,cap))
    return {"present":True,"full":before<=cap,"bytes":before,"capturedBytes":len(b),"sha256":sha(b)},b
def cargo_messages(raw,full):
    # Rust compiler JSON exposes error code/level. No raw message/formatted
    # private absolute span/source/command/path is ever emitted.
    need(type(raw) is bytes and len(raw)<=M["MAX_CARGO_JSON"] and type(full) is bool)
    errors=[];total=0;malformed=0;finished=[]
    for line in raw.splitlines():
        if not 0<len(line)<=1<<20:malformed+=1;continue
        try:row=M["strict_json"](line)
        except (ValueError,UnicodeError):malformed+=1;continue
        if type(row) is not dict:malformed+=1;continue
        if row.get("reason")=="build-finished":finished.append(row.get("success") if type(row.get("success")) is bool else None)
        if row.get("reason")!="compiler-message":continue
        m=row.get("message")
        if type(m) is not dict or m.get("level") not in ("error","failure-note"):continue
        total+=1
        code=m.get("code");code=code.get("code") if type(code) is dict else None
        if type(code) is not str or not re.fullmatch(r"E[0-9]{4}",code):code=None
        text=m.get("message")
        if type(text) is not str or len(text)>1<<20:
            malformed+=1;total-=1;continue
        if len(errors)<64:errors.append({"level":m["level"],"rustCode":code,"messageSha256":sha(text.encode("utf8")),"messageBytes":len(text.encode("utf8"))})
    return {"completeInput":full,"malformedLines":malformed,"errorCount":total,"errorRows":errors,"errorRowsTruncated":total>len(errors),"buildFinished":finished[:8],"buildFinishedTruncated":len(finished)>8}
def finite_stderr(raw):
    ids=sorted(set(x.decode("ascii").upper() for x in re.findall(rb"\b(?:E[0-9]{4}|LNK[0-9]{4}|C[0-9]{4})\b",raw)))
    return {"codes":ids[:64],"truncated":len(ids)>64}
def integer(x,lo=0,hi=2**63-1):return type(x) is int and lo<=x<=hi
def keys(x,names):return type(x) is dict and set(x)==set(names.split())
def digest(x):return M["digest"](x)
def validate_stream(row,cap):
    need(keys(row,"present full bytes capturedBytes sha256") and type(row["present"]) is type(row["full"]) is bool and integer(row["bytes"]) and integer(row["capturedBytes"],0,cap))
    if not row["present"]:need(row=={"present":False,"full":False,"bytes":0,"capturedBytes":0,"sha256":None})
    else:need(row["full"]==(row["bytes"]<=cap) and row["capturedBytes"]==min(row["bytes"],cap) and digest(row["sha256"]) and (row["capturedBytes"]>0 or row["sha256"]==sha(b"")))
def validate_child(row):
    need(keys(row,"cargoExit childBoundary actualTestExe cargoJson cargoStderr cargoMessages stderrDiagnostic"))
    need(row["cargoExit"] is None or integer(row["cargoExit"],0,2**32-1))
    need(row["childBoundary"] in ("cargo-start","cargo-owned-running","cargo-stream-bound","cargo-deadline","cargo-exit","test-executable-parse","cargo-call-failure","test-executable-observed","test-executable-parse-nonpass"))
    validate_stream(row["cargoJson"],M["MAX_CARGO_JSON"]);validate_stream(row["cargoStderr"],CARGO_STDERR_MAX)
    m=row["cargoMessages"];need(keys(m,"completeInput malformedLines errorCount errorRows errorRowsTruncated buildFinished buildFinishedTruncated"))
    need(m["completeInput"] is row["cargoJson"]["full"] and integer(m["malformedLines"],0,M["MAX_CARGO_JSON"]) and integer(m["errorCount"],0,M["MAX_CARGO_JSON"]) and type(m["errorRows"]) is list and len(m["errorRows"])==min(m["errorCount"],64) and m["errorRowsTruncated"] is (m["errorCount"]>64))
    for e in m["errorRows"]:
        need(keys(e,"level rustCode messageSha256 messageBytes") and e["level"] in ("error","failure-note") and (e["rustCode"] is None or type(e["rustCode"]) is str and re.fullmatch(r"E[0-9]{4}",e["rustCode"])) and digest(e["messageSha256"]) and integer(e["messageBytes"],0,4<<20))
    need(type(m["buildFinished"]) is list and len(m["buildFinished"])<=8 and all(v is None or type(v) is bool for v in m["buildFinished"]) and type(m["buildFinishedTruncated"]) is bool and (not m["buildFinishedTruncated"] or len(m["buildFinished"])==8))
    e=row["stderrDiagnostic"];need(keys(e,"codes truncated") and type(e["codes"]) is list and len(e["codes"])<=64 and all(type(v) is str and re.fullmatch(r"(?:E|LNK|C)[0-9]{4}",v) for v in e["codes"]) and e["codes"]==sorted(set(e["codes"])) and type(e["truncated"]) is bool and (not e["truncated"] or len(e["codes"])==64))
    if row["childBoundary"]=="test-executable-observed":
        need(row["cargoExit"]==0 and M["exact_meta"](row["actualTestExe"]) and row["cargoJson"]["full"] and row["cargoStderr"]["full"] and m["malformedLines"]==0 and m["errorCount"]==0 and m["buildFinished"]==[True] and not m["buildFinishedTruncated"])
    else:need(row["actualTestExe"] is None)
    return row
def validate_capture(row,body):
    need(keys(row,"rootExitCode rootIdentitySha256 jobAssigned jobTotalProcesses jobActiveProcesses stdoutEof stderrEof naturalDrain forcedTermination postCleanupActiveProcesses postCleanupTotalProcesses failedStage stdoutBytes stdoutSha256 stderrBytes stderrSha256"))
    for k in ("rootExitCode","jobTotalProcesses","jobActiveProcesses","postCleanupActiveProcesses","postCleanupTotalProcesses"):need(row[k] is None or integer(row[k],0,2**32-1))
    for k in ("jobAssigned","stdoutEof","stderrEof","naturalDrain","forcedTermination"):need(type(row[k]) is bool)
    need(row["rootIdentitySha256"] is None or digest(row["rootIdentitySha256"]))
    need(row["failedStage"] in (None,"setup","job-create","pipes","launch","assign","root-identity","resume","deadline","stdout","stderr","job-accounting"))
    need(integer(row["stdoutBytes"],0,65537) and row["stdoutBytes"]==len(body) and row["stdoutSha256"]==sha(body) and integer(row["stderrBytes"],0,65537) and digest(row["stderrSha256"]) and (row["stderrBytes"]>0 or row["stderrSha256"]==sha(b"")))
    if row["naturalDrain"]:need(row["jobAssigned"] and row["rootExitCode"] is not None and digest(row["rootIdentitySha256"]) and integer(row["jobTotalProcesses"],1,2**32-1) and row["jobActiveProcesses"]==0 and row["stdoutEof"] and row["stderrEof"] and not row["forcedTermination"] and row["failedStage"] is None)
    return row
VARIANT_CHILD_FAILURE_STAGES=("ADMISSION","ROOT_CARGO_PATH","WORK_TARGET_CARGO_PIN","LOCK_PIN","ACTUAL_CARGO_PIN","VARIANT_SOURCE","VARIANT_LINEAGE","VARIANT_PROJECTION","VARIANT_REQUIRED","CARGO_CANONICAL_BASENAME","CHILD_ENV","OUTPUT_DIRECTORY","RESULT_FINALIZATION")
def child_failure_receipt(stage):
    need(type(stage) is str and stage in VARIANT_CHILD_FAILURE_STAGES)
    return {"scope":"ORDINARY_SOURCE_VARIANT_CHILD_FAILURE_ONLY","stage":stage,"qualificationAuthority":False}
def variant_child_requested(env,build_raw):
    # The old ordinary listing role can use these same flags. Require the
    # independently reviewed raw variant source too, never mode flags alone.
    return all(env.get(k)=="true" for k in ("RF_STANDARD_USER_NATIVE_0111","RF_SOURCE_LISTING_ONLY_0111","RF_SOURCE_ORDINARY_MAPPING_ONLY_0111")) and type(build_raw) is bytes and len(build_raw)==4384 and sha(build_raw)=="a6445b6a89b39ff749c08af18ea9aa2707d17b742db8c88ad6fd0bd85b030e0e"
def variant_child_entry(argv):
    # Only the already selected ordinary variant uses this separate diagnostic.
    # It never turns a failed child into a successful compile receipt.
    phase=["ADMISSION"]
    try:
        return child(*argv,standard=True,mark=lambda stage:phase.__setitem__(0,stage))
    except Exception:
        return child_failure_receipt(phase[0]),2
def post_job_readback(obs,body,work,*,variant=False):
    # Diagnose even a missing/malformed child result. Actual owned Job
    # natural zero or explicit owned failure cleanup with actual zero is
    # required before reading the private raw files. Neither failure cleanup
    # nor a raw stream observation grants compile success.
    validate_capture(obs,body)
    drain="NATURAL" if obs["naturalDrain"] else ("CONTROLLED_FAILURE_CLEANUP" if obs["jobAssigned"] and obs["forcedTermination"] and obs["postCleanupActiveProcesses"]==0 and integer(obs["postCleanupTotalProcesses"],1,2**32-1) else None)
    result={"drain":drain,"childResultStatus":"ABSENT" if not body else "UNVERIFIED","streams":None,"childStreamMatch":None}
    if drain is None:return result,None
    child=None
    if body:
        try:
            candidate=M["strict_json"](body);need(body==canonical(candidate))
            if variant is True and drain=="NATURAL" and obs["rootExitCode"]==2 and obs["stderrBytes"]==0 and type(candidate) is dict and candidate.get("scope")=="ORDINARY_SOURCE_VARIANT_CHILD_FAILURE_ONLY":
                need(candidate==child_failure_receipt(candidate.get("stage")) and candidate.get("qualificationAuthority") is False)
                result["childResultStatus"]="VARIANT_CHILD_FAILURE";result["childFailureDiagnostic"]=candidate
            else:child=validate_child(candidate);result["childResultStatus"]="VALID"
        except (OSError,ValueError,UnicodeError,TypeError,KeyError):result["childResultStatus"]="INVALID"
    try:
        a,raw=file_summary(work/"source-native-compile/cargo-json.log",M["MAX_CARGO_JSON"]); b,err=file_summary(work/"source-native-compile/cargo-stderr.log",CARGO_STDERR_MAX)
        result["streams"]={"cargoJson":a,"cargoStderr":b,"cargoMessages":cargo_messages(raw,a["full"]),"stderrDiagnostic":finite_stderr(err)}
        if child is not None:
            result["childStreamMatch"]=all(child[k]==v for k,v in result["streams"].items())
    except (OSError,ValueError,UnicodeError,TypeError,KeyError):
        return result,None
    return result,child if result["childStreamMatch"] is True else None
def canonical_variant_cargo(cargo,expected):
    # The already pinned parent-hold path may carry the literal PATHEXT
    # suffix .EXE from shutil.which("cargo"). Only that basename spelling
    # may change; never normalize arbitrary components or accept aliases.
    cargo=M["recipe_file"](cargo)
    need(cargo.name in ("cargo.exe","cargo.EXE") and M["file_meta"](cargo)==expected)
    resolved=cargo.resolve(strict=True)
    canonical_path=M["recipe_file"](cargo.with_name("cargo.exe"))
    need(resolved.name=="cargo.exe" and canonical_path.name=="cargo.exe" and resolved==canonical_path and cargo.samefile(canonical_path) and resolved.samefile(canonical_path))
    need(M["file_meta"](canonical_path)==expected and M["file_meta"](cargo)==expected)
    return canonical_path
def cargo_child_plan(env,cargo,argv,variant):
    reject_ambient_source_first(env) if variant is not None else need(not any(k.upper()=="RF_NSH_SOURCE_LIBTEST_MANIFEST_V1" for k in env))
    child_env=dict(env)
    if variant is not None:child_env=variant_module()["child_environment"](child_env,str(cargo),list(map(str,argv)),variant)
    return argv,child_env
def child(root,work,cargo,*,standard=False,mark=None):
    if mark is not None:mark("ADMISSION")
    p=require_source_first_admission(os.environ)[0]["compilePolicy"] if standard else require_admission(os.environ)
    if mark is not None:mark("ROOT_CARGO_PATH")
    root=Path(root);work=Path(work);cargo=M["recipe_file"](Path(cargo))
    prefix="nsh-0111-producer-" if standard else "nsh-0111-source-compile-diagnostic-"
    if mark is not None:mark("WORK_TARGET_CARGO_PIN")
    need(work==Path(os.environ["RUNNER_TEMP"]).resolve()/(prefix+os.environ["GITHUB_RUN_ID"]) and root==ROOT and Path(os.environ["CARGO_TARGET_DIR"])==work/"cargo" and M["file_meta"](cargo)=={"sha256":p["toolPins"]["cargoProxy"]["sha256"],"bytes":p["toolPins"]["cargoProxy"]["size"]})
    if mark is not None:mark("LOCK_PIN")
    need(sha((root/"Cargo.lock").read_bytes().replace(b"\r\n",b"\n"))==M["LOCK"])
    if mark is not None:mark("ACTUAL_CARGO_PIN")
    actual=M["recipe_file"](Path(os.environ["RUSTC"]).parent/"cargo.exe");need(M["file_meta"](actual)=={"sha256":p["toolPins"]["cargoActual"]["sha256"],"bytes":p["toolPins"]["cargoActual"]["size"]})
    variant=variant_for_source(dict(os.environ),root) if mark is None else variant_for_source(dict(os.environ),root,mark=mark)
    if mark is not None:
        mark("VARIANT_REQUIRED");need(variant is not None)
    need(standard or variant is None)
    if variant is not None:
        if mark is not None:mark("CARGO_CANONICAL_BASENAME")
        cargo=canonical_variant_cargo(cargo,{"sha256":p["toolPins"]["cargoProxy"]["sha256"],"bytes":p["toolPins"]["cargoProxy"]["size"]})
    if mark is not None:mark("CHILD_ENV")
    argv,child_env=cargo_child_plan(os.environ,cargo,M["source_commands"](cargo),variant)
    if mark is not None:mark("OUTPUT_DIRECTORY")
    stage=work/"source-native-compile";stage.mkdir(exist_ok=False);stdout=stage/"cargo-json.log";stderr=stage/"cargo-stderr.log"
    if mark is not None:mark("RESULT_FINALIZATION")
    result={"cargoExit":None,"childBoundary":"cargo-start","actualTestExe":None}
    try:
        with stdout.open("xb") as out,stderr.open("xb") as err:
            proc=subprocess.Popen(argv,cwd=root,env=child_env,stdout=out,stderr=err)
            result["childBoundary"]="cargo-owned-running";deadline=time.monotonic()+p["cargoChildSeconds"]
            while proc.poll() is None:
                if stdout.stat().st_size>M["MAX_CARGO_JSON"] or stderr.stat().st_size>CARGO_STDERR_MAX:result["childBoundary"]="cargo-stream-bound";break
                if time.monotonic()>=deadline:result["childBoundary"]="cargo-deadline";break
                time.sleep(.2)
            if proc.poll() is not None:
                result["cargoExit"]=int(proc.returncode);result["childBoundary"]="cargo-exit" if proc.returncode else "test-executable-parse"
    except (OSError,ValueError,subprocess.SubprocessError):result["childBoundary"]="cargo-call-failure"
    a,raw=file_summary(stdout,M["MAX_CARGO_JSON"]);b,err=file_summary(stderr,CARGO_STDERR_MAX)
    result.update(cargoJson=a,cargoStderr=b,cargoMessages=cargo_messages(raw,a["full"]),stderrDiagnostic=finite_stderr(err))
    if result["childBoundary"]=="test-executable-parse" and a["full"] and b["full"]:
        try:
            exe=M["parse_cargo_test_artifact"](raw,root,work/"cargo")
            result["actualTestExe"]=M["file_meta"](exe);result["childBoundary"]="test-executable-observed"
        except (OSError,ValueError,KeyError):result["childBoundary"]="test-executable-parse-nonpass"
    validate_child(result)
    return result,0 if result["childBoundary"]=="test-executable-observed" else 2
# Fixed public source-controlled failure vocabulary only. Do not retain
# arbitrary exception messages (they may contain private runner paths).
POSTFLIGHT_REASONS={
    "held-path-changed":"HELD_PATH_CHANGED","held-identity-changed":"HELD_IDENTITY_CHANGED",
    "held-close":"HELD_CLOSE","held-open":"HELD_OPEN","noncanonical-path":"NONCANONICAL_PATH",
    "held-file-size":"HELD_FILE_SIZE","held-file-read":"HELD_FILE_READ","file-identity":"FILE_IDENTITY",
    "test PE bounds":"PE_BOUNDS","test PE DOS":"PE_DOS","test PE signature":"PE_SIGNATURE",
    "test PE executable architecture":"PE_ARCHITECTURE","test PE section bytes":"PE_SECTION_BYTES",
    "test PE import RVA":"PE_IMPORT_RVA","test PE delay/import inventory bound":"PE_DELAY_IMPORT_BOUND",
    "test PE import name cap":"PE_IMPORT_NAME_CAP","test PE duplicate or candidate DLL import":"PE_DUPLICATE_OR_CANDIDATE_IMPORT",
    "test PE import termination":"PE_IMPORT_TERMINATION",
    "test PE invalid DLL import name":"PE_INVALID_NAME","test PE candidate DLL import":"PE_CANDIDATE_IMPORT","test PE duplicate DLL import name":"PE_DUPLICATE_NAME",
    "source test executable target/profile differs":"ARTIFACT_TARGET_PROFILE",
    "source test executable path differs":"ARTIFACT_PATH",
    "source compilation did not produce unique reviewed executable":"ARTIFACT_UNIQUE_REQUIRED",
    "SOURCE_COMPILE_DIAGNOSTIC_NONPASS":"EXACT_PREDICATE_NONPASS"}
def finite_failure(exc):
    if isinstance(exc,ValueError) and len(exc.args)==1 and type(exc.args[0]) is str and exc.args[0] in POSTFLIGHT_REASONS:return POSTFLIGHT_REASONS[exc.args[0]]
    if isinstance(exc,subprocess.SubprocessError):return "COMMAND_OR_TIMEOUT"
    if isinstance(exc,OSError):return "OS_ERROR"
    if isinstance(exc,KeyError):return "MISSING_FIELD"
    if isinstance(exc,RuntimeError):return "RUNTIME_ERROR"
    return "UNCLASSIFIED_VALIDATION"
def final_source_postflight(receipt,work,source,target,api,F,*,allowed_imports=None,exact_alias=False,variant=None,env=None):
    # Separate current validated compile result from independently checked
    # PE and final source. Each stage is set before the operation and only
    # a successfully returned operation marks its own completion.
    progress=receipt["postCompileProgress"]
    receipt["failedStage"]="source-compile-retained-stream-recheck"
    a,raw=file_summary(work/"source-native-compile/cargo-json.log",M["MAX_CARGO_JSON"])
    b,err=file_summary(work/"source-native-compile/cargo-stderr.log",CARGO_STDERR_MAX)
    need(a==receipt["compile"]["cargoJson"] and b==receipt["compile"]["cargoStderr"] and cargo_messages(raw,a["full"])==receipt["compile"]["cargoMessages"] and finite_stderr(err)==receipt["compile"]["stderrDiagnostic"])
    progress["retainedStreamsRechecked"]=True
    receipt["failedStage"]="source-compile-artifact-reparse"
    exe=M["parse_cargo_test_artifact"](raw,source,target)
    progress["artifactReparsed"]=True;receipt["failedStage"]="source-compile-executable-hold"
    with F["held_identity"](api,exe,limit=M["MAX_EXE"]) as h:
        need(h["meta"]==receipt["compile"]["actualTestExe"])
        progress["executableHeld"]=True;receipt["failedStage"]="source-compile-executable-pe"
        descriptor_observation={}
        progress["peDescriptorDiagnostic"]=descriptor_observation
        report_vocabulary=allowed_imports if allowed_imports is not None else N["native_policy"]()["sourceExeAllowedImports"]
        raw_pe=b"".join(h["chunks"]());need({"sha256":sha(raw_pe),"bytes":len(raw_pe)}==h["meta"])
        if variant is not None:
            receipt["failedStage"]="source-test-variant-static-manifest"
            V=variant_module()
            def guard():need(variant_for_source(env,source,lineage=False)==variant)
            receipt["staticManifestProjection"]=V["held_projection"](api,F,guard,raw,source,target,h,raw_pe,receipt["compile"]["actualTestExe"],(HERE/"windows-0111-source-comctl-provenance.py").read_bytes(),variant["variant"])
            receipt["failedStage"]="source-compile-executable-pe"
        if exact_alias:
            # Retain original diagnostic vocabulary and full strict classification;
            # the new exact route is never the old diagnostic's success path.
            A=runpy.run_path(str(HERE/"windows-0111-source-import-exact-acceptance.py"))
            diag,proof,observation,imports=A["current_details"](raw_pe,N["native_policy"]()["sourceExeAllowedImports"],h["meta"]["sha256"],progress=progress)
            progress["peDescriptorDiagnostic"]=diag;progress["peThunkProof"]=proof;progress["exactImportObservation"]=observation
        else:
            try:imports=M["source_exe_imports"](raw_pe,diagnostic=descriptor_observation,allowed_imports=report_vocabulary)
            finally:
                structure=runpy.run_path(str(HERE/"windows-0111-source-pe-structural-proof.py"))
                progress["peThunkProof"]=structure["observe"](raw_pe,descriptor_observation)
        progress["peImports"]={"count":len(imports),"canonicalSha256":sha(canonical(imports))}
        if allowed_imports is not None:
            receipt["failedStage"]="source-compile-executable-import-policy"
            need(type(allowed_imports) is list and allowed_imports==sorted(set(allowed_imports)) and set(imports)<=set(allowed_imports))
        receipt["failedStage"]="source-compile-executable-rehash"
        need(M["file_meta"](exe)==h["meta"]);progress["executableRehashed"]=True;physical=h["identity"]
        receipt["failedStage"]="source-compile-executable-release"
    progress["executableReleased"]=True;receipt["failedStage"]="source-compile-final-lineage"
    O["attest_source_paths"]();progress["finalLineageVerified"]=True
    receipt["failedStage"]=None;receipt["status"]="ACTUAL_SOURCE_COMPILE_ONLY_REVIEW_REQUIRED"
    return exe,physical,imports
def progress_template():
    return {"heldInputsReleased":False,"captureQualified":False,"retainedStreamsRechecked":False,"artifactReparsed":False,"executableHeld":False,"peImports":None,"peDescriptorDiagnostic":None,"peThunkProof":None,"executableRehashed":False,"executableReleased":False,"finalLineageVerified":False}
def qualify_compile(obs,row):
    need(row is not None and obs["rootExitCode"]==0 and obs["naturalDrain"] is True and obs["forcedTermination"] is False and obs["jobActiveProcesses"]==0 and obs["stdoutEof"] is obs["stderrEof"] is True and obs["stderrBytes"]==0 and row["childBoundary"]=="test-executable-observed" and row["cargoExit"]==0 and M["exact_meta"](row["actualTestExe"]))
class HeldSourceFirst:
    def __init__(self,receipt,exe,physical,imports,hold,ancestors,api,F,receipt_path):
        self.receipt=receipt;self.exe=exe;self.physical=physical;self.imports=tuple(imports);self.hold=hold;self.ancestors=tuple(ancestors);self.api=api;self.F=F;self.receipt_path=receipt_path
    def verify(self,plan,root,target,work,env):
        # Same in-memory live held file and current immutable receipt, not
        # a path or metadata-only substitute from another invocation.
        approved,identity,layout,step=require_source_first_admission(env)
        need(all(self.receipt[k]==identity[k] for k in ("recipeHeadSha","recipeTree","runId","runAttempt")) and self.receipt["layoutReceiptSha256"]==sha(layout) and self.receipt["layoutStepSha256"]==sha(canonical(step)))
        if self.receipt["schema"]==3:
            variant=variant_for_source(env,root,lineage=False)
            need(variant is not None);validate_source_first_receipt(self.receipt,plan,variant=variant)
        else:
            need(self.receipt["schema"]==2);validate_source_first_receipt(self.receipt,plan)
        need(self.receipt_path==work/"standard-source-first.json" and self.receipt_path.read_bytes()==canonical(self.receipt))
        return self._verify_live(root,target,work)
    def _verify_live(self,root,target,work):
        need(self.exe.is_relative_to(target) and M["recipe_file"](self.exe)==self.exe and root==ROOT)
        expected_dirs=tuple(p for p in self.exe.parents if p.is_relative_to(work))
        need(tuple(h["path"] for h in self.ancestors)==tuple(reversed(expected_dirs)))
        for h in self.ancestors:
            need(self.F["canonical"](h["path"])==h["path"] and self.api.file_identity(h["handle"],True)[:3]==h["identity"][:3])
        actual=self.api.file_identity(self.hold["handle"],False)
        need(actual==self.physical==self.hold["identity"] and self.hold["path"]==self.exe and self.hold["meta"]==self.receipt["compile"]["actualTestExe"] and M["file_meta"](self.exe)==self.hold["meta"])
        digest=hashlib.sha256();size=0
        for part in self.hold["chunks"]():digest.update(part);size+=len(part)
        need({"sha256":digest.hexdigest(),"bytes":size}==self.hold["meta"] and sha(canonical(list(self.imports)))==self.receipt["postCompileProgress"]["peImports"]["canonicalSha256"])
        return self.exe,self.receipt,list(self.imports)
def validate_source_first_receipt(row,plan,*,variant=None):
    # Pure consumer validator for the separate source-first evidence.
    expected=source_first_policy();need(SOURCE_FIRST_POLICY_SHA256 is not None and sha(canonical(expected))==SOURCE_FIRST_POLICY_SHA256)
    expected_keys="schema scope repository recipeRef recipeHeadSha recipeTree validatedSourceRevision validatedSourceTree sourceRunId sourceRunAttempt combinedSourceRevision combinedSourceTree combinedResolverReceiptSha256 cargoLockSha256 workflowPath runId runAttempt status failedStage policySha256 sourceFirstPolicySha256 toolchain graphSha256 layoutReceiptSha256 layoutStepSha256 pkgid capture postJobReadback compile failureReason postCompileProgress liveHoldEstablishedForProduct productBuildAuthorized nativeLoadAuthorized testExecutionAuthorized releaseAuthorized"
    if variant is not None:
        V=variant_module();expected_variant=V["variant_receipt"](variant["recipeHead"],variant["recipeTree"])
        need(canonical(variant["variant"])==canonical(expected_variant) and variant["qualificationAuthority"] is False)
        V["validate_typed_receipt"](row,{k:row[k] for k in ("recipeHeadSha","recipeTree")},row["compile"]["actualTestExe"])
        need(canonical(row["sourceTestVariant"])==canonical(expected_variant))
        expected_keys=expected_keys.replace("combinedSourceRevision combinedSourceTree","baseCombinedSourceRevision baseCombinedSourceTree")+" sourceTestVariant staticManifestProjection liveHoldEstablishedForSourceListing"
    need(keys(row,expected_keys))
    H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"));need(H["stable_toolchain_projection"](row["toolchain"])==expected["compilePolicy"]["stableToolchain"])
    need(type(row["schema"]) is int and row["schema"] in ((1,2) if variant is None else (3,)) and row["scope"]==("STANDARD_NATIVE_SOURCE_FIRST_ONLY" if variant is None else "ORDINARY_SOURCE_TEST_VARIANT_FIRST_ONLY") and row["status"]==("ACTUAL_SOURCE_COMPILE_ONLY_REVIEW_REQUIRED" if variant is None else "ACTUAL_SOURCE_TEST_VARIANT_COMPILE_ONLY_REVIEW_REQUIRED") and row["failedStage"] is None and row["failureReason"] is None and row["sourceFirstPolicySha256"]==SOURCE_FIRST_POLICY_SHA256 and row["policySha256"]==POLICY_SHA256)
    c=plan["currentSameRun"];p=c["candidatePlan"]
    need(row["repository"]==O["REPO"] and row["recipeRef"]==O["COMBINED_REF"] and row["workflowPath"]==O["WORKFLOW"] and row["combinedSourceRevision" if variant is None else "baseCombinedSourceRevision"]==p["source"]==M["SOURCE"] and row["combinedSourceTree" if variant is None else "baseCombinedSourceTree"]==p["tree"]==M["TREE"] and row["cargoLockSha256"]==p["lockSha256"]==M["LOCK"] and row["combinedResolverReceiptSha256"]==O["COMBINED_RESOLVER"] and row["validatedSourceRevision"]==O["SOURCE"] and row["validatedSourceTree"]==O["SOURCE_TREE"] and row["sourceRunId"]==52571014046 and row["sourceRunAttempt"]==1)
    need(row["recipeHeadSha"]==p["recipeHead"] and row["recipeTree"]==p["recipeTree"] and row["runId"]==p["runId"] and row["graphSha256"]==c["exactGraphSha256"] and row["layoutReceiptSha256"]==c["currentLayoutReceiptSha256"] and row["layoutStepSha256"]==c["currentLayoutExternalStepSha256"] and type(row["runAttempt"]) is int and row["runAttempt"]==1 and integer(row["runId"],1))
    need(all(row[k] is False for k in ("productBuildAuthorized","nativeLoadAuthorized","testExecutionAuthorized","releaseAuthorized")) and (row["liveHoldEstablishedForProduct"] is True if variant is None else row["liveHoldEstablishedForProduct"] is False and row["liveHoldEstablishedForSourceListing"] is True))
    child=validate_child(row["compile"]);validate_capture(row["capture"],canonical(child));qualify_compile(row["capture"],child)
    readback=row["postJobReadback"];need(keys(readback,"drain childResultStatus streams childStreamMatch") and readback["drain"]=="NATURAL" and readback["childResultStatus"]=="VALID" and readback["childStreamMatch"] is True and readback["streams"]=={k:child[k] for k in ("cargoJson","cargoStderr","cargoMessages","stderrDiagnostic")})
    progress=row["postCompileProgress"]
    if row["schema"] in (2,3):
        A=runpy.run_path(str(HERE/"windows-0111-source-import-exact-acceptance.py"))
        need(set(progress)==set(progress_template())|{"exactImportObservation"} and all(progress[k] is True for k in progress_template() if k not in ("peImports","peDescriptorDiagnostic","peThunkProof")))
        observed=A["validate_current"](progress["peDescriptorDiagnostic"],progress["peThunkProof"],progress["exactImportObservation"],child["actualTestExe"]["sha256"])
        need(progress["peImports"]=={"count":len(observed),"canonicalSha256":sha(canonical(observed))} and set(observed)<=set(expected["sourceExeAllowedImports"]))
    else:
        progress=row["postCompileProgress"];need(set(progress)==set(progress_template()) and all(progress[k] is True for k in progress if k not in ("peImports","peDescriptorDiagnostic","peThunkProof")) and keys(progress["peImports"],"count canonicalSha256") and integer(progress["peImports"]["count"],1,512) and digest(progress["peImports"]["canonicalSha256"]))
        diag=progress["peDescriptorDiagnostic"];need(keys(diag,"rows terminated firstFailure") and diag["terminated"] is True and diag["firstFailure"] is None and type(diag["rows"]) is list and len(diag["rows"])==progress["peImports"]["count"])
        allowed=N["native_policy"]()["sourceExeAllowedImports"];observed=[]
        for i,r in enumerate(diag["rows"]):
            need(keys(r,"descriptorIndex nameBytes nameSha256 knownAllowedName classification duplicateOf lookupRva timeDateStamp forwarderChain nameRva addressRva") and type(r["descriptorIndex"]) is int and r["descriptorIndex"]==i and integer(r["nameBytes"],1,250) and digest(r["nameSha256"]) and r["classification"]=="KNOWN_ALLOWED" and r["duplicateOf"] is None and r["knownAllowedName"] in allowed and all(integer(r[k],0,2**32-1) for k in ("lookupRva","timeDateStamp","forwarderChain","nameRva","addressRva")))
            observed.append(r["knownAllowedName"])
        need(len(observed)==len(set(observed)) and sha(canonical(sorted(observed)))==progress["peImports"]["canonicalSha256"])
    need(keys(row["pkgid"],"combinedSha256 combinedBytes form") and digest(row["pkgid"]["combinedSha256"]) and integer(row["pkgid"]["combinedBytes"],1,4096) and row["pkgid"]["form"] in ("COMPACT_VERSION","EXACT_NAMED_VERSION"))
    return row
@contextmanager
def held_variant_source_first(F,env,work,api):
    # Source-listing only; product-root-route.held_source_first remains
    # byte-identical and still requires its independent historical schema 2.
    rp=work/"standard-source-first.json";gp=work/"evidence"/"cargo-review.json"
    with F["held_parents"](api,[rp,gp]),F["held_identity"](api,rp,limit=256<<10) as rh,F["held_identity"](api,gp,limit=O["MAX_JSON"]) as gh:
        def inspect_current():
            _,identity,layout,step=require_source_first_admission(env)
            variant=variant_for_source(env,ROOT,lineage=False);need(variant is not None)
            raw=b"".join(rh["chunks"]());graph_raw=b"".join(gh["chunks"]());row=M["strict_json"](raw)
            need(raw==canonical(row) and rh["meta"]=={"bytes":len(raw),"sha256":sha(raw)} and gh["meta"]=={"bytes":len(graph_raw),"sha256":sha(graph_raw)})
            graph=O["exact_json"](graph_raw)
            need(graph["sourceRevision"]==identity["recipeHeadSha"] and graph["sourceTree"]==identity["recipeTree"] and graph["cargoLockSha256"]==M["LOCK"])
            M["verify_graph"](graph_raw,{"cargoReviewSha256":sha(graph_raw)})
            binding={"currentSameRun":{"candidatePlan":{"recipeHead":identity["recipeHeadSha"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"source":M["SOURCE"],"tree":M["TREE"],"lockSha256":M["LOCK"]},"exactGraphSha256":sha(graph_raw),"currentLayoutReceiptSha256":sha(layout),"currentLayoutExternalStepSha256":sha(canonical(step))}}
            validate_source_first_receipt(row,binding,variant=variant)
            proof={"receiptSha256":sha(raw),"graphSha256":sha(graph_raw),"layoutReceiptSha256":sha(layout),"layoutStepSha256":sha(canonical(step)),"recipeHead":identity["recipeHeadSha"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"runAttempt":identity["runAttempt"]}
            return {"binding":binding,"proof":proof,"receipt":row,"graph":graph}
        result=inspect_current();frozen=canonical(result)
        yield result
        need(canonical(result)==frozen and canonical(inspect_current())==frozen)

def run_source_first(identity,root,work,target,env,tool_paths,toolchain_observation,graph_path,layout_raw,layout_step,lease_stack):
    # The observer already owns current native-layout and graph/toolchain
    # receipts, but validates each again before one exact source-only compile.
    p,actual,raw,step=require_source_first_admission(env);cp=p["compilePolicy"];variant=variant_for_source(env,root)
    need(actual==identity and raw==layout_raw and step==layout_step and env["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"]==str(tool_paths["link.exe"]) and root==ROOT and target==work/"cargo" and Path(env["CARGO_TARGET_DIR"])==target and work==Path(env["RUNNER_TEMP"]).resolve()/f"nsh-0111-producer-{identity['runId']}")
    H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"));need(H["stable_toolchain_projection"](toolchain_observation)==cp["stableToolchain"])
    receipt={"schema":2,"scope":"STANDARD_NATIVE_SOURCE_FIRST_ONLY",**identity,"status":"NONPASS","failedStage":"source-first-current-graph","policySha256":POLICY_SHA256,"sourceFirstPolicySha256":SOURCE_FIRST_POLICY_SHA256,"toolchain":toolchain_observation,"graphSha256":None,"layoutReceiptSha256":sha(raw),"layoutStepSha256":sha(canonical(step)),"pkgid":None,"capture":None,"postJobReadback":None,"compile":None,"failureReason":None,"postCompileProgress":progress_template(),"liveHoldEstablishedForProduct":False,"productBuildAuthorized":False,"nativeLoadAuthorized":False,"testExecutionAuthorized":False,"releaseAuthorized":False}
    if variant is not None:
        receipt.update(schema=3,scope="ORDINARY_SOURCE_TEST_VARIANT_FIRST_ONLY",sourceTestVariant=variant["variant"],baseCombinedSourceRevision=receipt.pop("combinedSourceRevision"),baseCombinedSourceTree=receipt.pop("combinedSourceTree"),staticManifestProjection=None,liveHoldEstablishedForSourceListing=False)
    F=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"));api=F["api_scope"]();C=runpy.run_path(str(HERE/"windows-0111-source-compile-diagnostic-capture.py"));lease=None
    try:
        graph_raw=O["ordinary"](graph_path,O["MAX_JSON"]);graph=O["exact_json"](graph_raw);need(graph["sourceRevision"]==identity["recipeHeadSha"] and graph["sourceTree"]==identity["recipeTree"] and graph["cargoLockSha256"]==M["LOCK"]);M["verify_graph"](graph_raw,{"cargoReviewSha256":sha(graph_raw)});receipt["graphSha256"]=sha(graph_raw)
        receipt["failedStage"]="source-first-held-tools"
        cargo=M["recipe_file"](Path(shutil.which("cargo",path=env["PATH"])));python=M["recipe_file"](Path(sys.executable));rust=M["recipe_file"](Path(env["RUSTC"]));exact={"cargoProxy":cargo,"cargoActual":M["recipe_file"](rust.parent/"cargo.exe"),"python":python,"rustc":rust,**tool_paths};need(set(exact)==set(cp["toolPins"]))
        with ExitStack() as held:
            for role,fp in exact.items():
                h=held.enter_context(F["held_identity"](api,fp,limit=64<<20));need(h["meta"]=={"sha256":cp["toolPins"][role]["sha256"],"bytes":cp["toolPins"][role]["size"]})
            for fp in (HERE/"windows-0111-source-compile-diagnostic.py",HERE/"windows-0111-source-compile-diagnostic-capture.py",HERE/"windows-0111-same-run-native.py",graph_path,ROOT/"Cargo.lock"):
                h=held.enter_context(F["held_identity"](api,fp,limit=4<<20));need(h["meta"]["sha256"]==sha(fp.read_bytes()))
            if variant is not None:
                for fp in (HERE/"windows-0111-source-test-manifest-variant.py",HERE/"windows-0111-source-comctl-provenance.py",ROOT/variant_module()["BUILD_PATH"],ROOT/variant_module()["HOST_MANIFEST"]):
                    held.enter_context(F["held_identity"](api,fp,limit=1<<20))
                need(variant_for_source(env,root)==variant)
            receipt["failedStage"]="source-first-cargo-pkgid"
            pkg=work/"source-first-pkgid.log";b=T["bounded_command"]([cargo,"pkgid","--offline","--locked","-p","nsh-platform-windows"],ROOT,env,pkg,4096,30);value=b.decode("utf8").strip();need(M["source_package_id"](value,ROOT));receipt["pkgid"]={"combinedSha256":sha(b),"combinedBytes":len(b),"form":"COMPACT_VERSION" if value.endswith("#0.11.1") else "EXACT_NAMED_VERSION"}
            receipt["failedStage"]="source-first-owned-compile"
            obs,body=C["capture_source_diagnostic"]([str(python),"-I","-S","-B",str(HERE/"windows-0111-source-compile-diagnostic.py"),"--standard-child",str(ROOT),str(work),str(cargo)],work,env)
            receipt["capture"]=validate_capture(obs,body);receipt["postJobReadback"],receipt["compile"]=post_job_readback(obs,body,work,variant=variant is not None)
            receipt["failedStage"]="source-compile-held-input-release"
        receipt["postCompileProgress"]["heldInputsReleased"]=True;receipt["failedStage"]="source-compile-capture-qualification"
        qualify_compile(obs,receipt["compile"]);receipt["postCompileProgress"]["captureQualified"]=True
        exe,physical,imports=final_source_postflight(receipt,work,root,target,api,F,allowed_imports=p["sourceExeAllowedImports"],exact_alias=True,variant=variant,env=env)
        receipt["status"]="NONPASS";receipt["failedStage"]="source-first-live-executable-hold"
        ancestors=[lease_stack.enter_context(F["held_identity"](api,path,directory=True)) for path in reversed(tuple(p for p in exe.parents if p.is_relative_to(work)))]
        need(ancestors and ancestors[0]["path"]==work)
        h=lease_stack.enter_context(F["held_identity"](api,exe,limit=M["MAX_EXE"]));need(h["identity"]==physical and h["meta"]==receipt["compile"]["actualTestExe"])
        receipt["liveHoldEstablishedForProduct"]=variant is None
        if variant is not None:receipt["liveHoldEstablishedForSourceListing"]=True
        lease=HeldSourceFirst(receipt,exe,physical,imports,h,ancestors,api,F,work/"standard-source-first.json")
        receipt["failedStage"]="source-first-live-executable-recheck";lease._verify_live(root,target,work)
        receipt["status"]="ACTUAL_SOURCE_COMPILE_ONLY_REVIEW_REQUIRED" if variant is None else "ACTUAL_SOURCE_TEST_VARIANT_COMPILE_ONLY_REVIEW_REQUIRED";receipt["failedStage"]=None
        # Validate against current observed source/layout/graph identity,
        # not a fabricated product plan. The later real plan must agree.
        binding={"currentSameRun":{"candidatePlan":{"recipeHead":identity["recipeHeadSha"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"source":M["SOURCE"],"tree":M["TREE"],"lockSha256":M["LOCK"]},"exactGraphSha256":receipt["graphSha256"],"currentLayoutReceiptSha256":sha(raw),"currentLayoutExternalStepSha256":sha(canonical(step))}}
        try:
            if variant is None:validate_source_first_receipt(receipt,binding)
            else:validate_source_first_receipt(receipt,binding,variant=variant)
        except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError):
            receipt["failedStage"]="source-first-receipt-validation";raise
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        receipt["failureReason"]=finite_failure(exc);receipt["status"]="NONPASS";lease=None
    paths=runpy.run_path(str(HERE/"windows-desktop-source-paths.py"));body=canonical(receipt);need(0<len(body)<=256<<10);paths["require_no_private_paths"](body)
    with (work/"standard-source-first.json").open("xb") as f:f.write(body)
    need((work/"standard-source-first.json").read_bytes()==body)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a",encoding="ascii",newline="\n") as f:f.write("source_first_evidence_ready=true\nrun_id="+str(identity["runId"])+"\n")
    need(lease is not None and receipt["status"]==("ACTUAL_SOURCE_COMPILE_ONLY_REVIEW_REQUIRED" if variant is None else "ACTUAL_SOURCE_TEST_VARIANT_COMPILE_ONLY_REVIEW_REQUIRED"))
    return lease
def parent():
    p=require_admission(os.environ);need(os.name=="nt")
    head=O["run"](["git","rev-parse","HEAD"]);tree=O["run"](["git","rev-parse","HEAD^{tree}"]);identity=O["hosted_identity"](os.environ,head,tree);O["attest_source_paths"]()
    runner=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True);work=runner/f"nsh-0111-source-compile-diagnostic-{identity['runId']}";home=runner/"nsh-desktop-cargo";need(not work.exists() and not home.exists());work.mkdir();home.mkdir();temp=work/"temp";temp.mkdir();target=work/"cargo"
    env=dict(os.environ,CARGO_HOME=str(home),CARGO_TARGET_DIR=str(target),RUSTUP_TOOLCHAIN=f"{M['RUST']}-{M['TARGET']}",CARGO_INCREMENTAL="0",NSH_CHANNEL="stable",TEMP=str(temp),TMP=str(temp))
    for k in ("RUSTFLAGS","CFLAGS","CL","CARGO_ENCODED_RUSTFLAGS","CARGO_BUILD_TARGET","CARGO_PROFILE_RELEASE_LTO","CARGO_PROFILE_RELEASE_CODEGEN_UNITS"):env.pop(k,None)
    paths=runpy.run_path(str(HERE/"windows-desktop-source-paths.py"));paths["checked_hosted_paths"](env,ROOT,work)
    rm,cm=paths["mapping_arguments"]([(work,"/build/nsh-win-desktop"),(home,"/build/cargo"),(Path.home(),"/build/host"),(runner,"/build/runner"),(ROOT,"/build/recipe")])
    env["CARGO_ENCODED_RUSTFLAGS"]="\x1f".join(rm+["-C","link-arg=/PDBALTPATH:nsh_platform_windows.pdb","-C","link-arg=/Brepro"]);env["CL"]=" ".join(cm);env["CC_ENABLE_DEBUG_OUTPUT"]="1"
    receipt={"schema":1,"scope":"HOSTED_SOURCE_TEST_COMPILE_ONLY",**identity,"status":"NONPASS","failedStage":"toolchain","policySha256":POLICY_SHA256,"toolchain":None,"graphSha256":None,"pkgid":None,"capture":None,"postJobReadback":None,"compile":None,"failureReason":None,"postCompileProgress":progress_template(),"sourceSystemModuleObservation":None,"productBuildAuthorized":False,"nativeLoadAuthorized":False,"testExecutionAuthorized":False,"releaseAuthorized":False}
    try:
        tools,tc=T["discover"](work,env);H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"));need(H["stable_toolchain_projection"](tc)==p["stableToolchain"]);receipt["toolchain"]=tc
        cargo=M["recipe_file"](Path(shutil.which("cargo",path=env["PATH"])));python=M["recipe_file"](Path(sys.executable));rust=M["recipe_file"](Path(env["RUSTC"]));link=tools["link.exe"]
        exact={"cargoProxy":cargo,"cargoActual":M["recipe_file"](rust.parent/"cargo.exe"),"python":python,"rustc":rust,**tools};need(set(exact)==set(p["toolPins"]))
        for role,fp in exact.items():need(M["file_meta"](fp)=={"sha256":p["toolPins"][role]["sha256"],"bytes":p["toolPins"][role]["size"]})
        need(O["run"](["rustc","--version"],env=env).startswith(f"rustc {M['RUST']} "))
        profile=tomllib.loads((ROOT/"Cargo.toml").read_text(encoding="utf8"))["profile"]["release"];need(profile["lto"]=="fat" and profile["codegen-units"]==1)
        env["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"]=str(link)
        F=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"));api=F["api_scope"]();C=runpy.run_path(str(HERE/"windows-0111-source-compile-diagnostic-capture.py"))
        with ExitStack() as held:
            for role,fp in exact.items():
                h=held.enter_context(F["held_identity"](api,fp,limit=64<<20));need(h["meta"]=={"sha256":p["toolPins"][role]["sha256"],"bytes":p["toolPins"][role]["size"]})
            for fp in (HERE/"windows-0111-source-compile-diagnostic.py",HERE/"windows-0111-source-compile-diagnostic-capture.py",HERE/"windows-0111-same-run-native.py",ROOT/"Cargo.lock"):
                h=held.enter_context(F["held_identity"](api,fp,limit=4<<20));need(h["meta"]["sha256"]==sha(fp.read_bytes()))
            receipt["failedStage"]="source-system-module-observation"
            S=runpy.run_path(str(HERE/"windows-0111-source-system-module-observation.py"))
            receipt["sourceSystemModuleObservation"]=S["validate"](S["observe"](env))
            need(receipt["sourceSystemModuleObservation"]["status"]==S["STATIC_STATUS"])
            receipt["failedStage"]="locked-metadata"
            graph=work/"cargo-review.json";subprocess.run([str(python),"-B",str(HERE/"audit-windows-counted-license-bom.py"),str(ROOT),str(graph),"--prepare-locked"],cwd=ROOT,env=env,check=True,timeout=900)
            raw=O["ordinary"](graph,O["MAX_JSON"]);g=O["exact_json"](raw);need(g["sourceRevision"]==head and g["sourceTree"]==tree and g["cargoLockSha256"]==M["LOCK"])
            resolver=O["ordinary"](HERE/"unified-windows-0111-resolver-actual-receipt.json",O["MAX_JSON"]);need(sha(resolver.replace(b"\r\n",b"\n"))==O["COMBINED_RESOLVER"]);O["combined_graph"](g,O["exact_json"](resolver));M["verify_graph"](raw,{"cargoReviewSha256":sha(raw)})
            receipt["graphSha256"]=sha(raw);receipt["failedStage"]="cargo-pkgid"
            # No compile invocation: exact actual Cargo package URI format.
            pkg=work/"pkgid.log"
            text=T["bounded_command"]([cargo,"pkgid","--offline","--locked","-p","nsh-platform-windows"],ROOT,env,pkg,4096,30)
            raw=pkg.read_bytes();value=raw.decode("utf8").strip()
            need(M["source_package_id"](value,ROOT));receipt["pkgid"]={"combinedSha256":sha(raw),"combinedBytes":len(raw),"form":"COMPACT_VERSION" if value.endswith("#0.11.1") else "EXACT_NAMED_VERSION"}
            receipt["failedStage"]="source-compile-owned-job"
            obs,body=C["capture_source_diagnostic"]([str(python),"-I","-S","-B",str(HERE/"windows-0111-source-compile-diagnostic.py"),"--child",str(ROOT),str(work),str(cargo)],work,env)
            receipt["capture"]=validate_capture(obs,body)
            receipt["postJobReadback"],receipt["compile"]=post_job_readback(obs,body,work)
            receipt["failedStage"]="source-compile-held-input-release"
        receipt["postCompileProgress"]["heldInputsReleased"]=True;receipt["failedStage"]="source-compile-capture-qualification"
        need(obs["rootExitCode"]==0 and obs["naturalDrain"] is True and obs["forcedTermination"] is False and obs["jobActiveProcesses"]==0 and obs["stdoutEof"] is obs["stderrEof"] is True and obs["stderrBytes"]==0 and receipt["compile"] is not None and receipt["compile"]["childBoundary"]=="test-executable-observed" and receipt["compile"]["cargoExit"]==0 and M["exact_meta"](receipt["compile"]["actualTestExe"]))
        receipt["postCompileProgress"]["captureQualified"]=True
        final_source_postflight(receipt,work,ROOT,target,api,F)
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        receipt["failureReason"]=finite_failure(exc)
    # Metadata only. Raw compiler output, actual executable, raw paths never
    # become an artifact member; the observed test is never executed.
    raw=canonical(receipt);need(0<len(raw)<=256<<10);paths["require_no_private_paths"](raw)
    with (work/"source-compile-diagnostic.json").open("xb") as f:f.write(raw)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a",encoding="ascii",newline="\n") as f:f.write("source_compile_diagnostic_ready=true\nrun_id="+str(identity["runId"])+"\n")
    return 0 if receipt["status"]=="ACTUAL_SOURCE_COMPILE_ONLY_REVIEW_REQUIRED" else 2
if __name__=="__main__":
    try:
        if len(sys.argv)==5 and sys.argv[1] in ("--child","--standard-child"):
            variant_requested=False
            if sys.argv[1]=="--standard-child" and all(os.environ.get(k)=="true" for k in ("RF_STANDARD_USER_NATIVE_0111","RF_SOURCE_LISTING_ONLY_0111","RF_SOURCE_ORDINARY_MAPPING_ONLY_0111")):
                variant_requested=variant_child_requested(os.environ,(ROOT/"crates/nsh-platform-windows/build.rs").read_bytes())
            if variant_requested:row,code=variant_child_entry(sys.argv[2:])
            else:row,code=child(*sys.argv[2:],standard=sys.argv[1]=="--standard-child")
            sys.stdout.buffer.write(canonical(row));sys.stdout.buffer.flush()
        else:need(len(sys.argv)==1);code=parent()
    except Exception:code=2
    raise SystemExit(code)
