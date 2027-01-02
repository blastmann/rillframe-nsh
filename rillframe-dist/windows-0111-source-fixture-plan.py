"""Read-only source fixture proposal. No workflow selector, execution or owner grant."""
import io
from pathlib import Path
import re
import runpy
import zipfile

HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
sha,canonical,need=M["sha"],M["canonical"],M["need"]
HEAD="cc4f0487cadd33cfb971fd68a5d817c513324955"
TREE="162620d8c85062f0edb33e998266f2932b3407ce"
RUN,JOB,ARTIFACT=53157659521,164610834609,18411462130
ZIP_SHA="71db86615081b08fec249f45af0088d8aa483619111d7c7c445a3821c5d3ec3a"
FIRST="252d7463a22a9e46e6287d083252e6820909fca392213fb89730d50d3a2d0341"
LIST="44db81e5d24af9da677409172a182edccc6d3002768a4e49d0b5d01a8fa8aae1"
STDOUT="2754d9fe293b279cf4a6ceca562c2a67d0eba61cfc9ec0398efab62c6f1731c6"
INVENTORY="7a88e36e9a77deb58d635689ca828e0d4dfb548f6fdd729f7c21ae25d48b4bc1"
BUNDLE="d4a7b76c204b27f1e633442f64461325305db8a3481c3e8884fb4fdb4fa1c717"
BODIES={"source27":M["CASES"],"d3d":(M["D3D"],)}

def plan():
    listing,source,d3d=M["commands_for"]("fixture.exe")
    names=[*BODIES["source27"],*BODIES["d3d"]]
    need(len(set(names))==len(names)==28 and sha(canonical(names))==INVENTORY,"reviewed inventory")
    need(listing[1:]==["--list","--exact",*names] and source[1:]==["--exact","--test-threads=1",*M["CASES"]]
         and d3d[1:]==[M["D3D"],"--exact","--ignored","--test-threads=1"],"fixed source commands")
    return {"scope":"SOURCE_FIXTURES_PLAN_ONLY","status":"NOT_ADMITTED",
            "historicalListing":{"head":HEAD,"tree":TREE,"run":RUN,"attempt":1,"job":JOB,
                                 "artifact":ARTIFACT,"zipSha256":ZIP_SHA,"sourceFirstSha256":FIRST,
                                 "listingSha256":LIST,"inventorySha256":INVENTORY,"stdoutSha256":STDOUT},
            "commands":[{"role":role,"arguments":args[1:],"seconds":timeout} for role,args,timeout in
                        (("listing",listing,90),("source27",source,180),("d3d",d3d,120))],
            "requiredBundle":{"bytes":481,"sha256":BUNDLE},
            "holds":["INDEPENDENT_SOURCE_EXECUTION_POLICY","CURRENT_STANDARD_TOKEN_AND_IMPORT_TRUST",
                     "CURRENT_HELD_BUNDLE","WARP_DEVICE_IDENTITY","INDEPENDENT_CURRENT_CALLER"],
            "externalCallerVerified":False,"testExecutionAuthorized":False,"productBuildAuthorized":False,
            "nativeLoadAuthorized":False,"foreignAuthorized":False,"releaseAuthorized":False}

def check_history(raw):
    """Match the fixed archive in memory. Caller provenance remains a separate check."""
    need(type(raw) is bytes and len(raw)==14054 and sha(raw)==ZIP_SHA,"listing archive identity")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(sorted(z.namelist())==["source-listing-only.json","standard-source-first.json"],"archive members")
        first=z.read("standard-source-first.json")
        listing=z.read("source-listing-only.json")
    need(len(first)==45168 and sha(first)==FIRST and len(listing)==1878 and sha(listing)==LIST,"member identities")
    r,l=map(M["strict_json"],(first,listing))
    need(canonical(r)==first and canonical(l)==listing,"canonical receipts")
    keys="repository workflowPath recipeRef recipeHeadSha recipeTree validatedSourceRevision validatedSourceTree sourceRunId sourceRunAttempt runId runAttempt cargoLockSha256 combinedSourceRevision combinedSourceTree combinedResolverReceiptSha256"
    identity={k:r[k] for k in keys.split()}
    runpy.run_path(str(HERE/"windows-0111-listing-only.py"))["validate"](l,identity,M)
    need((r["recipeHeadSha"],r["recipeTree"],r["runId"],r["runAttempt"])==(HEAD,TREE,RUN,1)
         and r["failedStage"] is None and r["testExecutionAuthorized"] is False
         and l["failedStage"] is None and l["sourceFirstSha256"]==FIRST
         and l["testExe"]==r["compile"]["actualTestExe"] and l["inventorySha256"]==INVENTORY
         and l["listing"]["stdoutBytes"]==2177 and l["listing"]["stdoutSha256"]==STDOUT,"historical binding")
    return plan()

def check_bundle(raw):
    need(type(raw) is bytes and len(raw)==481 and sha(raw)==BUNDLE,"fixture bytecode identity")

def case_diagnostic(role,raw):
    """Only a stream projection. Never infer Job success or authorization from test text."""
    need(role in BODIES and type(raw) is bytes and len(raw)<=65536,"source stream scope")
    lf=raw.replace(b"\r\n",b"")
    need(b"\r" not in lf and not (b"\r\n" in raw and b"\n" in lf),"line endings")
    names=BODIES[role]
    outcomes=dict.fromkeys(names,"NOT_OBSERVED")
    for line in raw.decode("utf8").splitlines():
        if not line.startswith("test ") or line.startswith("test result:"):continue
        m=re.fullmatch(r"test ([a-zA-Z0-9_:]+) \.\.\. (ok|FAILED|ignored)",line)
        need(m and m[1] in outcomes and outcomes[m[1]]=="NOT_OBSERVED","unreviewed or duplicate test row")
        outcomes[m[1]]={"ok":"OK_ROW","FAILED":"FAILED_ROW","ignored":"IGNORED_ROW"}[m[2]]
    return {"role":role,"cases":outcomes,"stdoutBytes":len(raw),"stdoutSha256":sha(raw)}

def check_observed_root(role,obs,runtime,pins):
    """Cross-check one pending capture against externally derived current layout pins."""
    need(role in BODIES and type(obs["stdout"]) is str,"source role")
    need(all(type(obs[k]) is int for k in ("rootExitCode","jobActiveProcesses","jobTotalProcesses","stdoutBytes","stderrBytes")),"capture integers")
    raw=obs["stdout"].encode("utf8")
    diagnostic=case_diagnostic(role,raw)
    capture=M["validate_owned_capture"](obs,single=True)
    evidence=runpy.run_path(str(HERE/"windows-0111-native-evidence.py"))
    evidence["source_capture"](capture)
    result=M["verify_source_results"](obs["stdout"],BODIES[role])
    evidence["test_result"](result,BODIES[role],capture)
    root=sha(canonical([capture["rootPid"],capture["rootCreation"]]))
    composite=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))
    rows=composite["validate_source_runtime"](runtime,root)["rows"]
    need({r["relative"]:{k:r[k] for k in ("sha256","size","identitySha256")} for r in rows}==pins,"layout identity")
    return {"scope":"SOURCE_ROOT_PENDING_CALLER","capture":capture,"diagnostic":diagnostic,
            "externalCallerVerified":False,"releaseAuthorized":False}
