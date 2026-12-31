"""Dormant, metadata-only hosted Git core observation after live source-first."""
import hashlib,json,os,re,runpy
from pathlib import Path
HERE=Path(__file__).resolve().parent
APPROVED_GIT_CORE_OBSERVATION_SHA256=None
DEPS={"windows-0111-final-link-proof.py":"c24a79aee9a38105723e5cf6acc305738164cc5a37196eab4f483cc2d886da08","windows-0111-product-root-route.py":"96ba7a131642c462a4cdb4ffbf06b9b94cbea297d178a77853050ea5f67b7ace","windows-0111-source-compile-diagnostic.py":"ca1480b93b749a7e8a12406a97523a4fc30ca3af3ecad00abcbad272e99d30a0"}
SCOPE="EXACT_CURRENT_SOURCE_FIRST_GIT_CORE_OBSERVATION_ONLY"
MAX_BYTES=64<<20
def need(ok):
    if not ok:raise ValueError("GIT_CORE_OBSERVATION_NONPASS")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(row):return json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def digest(v):return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None
def policy():return {"schema":1,"scope":SCOPE,"dependencySourcePins":DEPS,"canonicalInstalledRole":"ProgramFiles/Git/mingw64/bin/git.exe","maxBytes":MAX_BYTES,"sourceFirstLiveRequired":True,"gitExecutionAuthorized":False,"productBuildAuthorized":False,"releaseAuthorized":False}
def selected(env):return APPROVED_GIT_CORE_OBSERVATION_SHA256 is not None and env.get("RF_STANDARD_USER_NATIVE_0111","false")=="true"
def admit(env):
    need(selected(env) and APPROVED_GIT_CORE_OBSERVATION_SHA256==sha(canonical(policy())))
    need(all(env.get(k,"false")=="false" for k in ("RF_PRODUCT_FULLPATH_REPLAY_0111","RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")))
    need(all(env.get(k)==v for k,v in {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1"}.items()))
    need(env.get("GITHUB_SHA")==env.get("RF_EXPECTED_RECIPE_SHA") and re.fullmatch("[0-9a-f]{40}",env.get("GITHUB_SHA","")) and re.fullmatch("[0-9a-f]{40}",env.get("RF_EXPECTED_RECIPE_TREE","")) and re.fullmatch("[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID","")))
def load(name):
    p=HERE/name;need(sha(p.read_bytes())==DEPS[name]);return runpy.run_path(str(p))
def validate(row,proof):
    keys="schema scope status recipeHead recipeTree runId runAttempt layoutReceiptSha256 layoutStepSha256 sourceFirstReceiptSha256 graphSha256 gitExecutable gitExecuted productBuildAuthorized releaseAuthorized"
    need(type(row) is dict and set(row)==set(keys.split()) and row["schema"]==1 and type(row["schema"]) is int and row["scope"]==SCOPE and row["status"]=="OBSERVED_ONLY_REVIEW_REQUIRED")
    need(all(row[k]==proof[k] and type(row[k]) is type(proof[k]) for k in ("recipeHead","recipeTree","runId","runAttempt","layoutReceiptSha256","layoutStepSha256","graphSha256")) and row["sourceFirstReceiptSha256"]==proof["receiptSha256"])
    need(type(row["runId"]) is int and row["runId"]>0 and type(row["runAttempt"]) is int and row["runAttempt"]==1 and all(re.fullmatch("[0-9a-f]{40}",row[k]) for k in ("recipeHead","recipeTree")))
    need(all(digest(row[k]) for k in ("layoutReceiptSha256","layoutStepSha256","sourceFirstReceiptSha256","graphSha256")) and all(row[k] is False for k in ("gitExecuted","productBuildAuthorized","releaseAuthorized")))
    p=row["gitExecutable"];need(type(p) is dict and set(p)=={"bytes","sha256"} and type(p["bytes"]) is int and 0<p["bytes"]<=MAX_BYTES and digest(p["sha256"]))
    return row
def observe(env,lease,root,work,target):
    # All active gates, including existing exact source-first admission, before
    # any native held file API. No independent product/loader authority.
    admit(env);D=load("windows-0111-source-compile-diagnostic.py");_,identity,layout,step=D["require_source_first_admission"](env)
    need(lease is not None and type(lease).__name__=="HeldSourceFirst")
    F=load("windows-0111-final-link-proof.py");R=load("windows-0111-product-root-route.py")
    need(root==HERE.parent and target==work/"cargo" and work==Path(env["RUNNER_TEMP"]).resolve(strict=True)/f"nsh-0111-producer-{identity['runId']}")
    values=[v for k,v in env.items() if k.casefold()=="programfiles"];program=os.environ.get("ProgramFiles");need(type(program) is str and values==[program])
    p=Path(program)/"Git"/"mingw64"/"bin"/"git.exe";need(p.is_absolute() and str(F["canonical"](p))==str(p) and p.is_file() and not p.is_symlink() and not getattr(p.lstat(),"st_file_attributes",0)&0x400)
    api=F["api_scope"]()
    with R["held_source_first"](F,env,work,api) as source:
        proof=source["proof"]
        def verify_source():
            _,receipt,_=lease.verify(source["binding"],root,target,work,env)
            need(receipt==source["receipt"] and sha(D["canonical"](receipt))==proof["receiptSha256"] and proof["layoutReceiptSha256"]==sha(layout) and proof["layoutStepSha256"]==sha(D["canonical"](step)))
        verify_source()
        with F["held_parents"](api,[p]),F["held_identity"](api,p,limit=MAX_BYTES) as h:
            before=h["identity"];meta=dict(h["meta"]);need(h["path"]==p and api.file_identity(h["handle"],False)==before and before[3]==meta["bytes"])
            # Existing held helper rehashes full bytes and checks named identity
            # before returning from its context. No Git invocation, no raw bytes.
            verify_source()
            need(api.file_identity(h["handle"],False)==before and h["meta"]==meta and F["canonical"](p)==p)
        verify_source()
        row={"schema":1,"scope":SCOPE,"status":"OBSERVED_ONLY_REVIEW_REQUIRED","recipeHead":proof["recipeHead"],"recipeTree":proof["recipeTree"],"runId":proof["runId"],"runAttempt":proof["runAttempt"],"layoutReceiptSha256":proof["layoutReceiptSha256"],"layoutStepSha256":proof["layoutStepSha256"],"sourceFirstReceiptSha256":proof["receiptSha256"],"graphSha256":proof["graphSha256"],"gitExecutable":meta,"gitExecuted":False,"productBuildAuthorized":False,"releaseAuthorized":False}
        validate(row,proof)
    return row
