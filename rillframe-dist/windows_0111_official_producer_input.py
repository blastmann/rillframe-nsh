"""Read-only exact producer/transport binding; no legal or release authority."""
import datetime as dt
import hashlib,io,re,zipfile
from windows_0111_package_intake_contract import inspect_intake,PRODUCT_SAME_JOB,identity_ok
REPO_ID=1493890331
WORKFLOW_ID=470318517
WORKFLOW=".github/workflows/rillframe-windows-desktop-release-r2.yml"
BRANCH="dot/windows-0111-notice-candidate-intake"
JOB="observe-windows-0111-producer"
RAW_ARTIFACT="nsh-windows-0111-raw-candidate-transport"
RAW_CAP=320<<20
META_CAP=48<<20
MEMBER_CAP=4<<20
REQUIRED_STEPS=(
    "Require exact independently reviewed non-main recipe",
    "Separate current CPWL native-layout preflight",
    "Upload sanitized current standard native layout evidence",
    "Use exact compiler",
    "Observe locked graph, same-source CLI and Windows DLL/ABI evidence",
    "Upload only sanitized standard source-first compile metadata",
    "Upload separately validated product replay metadata only",
    "Upload sanitized standard native source proof only",
    "Exact current standard-user three foreign fixtures",
    "Upload sanitized standard-user foreign proof only",
    "Retain reviewed raw candidate transport (not Release)",
)
def need(ok,why):
    if not ok:raise ValueError(why)
def same(row,expected):
    return type(row) is dict and all(type(row.get(k)) is type(v) and row[k]==v for k,v in expected.items())
def sha(raw):return hashlib.sha256(raw).hexdigest()
def positive(n):return type(n) is int and 0<n<2**63
def stamp(value):
    need(type(value) is str and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z",value),"exact UTC timestamp")
    return dt.datetime.fromisoformat(value[:-1]+"+00:00")
def zip_members(raw,names,cap):
    need(type(raw) is bytes and 0<len(raw)<=cap,"outer artifact bounds")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist()
        need(len(rows)==len(names) and set(i.filename for i in rows)==set(names),"exact artifact member inventory")
        need(sum(i.file_size for i in rows)<=cap,"expanded artifact bounds")
        out={}
        for i in rows:
            mode=(i.external_attr>>16)&0o170000
            need(not i.is_dir() and mode in (0,0o100000) and not i.flag_bits&1
                 and i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
                 and 0<i.file_size<=(RAW_CAP if i.filename=="candidate.zip" else MEMBER_CAP),"bounded ordinary artifact member")
            body=z.read(i);need(len(body)==i.file_size,"artifact member size")
            out[i.filename]=body
        return out

def read_producer(declaration,identity,*,get,download):
    """Inputs must be independently approved. Injected fixtures exercise shape
    only. Caller supplies authenticated GET and bounded original ZIP downloader;
    this helper never grants rights, native admission, package or publication.
    """
    need(identity_ok(identity) and inspect_intake(declaration,identity).state=="SHAPE_VALID_NOT_ADMITTED"
         and declaration["sameJob"]["producer"]["artifact"]==PRODUCT_SAME_JOB["producer"][0]
         and identity["sourceCommit"]==identity["recipeCommit"] and identity["sourceTree"]==identity["recipeTree"],
         "exact product declaration only")
    need(callable(get) and callable(download),"official read interfaces required")
    run_id=identity["runId"];recipe=identity["recipeCommit"];job_id=identity["jobId"]
    commit=get(f"git/commits/{recipe}")
    need(same(commit,{"sha":recipe}) and same(commit.get("tree"),{"sha":identity["recipeTree"]}),"official exact recipe tree")
    run=get(f"actions/runs/{run_id}")
    need(same(run,{"id":run_id,"run_attempt":1,"workflow_id":WORKFLOW_ID,"head_branch":BRANCH,"head_sha":recipe,
         "event":"workflow_dispatch","path":WORKFLOW,"status":"completed","conclusion":"success"})
         and same(run.get("repository"),{"id":REPO_ID}) and same(run.get("head_repository"),{"id":REPO_ID}),"official completed producer identity")
    attempt=get(f"actions/runs/{run_id}/attempts/1")
    need(same(attempt,{"id":run_id,"run_attempt":1,"workflow_id":WORKFLOW_ID,"head_branch":BRANCH,"head_sha":recipe,
         "event":"workflow_dispatch","path":WORKFLOW,"status":"completed","conclusion":"success"}),"exact first attempt")
    jobs=get(f"actions/runs/{run_id}/attempts/1/jobs?per_page=100")
    need(same(jobs,{"total_count":1}) and type(jobs.get("jobs")) is list and len(jobs["jobs"])==1,"single actual producer job")
    job=jobs["jobs"][0]
    need(same(job,{"id":job_id,"name":JOB,"run_id":run_id,"run_attempt":1,"head_sha":recipe,"status":"completed","conclusion":"success"}),"exact completed producer job")
    started,finished=stamp(job["started_at"]),stamp(job["completed_at"])
    need(started<=finished,"job time range")
    steps=job.get("steps")
    need(type(steps) is list and 0<len(steps)<=100 and all(type(x) is dict for x in steps),"bounded official steps")
    numbers=[]
    for name in REQUIRED_STEPS:
        matches=[x for x in steps if x.get("name")==name]
        need(len(matches)==1 and same(matches[0],{"status":"completed","conclusion":"success"})
             and positive(matches[0].get("number")), "required producer step not successful")
        numbers.append(matches[0]["number"])
    need(numbers==sorted(set(numbers)),"exact producer step order")
    targets={declaration["rawCandidate"]["artifactId"]:(RAW_ARTIFACT,("candidate.zip",),RAW_CAP)}
    for role,(name,_) in PRODUCT_SAME_JOB.items():
        row=declaration["sameJob"][role];targets[row["artifactId"]]=(name,tuple(row["files"]),META_CAP)
    response=get(f"actions/runs/{run_id}/artifacts?per_page=100")
    rows=response.get("artifacts")
    need(same(response,{"total_count":len(targets)}) and type(rows) is list and len(rows)==len(targets)
         and all(type(a) is dict and positive(a.get("id")) for a in rows) and {a["id"] for a in rows}==set(targets),"exact six producer artifacts")
    result={}
    for row in rows:
        artifact_id=row["id"];name,files,cap=targets[artifact_id]
        direct=get(f"actions/artifacts/{artifact_id}")
        fields={"id":artifact_id,"name":name,"expired":False}
        for view in (row,direct):
            need(same(view,fields) and positive(view.get("size_in_bytes")) and view["size_in_bytes"]<=cap
                 and type(view.get("digest")) is str and re.fullmatch(r"sha256:[0-9a-f]{64}",view["digest"])
                 and same(view.get("workflow_run"),{"id":run_id,"head_sha":recipe,"head_branch":BRANCH,"repository_id":REPO_ID,"head_repository_id":REPO_ID})
                 and started<=stamp(view.get("created_at"))<=finished,"official original artifact binding")
        need(same(direct,{k:row[k] for k in ("digest","size_in_bytes","created_at")}),"direct/list artifact drift")
        raw=download(artifact_id,row["size_in_bytes"],row["digest"])
        need(type(raw) is bytes and len(raw)==row["size_in_bytes"] and "sha256:"+sha(raw)==row["digest"],"original downloaded artifact digest")
        result[name]=zip_members(raw,files,cap)
    transport=result[RAW_ARTIFACT]["candidate.zip"]
    need(sha(transport)==declaration["inputs"]["rawTransportSha256"],"exact retained original transport")
    same_job={}
    for role,(name,_) in PRODUCT_SAME_JOB.items():
        members=result[name];declared=declaration["sameJob"][role]["files"]
        need(all({"bytes":len(raw),"sha256":sha(raw)}==declared[key] for key,raw in members.items()),"independent source/foreign artifact bytes")
        same_job[role]=members
    return transport,same_job
