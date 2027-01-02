"""Bind an independently reviewed retained-package record to original bytes.

No record exists until actual evidence is reviewed; a code-pinned exact
canonical record, not an input or a status string, is the approval boundary.
"""
import json,os,re,shutil,stat,subprocess,tempfile,threading,time
from pathlib import Path
from windows_0111_package_adapter import (canonical,read,sha,need,reviewed_members,notice_names_valid,
    HEADERS,ROOT_LICENSE,META,declaration_entry)
from windows_0111_package_intake_contract import (inspect_intake,PRODUCT_SAME_JOB,LATER,identity_ok,
    digest,git_id,positive,file_record)
from windows_0111_official_producer_input import (read_producer,zip_members,same,stamp,REPO_ID,META_CAP)
REPO="blastmann/rillframe-nsh"
ROOT=Path(__file__).resolve().parent.parent
REVIEW_NAME="windows-0111-reviewed-package-input.json"
MATERIALS_NAME="windows-0111-reviewed-package-materials"
REVIEW_CAP=4<<20
RECEIPT_CAP=4<<20
APPROVED_STATUS="REVIEWED_EXACT_ACTUAL_RECEIPT"
# These are finite independent review decisions recorded only in the exact
# code-pinned approval record; not assertions inferred from artifact JSON.
REVIEW_CONCLUSIONS={"linked_source_closure":"COMPLETE_LINKED_SOURCE_CLOSURE_REVIEWED",
    "notices_rights":"NOTICE_COMPLETENESS_AND_DISTRIBUTION_RIGHTS_APPROVED",
    "runtime_redistribution":"RUNTIME_REDISTRIBUTION_REVIEWED",
    "clean_relink":"ACTUAL_CLEAN_RELINK_REVIEWED",
    "immutable_candidate_retention":"IMMUTABLE_CANDIDATE_RETENTION_VERIFIED"}
WORKFLOW=re.compile(r"\.github/workflows/[A-Za-z0-9._-]+\.ya?ml")
BRANCH=re.compile(r"[A-Za-z0-9._/-]{1,150}")
MEMBER=re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,180}")

def exact(value,keys):return type(value) is dict and set(value)==set(keys)

def reviewed_record(raw,requested,approved_pin):
    need(digest(approved_pin) and requested==approved_pin,"ACTUAL_0111_REVIEW_NOT_ADMITTED")
    need(type(raw) is bytes and 0<len(raw)<=REVIEW_CAP and sha(raw)==approved_pin,"exact independently reviewed record digest")
    record=read(raw)
    need(raw==canonical(record) and exact(record,("schema","scope","declaration","identity","laterProofSources"))
         and type(record["schema"]) is int and record["schema"]==1
         and record["scope"]=="WINDOWS_0111_EXACT_RETAINED_PACKAGE_REVIEW","exact reviewed record")
    d=record["declaration"];i=record["identity"]
    need(identity_ok(i) and inspect_intake(d,i).state=="SHAPE_VALID_NOT_ADMITTED"
         and d["sameJob"]["producer"]["artifact"]==PRODUCT_SAME_JOB["producer"][0]
         and i["sourceCommit"]==i["recipeCommit"] and i["sourceTree"]==i["recipeTree"],"current product intake only")
    refs=record["laterProofSources"];need(exact(refs,LATER),"all five actual reviewed proof sources required")
    # Existing same-run artifact receipts may also be independently reviewed for later roles.
    for role,ref in refs.items():
        rr=d["later"][role]
        need(exact(ref,("status","conclusion","proofRunId","proofRecipeCommit","attempt","workflowId","workflowPath","branch",
                      "jobId","jobName","requiredSteps","artifactId","artifactName","outer","files","receiptMember"))
             and ref["status"]==APPROVED_STATUS and ref["conclusion"]==REVIEW_CONCLUSIONS[role] and ref["proofRunId"]==rr["proofRunId"]
             and ref["proofRecipeCommit"]==rr["proofRecipeCommit"] and positive(ref["proofRunId"]) and git_id(ref["proofRecipeCommit"])
             and all(positive(ref[k]) for k in ("attempt","workflowId","jobId","artifactId"))
             and type(ref["workflowPath"]) is str and WORKFLOW.fullmatch(ref["workflowPath"])
             and type(ref["branch"]) is str and BRANCH.fullmatch(ref["branch"]) and ".." not in ref["branch"].split("/")
             and type(ref["jobName"]) is str and 0<len(ref["jobName"])<=160
             and type(ref["requiredSteps"]) is list and 0<len(ref["requiredSteps"])<=32
             and all(type(x) is str and 0<len(x)<=200 for x in ref["requiredSteps"])
             and len(set(ref["requiredSteps"]))==len(ref["requiredSteps"])
             and type(ref["artifactName"]) is str and MEMBER.fullmatch(ref["artifactName"])
             and file_record(ref["outer"]) and ref["outer"]["bytes"]<=META_CAP
             and type(ref["files"]) is dict and 0<len(ref["files"])<=32
             and all(type(k) is str and MEMBER.fullmatch(k) and file_record(v) and v["bytes"]<=RECEIPT_CAP for k,v in ref["files"].items())
             and type(ref["receiptMember"]) is str and ref["receiptMember"] in ref["files"]
             and ref["files"][ref["receiptMember"]]==rr["receipt"],"exact reviewed later proof binding")
        # Multiple reviewed proof roles can refer to distinct receipt members
        # from the same later artifact; the declaration strictly binds roles.
        # No mandatory separate CI job or new artifact: a reviewed exact existing receipt is allowed.
    return record

def later_receipts(record,*,get,download):
    """Read the exact reviewed actual receipt originals. Their semantics were
    independently reviewed when the immutable review record was approved;
    do not infer notice/rights/relink success from arbitrary JSON fields.
    """
    result={}
    for role,ref in record["laterProofSources"].items():
        run_id=ref["proofRunId"];attempt=ref["attempt"];recipe=ref["proofRecipeCommit"]
        expected_run={"id":run_id,"run_attempt":attempt,"workflow_id":ref["workflowId"],"head_branch":ref["branch"],
            "head_sha":recipe,"event":"workflow_dispatch","path":ref["workflowPath"],"status":"completed","conclusion":"success"}
        run=get(f"actions/runs/{run_id}")
        need(same(run,expected_run) and same(run.get("repository"),{"id":REPO_ID}) and same(run.get("head_repository"),{"id":REPO_ID}),"actual reviewed later run identity")
        need(same(get(f"actions/runs/{run_id}/attempts/{attempt}"),expected_run),"actual reviewed later attempt identity")
        jobs=get(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100");rows=jobs.get("jobs")
        need(type(jobs.get("total_count")) is int and type(rows) is list and jobs["total_count"]==len(rows) and len(rows)<=100,"bounded later job list")
        match=[j for j in rows if same(j,{"id":ref["jobId"]})]
        need(len(match)==1 and same(match[0],{"name":ref["jobName"],"run_id":run_id,"run_attempt":attempt,"head_sha":recipe,
            "status":"completed","conclusion":"success"}),"exact reviewed later job")
        j=match[0];start,end=stamp(j["started_at"]),stamp(j["completed_at"]);need(start<=end,"later job times")
        steps=j.get("steps");need(type(steps) is list and len(steps)<=100,"bounded later step list")
        numbers=[]
        for name in ref["requiredSteps"]:
            m=[s for s in steps if same(s,{"name":name})]
            need(len(m)==1 and same(m[0],{"status":"completed","conclusion":"success"}) and positive(m[0].get("number")),"actual reviewed proof step")
            numbers.append(m[0]["number"])
        need(numbers==sorted(set(numbers)),"exact reviewed proof step order")
        artifacts=get(f"actions/runs/{run_id}/artifacts?per_page=100");rows=artifacts.get("artifacts")
        need(type(artifacts.get("total_count")) is int and type(rows) is list and artifacts["total_count"]==len(rows) and len(rows)<=100,"bounded later artifact list")
        matches=[a for a in rows if same(a,{"id":ref["artifactId"]})];need(len(matches)==1,"reviewed later artifact missing")
        expected={"id":ref["artifactId"],"name":ref["artifactName"],"expired":False,
            "size_in_bytes":ref["outer"]["bytes"],"digest":"sha256:"+ref["outer"]["sha256"]}
        for view in (matches[0],get(f"actions/artifacts/{ref['artifactId']}")):
            need(same(view,expected) and same(view.get("workflow_run"),{"id":run_id,"head_sha":recipe,"head_branch":ref["branch"],
                 "repository_id":REPO_ID,"head_repository_id":REPO_ID})
                 and start<=stamp(view.get("created_at"))<=end,"actual later original artifact identity")
        raw=download(ref["artifactId"],expected["size_in_bytes"],expected["digest"])
        need(type(raw) is bytes and declaration_entry(raw)==ref["outer"],"reviewed later outer bytes")
        files=zip_members(raw,tuple(ref["files"]),META_CAP)
        need({k:declaration_entry(v) for k,v in files.items()}==ref["files"],"reviewed later artifact receipt bytes")
        result[role]=files[ref["receiptMember"]]
    return result

def ordinary_read(path,cap):
    path=Path(path);need(path.is_absolute() and path.resolve(strict=True)==path,"ordinary reviewed material path")
    for p in (path,*path.parents):
        need(not p.is_symlink(),"linked reviewed material")
    before=path.lstat();need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=cap,"reviewed material bound")
    with path.open("rb") as f:raw=f.read(cap+1);after=os.fstat(f.fileno())
    key=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)
    need(len(raw)==before.st_size and key(before)==key(after)==key(path.lstat()),"reviewed material changed")
    return raw

def reviewed_materials(record,root):
    root=Path(root);base=root/"rillframe-dist"/MATERIALS_NAME
    declaration=record["declaration"];identity=record["identity"]
    policy,bom,closure=(ordinary_read(base/name,META) for name in ("policy.json","bom.json","source-closure.json"))
    expected=declaration["inputs"]
    need(all(sha(v)==expected[k] for k,v in (("policySha256",policy),("bomSha256",bom),("sourceClosureSha256",closure))),"exact reviewed material commitment")
    pins=read(policy).get("staticMembers")
    need(type(pins) is dict and HEADERS|{ROOT_LICENSE}<=set(pins) and len(pins)<=2000
         and notice_names_valid(set(pins)-HEADERS-{ROOT_LICENSE}),"exact reviewed static inventory")
    static={name:ordinary_read(root/ROOT_LICENSE if name==ROOT_LICENSE else base/"static"/name,512<<10) for name in pins}
    reviewed_members(policy,bom,identity,static)
    return policy,bom,closure,static

def bounded_gh(route,cap):
    """Existing hosted gh CLI read-only use; no shell, no caller command."""
    need(type(route) is str and re.fullmatch(r"(?:git/commits/[0-9a-f]{40}|actions/runs/[1-9][0-9]*(?:/attempts/[1-9][0-9]*(?:/jobs\?per_page=100)?|/artifacts\?per_page=100)?|actions/artifacts/[1-9][0-9]*(?:/zip)?)",route),"exact read-only GitHub route")
    need(type(cap) is int and 0<cap<=320<<20 and bool(os.environ.get("GH_TOKEN")) and os.name=="posix","explicit hosted read token")
    exe=shutil.which("gh")
    need(exe is not None,"hosted gh unavailable")
    deadline=time.monotonic()+120
    # No ambient gh hosts/config/aliases; use only explicit ephemeral
    # contents/actions-read job token and an isolated config directory.
    with tempfile.TemporaryDirectory(prefix="nsh-0111-read-") as config:
        return bounded_gh_process(exe,route,cap,deadline,config)
def bounded_gh_process(exe,route,cap,deadline,config):
    env={"PATH":"/usr/bin:/bin","GH_TOKEN":os.environ["GH_TOKEN"],"GH_PROMPT_DISABLED":"1",
         "GH_HOST":"github.com","GH_CONFIG_DIR":config}
    with subprocess.Popen([exe,"api","--hostname","github.com","--method","GET",f"repos/{REPO}/{route}"],
                          env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as proc:
        received=[]
        worker=threading.Thread(target=lambda:received.append(proc.stdout.read(cap+1)),daemon=True);worker.start()
        try:
            worker.join(max(0,deadline-time.monotonic()))
            need(not worker.is_alive() and len(received)==1 and 0<len(received[0])<=cap,"bounded official read failure")
            need(proc.wait(timeout=max(0,deadline-time.monotonic()))==0,"official GET failed")
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=5)
            worker.join(5)
        return received[0]

def official_get(route):
    def unique(pairs):
        result={}
        for k,v in pairs:
            need(k not in result,"duplicate official JSON key");result[k]=v
        return result
    def nonfinite(_):raise ValueError("nonfinite official JSON value")
    obj=json.loads(bounded_gh(route,META).decode("utf-8"),object_pairs_hook=unique,parse_constant=nonfinite)
    need(type(obj) is dict,"exact official JSON object")
    return obj

def official_download(artifact_id,size,expected_digest):
    need(positive(artifact_id) and positive(size) and size<=320<<20 and type(expected_digest) is str
         and re.fullmatch("sha256:[0-9a-f]{64}",expected_digest),"bounded exact official artifact request")
    raw=bounded_gh(f"actions/artifacts/{artifact_id}/zip",size)
    need(len(raw)==size and "sha256:"+sha(raw)==expected_digest,"original official raw artifact")
    return raw

def verified_review_inputs(record,*,get,download,root):
    d=record["declaration"];identity=record["identity"]
    # A reviewed proof may reuse the exact same original metadata artifact:
    # download once for this verification, reject inconsistent identity keys.
    cached={}
    def original_download(aid,size,expected_digest):
        if aid in cached:
            prior_size,prior_digest,body=cached[aid]
            need((size,expected_digest)==(prior_size,prior_digest),"conflicting approved artifact identity")
            return body
        body=download(aid,size,expected_digest);cached[aid]=(size,expected_digest,body)
        return body
    transport,same_job=read_producer(d,identity,get=get,download=original_download)
    later=later_receipts(record,get=get,download=original_download)
    policy,bom,closure,static=reviewed_materials(record,root)
    # Close over immutable bytes and canonical independent reviewed identity.
    expected=(canonical(d),canonical(identity),transport,
              tuple((r,tuple(sorted(m.items()))) for r,m in sorted(same_job.items())),
              tuple(sorted(later.items())),policy,bom,closure,tuple(sorted(static.items())))
    def exact_official_review(*actual):
        need(actual==expected,"package callback inputs differ from actual approved originals")
    return d,identity,transport,same_job,later,policy,bom,closure,static,exact_official_review
