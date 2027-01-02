"""Exact Windows 0.11.1 source-only preflight for a future same-run candidate.
No packaging, network, subprocess, vendor input copying, or legal authority.
Keep the stable 443-node release assembler unchanged.
"""
import hashlib,json,re,tomllib
from pathlib import PurePosixPath

LOCK="4417a2b850fec4fea659715cbe6a492040fde86a2d882fb7d459cb4b383f9a9f"
GRAPH="e7266b0c57fc287168be133df74a2e08490df1315097f4cfc878884f7d92dff0"
PATCH="ff6ae3a2b8fe715d47af602b2f7c03e0597000ebe21fd4fe2ddf0e08d807da62"
UPSTREAM="9b9260cd8ce04e797729e424c6188f79715bce85"
WORKSPACE_PROVENANCE="7020283b2a827377443a5c22f3a13380a42d9c71a0c054c382fabf3c46c5b956"
REGISTRY="registry+https://github.com/rust-lang/crates.io-index"
APPROVED_RECIPE=None
HEX40=re.compile(r"[0-9a-f]{40}\Z")
HEX64=re.compile(r"[0-9a-f]{64}\Z")
CAP=4*1024**2
def need(x,message):
    if not x: raise ValueError(message)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def unique(items):
    out={}
    for k,v in items:
        need(k not in out,"duplicate JSON key")
        out[k]=v
    return out
def reject(_): raise ValueError("nonfinite JSON")
def parse(raw):
    need(type(raw) is bytes and 0<len(raw)<=CAP,"bounded metadata")
    return json.loads(raw.decode("utf8"),object_pairs_hook=unique,parse_constant=reject)
def canonical(x): return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def exact_path(p):
    return (isinstance(p,str) and len(p)<=512 and not any(ord(c)<32 or ord(c)==127 for c in p)
      and not any(c in p for c in "\\:") and PurePosixPath(p).as_posix()==p
      and not p.startswith("/") and all(c not in ("",".","..") for c in p.split("/")))
def project(report_raw,lock_raw,patch_raw,workspace_raw,*,source,tree):
    """Pure structural candidate preflight; recompute actual Git identities and
    existing archive+notice audit in future caller before passing bytes here.
    Nothing in this return value authenticates a caller or its raw inputs."""
    need(type(source) is str and HEX40.fullmatch(source) and type(tree) is str and HEX40.fullmatch(tree),"exact source/tree")
    need(type(lock_raw) is bytes and sha(lock_raw)==LOCK,"new source lock")
    need(type(patch_raw) is bytes and len(patch_raw)==148405 and sha(patch_raw)==PATCH,"exact upstream source patch")
    need(type(workspace_raw) is bytes and sha(workspace_raw)==WORKSPACE_PROVENANCE,"reviewed workspace companion")
    workspace=parse(workspace_raw)
    report=parse(report_raw)
    need(report.get("sourceRevision")==source and report.get("sourceTree")==tree,"source observation mismatch")
    graph={k:v for k,v in report.items() if k not in ("sourceRevision","sourceTree")}
    need(sha(canonical(graph))==GRAPH,"exact complete graph/source/notice census changed")
    rows=report["packages"]
    lock=tomllib.loads(lock_raw.decode("utf8"))["package"]
    locked={}
    for p in lock:
        key=(p["name"],p["version"],p.get("source"))
        need(key not in locked,"duplicate lock identity")
        locked[key]=p
    notices=[]
    archives=[]
    locals=[]
    for p in rows:
        key=(p["name"],p["version"],p["source"])
        need(key in locked,"selected package absent from exact lock")
        if p["source"]==REGISTRY:
            digest=p["sourceArchiveSha256"]
            need(HEX64.fullmatch(digest) and locked[key].get("checksum")==digest and p["sourceArchiveVerified"] is True,"registry archive identity")
            archives.append({"name":key[0],"version":key[1],"source":REGISTRY,"sha256":digest})
        else:
            need(p["source"] is None and p["status"]=="workspace-source-and-notice-matched","unknown source role")
            locals.append((p["name"]+"@"+p["version"],p["manifestSha256"]))
        for path,n in p["notices"].items():
            need(exact_path(path) and HEX64.fullmatch(n["sha256"]) and type(n["size"]) is int and 0<n["size"]<=CAP,"unsafe notice member")
            notices.append({"package":p["name"]+"@"+p["version"],"path":path,"bytes":n["size"],"sha256":n["sha256"],"source":p["source"]})
    need(len(archives)==431 and len(locals)==10 and len(notices)==819 and sum(n["bytes"] for n in notices)==4224442,"current bounded census count")
    need(set(locals)=={(r["id"],r["manifest"]["sha256"]) for r in workspace["selectedWorkspaceRows"]},"workspace manifest role mismatch")
    return {"schema":1,"scope":"WINDOWS_0111_SOURCE_CENSUS_CANDIDATE_ONLY",
      "source":source,"tree":tree,"upstream":UPSTREAM,"lockSha256":LOCK,
      "normalizedReviewSha256":GRAPH,"workspacePatchSha256":PATCH,
      "workspaceProvenanceSha256":WORKSPACE_PROVENANCE,
      "archives":archives,"noticeReferences":notices,
      "observedUnmatched":[p["name"]+"@"+p["version"] for p in rows if p["status"]=="unmatched"],
      "declaredNotObserved":True,"linkedClosureVerified":False,"rightsApproved":False,
      "sourceCompletenessVerified":False,"relinkVerified":False,"releaseAuthorized":False}
def require_activation(recipe):
    need(APPROVED_RECIPE is not None and recipe==APPROVED_RECIPE,"candidate source integration not admitted")
