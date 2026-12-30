"""Verify exact conservative source notice candidates, not release rights."""
import hashlib
import json
from pathlib import Path
import re
import stat
import zipfile

M = "linux-0111-rust-library-attribution-candidate.json"
Z = "linux-0111-rust-library-attribution-objects.zip"
PRIOR = "linux-0111-frozen-linked-source-coverage-candidates.json"
PRIOR_Z = "linux-0111-frozen-linked-source-objects.zip"

def sha(b):
    return hashlib.sha256(b).hexdigest()

def need(ok,label):
    if not ok:raise ValueError(label)

def objects(path, expected, digest, size):
    raw=path.read_bytes()
    need(len(raw)==size and sha(raw)==digest,"object ZIP identity")
    found={}
    with zipfile.ZipFile(path) as z:
        rows=z.infolist()
        need(len(rows)==len(expected) and {r.filename for r in rows}==set(expected),"object set")
        for r in rows:
            need(stat.S_ISREG(r.external_attr>>16) and r.file_size==expected[r.filename],"object shape")
            b=z.read(r);need(sha(b)==r.filename,"object SHA")
            found[r.filename]=b
    return found

def validate(root):
    raw=(root/M).read_bytes()
    need(len(raw)==26382 and sha(raw)=="19a9d30b1806a73adde3bd055615522729cd3df3b1f3434b178906155e127aaa","manifest identity")
    doc=json.loads(raw);praw=(root/PRIOR).read_bytes()
    need(sha(praw)==doc["priorLinkedSourceSupplementSha256"],"prior manifest identity")
    prior=json.loads(praw);p=prior["objectsZip"];z=doc["objectsZip"]
    new=objects(root/Z,{r["sha256"]:r["bytes"] for r in z["objects"]},z["sha256"],z["bytes"])
    old=objects(root/PRIOR_Z,{r["sha256"]:r["bytes"] for r in p["objects"]},p["sha256"],p["bytes"])
    need(len(new)==25 and not any(k in new and new[k]!=v for k,v in old.items()),"object identity")
    all_objects=old|new
    for k in ("rightsApproved","releaseAuthorized","consumerDefaultAuthorized","currentLinuxReportIdentityProven","completeCurrentLinuxRegistryCoverageProven"):
        need(doc[k] is False,"authority")
    rr=doc["exactConservativeRustRegistryRows"];wr=doc["exactConservativeRustWorkspaceRows"]
    need(len(rr)==8 and len(wr)==6 and len({r["observedRlib"]["identity"] for r in rr+wr})==14,"source rows")
    for r in rr:
        need(bool(r["noticeCandidates"]) and all(n["sha256"] in all_objects and len(all_objects[n["sha256"]])==n.get("bytes",n.get("size")) for n in r["noticeCandidates"]),"registry notices")
    for r in wr:
        need(all(k in all_objects for k in [r["manifest"]["sha256"],*r["rootAndMetadataObjects"],*r["additionalNoticeObjects"]]),"workspace notices")
    for r in doc["additionalOfficialNoticeSources"]+doc["generatorSource"]:
        need(r["sha256"] in new and len(new[r["sha256"]])==r["bytes"],"official source objects")
    report=new[doc["observedReport"]["sha256"]]
    need(len(report)==doc["observedReport"]["bytes"],"report bytes")
    headings=re.findall(r"<h3>[^<]*? ([a-zA-Z0-9_.+-]+)</h3>",report.decode())
    rows=doc["exactCurrentLinuxReportHeadingMatches"]
    need(len(rows)==8 and sum(r["exactHeadingPresent"] for r in rows)==3,"report coverage")
    need(all((r["package"]+"-"+r["version"] in headings)==r["exactHeadingPresent"] for r in rows),"report heading match")
    return doc

if __name__=="__main__":
    validate(Path(__file__).resolve().parent)
    print("RUST_LIBRARY_ATTRIBUTION_CANDIDATES_MATCH_RELEASE_BLOCKED")
