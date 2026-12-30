"""Verify exact content-addressed source object plan, without assembling or publishing assets."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import zipfile

PLAN="linux-0111-ubuntu-crt-full-source-object-plan.json"
CORR="linux-0111-ubuntu-crt-orig-source-correspondence.json"
PRIOR="linux-0111-ubuntu-crt-source-notice-candidate.json"
PRIOR_Z="linux-0111-ubuntu-crt-source-notice-objects.zip"
PLAN_SHA="df7e354e82d44bbfdbdd3d6951fd45b4d02622dca7e5370f3c2a8076fcee79ac"
CORR_SHA="16f7417c9241d99ef4b1dcedfdca1f14a1998a73061d9c3accbc3130903f61e4"

def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,label):
    if not ok:raise ValueError(label)

def validate(root,*,orig_dir=None):
    raw=(root/PLAN).read_bytes();cr=(root/CORR).read_bytes();pr=(root/PRIOR).read_bytes()
    need(len(raw)==9820 and sha(raw)==PLAN_SHA and len(cr)==5330 and sha(cr)==CORR_SHA,"plan/correspondence identity")
    d=json.loads(raw);c=json.loads(cr);p=json.loads(pr)
    need(sha(pr)==d["priorUbuntuCompanionSha256"]==c["previousSourceManifestSha256"],"prior source identity")
    for k in ("signatureCryptographicallyVerified","actualRebuildOrRelinkPerformed","rightsApproved","releaseAuthorized","consumerDefaultAuthorized"):
        need(d[k] is False,"authority")
    need(d["allOrigArchiveBytesRetainedAndVerified"] and c["fullOrigArchivesRetainedAndRehashed"] and
         d["all15SelectedSourceFilesExact"] and c["all15SelectedUpstreamFilesExact"],"actual source proof")
    need(d["actualOrigAcquisitionSha256"]==c["acquisitionSha256"],"acquisition binding")
    selected=[]
    for r in c["rows"]:
        inv=r.get("gccNestedInventory",r.get("archiveInventory"))
        selected+=inv["selectedMembers"]
    by_sha={r["sha256"]:r for r in p["upstreamSourceCandidates"]}
    need(len(selected)==15 and set(by_sha)=={r["sha256"] for r in selected} and all(
        by_sha[r["sha256"]]["bytes"]==r["bytes"] and by_sha[r["sha256"]]["gitBlobComputed"]==r["upstreamGitBlobComputed"]
        and r["exactUpstreamSourceMatch"] for r in selected),"exact selected source correspondence")
    rows=d["objects"];ids={r["sha256"]:r for r in rows}
    need(len(rows)==len(ids)==9 and sum(r["bytes"] for r in rows)==d["sourceObjectBytes"]==112579799,"object count")
    prior_zip=(root/PRIOR_Z).read_bytes()
    need(sha(prior_zip)==p["objectsZip"]["sha256"],"prior object ZIP")
    with zipfile.ZipFile(root/PRIOR_Z) as z:
        for r in rows:
            need(re.fullmatch(r"[0-9a-f]{64}",r["sha256"]) and 0<r["bytes"]<=256<<20,"object shape")
            if r["storageClass"]=="PRIOR_VERIFIED_PUBLIC_SOURCE_OBJECT_ZIP":
                info=z.getinfo(r["sha256"]);need(stat.S_ISREG(info.external_attr>>16) and info.file_size==r["bytes"],"prior object shape")
                need(sha(z.read(info))==r["sha256"],"prior object hash")
            else:
                need(r["storageClass"]=="EXACT_RETAINED_ORIG_ARCHIVE" and
                     any(q["origArchive"]["sha256"]==r["sha256"] and q["origArchive"]["bytes"]==r["bytes"] for q in c["rows"]),"orig source reference")
                if orig_dir is not None:
                    file=orig_dir/r["filename"];before=file.lstat()
                    need(stat.S_ISREG(before.st_mode) and before.st_size==r["bytes"] and
                         not (getattr(before,"st_file_attributes",0)&0x400),"orig source ordinary identity")
                    with file.open("rb") as f:need(hashlib.file_digest(f,"sha256").hexdigest()==r["sha256"],"orig source raw hash")
                    after=file.lstat()
                    need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)==
                         (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns),"orig source changed")
    candidates=d["reviewMaterialCandidates"]
    material={r[k] for r in candidates for k in ("sourceSha256","noticeSha256")}
    need(len(candidates)==4 and len(material)==6 and material==set(d["requiredSourceAndNoticeObjectSha256"]),"formal material subset")
    need(all(r["bomLicenseDisposition"]=="PENDING_ACTUAL_DISTRIBUTION_REVIEW" and
             re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+:/@-]{0,191}",r["id"]) for r in candidates),"unreviewed BOM scope")
    asset=d["companionReleaseAssetPlan"]
    need(asset["actualAssetCreated"] is False and asset["actualAssetSha256"] is None and asset["publishAuthorized"] is False,"asset authority")
    need(set(asset["formalGateMaterialMembers"])=={"materials/"+k for k in material} and
         set(asset["companionMetadataMembers"])=={"metadata/"+k for k in set(ids)-material} and
         set(asset["memberNames"])=={r["releaseMember"] for r in rows} and
         set(asset["memberNames"])==set(asset["formalGateMaterialMembers"])|set(asset["companionMetadataMembers"]),"member plan")
    return d

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--orig-dir",type=Path)
    args=p.parse_args();validate(Path(__file__).resolve().parent,orig_dir=args.orig_dir)
    print("UBUNTU_CRT_FULL_SOURCE_OBJECT_PLAN_MATCH_RELEASE_BLOCKED")
