"""Exact frozen Linux no-build evidence verification, never release admission."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import zipfile

HERE=Path(__file__).resolve().parent
MANIFEST_SHA="6c92c7cec30412303b474a697f39efb2fb048dccd3125b29b7b56a37ae8841d4"
ZIP_SHA="5e913c03fb351396a396e7d93270f11e7ef035015d2fe14b6d3d8ab37b85027e"
MATERIAL_SHA="87291acfa42974ec8fdfe0d7341593100fa4f8972ee619767dd51c8e2baf0609"
OLD_MATERIAL_SHA="3c274b2c05df8600eff0d1a4820b9ff068a0488114756b894952006786389d21"
SCOPE="EXACT_FROZEN_LINUX_NO_BUILD_SOURCE_NOTICE_CANDIDATES_NOT_RIGHTS_OR_RELEASE"
def need(ok,label):
    if not ok:raise ValueError(label)
def sha(b):return hashlib.sha256(b).hexdigest()
def pack(q):return json.dumps(q,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()+b"\n"
def bounded(path,limit,digest):
    need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=limit,"LINUX_SUPPLEMENT_FILE")
    with path.open("rb") as f:b=f.read(limit+1)
    need(len(b)<=limit and sha(b)==digest,"LINUX_SUPPLEMENT_DIGEST");return b
def verify(manifest,objects,material=None,old=None):
    raw=bounded(manifest,1<<20,MANIFEST_SHA);q=json.loads(raw)
    need(pack(q)==raw and q["schema"]==1 and q["scope"]==SCOPE
         and all(q[k] is False for k in ("rightsApproved","releaseAuthorized","consumerDefaultAuthorized"))
         and q["linked"]["linkedClosureApproved"] is False and q["relinkStatus"]=="NOT_RUN","LINUX_SUPPLEMENT_AUTHORITY")
    rows=q["registry"]["rootNoticeMissingRows"];ids={r["id"] for r in rows}
    need(len(rows)==len(ids)==76 and sum(r["androidSupplementExactArchive"] is True for r in rows)==19
         and sum(r["archiveBytes"] for r in rows)==7277706 and sum(bool(r["historicalRootNoticeCandidates"]) for r in rows)==73
         and {r["id"] for r in rows if not r["historicalRootNoticeCandidates"]}==set(q["registry"]["missingRootTextExplicitGrantOptions"]),"LINUX_SUPPLEMENT_COVERAGE")
    need(q["registry"]["selfCellPermissiveOption"]["licenseElection"]=="NOT_REVIEWED","LINUX_SUPPLEMENT_ELECTION")
    refs={}
    def ref(row):
        h=row["sha256"];size=row["bytes"]
        need(type(h) is str and re.fullmatch("[0-9a-f]{64}",h) and type(size) is int and 0<size<=1<<20 and (h not in refs or refs[h]==size),"LINUX_SUPPLEMENT_OBJECT")
        refs[h]=size
    for r in rows:
        need(r["rightsReviewed"] is False,"LINUX_SUPPLEMENT_RIGHTS")
        for n in r["historicalRootNoticeCandidates"]+r["extraHistoricCandidates"]:ref(n)
    for g in q["registry"]["grantDocuments"]:
        need(g["publisherEqual"] is True,"LINUX_SUPPLEMENT_GRANT_PROVENANCE");ref(g)
    for w in q["workspace"]["manifests"]:ref(w)
    ref(q["workspace"]["rootLicense"])
    for a in q["linked"]["declaredAliasManifests"].values():ref(a["manifest"])
    need(refs==q["objectsZip"]["objects"] and len(refs)==55 and sum(refs.values())==187015,"LINUX_SUPPLEMENT_OBJECT_COVERAGE")
    raw=bounded(objects,1<<20,ZIP_SHA);need(len(raw)==q["objectsZip"]["bytes"] and sha(raw)==q["objectsZip"]["sha256"],"LINUX_SUPPLEMENT_ZIP")
    from io import BytesIO
    with zipfile.ZipFile(BytesIO(raw)) as z:
        entries=z.infolist()
        need(len(entries)==len(refs) and {i.filename for i in entries}==set(refs),"LINUX_SUPPLEMENT_ZIP_INVENTORY")
        for i in entries:
            need(stat.S_ISREG(i.external_attr>>16) and i.file_size==refs[i.filename],"LINUX_SUPPLEMENT_ZIP_TYPE")
            b=z.read(i);need(len(b)==refs[i.filename] and sha(b)==i.filename,"LINUX_SUPPLEMENT_ZIP_MEMBER")
    if material is not None:
        actual=json.loads(bounded(material,2<<20,MATERIAL_SHA))["targets"]["x86_64-unknown-linux-gnu"]
        graph=actual["declaredNormalBuildGraph"];g={r["package"]+"@"+r["version"]:r for r in graph}
        need(len(graph)==len(g)==636 and actual["sourceUnresolved"]==0 and set(ids)=={k for k,r in g.items() if r["sourceStatus"]=="REGISTRY_ARCHIVE_HASH_MATCH" and not r["noticeCandidates"]},"LINUX_SUPPLEMENT_ACTUAL_GRAPH")
        for r in rows:
            need(all(r[k]==g[r["id"]][k] for k in ("archiveSha256","archiveBytes","declaredLicense")),"LINUX_SUPPLEMENT_ACTUAL_REGISTRY")
        files={x["identity"]:x for x in actual["linkedMaterialObservations"]["files"]}
        linked=q["linked"]["rows"];need(len(linked)==len(files)==358 and set(files)=={x["identity"] for x in linked},"LINUX_SUPPLEMENT_ACTUAL_LINKED")
        for x in linked:
            need(all(x[k]==files[x["identity"]][k] for k in ("bytes","sha256","observedMemberCount")) and set(x["candidatePackageIds"])<=set(g),"LINUX_SUPPLEMENT_ACTUAL_LINKED_ROW")
        need(actual["linkedMaterialObservations"]["linkedClosure"]=="UNREVIEWED_NOT_COMPLETE" and actual["rootEffectiveLinkerAudit"]["actualEffectiveLinkerProven"] is True,"LINUX_SUPPLEMENT_ACTUAL_SCOPE")
        if old is not None:
            prior=json.loads(bounded(old,2<<20,OLD_MATERIAL_SHA))["targets"]["x86_64-unknown-linux-gnu"]
            p={r["package"]+"@"+r["version"]:r for r in prior["declaredNormalBuildGraph"]}
            common=set(g)&set(p)
            need(len(common)==632 and all(g[k]==p[k] for k in common),"LINUX_SUPPLEMENT_HISTORIC_COMMON")
    elif old is not None:raise ValueError("LINUX_SUPPLEMENT_REQUIRE_ACTUAL")
    return "LINUX_SOURCE_NOTICE_CANDIDATES_MATCH_RELEASE_BLOCKED"
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest",type=Path,default=HERE/"android-0111-frozen-linux-source-notice-closure-candidates.json")
    p.add_argument("--objects",type=Path,default=HERE/"android-0111-frozen-linux-source-notice-objects.zip")
    p.add_argument("--material",type=Path);p.add_argument("--historical-material",type=Path)
    a=p.parse_args();print(verify(a.manifest,a.objects,a.material,a.historical_material))
if __name__=="__main__":main()
