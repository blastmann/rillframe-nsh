"""Verify exact Android final source witness candidates; no linked/relink/rights authority."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import stat
import zipfile

M="android-0111-final-source-witness-candidates.json"
Z="android-0111-final-source-witness-objects.zip"
M_SHA="91a07f76de5dac26fa69a04b0d3ca97cf644fdf3edafcdf2be92ce74976628e2"
Z_SHA="a36c271457f53792bb848e4d011bace87a4564d2fe395a5346e2c4c19cf30176"
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def need(ok,label):
    if not ok:raise ValueError(label)
def validate(root,*,actual_dir=None,previous_material=None):
    raw=(root/M).read_bytes();need(len(raw)==173397 and sha(raw)==M_SHA,"manifest identity")
    d=json.loads(raw);pack=(root/Z).read_bytes()
    need(len(pack)==1309523 and sha(pack)==Z_SHA,"object ZIP identity")
    expected={r["sha256"]:r["bytes"] for r in d["objectsZip"]["objects"]};need(len(expected)==23 and sum(expected.values())==2631370,"object count")
    with zipfile.ZipFile(root/Z) as z:
        rows=z.infolist();need(len(rows)==len(expected) and {r.filename for r in rows}==set(expected),"object set")
        for r in rows:
            need(stat.S_ISREG(r.external_attr>>16) and r.file_size==expected[r.filename],"object shape")
            need(sha(z.read(r))==r.filename,"object hash")
    for k in ("compiledDeltaCauseProven","linkedClosureApproved","rightsApproved","releaseAuthorized","consumerDefaultAuthorized","ndkBionicExactSourceRevisionProven"):
        need(d[k] is False,"candidate authority")
    need(d["relinkStatus"]=="NOT_RUN","relink")
    r=d["registrySourceAvailabilityCandidates"]
    need(len(r)==457 and len({q["id"] for q in r})==457 and Counter(q["sourceAvailabilityCandidate"] for q in r)=={
        "EXACT_PRIOR_SCOPE_B_ARCHIVE_IDENTITY":455,"EXACT_REHASHED_PRIMARY_ARCHIVE":1,
        "EXACT_PRIOR_REVIEWED_HISTORIC_ARCHIVE_SOURCE_NOTICE":1},"registry coverage")
    cross=d["actualOfficialToolchainArchiveCrossmatch"]
    need(len(cross["rows"])==84 and sha(canonical(cross)+bytes([10]))==d["actualOfficialToolchainArchiveCrossmatchSha256"],"target archive proof")
    for t in d["targets"]:
        need(t["relinkStatus"]=="NOT_RUN" and t["trace"]["status"]=="NONPASS" and
             t["preFirstCompleteHeldProven"] is False and t["rootObjectBytesRetained"] is False and
             t["newSoSha256"]!=t["oldSoSha256"] and t["exactMapRowsInFirstDepInventory"]==t["mapRows"],"ABI scope")
        tools=[r for r in cross["rows"] if r["target"]==t["target"]]
        need(Counter(r["identity"].split("/")[0] for r in tools)=={"rust":19,"android-ndk":9},"target tool count")
    need(len(d["rustSourceCandidates"])==19 and len(d["twoAdditionalRustSourceArchives"]["rows"])==2,"Rust source scope")
    for r in d["twoAdditionalRustSourceArchives"]["rows"]:
        need(expected[r["sha256"]]==r["bytes"] and all(expected[n["sha256"]]==n["bytes"] for n in r["noticeCandidates"]),"Rust source objects")
    if actual_dir is not None:
        b=(actual_dir/"material-observation.json").read_bytes();need(sha(b)==d["actualMaterialSha256"],"actual material")
        current=json.loads(b)
        if previous_material is not None:
            b=previous_material.read_bytes();need(sha(b)==d["previousMaterialSha256"],"prior material")
            previous=json.loads(b)
        else:previous=None
        for t in d["targets"]:
            target=t["target"];v=current["targets"][target]
            need(sha(canonical(v["declaredNormalBuildGraph"]))==t["declaredGraphCanonicalSha256"] and
                 sha(canonical(v["linkedMaterialObservations"]["files"]))==t["mapCanonicalSha256"],"actual graph/map")
            rr=(actual_dir/(target+".relink-observation.json")).read_bytes();need(sha(rr)==t["relinkObservationSha256"],"actual relink observation")
            ro=json.loads(rr)
            dep={q["identity"]:q for q in ro["heldDependencyInventory"]["inputs"]}
            need(sha(canonical(ro["heldDependencyInventory"]["inputs"]))==t["firstDependencyInventoryCanonicalSha256"],"actual dependency inventory")
            l={q["identity"]:q for q in v["linkedMaterialObservations"]["files"]}
            need(all((dep[k]["sha256"],dep[k]["bytes"])==(q["sha256"],q["bytes"]) for k,q in l.items()),"map dependency intersection")
            cc=v["compilerOutputCandidates"]["matched"]
            need(sha(canonical(cc))==t["compilerPackageManifestCandidateCanonicalSha256"] and
                 {q["outputIdentity"] for q in cc}=={k for k in l if k.startswith("workspace/")} and
                 all((q["outputSha256"],q["outputBytes"])==(l[q["outputIdentity"]]["sha256"],l[q["outputIdentity"]]["bytes"]) for q in cc),"compiler candidate identity")
            if previous is not None:
                old=previous["targets"][target];l0={q["identity"]:q for q in old["linkedMaterialObservations"]["files"]}
                need(old["declaredNormalBuildGraph"]==v["declaredNormalBuildGraph"] and set(l0)==set(l) and sum(l[k]==l0[k] for k in l)==t["oldMapCompleteRowMatches"],"old exact coverage")
            tools=[r for r in cross["rows"] if r["target"]==target]
            need(all((r["sha256"],r["bytes"])==(dep[r["identity"]]["sha256"],dep[r["identity"]]["bytes"]) for r in tools),"actual target data correspondence")
        aar=actual_dir/"nsh.aar"
        with aar.open("rb") as f:need(hashlib.file_digest(f,"sha256").hexdigest()==d["actualAarSha256"],"actual AAR")
        with zipfile.ZipFile(aar) as z:
            for e in d["embeddedActualFullByteMatches"]:
                b=z.read(e["aarMember"]);need(sha(b)==e["sha256"] and len(b)==e["bytes"],"actual AAR member")
                for r in e["sourceMatches"]:
                    pos=r["exactFullByteFileOffsets"]
                    if pos:
                        need(all(sha(b[p:p+r["bytes"]])==r["sha256"] for p in pos),"actual embedded bytes")
    return d
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--actual-dir",type=Path);p.add_argument("--previous-material",type=Path)
    args=p.parse_args();validate(Path(__file__).resolve().parent,actual_dir=args.actual_dir,previous_material=args.previous_material)
    print("ANDROID_FINAL_SOURCE_WITNESS_CANDIDATES_MATCH_RELEASE_BLOCKED")
