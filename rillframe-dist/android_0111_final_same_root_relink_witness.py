"""Replay the exact old-lock Android three same-root relinks; no release authority."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import zipfile

HERE=Path(__file__).parent
MANIFEST="android-0111-final-same-root-relink-witness.json"
MANIFEST_SHA="5af788e31b68a49edcf500ea8b8025c7f9c34def32700ae4f2f462e327afd7a7"
NEW="a7f1a23d16de7152a763f3bb9d9e81a8fa5eefb174f2fac9edd708b9169d1b44"
OLD="5b0febf7aa641b98fdeca5023d7d128865d600d1dffd9a528d46ad06c7a9ca2c"
RUN=52760018996
RECIPE="ab297d2da8dcea50df7107494c24d82107a69227"
TREE="921abc9f4d5f78ccf6742717efbf917a6b8edfae"
LOCK="0b58cd784cf0d8ab668538f6f6a476515331dba3afc38f7dbc514fcbe74d14b4"
RESOLVER="fdcd6edf875ba4c853f3e8a7fc25d5aa946facac0a1b23a8765b0b9ba9455ab6"
TARGETS={"aarch64-linux-android":"arm64-v8a","armv7-linux-androideabi":"armeabi-v7a","x86_64-linux-android":"x86_64"}
MATERIAL="evidence/material-observation.json"
SUBJECTS=[MATERIAL,"evidence/preinstalled-sdk.json","out/android/candidate.json","out/android/nsh.aar","evidence/android-relink-preflight.json"]+["evidence/"+t+".relink-observation.json" for t in TARGETS]
def fail(ok,label):
    if not ok:raise ValueError(label)
def sha(b):return hashlib.sha256(b).hexdigest()
def row(b):return {"bytes":len(b),"sha256":sha(b)}
def pack(d):return json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()+b"\n"
def exact_zip(p,expected,size):
    with p.open("rb") as f:fail(p.stat().st_size==size and hashlib.file_digest(f,"sha256").hexdigest()==expected,"exact retained wrapper")
    return zipfile.ZipFile(p)
def trace_projection(d):
    fail(d["status"]=="OBSERVED" and d["returnedExit"]==d["tracerExit"]==0 and d["groupAbsent"] is True,"actual root trace")
    t=d["trace"];roles=[x["role"] for x in t["successfulExecs"]]
    fail(roles==["driver","shell","dirname","clang","lld"] and t["wrapperLineage"]["allTraceFilesExitZero"] is True,"exact driver lineage")
    return {"roles":roles,"traceFiles":len(t["lineage"]),"openedPathCount":t["openedPathCount"],"openedPathSha256":t["openedPathInventorySha256"],"entropyObservationCount":t["entropyDeviceObservation"]["count"],"traceSha256":sha(pack(t)),"tracerExit":0,"driverExit":0,"groupAbsent":True}
def attestation_rows(p,subjects):
    out={}
    for n,r in subjects.items():
        b=(p/(Path(n).name+".attestation-verification.json")).read_bytes()
        found=[];all_rows=json.loads(b)
        for q in all_rows:
            st=q["verificationResult"]["statement"]; pred=st["predicate"]; inv=pred["runDetails"]["metadata"]["invocationId"]
            if inv==f"https://github.com/blastmann/rillframe-nsh/actions/runs/{RUN}/attempts/1":found.append(st)
        fail(len(found)==1 and {x["name"]:x["digest"]["sha256"] for x in found[0]["subject"]}=={x:y["sha256"] for x,y in subjects.items()},"exact reviewed statement subject set")
        out[n]={"rawVerifiedReceipt":row(b),"matchingRunStatements":len(found),"totalStatements":len(all_rows),"canonicalStatementSha256":sha(pack(found[0]))}
    fail(len({x["canonicalStatementSha256"] for x in out.values()})==1,"same current statement")
    return out
def projection(new,old,attest_dir):
    with exact_zip(new,NEW,93569255) as z,exact_zip(old,OLD,93479276) as o:
        subjects={n:row(z.read(n)) for n in SUBJECTS}
        fail(subjects[MATERIAL]["sha256"]=="5cea803336add61eb674723053679048d38cd03c99728a5647144bebfb0cd952" and subjects["out/android/nsh.aar"]["sha256"]=="065a019f949b57d0d9fe1569efd94fc4f8aba43172e14007e89c38dde874eb9e","exact current material and AAR")
        fail(set(z.read("evidence/subject-checksums.txt").decode("ascii").splitlines())=={x["sha256"]+"  "+n for n,x in subjects.items()},"exact subject sums")
        d=json.loads(z.read(MATERIAL));prev=json.loads(o.read(MATERIAL));candidate=json.loads(z.read("out/android/candidate.json"))
        fail(d["cargoLockSha256"]==prev["cargoLockSha256"]==candidate["cargoLockSha256"]==LOCK and d["lockSelection"]==prev["lockSelection"]==candidate["lockSelection"] and d["lockSelection"]["receiptSha256"]==RESOLVER,"same old lock")
        fail(candidate["recipe"]==RECIPE and candidate["run"]==str(RUN) and candidate["attempt"]=="1" and d["releaseAuthorized"] is False and d["rightsStatus"]=="NOT_REVIEWED","candidate only")
        targets={}
        with zipfile.ZipFile(io.BytesIO(z.read("out/android/nsh.aar"))) as aar:
            for t,abi in TARGETS.items():
                m=d["targets"][t];q=prev["targets"][t];n="evidence/"+t+".relink-observation.json";r=json.loads(z.read(n))
                orig=r["originalOutput"];second=r["secondOutput"];bb=m["binaryBinding"];member=row(aar.read("jni/"+abi+"/libnsh.so"))
                fail(r["actualRelink"]=="BYTE_MATCH_CANDIDATE" and r["status"]=="OBSERVED_NOT_INDEPENDENT_REVIEW" and r["preFirstDependencyHoldComplete"] is True and r["secondExit"]==0 and all(r[k] is False for k in ("linkedClosureApproved","rightsApproved","releaseAuthorized")),"same input observation")
                fail({k:orig[k] for k in ("bytes","sha256")}==second==member and bb["rawLinkedSha256"]==bb["packagedElfSha256"]==member["sha256"] and bb["relation"]=="AAR_MEMBER_BYTE_IDENTICAL","actual raw/relink/package equality")
                fail(m["relinkObservation"]["sha256"]==subjects[n]["sha256"] and r["rootWitnessSha256"]==m["actualMap"]["rootCodegenWitnessSha256"] and r["preflightSha256"]==subjects["evidence/android-relink-preflight.json"]["sha256"],"exact references")
                dep=r["dependencyComparison"];inv=r["heldDependencyInventory"];count=r["dependencyCount"]
                fail(len(inv["inputs"])==dep["inputCount"]==count and not r["newlyDiscoveredAfterFirstPathTokens"] and r["firstDepfileObservedOpenPathTokens"]==r["secondDepfileObservedOpenPathTokens"] and len(r["firstDepfileObservedOpenPathTokens"])==count,"same held input identities")
                maps=r["mapComparison"];fail(not maps["unresolvedRootTokens"] and not maps["linkedClosureApproved"] and r["firstMapDependencyMatchedPathTokens"]==r["secondMapDependencyMatchedPathTokens"] and len(r["firstMapDependencyMatchedPathTokens"])==maps["observedFileCount"],"same resolved map input sets")
                old_graph=q["declaredNormalBuildGraph"];new_graph=m["declaredNormalBuildGraph"]
                before={x["identity"]:x for x in q["linkedMaterialObservations"]["files"]};after={x["identity"]:x for x in m["linkedMaterialObservations"]["files"]}
                targets[t]={"abi":abi,"firstAndSecondOutput":member,"previousOutputSha256":q["binaryBinding"]["packagedElfSha256"],"buildId":bb["packagedElf"]["buildId"],"needed":bb["packagedElf"]["needed"],"readelfSha256":bb["packagedElf"]["readelfSha256"],"rootWitnessSha256":r["rootWitnessSha256"],"firstTrace":trace_projection(r["firstTrace"]),"secondTrace":trace_projection(r["secondTrace"]),"effectiveProbeSha256":sha(pack(r["effectiveProbes"])),"heldInputs":count,"heldInventorySha256":dep["heldInventorySha256"],"firstDepfileSha256":r["firstDependencySha256"],"secondDepfileSha256":r["secondObservedDependencySha256"],"firstMapSha256":m["actualMap"]["mapSha256"],"secondMapSha256":r["secondMapSha256"],"mapInputCount":maps["observedFileCount"],"mapInputSetSha256":maps["observedMapInputsSha256"],"unresolvedRootTokens":0,"graphCount":len(new_graph),"graphSha256":sha(pack(new_graph)),"graphExactPriorRows":old_graph==new_graph,"compilerOutputMatchedCount":len(m["compilerOutputCandidates"]["matched"]),"sourceUnresolved":m["sourceUnresolved"],"mapRows":len(after),"unchangedExactMapRows":sum(before[k]==after[k] for k in before.keys()&after.keys()),"addedMapIdentities":len(after.keys()-before.keys()),"removedMapIdentities":len(before.keys()-after.keys()),"changedMapRows":len([k for k in before.keys()&after.keys() if before[k]!=after[k]]),"changedMapIdentitySha256":sorted(sha(k.encode()) for k in before.keys()&after.keys() if before[k]!=after[k])}
        notices=lambda a:{x:row(a.read(x)) for x in a.namelist() if x.startswith("evidence/notice-candidates/")}
        x,y=notices(z),notices(o)
        return {"schema":1,"scope":"ACTUAL_OLD_FROZEN_ANDROID_SAME_ROOT_RELINK_WITNESS_NOT_RELEASE","producer":{"run":RUN,"job":163298137016,"attempt":1,"recipe":RECIPE,"tree":TREE,"artifactId":18245894807,"artifactName":"android-0111-material-observation-android-frozen-four-patch-relink-1","zipBytes":93569255,"zipSha256":NEW},"previousAndroid":{"run":52749112926,"artifactId":18240789605,"zipSha256":OLD,"material":row(o.read(MATERIAL))},"source":{"commit":d["source"],"tree":d["tree"],"lockSha256":LOCK,"resolverReceiptSha256":RESOLVER,"oldFrozenLock":True},"subjects":subjects,"verifiedAttestations":attestation_rows(attest_dir,subjects),"targets":targets,"noticeObjects":{"count":len(x),"bytes":sum(q["bytes"] for q in x.values()),"exactPreviousObjects":x==y,"inventorySha256":sha(pack(x))},"linuxIndependentRebuildByteEquality":"NONPASS_SEPARATE_EVIDENCE","linuxIndependentRebuild":{"run":52760158868,"job":163298626929,"attempt":1,"recipe":RECIPE,"tree":TREE,"zipBytes":59841247,"zipSha256":"1d4471dd7e38a1a2163c325be6941503973c26ae5f9f57be760a77a4ba488723","newCliSha256":"2e7d9d9498fe2014d8d1623f74262d17a7479efe79a7051b7d868e3187a87add","originalRun":52742764379,"originalCliSha256":"c32bb3de5397645459f24501efec7f60afe8ee8abcd382a204c85a691d85feb3","verifiedStatementReceiptBytes":16057,"verifiedStatementReceiptSha256":"74c24ce7d8177f03ac89cb39b44e8602c692e62b9e713f82b32c0976c5e800ba","differingElfSections":9,"differingBytes":66460,"scope":"SEPARATE_INDEPENDENT_REVIEW_NOT_REPLAYED_BY_ANDROID_VERIFIER"},"futureDeterministicSharedLockNotReviewed":True,"nativePairStatus":"NOT_RUN","linkedClosureApproved":False,"rightsApproved":False,"reproductionApproved":False,"releaseAuthorized":False,"publishAuthorized":False,"consumerDefaultAuthorized":False}
def validate(raw):
    fail(sha(raw)==MANIFEST_SHA,"exact reviewed witness bytes")
    d=json.loads(raw)
    fail(pack(d)==raw and d["schema"]==1 and d["scope"]=="ACTUAL_OLD_FROZEN_ANDROID_SAME_ROOT_RELINK_WITNESS_NOT_RELEASE","exact witness scope")
    fail(all(d[k] is False for k in ("linkedClosureApproved","rightsApproved","reproductionApproved","releaseAuthorized","publishAuthorized","consumerDefaultAuthorized")) and d["linuxIndependentRebuildByteEquality"]=="NONPASS_SEPARATE_EVIDENCE" and d["nativePairStatus"]=="NOT_RUN","no authority")
    return d
if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--new",type=Path);ap.add_argument("--old",type=Path);ap.add_argument("--attest-dir",type=Path);a=ap.parse_args()
    d=validate((HERE/MANIFEST).read_bytes())
    fail(all(d[k] is False for k in ("linkedClosureApproved","rightsApproved","reproductionApproved","releaseAuthorized","publishAuthorized","consumerDefaultAuthorized")) and d["linuxIndependentRebuildByteEquality"]=="NONPASS_SEPARATE_EVIDENCE" and d["nativePairStatus"]=="NOT_RUN","no authority")
    if a.new or a.old or a.attest_dir:
        fail(a.new and a.old and a.attest_dir,"complete replay inputs")
        fail(pack(projection(a.new,a.old,a.attest_dir))==(HERE/MANIFEST).read_bytes(),"exact actual witness replay")
    print("ACTUAL_ANDROID_SAME_ROOT_RELINK_WITNESS_MATCH_RELEASE_BLOCKED")
