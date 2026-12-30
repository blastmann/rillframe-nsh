"""Exact frozen Android material checkpoint; read-only, no package or promotion."""
import argparse
import collections
import gzip
import hashlib
import io
import json
from pathlib import Path,PurePosixPath
import re
import stat
import zipfile

RECIPE="480b82165cde7a72d417e2f90f26649954c49c60"
TREE="cc194d938a88f4336c463c8f5ad7b157d6644549"
UPSTREAM="9b9260cd8ce04e797729e424c6188f79715bce85"
UPSTREAM_TREE="e496987694122c944f96afd6172b954a14aa07db"
LOCK="0b58cd784cf0d8ab668538f6f6a476515331dba3afc38f7dbc514fcbe74d14b4"
ARTIFACT_SHA="2d8165804169ad5e936acce2375dd46979d359bb3caf07dbe4aff5ad5676a99c"
SUBJECTS={
    "out/android/nsh.aar":(75720660,"2579ab1ffd509ea2097e3a43fb06583125ecac4b87527de262e1e8348c5bb124"),
    "evidence/material-observation.json":(1086995,"2ac64c86e9ce459ce3e4f5425e74ec75bf03cd9af38d33da0b650b30c2db43ab"),
    "evidence/preinstalled-sdk.json":(4971,"dbdbf08feabd062376b377a5545024296238c508ed8a58a0782ed8b68f644ca8"),
    "out/android/candidate.json":(16634,"6a22b0968bf7bb0e6b50613433506f8e8307004cd35e3d52ba98159a4acb66e0"),
}
TARGETS={
    "aarch64-linux-android":("arm64-v8a",463,453,818,308,234,"c4dce6ab36918df435666d3e4ab510f9e934680c21678f56ea6322fd8f6c7f7b"),
    "armv7-linux-androideabi":("armeabi-v7a",461,451,814,308,224,"5829f75ea22430a9fca7405766371ad9987f48d718228cda0d12a676113c1e3a"),
    "x86_64-linux-android":("x86_64",467,457,826,309,236,"c3cf08d357a0b3f8c6fdfed67d8de7a89c4ce01a065f8ccf4497384e34e27299"),
}
PATCHES={"crc32c":"0.6.9","escape-simd":"0.1.1","json-escape-simd":"3.1.3"}
NOTICE_PREFIX="evidence/notice-candidates/"

def need(ok,label):
    if not ok:raise ValueError(label)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def pack(row):return json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"

def unique(pairs):
    out={}
    for k,v in pairs:
        need(k not in out,"DUPLICATE_JSON_KEY");out[k]=v
    return out

def parse(raw):return json.loads(raw,object_pairs_hook=unique)

def canonical_zip(z,max_files,max_total,max_member):
    names=set();total=0
    for item in z.infolist():
        n=item.filename
        need(n not in names and bool(n) and not n.startswith("/") and "\\" not in n and
             not any(ord(ch)<32 or ord(ch)==127 for ch in n) and
             str(PurePosixPath(n.rstrip("/")))==n.rstrip("/") and
             ".." not in PurePosixPath(n).parts and not stat.S_ISLNK(item.external_attr>>16),
             "UNSAFE_ZIP_MEMBER")
        names.add(n);total+=item.file_size
        need(len(names)<=max_files and item.file_size<=max_member and total<=max_total,"ZIP_BOUND")
    return names,total

def derive(path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size==93194546,
         "EXACT_AAR_ARTIFACT_SIZE")
    with path.open("rb") as f:need(hashlib.file_digest(f,"sha256").hexdigest()==ARTIFACT_SHA,"EXACT_AAR_ARTIFACT_HASH")
    with zipfile.ZipFile(path) as z:
        names,total=canonical_zip(z,600,256<<20,160<<20)
        need(len(names)==319 and total==95609959,"EXACT_AAR_ARTIFACT_INVENTORY")
        subject_bytes={}
        for name,(size,digest) in SUBJECTS.items():
            raw=z.read(name);need(len(raw)==size and sha(raw)==digest,"ACTUAL_SUBJECT_HASH");subject_bytes[name]=raw
        need(z.read("evidence/subject-checksums.txt")==b"".join((hash_+"  "+name+"\n").encode() for name,(_,hash_) in SUBJECTS.items()),"SUBJECT_SUMS")
        raw=subject_bytes["evidence/material-observation.json"];m=parse(raw)
        c=parse(subject_bytes["out/android/candidate.json"])
        need(c["recipe"]==RECIPE and c["run"]=="52731933172" and c["attempt"]=="1" and c["commit"]==UPSTREAM and c["tree"]==UPSTREAM_TREE and c["candidateOnly"] is True and
             c["cargoLockSha256"]==m["cargoLockSha256"]==LOCK and m["source"]==UPSTREAM and m["tree"]==UPSTREAM_TREE and
             m["candidateReceiptSha256"]==SUBJECTS["out/android/candidate.json"][1] and c["aarSha256"]==m["productSha256"]==SUBJECTS["out/android/nsh.aar"][1] and
             m["releaseAuthorized"] is False and m["rightsStatus"]=="NOT_REVIEWED" and m["lockSelection"]==c["lockSelection"] and
             c["lockSelection"]["releaseAuthorized"] is False and c["lockSelection"]["rightsApproved"] is False,
             "ACTUAL_FROZEN_IDENTITY")
        need(set(m["targets"])==set(TARGETS) and c["minSdk"]==28 and c["abis"]==[x[0] for x in TARGETS.values()],"ACTUAL_ABI_SET")
        notice_inventory={}
        for name in sorted(x for x in names if x.startswith(NOTICE_PREFIX)):
            h=name.removeprefix(NOTICE_PREFIX)
            need(re.fullmatch("[0-9a-f]{64}",h) is not None,"NOTICE_OBJECT_NAME")
            data=z.read(name);need(0<len(data)<=2<<20 and sha(data)==h,"NOTICE_OBJECT_BYTES")
            notice_inventory[h]=len(data)
        need(len(notice_inventory)==309,"NOTICE_OBJECT_COUNT")
        union_notices=set();missing={};summary={}
        with zipfile.ZipFile(io.BytesIO(subject_bytes["out/android/nsh.aar"])) as aar:
            aa,_=canonical_zip(aar,32,256<<20,128<<20)
            need({i.filename for i in aar.infolist() if not i.is_dir()}==set(c["membersSha256"]),"AAR_MEMBER_INVENTORY")
            for name,digest in c["membersSha256"].items():need(sha(aar.read(name))==digest,"AAR_MEMBER_HASH")
            for target,(abi,count,registry,notice_count,distinct,linked_count,graph_digest) in TARGETS.items():
                r=m["targets"][target];rows=r["declaredNormalBuildGraph"]
                counts=collections.Counter(x["sourceStatus"] for x in rows);need(len(rows)==count and counts=={"REGISTRY_ARCHIVE_HASH_MATCH":registry,"PINNED_WORKSPACE_SOURCE":10} and r["sourceUnresolved"]==0,"GRAPH_SOURCE_COUNTS")
                all_notices=[n for item in rows for n in item["noticeCandidates"]]
                hashes={n["sha256"] for n in all_notices}
                need(len(all_notices)==notice_count and len(hashes)==distinct and all(n["status"]=="SOURCE_BYTES_MATCH" and notice_inventory.get(n["sha256"])==n["bytes"] for n in all_notices),"GRAPH_NOTICE_CANDIDATES")
                union_notices.update(hashes)
                none=[x for x in rows if not x["noticeCandidates"]]
                need(len(none)==35 and collections.Counter(x["sourceStatus"] for x in none)=={"REGISTRY_ARCHIVE_HASH_MATCH":25,"PINNED_WORKSPACE_SOURCE":10},"MISSING_ROOT_NOTICE_COUNT")
                for x in none:
                    key=(x["package"],x["version"],x["sourceStatus"],x.get("archiveSha256") or "",x.get("declaredLicense") or "")
                    missing.setdefault(key,[]).append(target)
                patches=[{"package":x["package"],"version":x["version"],"archiveSha256":x["archiveSha256"],"declaredLicense":x["declaredLicense"],"noticeCandidates":x["noticeCandidates"]} for x in rows if x["package"] in PATCHES]
                need({x["package"]:x["version"] for x in patches}==PATCHES and not any(x["package"] in {"base-encode","typedmap","async-scoped"} for x in rows),"ACTUAL_PATCH_SELECTION")
                b=r["binaryBinding"];binary=aar.read("jni/"+abi+"/libnsh.so");need(sha(binary)==b["rawLinkedSha256"]==b["packagedElfSha256"],"ACTUAL_RAW_AAR_ELF")
                w=r["rootCodegenWitness"];direct=w["actualDirectDriverWitness"];actual=r["actualMap"];linked=r["linkedMaterialObservations"];retained=r["retainedPublicMap"]
                need(sha(pack(direct))==actual["rootCodegenWitnessSha256"] and direct["driver"]==actual["rootDriverPin"] and direct["map"]["sha256"]==actual["mapSha256"]==retained["rawMapSha256"] and direct["linkedOutput"]["sha256"]==sha(binary),"ACTUAL_ROOT_RECEIPT_BINDING")
                need(direct["rootExit"]==0 and all(direct[k] is False for k in ("objectBytesRetained","linkedClosureApproved","rightsApproved","releaseAuthorized")) and direct["relinkStatus"]=="NOT_RUN","ACTUAL_ROOT_SCOPE")
                tokens={x["pathTokenSha256"] for x in direct["rootObjects"]}
                need(len(direct["rootObjects"])==2 and len(tokens)==2 and tokens==set(w["matchedUnresolvedRootTokenSha256"])==set(linked["unresolvedTokenSha256"]) and w["otherUnresolvedTokenSha256"]==[] and len(linked["files"])==linked_count and retained["redactedLineCount"]==8,"ACTUAL_ROOT_CANDIDATE_COVERAGE")
                gz=z.read("evidence/"+retained["name"]);need(len(gz)==retained["gzipBytes"] and sha(gz)==retained["gzipSha256"],"RETAINED_MAP_GZIP")
                with gzip.GzipFile(fileobj=io.BytesIO(gz)) as f:export=f.read((256<<20)+1)
                need(len(export)==retained["exportedMapBytes"] and sha(export)==retained["exportedMapSha256"],"RETAINED_MAP_BYTES")
                summary[target]={"abi":abi,"binaryBytes":len(binary),"binarySha256":sha(binary),"gnuBuildId":b["packagedElf"]["buildId"],"dynamicNeeded":b["packagedElf"]["needed"],
                    "declaredPackageCount":count,"registryArchiveCandidates":registry,"workspaceSourceCandidates":10,"sourceUnresolved":0,"resolverCanonicalGraphSha256":graph_digest,
                    "noticeRows":notice_count,"distinctNoticeObjects":distinct,"packagesWithoutRootNoticeCandidate":{"registry":25,"workspace":10},
                    "patchedRegistryRows":patches,"linkedObservedFiles":linked_count,"linkedObservedFilesCanonicalSha256":sha(pack(linked["files"])),
                    "rawMapSha256":retained["rawMapSha256"],"exportedMapSha256":retained["exportedMapSha256"],"gzipSha256":retained["gzipSha256"],
                    "redactedLineSha256":retained["redactedLineSha256"],"unresolvedRootTokenSha256":sorted(tokens),"otherUnresolvedTokenSha256":[],
                    "actualRootWitnessSha256":actual["rootCodegenWitnessSha256"],"rootDriverPin":actual["rootDriverPin"],"rootObjects":direct["rootObjects"]}
        need(union_notices==set(notice_inventory),"NOTICE_OBJECT_UNION")
        gaps=[{"package":k[0],"version":k[1],"sourceStatus":k[2],"archiveSha256":k[3] or None,"declaredLicense":k[4] or None,"targets":sorted(v),"status":"NO_ROOT_NOTICE_CANDIDATE_NOT_RIGHTS_DECISION"} for k,v in sorted(missing.items())]
        return {"schema":1,"scope":"ACTUAL_FROZEN_ANDROID_MATERIAL_CHECKPOINT_NOT_RELEASE",
                "producer":{"repository":"blastmann/rillframe-nsh","ref":"refs/heads/dot/android-0111-release-graph","recipe":RECIPE,"tree":TREE,"workflowId":454414093,"run":52731933172,"job":163203373999,"attempt":1,"result":"SUCCESS","artifactId":18233559457,"zipBytes":93194546,"zipSha256":ARTIFACT_SHA,"zipMembers":319},
                "source":{"commit":UPSTREAM,"tree":UPSTREAM_TREE,"cargoLockSha256":LOCK,"resolverRun":52722704409,"resolverArtifact":18229705153,"resolverReceiptSha256":c["lockSelection"]["receiptSha256"],"lockSelectionScope":"FROZEN_CANDIDATE_ONLY"},
                "subjects":{n:{"bytes":v[0],"sha256":v[1]} for n,v in SUBJECTS.items()},
                "attestationEvidence":{"verificationReceiptBytes":15767,"verificationReceiptSha256":"9d17ef7714cc2a3b9fb12bb30a612c6d06fa73664d899cf5bba6f51c8fb42cd8","status":"FOUR_SUBJECT_CRYPTOGRAPHIC_VERIFICATION_PASS_RETAINED","runInvocation":"https://github.com/blastmann/rillframe-nsh/actions/runs/52731933172/attempts/1"},
                "minSdk":28,"externalKotlinStdlib":c["externalKotlinStdlib"],"targets":summary,
                "noticeObjects":{"count":len(notice_inventory),"totalBytes":sum(notice_inventory.values()),"canonicalInventorySha256":sha(pack(notice_inventory))},
                "packagesWithoutRootNoticeCandidate":gaps,"historicalPair":{"status":"OLD_PAIR_ONLY_NOT_THIS_FROZEN_AAR","pairSha256":"dc2c5ed113f90efd60abeef0a5fdc8b0c9bcec6c0df8f828d158b82ede39706c","genericRun":52703343597,"oldAarSha256":"609f66dfddc033f270c8932b04cdcd69ca7aa11e82350a681db31037084582f8","oldCliSha256":"4b5c9bdda72f86cabb871f3286adf5a297509d4fad04df37e4a6c3f4b610e94b"},
                "gates":{"declaredSourceObservation":"ACTUAL_PASS_NOT_CORRESPONDING_SOURCE_REVIEW","rootObjectWitness":"ACTUAL_PASS_SIX_ROOT_CANDIDATES_NOT_RELINK","redactedMapLines":"UNRESOLVED_8_EACH_ABI","linkedClosure":"NOT_REVIEWED","rights":"NOT_REVIEWED","correspondingSource":"NOT_REVIEWED","relink":"NOT_RUN_OBJECT_BYTES_NOT_RETAINED","frozenLinuxCli":"NOT_BUILT_EXPLICIT_DRIVER_PENDING","newPairedGenericNative":"NOT_RUN","formalPackage":"NOT_RUN","releaseAuthorized":False,"consumerDefaultAuthorized":False}}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--artifact",required=True,type=Path);p.add_argument("--manifest",required=True,type=Path)
    args=p.parse_args();need(args.manifest.is_file() and not args.manifest.is_symlink() and args.manifest.stat().st_size<=1<<20,"MANIFEST_BOUND")
    need(args.manifest.read_bytes()==pack(derive(args.artifact)),"MATERIAL_CHECKPOINT_MISMATCH")
    print("FROZEN_ANDROID_MATERIAL_CHECKPOINT_MATCH_RELEASE_BLOCKED")
if __name__=="__main__":main()
