"""Validate exact Rust source/member witness, no source or release admission."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import zipfile

M="android-linux-0111-rust-src-native-member-witness.json"
H="dbb885e84a62be2e02c3ca923d22335e49b9ac06a88b009354288aac136ee000"
def sha(b):return hashlib.sha256(b).hexdigest()
def pack(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()+b"\n"
def need(x,label):
    if not x:raise ValueError(label)
def replay_map(z,v):
    names=set();count=0
    with z.open(v["mapMember"]) as f:
        h=hashlib.file_digest(f,"sha256").hexdigest()
    need(h==v["mapGzipSha256"],"exact retained map gzip")
    with z.open(v["mapMember"]) as f,gzip.GzipFile(fileobj=f) as raw:
        for line in raw:
            m=re.search(rb"libcompiler_builtins-[0-9a-f]+\.rlib\(([^)]+)\)",line)
            if m:names.add(m[1].decode("utf8"));count+=1
    need(sorted(sha(n.encode()) for n in names)==v["memberNameSha256"] and count==v["observedMapRows"],"exact actual member names and counts")
    rust=sum(bool(re.fullmatch(r"compiler_builtins-[0-9a-f]{16}\.compiler_builtins\.[0-9a-f]{16}-cgu\.[0-9]+\.rcgu\.o",n)) for n in names)
    need(rust==v["rustCguMembers"] and len(names)-rust==v["nativeNamedMembers"],"native member distinction")
def validate(raw,linux=None,android=None):
    need(len(raw)==22768 and sha(raw)==H,"exact witness")
    d=json.loads(raw);need(pack(d)==raw,"canonical witness")
    need(all(d[k] is False for k in ("newProducerArtifactsReviewed","generatedLinuxCopyrightReportIdentityProven","completeNativeSubmoduleClosureProven","linkedClosureApproved","rightsApproved","reproductionApproved","nativeAcceptanceApproved","releaseAuthorized","publishAuthorized","consumerDefaultAuthorized")),"no closure/authority")
    s=d["rustSourceComponent"];need(s["files"]==3701 and s["directories"]==948 and s["lockRegistryRows"]==30 and s["vendorFileChecksumsAllMatch"] and s["compilerRtCSourceFiles"]==0 and all(s[k] is False for k in ("signatureVerified","installed","extracted")),"exact source coverage")
    x=d["androidRawNativeMemberObservation"];need(sha(pack(x))==d["androidRawNativeMemberReceipt"]["sha256"],"exact raw member observation")
    expected={"x86_64-unknown-linux-gnu":(29,29,0),"aarch64-linux-android":(38,13,25),"armv7-linux-androideabi":(55,51,4),"x86_64-linux-android":(16,16,0)}
    need({v["target"]:(v["distinctMembers"],v["rustCguMembers"],v["nativeNamedMembers"]) for v in d["actualMapRows"]}==expected,"exact mapped member categories")
    for v in x["rows"]:
        need(len(v["nativeObjectMembers"])==expected[v["target"]][2],"exact native member rows")
        for m in v["nativeObjectMembers"]:
            need(m["machine"]=={"aarch64-linux-android":183,"armv7-linux-androideabi":40,"x86_64-linux-android":62}[v["target"]] and m["definedGlobalSymbols"],"actual native member ELF identity")
    q=d["compilerRtSourceCandidate"];need(q["actualNativeMemberCount"]==29 and len(q["primaryPaths"])==6 and q["compilerVersionIsNotSourceRevision"] and not q["primarySourceAndRecursiveLocalIncludesAcquired"] and not q["actualCompiledSourceByteCorrespondenceProven"],"source candidates only")
    for run,path in ((52742764379,linux),(52749112926,android)):
        if path is None:continue
        with zipfile.ZipFile(path) as z:
            for v in d["actualMapRows"]:
                if v["run"]!=run:continue
                b=z.read("evidence/material-observation.json");need(sha(b)==v["materialSha256"],"actual material")
                report=json.loads(b);rows=report["targets"][v["target"]]["linkedMaterialObservations"]["files"]
                rr=[q for q in rows if "/libcompiler_builtins-" in q["identity"]]
                need(len(rr)==1 and rr[0]["sha256"]==v["compilerBuiltinsRlibSha256"] and rr[0]["bytes"]==v["compilerBuiltinsRlibBytes"] and rr[0]["observedMembers"]==v["memberNameSha256"],"actual rlib material scope")
                replay_map(z,v)
    return d
if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--linux-zip",type=Path);ap.add_argument("--android-zip",type=Path);a=ap.parse_args()
    validate(Path(__file__).with_name(M).read_bytes(),a.linux_zip,a.android_zip)
    print("RUST_SRC_NATIVE_MEMBER_WITNESS_MATCH_RELEASE_BLOCKED")
