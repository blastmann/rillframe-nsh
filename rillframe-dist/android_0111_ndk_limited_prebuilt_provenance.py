"""Exact NDK r30 limited prebuilt and NOTICE provenance; no source or release approval."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

HERE=Path(__file__).parent
MANIFEST="android-0111-ndk-limited-prebuilt-provenance.json"
MANIFEST_SHA="8493d5b87f960c930c7e9eb288a38fa997b969d0aaa36d813148f6cd03e79c01"
NDK_SHA="b830098aaf18b67a42eb831c404e15e5f2990a474f054ac145b0bc957ac6d729"
CROSS_SHA="bc5a57984d0f772f4d7f6556487efdbfc8ecab016fd6a293330842bea0382b9f"
FINAL_SHA="a7f1a23d16de7152a763f3bb9d9e81a8fa5eefb174f2fac9edd708b9169d1b44"
BASE="android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/"
GIT_REV="d3a4496257f6e19fe25dd960a8ceee1d848a31a8"
NAMES=("crtbegin_so.o","crtend_so.o","libandroid.so","libc.so","libdl.so","libjnigraphics.so","liblog.so","libm.so")
OFFICIAL={
"aarch64-linux-android":("bfb75ecfebe2fbff58838436ee82bd431d07c411","78c04fba60b6c483d8639409a5a8f1969a0d885c","e2d379e1ff8a6f1dd4d5b1ac6dd0c0bf0905da7a","89334449a47271e86e0ffbe182e760cf3478e457","4cf2c2d0e74d2d796880215c6f7b4b0beec0e51a","e75edd9196b6165d4e89507294c181a6e0843084","e60c0fdcd1ba0f19a572a48e722ba2f08baad4a9","c04beb375c8a0673253633f21996f45a7ababb4f"),
"arm-linux-androideabi":("6413ceb8dd87af1d5b835dffdf2924631230185c","e3a599d84a8cde6e4c15d999860cc8c9db032119","8743bd8c0a5254b9eb8a523b4ec3f2d2e741965e","96b89af68589d4ab075765cb24492ab288d4e4b5","c4743d8abd59852aa79d10d05678c9451b3fe8c5","c43f53baf2c36ac1cee710834fcafae4ecf5d52c","9453d74abf4e9031a3a97e4819f675a2cc993841","4fcc09edc32af0df55431785321974b05d6fa13a"),
"x86_64-linux-android":("567daff54c58f47e0c31a2ef358cac4735e5c","22b28279ae17096db48151fd75692dbcab934fc6","d0bcc2ebeac6321ece2f8de71f4af304158059a7","7fe2c022d1d20565c6310d23a3b7f01332704d1a","6d4d436e7acccb5120dc2c611d1a46d64fd39169","c1ab95903ffe7ae7a05bdc8d6c2bc62d3342da55","2a7b8f65a068f3b27a8c74848e0e7afefda50997","98852bc9c1c2acce27ef67b5ff522f3a072a0dff")}
TARGETS={"aarch64-linux-android":"aarch64-linux-android","arm-linux-androideabi":"armv7-linux-androideabi","x86_64-linux-android":"x86_64-linux-android"}
def need(ok,label):
    if not ok:raise ValueError(label)
def sha(b):return hashlib.sha256(b).hexdigest()
def pack(d):return json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()+b"\n"
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def exact_zip(p,expected,size):
    with p.open("rb") as f:need(p.stat().st_size==size and hashlib.file_digest(f,"sha256").hexdigest()==expected,"exact retained archive")
    return zipfile.ZipFile(p)
def row(raw):return {"bytes":len(raw),"sha256":sha(raw),"gitBlob":blob(raw)}
def projection(ndk,cross,final):
    raw=cross.read_bytes();need(len(raw)==41396 and sha(raw)==CROSS_SHA,"exact prior target-byte crossmatch")
    prior=json.loads(raw);old=[x for x in prior["rows"] if x["archive"]=="android-ndk-r30-windows.zip"]
    need(len(old)==27,"exact prior NDK target records")
    with exact_zip(ndk,NDK_SHA,727980788) as z,exact_zip(final,FINAL_SHA,93569255) as f:
        new={}
        for target in TARGETS.values():
            sidecar=json.loads(f.read("evidence/"+target+".relink-observation.json"))
            need(sidecar["preFirstDependencyHoldComplete"] is True and sidecar["actualRelink"]=="BYTE_MATCH_CANDIDATE","exact new held target receipt scope")
            new[target]={r["identity"]:r for r in sidecar["heldDependencyInventory"]["inputs"]}
        cross_rows=[]
        for r in old:
            b=z.read(r["archiveMember"]);n=new[r["target"]][r["identity"]]
            need(len(b)==r["bytes"]==n["bytes"] and sha(b)==r["sha256"]==n["sha256"],"prior and new actual target bytes")
            cross_rows.append({"target":r["target"],"archiveMember":r["archiveMember"],"bytes":len(b),"sha256":sha(b)})
        rows=[]
        for arch,ids in OFFICIAL.items():
            for n,g in zip(NAMES,ids,strict=True):
                path="platform/sysroot/usr/lib/"+arch+"/28/"+n
                member=BASE+path.removeprefix("platform/")
                match=[r for r in cross_rows if r["archiveMember"]==member];need(len(match)==1,"prior exact observed object")
                b=z.read(member);local=row(b);same=local["gitBlob"]==g
                need(same==(n!="crtbegin_so.o"),"known prebuilt match/mismatch")
                rows.append({"target":TARGETS[arch],"archiveMember":member,"officialPrebuiltPath":path,"officialGitBlob":g,"officialMetadataIndependentlyTranscribed":not (arch=="x86_64-linux-android" and n in ("libjnigraphics.so","liblog.so")),"local":local,"exactPrebuiltBlobMatch":same,"kind":"LINK_TIME_OS_STUB" if n.endswith(".so") else "CRT_OBJECT"})
        notice=row(z.read(BASE+"sysroot/NOTICE"))
        need(notice=={"bytes":472407,"sha256":"0ed879a95b81b7d73beb4bc8ca5d1899ce5e3d65cedecbb9b642fc34d00005e8","gitBlob":"3eaf910aee186538fe13a19767b35840767ee3bc"},"exact tracked prebuilt NOTICE")
        metadata={n:row(z.read(n)) for n in ("android-ndk-r30/source.properties",BASE+"aosp_manifest_16134705.xml",BASE+"manifest_16134705.xml",BASE+"BUILD_INFO")}
        need(b"Pkg.Revision = 30.0.16248370" in z.read("android-ndk-r30/source.properties"),"exact actual NDK revision")
        need(all(b"bionic" not in z.read(n).lower() for n in metadata if n.endswith(".xml") or n.endswith("BUILD_INFO")),"no direct bionic pin in retained LLVM metadata")
    return {"schema":1,"scope":"EXACT_NDK_PREBUILT_OBSERVATION_NOT_BIONIC_SOURCE_CORRESPONDENCE","ndk":{"revision":"30.0.16248370","url":"https://dl.google.com/android/repository/android-ndk-r30-windows.zip","bytes":727980788,"sha256":NDK_SHA},"officialReleaseManifest":{"tag":"ndk-r30","tagObject":"20e1a6e5927ff8fa57b6c6fd6bdabc51dc5c2ff2","commit":"7ffdb791d72810a49e610459736c68a09fc94789","tree":"2c96ff1407fb4cf029b11414231f1912bcdd4418","defaultXmlGitBlob":"4ebd61baab1e3352cd3bbb924ab24357f6d13407","tagBuildNumber":"16248506","packageBuildNumber":"16248370","directBionicProjectPresent":False},"officialPrebuilt":{"repository":"platform/prebuilts/ndk","tagObject":"708d07a0eff723a7f5b13023fb8ea036e40d66f4","commit":GIT_REV,"tree":"43d31c287257f5ccba241427067b3119689026f9","sysrootTree":"f1abea6e9e7e91ee4732cf7176bfbe1adf4c1d4a","metadataUrl":"https://android.googlesource.com/platform/prebuilts/ndk/+/"+GIT_REV+"/platform/sysroot/","independentTranscribedRows":22,"independentExactMatches":19,"ownerConfirmedAdditionalMatches":2,"totalMatches":21,"mismatches":3},"priorCrossmatch":{"run":52749112926,"sha256":CROSS_SHA,"rows":84},"newHeldTargetObservation":{"run":52760018996,"artifactId":18245894807,"wrapperSha256":FINAL_SHA,"sameExactNdkRows":27,"rows":cross_rows},"api28PrebuiltRows":rows,"sysrootNotice":{"archiveMember":BASE+"sysroot/NOTICE","officialPrebuiltPath":"platform/sysroot/NOTICE","local":notice,"officialGitBlob":notice["gitBlob"],"exactPrebuiltBlobMatch":True},"retainedMetadata":metadata,"officialTagMatchesActualPackageBuild":False,"exactBionicSourceCommitProven":False,"crtbeginTransformationProven":False,"actualCompiledSourceCorrespondenceProven":False,"linkedClosureApproved":False,"rightsApproved":False,"releaseAuthorized":False,"consumerDefaultAuthorized":False}
def validate(raw):
    need(sha(raw)==MANIFEST_SHA,"exact reviewed witness")
    d=json.loads(raw)
    need(pack(d)==raw and d["scope"]=="EXACT_NDK_PREBUILT_OBSERVATION_NOT_BIONIC_SOURCE_CORRESPONDENCE","canonical scope")
    need(all(d[k] is False for k in ("officialTagMatchesActualPackageBuild","exactBionicSourceCommitProven","crtbeginTransformationProven","actualCompiledSourceCorrespondenceProven","linkedClosureApproved","rightsApproved","releaseAuthorized","consumerDefaultAuthorized")),"no inferred source or authority")
    rows=d["api28PrebuiltRows"]; independent=[r for r in rows if r["officialMetadataIndependentlyTranscribed"]]
    need(len(rows)==24 and len(independent)==22 and sum(r["exactPrebuiltBlobMatch"] for r in independent)==19 and sum(r["exactPrebuiltBlobMatch"] for r in rows)==21,"exact bounded metadata distinction")
    return d
if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ndk",type=Path);ap.add_argument("--cross",type=Path);ap.add_argument("--final",type=Path);a=ap.parse_args()
    raw=(HERE/MANIFEST).read_bytes();d=validate(raw)
    if a.ndk or a.cross or a.final:
        need(a.ndk and a.cross and a.final,"complete retained replay inputs")
        need(pack(projection(a.ndk,a.cross,a.final))==raw,"exact limited provenance replay")
    print("NDK_LIMITED_PREBUILT_PROVENANCE_MATCH_RELEASE_BLOCKED")
