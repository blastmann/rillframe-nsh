"""Pinned prior public metadata -> conservative NSH candidate-material plan.
No acquisition, source or binary extraction, legal approval, or release activation.
Historical receipts are review references only; a new candidate must repeat the
actual source/notice and build gates in its own hosted run.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

SOURCE="a8ebc845274f0780a5138e8e693568ec8ee54648"
TREE="49ce52c51225badedced905e53923f578915b071"
LOCK="1c2566cf97a4ee28fde21e17cc8461d9d18a587c6f323d21852e2f507f884042"
RECIPE="40c8698cc43593cdc595cd8d840986f1aad47ecc"
GRAPH="71dbaaefab205e1ff615c4cb4cb48c7d4b75ff8b76eebc35464524810d087b2e"
PINS={"inventory":"5040991411b34008e364d0ee4cb3c49f62ee7c19b2e9cd49bb6a31ee46d86377",
      "stage":"b7be5b764a87a8f9d60d12050219d8633fd192327d29cfcc58eff364cd428916",
      "link":"6938726f3db9b377f9b63d14145520b62778cab5a10b0ca843e1932db0363d75"}
REGISTRY="registry+https://github.com/rust-lang/crates.io-index"
TARGET="x86_64-pc-windows-msvc"
FEATURES="desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib".split(",")
MAX=2*1024*1024
HEX=re.compile(r"[0-9a-f]{64}\Z")
TOKEN=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,109}\Z")
LICENSE=re.compile(r"[A-Za-z0-9 .+()/\-:]{1,512}\Z")
WORKSPACE=set("nsh-base nsh-core nsh-engine nsh-gpu nsh-i18n nsh-js nsh-macros nsh-package nsh-platform-windows nsh-updater".split())
NATIVE_REVIEW={"quickjs-jit-sys":["quickjs/LICENSE"],"ring":["src/polyfill/once_cell/LICENSE-APACHE","src/polyfill/once_cell/LICENSE-MIT","third_party/fiat/LICENSE"],"zstd-sys":["zstd/COPYING","zstd/LICENSE"],"tracing-core":["src/spin/LICENSE"],"regex-syntax":["src/unicode_tables/LICENSE-UNICODE"]}
OS_IMPORTS=set("advapi32 bcrypt bcryptprimitives combase comctl32 coremessaging crypt32 d2d1 d3d11 dcomp dwmapi dwrite dxgi gdi32 imm32 kernel32 mfplat mfreadwrite ntdll ole32 oleaut32 opengl32 setupapi shell32 shlwapi uiautomationcore user32 windowscodecs ws2_32 wtsapi32 xaudio2_8".split())
NEGATIVE=("actualLinkClosureVerified","linkedBomVerified","noticePolicyApproved","publishEligible","releaseAuthorized")

def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(x):return (json.dumps(x,ensure_ascii=True,sort_keys=True,indent=2)+"\n").encode("ascii")
def digest(x):return type(x) is str and HEX.fullmatch(x) is not None
def pairs(items):
    d={}
    for k,v in items:
        need(k not in d,"duplicate JSON key");d[k]=v
    return d
def bad_constant(_):raise ValueError("nonfinite JSON")
def load(raw,expected):
    need(type(raw) is bytes and 0<len(raw)<=MAX and sha(raw)==expected,"prior metadata bytes differ")
    return json.loads(raw.decode("utf8"),object_pairs_hook=pairs,parse_constant=bad_constant)
def exact(obj,expected):
    need(type(obj) is dict and all(k in obj and type(obj[k]) is type(v) and obj[k]==v for k,v in expected.items()),"review identity differs")
def safe_name(name):
    return type(name) is str and re.fullmatch(r"[0-9A-Za-z_.+ /-]{1,255}",name) and not PurePosixPath(name).is_absolute() and PurePosixPath(name).as_posix()==name and all(part not in (".","..") and not part.endswith((" ",".")) for part in name.split("/"))
def positive(n,limit):return type(n) is int and 0<n<=limit

def read_input(path):
    path=Path(path);need(path.is_absolute() and ".." not in path.parts,"explicit absolute metadata path")
    for item in (path,*path.parents):
        i=item.lstat();need(not stat.S_ISLNK(i.st_mode) and not getattr(i,"st_file_attributes",0)&1024,"linked metadata input")
    i=path.lstat();need(stat.S_ISREG(i.st_mode) and i.st_nlink==1 and positive(i.st_size,MAX),"ordinary bounded input required")
    ident=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_nlink)
    with path.open("rb") as f:
        need(ident(os.fstat(f.fileno()))==ident(i),"metadata identity changed")
        raw=f.read(MAX+1)
        need(len(raw)==i.st_size and ident(os.fstat(f.fileno()))==ident(i) and ident(path.lstat())==ident(i),"metadata size or identity changed")
    return raw

def plan(inventory_raw,stage_raw,link_raw,*,pins=PINS):
    inv,st,link=(load(raw,pins[key]) for key,raw in (("inventory",inventory_raw),("stage",stage_raw),("link",link_raw)))
    identity=dict(sourceRevision=SOURCE,sourceTree=TREE,cargoLockSha256=LOCK)
    exact(inv,{**identity,"schemaVersion":1,"purpose":"windows-desktop-cargo-notice-review-only","target":TARGET,"features":FEATURES,
               "normalCount":418,"normalAndBuildCount":443,"workspaceCount":10,"registryArchiveVerifiedCount":433,"candidateNoticeCount":815,
               "originalAuditSha256":GRAPH,"linkedBomVerified":False,"noticePolicyApproved":False,"publishEligible":False,"releaseAuthorized":False})
    exact(st,{**identity,"schemaVersion":1,"purpose":"windows-desktop-private-notice-stage-review-metadata-only","inventorySha256":sha(inventory_raw),
              "graphRows":443,"workspaceRows":10,"registryRows":433,"originalCandidateCount":815,"upstreamReferenceCount":22,"normalReviewFiles":837,
              "specificReviewFiles":7,"allStagedReviewFiles":844,"normalCandidateRows":441,"stageBytes":4468294,"privateStageRecreatedAndRehashed":True,
              "rawNoticePayloadIncluded":False,"rawStageRetained":False,"linkedBomVerified":False,"noticePolicyApproved":False,"publishEligible":False,"releaseAuthorized":False})
    exact(link,{**identity,"schemaVersion":1,"purpose":"windows-desktop-actual-link-review-metadata-only","recipeHeadSha":RECIPE,"runId":51930837038,"runAttempt":1,
                "repository":"blastmann/rillframe-nsh","sourceRef":"refs/heads/main","cargoGraphSha256":GRAPH,"unboundCargoEvents":0,
                "outsideGraphCompilerArtifactPackageCount":0,"binaryIncluded":False,"rawCargoEventsIncluded":False,"rawMapIncluded":False,
                **{k:False for k in NEGATIVE}})
    need(digest(st.get("stagedInventorySha256")),"stage inventory digest")
    rows=inv.get("packages");sr=st.get("packages");archives=st.get("registryArchives")
    need(type(rows) is list and len(rows)==443 and type(sr) is dict and len(sr)==443 and type(archives) is dict and len(archives)==433,"exact package population")
    cohort=[];keys=set();graph=set();workspace=set();registry=set();normal=original=stage_normal=special=0
    for row in rows:
        name,version=row.get("name"),row.get("version")
        need(type(name) is str and TOKEN.fullmatch(name) and type(version) is str and TOKEN.fullmatch(version),"package key")
        key=name+"-"+version;need(key not in keys and key in sr,"duplicate/missing stage key");keys.add(key);graph.add((name,version))
        scope=row.get("scope");need(scope in ("normal","build-only"),"package scope");normal+=scope=="normal"
        licenses=row.get("declaredLicense");need(licenses is None or type(licenses) is str and LICENSE.fullmatch(licenses),"license declaration")
        notices=row.get("notices");need(type(notices) is dict and len(notices)<=128,"notice population")
        local=row.get("source") is None
        selected=[]
        source={"kind":"workspace_git","revision":SOURCE,"tree":TREE,"manifestPath":f"crates/{name}/Cargo.toml","manifestSha256":row.get("manifestSha256")} if local else {"kind":"locked_registry_archive","registry":REGISTRY,"archiveSha256":row.get("sourceArchiveSha256")}
        if local:
            need(name in WORKSPACE and digest(source["manifestSha256"]) and set(notices)=={"LICENSE-APACHE"},"workspace package identity");workspace.add(name)
        else:
            need(row.get("source")==REGISTRY and row.get("sourceArchiveVerified") is True and digest(source["archiveSha256"]) and key in archives,"registry archive identity");registry.add(key)
            a=archives[key];need(type(a) is dict and set(a)=={"compressedBytes","plainBytes","sha256"} and a["sha256"]==source["archiveSha256"] and positive(a["compressedBytes"],16*1024**2) and positive(a["plainBytes"],128*1024**2),"stage archive mismatch")
            source.update({"compressedBytes":a["compressedBytes"],"plainBytes":a["plainBytes"]})
        for path,item in sorted(notices.items()):
            need(safe_name(path) and type(item) is dict and set(item)==({"sha256","size"} if local else {"sha256","size","selection"}) and digest(item["sha256"]) and positive(item["size"],4*1024**2),"notice row identity")
            selection="exact-workspace" if local else item["selection"]
            need(selection in ("exact-workspace","explicit-reviewed-name","crate-root-candidate"),"notice selection")
            selected.append(dict(path=path,size=item["size"],sha256=item["sha256"],selection=selection));original+=1
        stage_row=sr[key];need(type(stage_row) is dict and set(stage_row)=={"normalCount","specificReviewCount","inventorySha256"} and digest(stage_row["inventorySha256"]),"stage package receipt")
        nc,sc=stage_row["normalCount"],stage_row["specificReviewCount"]
        need(type(nc) is int and len(notices)<=nc<=128 and type(sc) is int and 0<=sc<=32,"stage package counts")
        stage_normal+=nc;special+=sc
        missing=row.get("missingExpectedNoticePaths",[]);need(type(missing) is list and all(safe_name(x) for x in missing),"missing notice paths")
        cohort.append(dict(name=name,version=version,scope=scope,declaredLicense=licenses,source=source,originalNoticeCandidates=selected,
                           missingExpectedNoticePaths=missing,stageReceipt=stage_row,referenceOnly=nc==0,policyReviewed=False,actualLinkedMembershipProven=False))
    need(workspace==WORKSPACE and len(registry)==433 and set(archives)==registry and set(sr)==keys and (normal,original,stage_normal,special)==(418,815,837,7),"cohort totals")
    need({r["name"]+"-"+r["version"] for r in cohort if r["referenceOnly"]}=={"hexf-parse-0.2.1","mac-0.1.1"},"reference-only cohort")
    observed=link.get("cargoGraphPackagesWithCompilerArtifactEvent");need(type(observed) is list and len(observed)==443 and all(type(r) is list and len(r)==2 and all(type(x) is str for x in r) for r in observed) and set(map(tuple,observed))==graph,"actual graph event mismatch")
    pre=link.get("explicitPrelinkWitness");exact(pre,{"argumentCount":61,"unresolvedArchiveArguments":18,"archiveListComplete":False,"librarySearchResolved":False,"completeLtoMembershipProven":False,"noticePolicyApproved":False,"rawArgumentsIncluded":False,"rawResponseIncluded":False,"rawNativeDiagnosticsIncluded":False,"linkExitCode":0})
    need("unresolvedArchiveArgumentRows" not in pre,"unexpected historical unresolved projection")
    need(type(pre.get("directArchiveInputs")) is list and len(pre["directArchiveInputs"])==17,"historical direct archive count")
    pe=link.get("peReview");need(type(pe) is dict and pe.get("machine")=="AMD64" and digest(pe.get("sha256")) and positive(pe.get("size"),64*1024**2),"PE identity")
    imports=pe.get("imports");need(type(imports) is list and len(imports)==42 and len(set(imports))==42 and all(type(x) is str and re.fullmatch(r"[a-z0-9_.-]+\.dll",x) for x in imports),"PE import identity")
    policies=[]
    for name in sorted(imports):
        stem=name[:-4]
        kind=("msvc_redistributable_prerequisite" if name=="vcruntime140.dll" else "ucrt_api_set" if name.startswith("api-ms-win-crt-") else "windows_api_set" if name.startswith("api-ms-win-") else "windows_platform_import" if stem in OS_IMPORTS else "unclassified_import")
        policies.append(dict(name=name,category=kind,distributionDisposition="not_approved_not_bundled",requiresPrerequisitePolicy=kind in ("msvc_redistributable_prerequisite","ucrt_api_set"),sourceOrRedistRightsReviewed=False))
    result=dict(schemaVersion=1,purpose="windows-desktop-candidate-material-plan-metadata-only",**identity,target=TARGET,features=FEATURES,
                reviewedHistoricalMetadataSha256={"inventory":sha(inventory_raw),"stage":sha(stage_raw),"link":sha(link_raw)},
                sourceInputScope="all-443-locked-normal-and-build-packages-not-link-membership",packages=sorted(cohort,key=lambda r:(r["name"],r["version"])),
                stage=dict(files=844,bytes=4468294,inventorySha256=st["stagedInventorySha256"],actualRawStageRetained=False),
                historicalPE=dict(sha256=pe["sha256"],bytes=pe["size"],actualCandidateBinaryIncluded=False),
                nativeReview=dict(embeddedSourceNoticePaths=NATIVE_REVIEW,platformImports=policies,unresolvedArchiveArgumentCount=18,unresolvedArchiveArgumentRows=None,
                    unresolvedProjectionStatus="historical_count_only_new_actual_prelink_projection_required",directArchiveCount=17,librarySearchResolved=False,
                    staticSdkAndCrtInputsReviewed=False,fontAndDataInventoriesReviewed=False),
                sourceCompletenessVerified=False,sourceCorrespondenceVerified=False,relinkVerified=False,completeToolchainIdentityVerified=False,
                rawSourceIncluded=False,rawNoticeIncluded=False,binaryIncluded=False,promotionAuthorized=False,**{k:False for k in NEGATIVE})
    need(len(canonical(result))<=MAX,"plan metadata bound")
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("inventory","stage","link","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();value=plan(*(read_input(p) for p in (a.inventory,a.stage,a.link)))
    with a.output.open("xb") as f:f.write(canonical(value))

if __name__=="__main__":main()
