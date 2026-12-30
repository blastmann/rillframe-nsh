"""Frozen 0.11.1 Android/Linux candidate input verification; no release or native authority."""
import io, json, re, struct, zipfile
from pathlib import Path
import android_0111_cross_run_promotion as P
from android_aar import verify_aar

# The current pair is independently reviewable, not necessarily the final
# Android relink artifact. Activation remains deliberately absent until the
# root reviews the exact final source, pair bytes and candidate-only native run.
REVIEWED_PAIR_SHA="aa64786b04cb6d298b81fc26c01e05de21685b0bd488d2564166964be177b082"
NATIVE_PAIR_ADMITTED_SHA=None
PAIR_FILE=Path(__file__).resolve().parent/"android-0111-frozen-pair-inputs-review.json"
UPSTREAM={"repository":"longbridge/nsh","version":"0.11.1","commit":"9b9260cd8ce04e797729e424c6188f79715bce85","tree":"e496987694122c944f96afd6172b954a14aa07db","lockSha256":"0b58cd784cf0d8ab668538f6f6a476515331dba3afc38f7dbc514fcbe74d14b4","resolverReceiptSha256":"fdcd6edf875ba4c853f3e8a7fc25d5aa946facac0a1b23a8765b0b9ba9455ab6"}
QUICKJS_SCOPE="frozen-quickjs-path-android-cli-pair-inputs-not-native-or-release"
QUICKJS_RECIPE="cc4188154fd85b197c5d6bc0685c2fd7953710c6"
QUICKJS_TREE="c346d86ea68bed6815566c00c6f6abb2f0d7ce63"
QUICKJS_UPSTREAM={**UPSTREAM,"lockSha256":"007c1a65de43cde2634ab63f41ff65c982f508db332534f3d0543c5345ec5252","resolverReceiptSha256":"40561703ecbcf28d30efc0af37bd76d07637d6af48d258c35f70c19627fdd2d5","sourceProjectionSha256":"1fd9a61ff39d4c547f1e9b8c93f7dd3aea62a3eff207dd358984543e875171d7","productionPatchSha256":"59b47a9b915e922e8bb46968dd627cdf85f0df9b3a7729507165e064b144d3ad","rootManifestPatchSha256":"d4b9a4771b4d0189f693dd9fa5290e2661d13dd27b07c95c332cb710aac50825","originalArchiveSha256":"aa1c2cbf41c04874d54796c7bbc0d3128dc4e41d9035c8ef40659287d6a99939"}
QUICKJS_ARTIFACT_NAMES={"android":"android-0111-material-observation-android-frozen-quickjs-path-relink-1","linux":"linux-0111-material-observation-frozen-quickjs-path-1"}
QUICKJS_PROOF={"mode":"FROZEN_QUICKJS_PATH_CANDIDATE_ONLY","lockSha256":QUICKJS_UPSTREAM["lockSha256"],"receiptSha256":QUICKJS_UPSTREAM["resolverReceiptSha256"],"resolverRun":"52777478993","resolverJob":"163357602010","resolverArtifact":"18252421734","resolverArtifactSha256":"f7907eb074f400231b656e2e9838dcc9caaff73df653784dba178fea879be561",**{k:QUICKJS_UPSTREAM[k] for k in ("sourceProjectionSha256","productionPatchSha256","rootManifestPatchSha256","originalArchiveSha256")},"producerActivated":False,"build":"NOT_RUN","native":"NOT_RUN","relink":"NOT_RUN","rightsApproved":False,"releaseAuthorized":False}
QUICKJS_MANIFEST={"bytes":1795,"sha256":"3e3a5f575be011ec9f1585302f8337fa06af94451ff4c23ab8f19332f2b8acae"}
QUICKJS_ROOT_MANIFEST={"original":{"bytes":30438,"sha256":"88a30badb5a30aa4c92132340d255a55714f1dceef44c8de66d56ffe4642d390"},"patch":{"bytes":552,"sha256":QUICKJS_UPSTREAM["rootManifestPatchSha256"]},"patched":{"bytes":30579,"sha256":"639c17697e8af6987b3e8f39e3bb5504e8415a6e41eac50e91e4900c9694eae7"}}
QUICKJS_TARGET_COUNTS={"aarch64-linux-android":463,"armv7-linux-androideabi":461,"x86_64-linux-android":467,"x86_64-unknown-linux-gnu":636}
ADDITIONAL={"android":{ "evidence/preinstalled-sdk.json" },"linux":{"evidence/linux-effective-linker.json","evidence/linux-trace-preflight.json"}}
FINAL_ANDROID_ARTIFACT_NAME="android-0111-material-observation-android-frozen-four-patch-relink-1"
ARTIFACT_NAMES={"android":"android-0111-material-observation-android-frozen-four-patch-1","linux":"linux-0111-material-observation-frozen-four-patch-1"}
ANDROID_RELINK_SIDECARS={"evidence/android-relink-preflight.json"}|{"evidence/"+t+".relink-observation.json" for t in P.ARCHES["android"]}
JOB_NAMES={"android":"observe (android)","linux":"linux_frozen_cli"}
STEPS={"android":("Gate exact reviewed identity and observer tests","Observe exact preinstalled Android SDK and prepare pinned Kotlin","Fetch exact selected workspace lock then prove three target graphs offline","Build existing exact producer with actual root-link observation","Attest actual candidate products and material report (not release)","Retain exact candidate and bounded public material observations"),"linux":("Gate exact reviewed Linux-only mode, image, sources and preinstalled tracer","Re-observe exact tools and harmless trace after dependency setup, before Cargo","Verify exact frozen lock and one selected Linux graph (no resolution)","Build one frozen Linux CLI and observe actual root effective linker","Attest exact frozen Linux candidate and sanitized proofs (not release)","Retain exact Linux candidate and bounded public material observations")}
need=P.need

def names(kind):
    part="android" if kind=="android" else "linux"
    return f"out/{part}/"+("nsh.aar" if kind=="android" else "nsh"),f"out/{part}/"+("candidate.json" if kind=="android" else "receipt.json"),f"out/{part}/LICENSE-APACHE"

def quickjs_profile(kind,p):
    if p["artifactName"]!=QUICKJS_ARTIFACT_NAMES[kind]:return False
    need((p["recipe"],p["tree"])==(QUICKJS_RECIPE,QUICKJS_TREE),"exact deterministic QuickJS producer recipe/tree")
    return True

def final_android_profile(p):
    return p["artifactName"] in (FINAL_ANDROID_ARTIFACT_NAME,QUICKJS_ARTIFACT_NAMES["android"])

def validate_patched_macro(row):
    P.shape(row,"package version source declaredLicense features noticeCandidates sourceStatus archiveSha256 archiveBytes patchedRegistryArchive")
    need(type(row["features"]) is list and all(type(x) is str for x in row["features"]) and row["features"]==sorted(set(row["features"])),"exact patched macro selected feature set")
    need(row["package"]=="quickjs-jit-macro" and row["version"]=="0.15.3" and row["source"] is None and row["sourceStatus"]=="PATCHED_REGISTRY_ARCHIVE" and row["declaredLicense"]=="MIT" and row["noticeCandidates"]==[] and row["archiveSha256"]==QUICKJS_UPSTREAM["originalArchiveSha256"] and type(row["archiveBytes"]) is int and row["archiveBytes"]==40884 and not {"workspacePath","revision","tree"}&set(row),"exact patched registry identity, not workspace")
    q=row["patchedRegistryArchive"]
    P.shape(q,"scope registrySource relativePath manifest packageIdSha256 baseSourceRevision baseSourceTree sourceProjectionSha256 projectedFileCount productionPatch rootManifest resolverReceiptSha256 cargoLockSha256 rootNoticeStatus declaredLicense rightsApproved linkedClosureApproved releaseAuthorized")
    expected={"scope":"EXACT_PATCHED_REGISTRY_SOURCE_NOT_LINKED_CLOSURE_OR_RIGHTS","registrySource":"registry+https://github.com/rust-lang/crates.io-index","relativePath":"candidate-patches/quickjs-jit-macro-0.15.3","manifest":QUICKJS_MANIFEST,"baseSourceRevision":UPSTREAM["commit"],"baseSourceTree":UPSTREAM["tree"],"sourceProjectionSha256":QUICKJS_UPSTREAM["sourceProjectionSha256"],"projectedFileCount":24,"productionPatch":{"bytes":1246,"sha256":QUICKJS_UPSTREAM["productionPatchSha256"]},"rootManifest":QUICKJS_ROOT_MANIFEST,"resolverReceiptSha256":QUICKJS_UPSTREAM["resolverReceiptSha256"],"cargoLockSha256":QUICKJS_UPSTREAM["lockSha256"],"rootNoticeStatus":"UNRESOLVED_NO_ROOT_NOTICE","declaredLicense":"MIT","rightsApproved":False,"linkedClosureApproved":False,"releaseAuthorized":False}
    need(P.hex64(q["packageIdSha256"]) and all(q[k]==v and type(q[k]) is type(v) for k,v in expected.items()),"exact patched registry provenance, unresolved root notice")
    return q

def read_pair(raw,expected_sha):
    need(P.hex64(expected_sha) and P.sha(raw)==expected_sha,"frozen pair exact reviewed digest")
    p=P.parse(raw);need(P.pack(p)==raw,"frozen pair canonical bytes")
    P.shape(p,"schema scope upstream producers nativeStatus rightsApproved releaseAuthorized consumerDefaultAuthorized")
    quick=p["scope"]==QUICKJS_SCOPE
    need(type(p["schema"]) is int and p["schema"]==2 and p["scope"] in ("frozen-four-patch-android-cli-pair-inputs-not-native-or-release",QUICKJS_SCOPE) and p["upstream"]==(QUICKJS_UPSTREAM if quick else UPSTREAM) and p["nativeStatus"]=="NOT_RUN" and all(p[k] is False for k in ("rightsApproved","releaseAuthorized","consumerDefaultAuthorized")),"frozen pair scope")
    P.shape(p["producers"],"android linux")
    for kind,x in p["producers"].items():
        P.shape(x,"recipe tree run job artifactId artifactName zipBytes zipSha256 productBytes productSha256 receiptSha256 reportSha256 subjects"+(" sdkSha256" if kind=="android" else ""))
        need(all(P.hex40(x[k]) for k in ("recipe","tree")) and all(P.positive(x[k]) for k in ("run","job","artifactId","zipBytes","productBytes")) and x["zipBytes"]<=512<<20 and x["productBytes"]<=256<<20 and x["artifactName"] in ((QUICKJS_ARTIFACT_NAMES[kind],) if quick else (ARTIFACT_NAMES[kind],FINAL_ANDROID_ARTIFACT_NAME) if kind=="android" else (ARTIFACT_NAMES[kind],)) and all(P.hex64(x[k]) for k in ("zipSha256","productSha256","reportSha256","receiptSha256")),"frozen producer pin shape")
        need(quickjs_profile(kind,x)==quick,"exact shared deterministic producer mode")
        product,receipt,_=names(kind);report="evidence/material-observation.json";subs=x["subjects"]
        core={product,receipt,report}|ADDITIONAL[kind]
        expected=core|ANDROID_RELINK_SIDECARS if kind=="android" and final_android_profile(x) else core
        need(type(subs) is dict and set(subs)==expected,"frozen attested subjects exact set")
        for n,row in subs.items():P.shape(row,"bytes sha256");need(P.positive(row["bytes"]) and row["bytes"]<=256<<20 and P.hex64(row["sha256"]),"frozen subject pin")
        need(subs[product]=={"bytes":x["productBytes"],"sha256":x["productSha256"]} and subs[receipt]["sha256"]==x["receiptSha256"] and subs[report]["sha256"]==x["reportSha256"],"frozen subject manifest mismatch")
        if kind=="android":need(subs["evidence/preinstalled-sdk.json"]["sha256"]==x["sdkSha256"],"frozen SDK pin")
    a,l=(p["producers"][k] for k in ("android","linux"));need(all(a[k]!=l[k] for k in (("run","job","artifactId","zipSha256","productSha256") if quick else ("recipe","run","job","artifactId","zipSha256","productSha256"))),"frozen producers alias")
    return p

def load_native_pair():
    # No environment override, historical fixture or present review candidate
    # can authorize a native run. Change this explicit source pin only after
    # exact final Android producer (which may contain new relink bytes) review.
    need(type(NATIVE_PAIR_ADMITTED_SHA) is str and NATIVE_PAIR_ADMITTED_SHA==REVIEWED_PAIR_SHA,"frozen native admission not reviewed")
    return read_pair(P.G.read_file(PAIR_FILE,65536,NATIVE_PAIR_ADMITTED_SHA),NATIVE_PAIR_ADMITTED_SHA)

def pair_marker(pair):
    a,l=(pair["producers"][k] for k in ("android","linux"))
    return {"producerPairSha256":P.sha(P.pack(P.pair_producers(pair))),"androidAarSha256":a["productSha256"],"linuxCliSha256":l["productSha256"],"androidArtifactId":a["artifactId"],"linuxArtifactId":l["artifactId"]}

def online_identity(kind,p,api):
    art=api(f'actions/artifacts/{p["artifactId"]}');run=api(f'actions/runs/{p["run"]}');job=api(f'actions/jobs/{p["job"]}');commit=api(f'commits/{p["recipe"]}')
    need((art.get("id"),art.get("name"),art.get("size_in_bytes"),art.get("digest"),art.get("expired"))==(p["artifactId"],p["artifactName"],p["zipBytes"],"sha256:"+p["zipSha256"],False) and art.get("workflow_run",{}).get("id")==p["run"] and art["workflow_run"].get("head_sha")==p["recipe"],"frozen actual artifact identity")
    need((run.get("id"),run.get("head_sha"),run.get("head_branch"),run.get("workflow_id"),run.get("path"),run.get("event"),run.get("run_attempt"),run.get("status"),run.get("conclusion"))==(p["run"],p["recipe"],P.REF.removeprefix("refs/heads/"),P.WORKFLOW_ID,P.WORKFLOW,"workflow_dispatch",1,"completed","success"),"frozen actual producer run identity")
    need(commit.get("sha")==p["recipe"] and commit.get("commit",{}).get("tree",{}).get("sha")==p["tree"],"frozen actual producer tree")
    need((job.get("id"),job.get("run_id"),job.get("name"),job.get("status"),job.get("conclusion"))==(p["job"],p["run"],JOB_NAMES[kind],"completed","success"),"frozen actual producer job")
    quick=quickjs_profile(kind,p)
    steps=STEPS[kind]
    if kind=="android" and final_android_profile(p):
        steps=tuple(x for x in steps if x!="Retain exact candidate and bounded public material observations")+("Observe held NDK LLD help and owned tracer before Cargo (no product link)","Retain exact Android final candidate and sanitized relink evidence (not release)")
    for step in steps:P.job_step(job,step)
    if quick and kind=="android":
        P.job_step(job,"Verify frozen lock source contract without activation")
        old=[x for x in job["steps"] if x.get("name")==STEPS[kind][-1]]
        need(len(old)==1 and old[0].get("status")=="completed" and old[0].get("conclusion")=="skipped","exact new Android final upload excludes old upload")
    return True

def lock_binding(info,report,p):
    quick=quickjs_profile("android" if p["artifactName"]==QUICKJS_ARTIFACT_NAMES["android"] else "linux",p)
    u=QUICKJS_UPSTREAM if quick else UPSTREAM
    need((info.get("repository"),info.get("tag"),info.get("commit"),info.get("tree"),info.get("recipe"),info.get("run"),info.get("attempt"),info.get("candidateOnly"),info.get("licenseSha256"))==(u["repository"],"v"+u["version"],u["commit"],u["tree"],p["recipe"],str(p["run"]),"1",True,P.G.LICENSE),"frozen producer source/run")
    need(info["cargoLockSha256"]==report["cargoLockSha256"]==u["lockSha256"] and report["source"]==u["commit"] and report["tree"]==u["tree"] and report["candidateReceiptSha256"]==p["receiptSha256"] and report["productSha256"]==p["productSha256"],"frozen producer lock/report/product")
    proof=info["lockSelection"];need(proof==report["lockSelection"] and proof["mode"]==("FROZEN_QUICKJS_PATH_CANDIDATE_ONLY" if quick else "FROZEN_CANDIDATE_ONLY") and proof["lockSha256"]==u["lockSha256"] and proof["receiptSha256"]==u["resolverReceiptSha256"] and all(proof[k] is False for k in ("producerActivated","rightsApproved","releaseAuthorized")) and all(proof[k]=="NOT_RUN" for k in ("build","native","relink")),"frozen lock selection proof scope")
    if quick:need(P.pack(proof)==P.pack(QUICKJS_PROOF),"exact deterministic QuickJS resolver proof")
    return proof

def android_relink_sidecars(z,report,expected,subjects):
    # Optional future exact same-root observations, bound by the attested
    # material report. This is not their independent relink/material review.
    if "relinkPreflight" not in report:
        need(not ANDROID_RELINK_SIDECARS.intersection(subjects) and all("relinkObservation" not in t for t in report["targets"].values()),"unbound Android relink sidecars")
        return
    references=[(report["relinkPreflight"],"evidence/android-relink-preflight.json")]+[(report["targets"][t]["relinkObservation"],"evidence/"+t+".relink-observation.json") for t in P.ARCHES["android"]]
    for ref,n in references:
        need(ref["name"]==Path(n).name and ref["releaseAuthorized"] is False,"Android relink sidecar reference scope")
        b=z.read(n);need(P.file_row(b)=={"bytes":ref["bytes"],"sha256":ref["sha256"]},"Android relink report reference bytes")
        j=P.parse(b);need(j["releaseAuthorized"] is False,"Android relink sidecar authority")
        if n.endswith(".relink-observation.json"):
            need(j["rightsApproved"] is False and j["linkedClosureApproved"] is False and j["actualRelink"]==ref["actualRelink"] and j["status"]==ref["status"],"Android relink candidate-only scope")
        else:need(j["productLinkerInvoked"] is False,"Android relink preflight scope")
        expected.add(n)

def verify_artifact(kind,raw,p,temp):
    """Candidate-only exact inner validation. Caller owns a fresh proof directory."""
    need(P.file_row(raw)=={"bytes":p["zipBytes"],"sha256":p["zipSha256"]},"frozen artifact wrapper digest")
    quick=quickjs_profile(kind,p)
    z,rows=P.zip_rows(raw);product_name,receipt_name,license_name=names(kind);report_name="evidence/material-observation.json"
    with z:
        subjects={n:v["sha256"] for n,v in p["subjects"].items()};payload={}
        for n,v in p["subjects"].items():
            b=z.read(n);need(P.file_row(b)==v,"frozen exact subject bytes");payload[n]=b
        product,receipt,report=(payload[n] for n in (product_name,receipt_name,report_name));lic=z.read(license_name);need(P.sha(lic)==P.G.LICENSE,"frozen license bytes")
        info=P.parse(receipt);d=P.parse(report);proof=lock_binding(info,d,p)
        need(d["scope"]=="ACTUAL_MAP_AND_DECLARED_GRAPH_OBSERVATION_NOT_LINKED_BOM" and d["part"]==("android" if kind=="android" else "linux-cli") and d["releaseAuthorized"] is False and d["rightsStatus"]=="NOT_REVIEWED" and set(d["targets"])==set(P.ARCHES[kind]),"frozen material scope")
        expected=set(subjects)|{license_name,"evidence/subject-checksums.txt"};target_product={}
        sums=z.read("evidence/subject-checksums.txt").decode("ascii").splitlines();need(len(sums)==len(subjects) and set(sums)=={h+"  "+n for n,h in subjects.items()},"frozen attested subject sums")
        product_path=temp/("android.aar" if kind=="android" else "linux-nsh")
        with product_path.open("xb") as f:f.write(product)
        if kind=="android":
            expected.add("evidence/product-name.txt");need(z.read("evidence/product-name.txt")== (product_name+"\n").encode(),"frozen Android product path")
            sdk=P.parse(payload["evidence/preinstalled-sdk.json"]);need(sdk["sdkInstall"] is False and sdk["licenseAcceptedByWorkflow"] is False and sdk["releaseAuthorized"] is False and {(x["package"],x["revision"]) for x in sdk["sdkPackages"]}=={("platforms;android-35","2"),("build-tools;35.0.0","35.0.0"),("ndk;30.0.16248370","30.0.16248370")},"frozen Android SDK scope")
            need(info["aarSha256"]==p["productSha256"] and info["minSdk"]==28 and info["abis"]==["arm64-v8a","armeabi-v7a","x86_64"] and info["externalKotlinStdlib"]=={"version":"2.1.20","sha256":P.G.KOTLIN} and info["patchesSha256"]==P.PATCHES and "packaged-lifecycle-jvm" in info["checks"] and "com/longbridge/nsh/ViewLifetime.class" in info["classes"] and verify_aar(product_path)==info["membersSha256"],"frozen exact AAR/lifecycle contract")
            target_product={t:info["membersSha256"]["jni/"+a.split(":")[1]+"/libnsh.so"] for t,a in P.ARCHES[kind].items()}
        else:
            need(info["cliSha256"]==p["productSha256"] and info["target"]=="linux" and info["cliVersion"]=="nsh 0.11.1 (9b9260c)" and info["rustc"].startswith("rustc 1.99.1 ") and len(product)>64 and product[:6]==b"\x7fELF\x02\x01" and struct.unpack_from("<H",product,18)[0]==62,"frozen exact CLI identity")
            target_product={next(iter(P.ARCHES[kind])):p["productSha256"]}
        if kind=="android":
            need(("relinkPreflight" in d)==final_android_profile(p),"Android final relink profile/report scope")
            android_relink_sidecars(z,d,expected,subjects)
        notices=set();maps={}
        for target,t in d["targets"].items():
            b=t["binaryBinding"];m=t["actualMap"];direct=t["rootCodegenWitness"]["actualDirectDriverWitness"];w=t["rootCodegenWitness"]
            need(m["target"]==target and m["package"]==("nsh-platform-android" if kind=="android" else "nsh-cli") and m["version"]=="0.11.1" and type(m["rootExit"]) is int and m["rootExit"]==0 and m["linkedSha256"]==b["rawLinkedSha256"]==b["packagedElfSha256"]==target_product[target] and b["relation"]==("AAR_MEMBER_BYTE_IDENTICAL" if kind=="android" else "CLI_BYTE_IDENTICAL") and b["rawLinkElf"]["buildId"]==b["packagedElf"]["buildId"] and b["rawLinkElf"]["needed"]==b["packagedElf"]["needed"] and all(P.hex64(b[x]["readelfSha256"]) for x in ("rawLinkElf","packagedElf")),"frozen raw link/member evidence")
            need(P.sha(P.pack(direct))==m["rootCodegenWitnessSha256"] and direct["driver"]==m["rootDriverPin"] and direct["linkedOutput"]["sha256"]==target_product[target] and direct["map"]["sha256"]==m["mapSha256"]==t["retainedPublicMap"]["rawMapSha256"] and direct["map"]["bytes"]==m["mapBytes"]==t["retainedPublicMap"]["rawMapBytes"] and direct["rootExit"]==0 and direct["relinkStatus"]=="NOT_RUN" and all(direct[k] is False for k in ("objectBytesRetained","linkedClosureApproved","rightsApproved","releaseAuthorized")) and w["releaseAuthorized"] is False,"frozen exact root evidence")
            need(t["bomStatus"]=="CANDIDATES_NOT_REVIEWED" and t["linkedMaterialObservations"]["linkedClosure"]=="UNREVIEWED_NOT_COMPLETE","frozen material authority")
            map_name="evidence/"+target+".map.gz";expected.add(map_name);P.verify_map(z,map_name,t["retainedPublicMap"]);mp=temp/(kind+"-"+target+".map.gz")
            with mp.open("xb") as f:f.write(z.read(map_name))
            maps[kind+"-"+target+".map.gz"]=mp
            if quick:
                declared=t["declaredNormalBuildGraph"];need(len(declared)==QUICKJS_TARGET_COUNTS[target],"exact deterministic target count")
                macro=[x for x in declared if x["package"]=="quickjs-jit-macro" and x["version"]=="0.15.3"]
                need(len(macro)==1 and sum(x.get("sourceStatus")=="PATCHED_REGISTRY_ARCHIVE" for x in declared)==1,"one exact patched macro selected")
                validate_patched_macro(macro[0])
            for crate in t["declaredNormalBuildGraph"]:
                for n in crate["noticeCandidates"]:
                    if n["status"]=="SOURCE_BYTES_MATCH":need(P.hex64(n["sha256"]),"frozen notice hash");notices.add(n["sha256"])
            if kind=="linux":
                eff=P.parse(payload["evidence/linux-effective-linker.json"]);fresh=P.parse(payload["evidence/linux-trace-preflight.json"])
                need(eff==t["rootEffectiveLinkerAudit"] and eff["rootWitnessSha256"]==m["rootCodegenWitnessSha256"] and eff["driverArgvSha256"]==direct["argvSha256"] and eff["linkedOutput"]==direct["linkedOutput"] and eff["actualEffectiveLinkerProven"] is True and eff["groupAbsent"] is True and eff["heldPreAndPost"] is True and eff["tracerExit"]==0 and all(eff[k] is False for k in ("rawTraceRetained","relink","rightsApproved","releaseAuthorized")),"frozen Linux effective linker actual root")
                need(fresh["recipe"]==p["recipe"] and fresh["tree"]==p["tree"] and fresh["run"]==str(p["run"]) and fresh["attempt"]==1 and fresh["actualFixtureHeldPreAndPost"] is True and fresh["ownedTracer"]["groupAbsent"] is True and all(fresh[k] is False for k in ("compilerBuildInvoked","linkerInvoked","productBuilt","native","relink","rightsApproved","releaseAuthorized","defaultAuthorized")),"frozen Linux same-run harmless proof")
        expected|={"evidence/notice-candidates/"+h for h in notices};need(set(rows)==expected,"frozen exact wrapper inventory")
        for h in notices:need(P.sha(z.read("evidence/notice-candidates/"+h))==h,"frozen notice object bytes")
    # Keep only the exact attested subjects in fresh fixed names for online GH
    # verification; never extract paths from ZIP into arbitrary directories.
    subject_files={product_name:product_path}
    for n in sorted(subjects):
        if n==product_name:continue
        out=temp/Path(n).name
        with out.open("xb") as f:f.write(payload[n])
        subject_files[n]=out
    return {"product":product_path,"receipt":receipt,"report":subject_files[report_name],"subjects":subjects,"subjectFiles":subject_files,"lockSelection":proof,"reportJson":d,"targetProduct":target_product,"maps":maps,"license":lic}


def verify_attestations(result,p):
    return {n:P.verify_attestation(path,p,result["subjects"]) for n,path in result["subjectFiles"].items()}
