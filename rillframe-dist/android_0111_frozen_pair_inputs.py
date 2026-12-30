"""Frozen 0.11.1 Android/Linux candidate input verification; no release or native authority."""
import io, json, os, re, struct, zipfile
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
ADDITIONAL={"android":{ "evidence/preinstalled-sdk.json" },"linux":{"evidence/linux-effective-linker.json","evidence/linux-trace-preflight.json"}}
ARTIFACT_NAMES={"android":"android-0111-material-observation-android-frozen-four-patch-1","linux":"linux-0111-material-observation-frozen-four-patch-1"}
ANDROID_RELINK_ARTIFACT_NAME="android-0111-material-observation-android-frozen-four-patch-relink-1"
ANDROID_RELINK_UPLOAD_STEP="Retain exact Android final candidate and sanitized relink evidence (not release)"
ANDROID_RELINK_PREFLIGHT_STEP="Observe held NDK LLD help and owned tracer before Cargo (no product link)"
ANDROID_RELINK_SIDECARS={"evidence/android-relink-preflight.json"}|{"evidence/"+t+".relink-observation.json" for t in P.ARCHES["android"]}
JOB_NAMES={"android":"observe (android)","linux":"linux_frozen_cli"}
STEPS={"android":("Gate exact reviewed identity and observer tests","Observe exact preinstalled Android SDK and prepare pinned Kotlin","Fetch exact selected workspace lock then prove three target graphs offline","Build existing exact producer with actual root-link observation","Attest actual candidate products and material report (not release)","Retain exact candidate and bounded public material observations"),"linux":("Gate exact reviewed Linux-only mode, image, sources and preinstalled tracer","Re-observe exact tools and harmless trace after dependency setup, before Cargo","Verify exact frozen lock and one selected Linux graph (no resolution)","Build one frozen Linux CLI and observe actual root effective linker","Attest exact frozen Linux candidate and sanitized proofs (not release)","Retain exact Linux candidate and bounded public material observations")}
need=P.need

# Same exact reviewed producer identity and multi-attestation selection contract as formal profile.
from android_0111_quickjs_native_pair_profile import ARTIFACT_NAMES as QUICKJS_ARTIFACT_NAMES, RECIPE as QUICKJS_RECIPE, TREE as QUICKJS_TREE
def quickjs_profile(kind,p):
    if p["artifactName"]!=QUICKJS_ARTIFACT_NAMES[kind]:return False
    need((p["recipe"],p["tree"])==(QUICKJS_RECIPE,QUICKJS_TREE),"exact deterministic QuickJS producer recipe/tree")
    return True

def names(kind):
    part="android" if kind=="android" else "linux"
    return f"out/{part}/"+("nsh.aar" if kind=="android" else "nsh"),f"out/{part}/"+("candidate.json" if kind=="android" else "receipt.json"),f"out/{part}/LICENSE-APACHE"

def validate_producer(kind,x,*,quickjs_path=False):
    P.shape(x,"recipe tree run job artifactId artifactName zipBytes zipSha256 productBytes productSha256 receiptSha256 reportSha256 subjects"+(" sdkSha256" if kind=="android" else ""))
    need(all(P.hex40(x[k]) for k in ("recipe","tree")) and all(P.positive(x[k]) for k in ("run","job","artifactId","zipBytes","productBytes")) and x["zipBytes"]<=512<<20 and x["productBytes"]<=256<<20 and all(P.hex64(x[k]) for k in ("zipSha256","productSha256","reportSha256","receiptSha256")),"frozen producer pin shape")
    product,receipt,_=names(kind);report="evidence/material-observation.json";subs=x["subjects"]
    core={product,receipt,report}|ADDITIONAL[kind]
    if quickjs_path:
        import android_0111_quickjs_native_pair_profile as Q
        allowed_name=Q.ARTIFACT_NAMES[kind];allowed=core|ANDROID_RELINK_SIDECARS if kind=="android" else core
        need(quickjs_profile(kind,x),"exact deterministic attestation profile")
    else:
        allowed_name=ANDROID_RELINK_ARTIFACT_NAME if kind=="android" and x["artifactName"]==ANDROID_RELINK_ARTIFACT_NAME else ARTIFACT_NAMES[kind]
        allowed=core|ANDROID_RELINK_SIDECARS if allowed_name==ANDROID_RELINK_ARTIFACT_NAME else core
    need(x["artifactName"]==allowed_name and type(subs) is dict and set(subs)==allowed,"frozen artifact mode and exact attested subject set")
    for n,row in subs.items():P.shape(row,"bytes sha256");need(P.positive(row["bytes"]) and row["bytes"]<=256<<20 and P.hex64(row["sha256"]),"frozen subject pin")
    need(subs[product]=={"bytes":x["productBytes"],"sha256":x["productSha256"]} and subs[receipt]["sha256"]==x["receiptSha256"] and subs[report]["sha256"]==x["reportSha256"],"frozen subject manifest mismatch")
    if kind=="android":need(subs["evidence/preinstalled-sdk.json"]["sha256"]==x["sdkSha256"],"frozen SDK pin")

def read_pair(raw,expected_sha,*,quickjs_path=False):
    need(type(quickjs_path) is bool,"exact frozen pair mode")
    if quickjs_path:
        import android_0111_quickjs_native_pair_profile as Q
        scope,upstream=Q.SCOPE,Q.UPSTREAM
    else:scope,upstream="frozen-four-patch-android-cli-pair-inputs-not-native-or-release",UPSTREAM
    need(P.hex64(expected_sha) and P.sha(raw)==expected_sha,"frozen pair exact reviewed digest")
    p=P.parse(raw);need(P.pack(p)==raw,"frozen pair canonical bytes")
    P.shape(p,"schema scope upstream producers nativeStatus rightsApproved releaseAuthorized consumerDefaultAuthorized")
    need(type(p["schema"]) is int and p["schema"]==2 and p["scope"]==scope and p["upstream"]==upstream and p["nativeStatus"]=="NOT_RUN" and all(p[k] is False for k in ("rightsApproved","releaseAuthorized","consumerDefaultAuthorized")),"frozen pair scope")
    P.shape(p["producers"],"android linux")
    for kind,x in p["producers"].items():validate_producer(kind,x,quickjs_path=quickjs_path)
    a,l=(p["producers"][k] for k in ("android","linux"))
    if quickjs_path:
        need(a["recipe"]==l["recipe"] and a["tree"]==l["tree"] and all(a[k]!=l[k] for k in ("run","job","artifactId","zipSha256","productSha256")),"same recipe independent deterministic producers")
    else:need(all(a[k]!=l[k] for k in ("recipe","run","job","artifactId","zipSha256","productSha256")),"frozen producers alias")
    return p

def load_native_pair():
    mode=os.environ.get("NSH_QUICKJS_NATIVE_PAIR","false");need(mode in ("true","false"),"exact native pair profile")
    if mode=="true":
        import android_0111_quickjs_native_pair_profile as Q
        need(type(Q.NATIVE_PAIR_ADMITTED_SHA) is str and Q.NATIVE_PAIR_ADMITTED_SHA==Q.REVIEWED_PAIR_SHA and P.hex64(Q.REVIEWED_REPRODUCTION_SHA),"deterministic native pair/reproduction admission not reviewed")
        pair=read_pair(P.G.read_file(Q.PAIR_FILE,65536,Q.NATIVE_PAIR_ADMITTED_SHA),Q.NATIVE_PAIR_ADMITTED_SHA,quickjs_path=True)
        review=Q.compare_identity(pair,P.G.read_file(Q.REPRODUCTION_FILE,65536,Q.REVIEWED_REPRODUCTION_SHA),Q.REVIEWED_REPRODUCTION_SHA,validate_producer)
        Q.verify_comparison(pair,review,P.G.read_file(Q.COMPARISON_FILE,65536,review["comparisonReceiptSha256"]))
        return pair
    # No environment override, historical fixture or present review candidate
    # can authorize a native run. Change this explicit source pin only after
    # exact final Android producer (which may contain new relink bytes) review.
    need(type(NATIVE_PAIR_ADMITTED_SHA) is str and NATIVE_PAIR_ADMITTED_SHA==REVIEWED_PAIR_SHA,"frozen native admission not reviewed")
    return read_pair(P.G.read_file(PAIR_FILE,65536,NATIVE_PAIR_ADMITTED_SHA),NATIVE_PAIR_ADMITTED_SHA)

def pair_marker(pair):
    a,l=(pair["producers"][k] for k in ("android","linux"))
    return {"producerPairSha256":P.sha(P.pack(P.pair_producers(pair))),"androidAarSha256":a["productSha256"],"linuxCliSha256":l["productSha256"],"androidArtifactId":a["artifactId"],"linuxArtifactId":l["artifactId"]}

def online_identity(kind,p,api,*,quickjs_path=False):
    if quickjs_path:validate_producer(kind,p,quickjs_path=True)
    art=api(f'actions/artifacts/{p["artifactId"]}');run=api(f'actions/runs/{p["run"]}');job=api(f'actions/jobs/{p["job"]}');commit=api(f'commits/{p["recipe"]}')
    need((art.get("id"),art.get("name"),art.get("size_in_bytes"),art.get("digest"),art.get("expired"))==(p["artifactId"],p["artifactName"],p["zipBytes"],"sha256:"+p["zipSha256"],False) and art.get("workflow_run",{}).get("id")==p["run"] and art["workflow_run"].get("head_sha")==p["recipe"],"frozen actual artifact identity")
    need((run.get("id"),run.get("head_sha"),run.get("head_branch"),run.get("workflow_id"),run.get("path"),run.get("event"),run.get("run_attempt"),run.get("status"),run.get("conclusion"))==(p["run"],p["recipe"],P.REF.removeprefix("refs/heads/"),P.WORKFLOW_ID,P.WORKFLOW,"workflow_dispatch",1,"completed","success"),"frozen actual producer run identity")
    need(commit.get("sha")==p["recipe"] and commit.get("commit",{}).get("tree",{}).get("sha")==p["tree"],"frozen actual producer tree")
    need((job.get("id"),job.get("run_id"),job.get("name"),job.get("status"),job.get("conclusion"))==(p["job"],p["run"],JOB_NAMES[kind],"completed","success"),"frozen actual producer job")
    if kind=="android" and (quickjs_path or p["artifactName"]==ANDROID_RELINK_ARTIFACT_NAME):
        for step in STEPS[kind][:-1]+(ANDROID_RELINK_PREFLIGHT_STEP,ANDROID_RELINK_UPLOAD_STEP):P.job_step(job,step)
        old=[x for x in job["steps"] if x.get("name")==STEPS[kind][-1]]
        need(len(old)==1 and old[0].get("status")=="completed" and old[0].get("conclusion")=="skipped","old Android upload must not also run")
    else:
        for step in STEPS[kind]:P.job_step(job,step)
    return True

def lock_binding(info,report,p,*,quickjs_path=False):
    if quickjs_path:
        import android_0111_quickjs_native_pair_profile as Q
        u=Q.UPSTREAM
    else:u=UPSTREAM
    need((info.get("repository"),info.get("tag"),info.get("commit"),info.get("tree"),info.get("recipe"),info.get("run"),info.get("attempt"),info.get("candidateOnly"),info.get("licenseSha256"))==(u["repository"],"v"+u["version"],u["commit"],u["tree"],p["recipe"],str(p["run"]),"1",True,P.G.LICENSE),"frozen producer source/run")
    need(info["cargoLockSha256"]==report["cargoLockSha256"]==u["lockSha256"] and report["source"]==u["commit"] and report["tree"]==u["tree"] and report["candidateReceiptSha256"]==p["receiptSha256"] and report["productSha256"]==p["productSha256"],"frozen producer lock/report/product")
    proof=info["lockSelection"]
    if quickjs_path:
        Q.proof_equal(proof);Q.proof_equal(report["lockSelection"]);Q.graph_material(report)
    else:need(proof==report["lockSelection"] and proof["mode"]=="FROZEN_CANDIDATE_ONLY" and proof["lockSha256"]==u["lockSha256"] and proof["receiptSha256"]==u["resolverReceiptSha256"] and all(proof[k] is False for k in ("producerActivated","rightsApproved","releaseAuthorized")) and all(proof[k]=="NOT_RUN" for k in ("build","native","relink")),"frozen lock selection proof scope")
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

def verify_artifact(kind,raw,p,temp,*,quickjs_path=False):
    """Candidate-only exact inner validation. Caller owns a fresh proof directory."""
    if quickjs_path:validate_producer(kind,p,quickjs_path=True)
    need(P.file_row(raw)=={"bytes":p["zipBytes"],"sha256":p["zipSha256"]},"frozen artifact wrapper digest")
    z,rows=P.zip_rows(raw);product_name,receipt_name,license_name=names(kind);report_name="evidence/material-observation.json"
    with z:
        subjects={n:v["sha256"] for n,v in p["subjects"].items()};payload={}
        for n,v in p["subjects"].items():
            b=z.read(n);need(P.file_row(b)==v,"frozen exact subject bytes");payload[n]=b
        product,receipt,report=(payload[n] for n in (product_name,receipt_name,report_name));lic=z.read(license_name);need(P.sha(lic)==P.G.LICENSE,"frozen license bytes")
        info=P.parse(receipt);d=P.parse(report);proof=lock_binding(info,d,p,quickjs_path=True) if quickjs_path else lock_binding(info,d,p)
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
        if kind=="android":android_relink_sidecars(z,d,expected,subjects)
        notices=set()
        for target,t in d["targets"].items():
            b=t["binaryBinding"];m=t["actualMap"];direct=t["rootCodegenWitness"]["actualDirectDriverWitness"];w=t["rootCodegenWitness"]
            need(m["target"]==target and m["package"]==("nsh-platform-android" if kind=="android" else "nsh-cli") and m["version"]=="0.11.1" and type(m["rootExit"]) is int and m["rootExit"]==0 and m["linkedSha256"]==b["rawLinkedSha256"]==b["packagedElfSha256"]==target_product[target] and b["relation"]==("AAR_MEMBER_BYTE_IDENTICAL" if kind=="android" else "CLI_BYTE_IDENTICAL") and b["rawLinkElf"]["buildId"]==b["packagedElf"]["buildId"] and b["rawLinkElf"]["needed"]==b["packagedElf"]["needed"] and all(P.hex64(b[x]["readelfSha256"]) for x in ("rawLinkElf","packagedElf")),"frozen raw link/member evidence")
            need(P.sha(P.pack(direct))==m["rootCodegenWitnessSha256"] and direct["driver"]==m["rootDriverPin"] and direct["linkedOutput"]["sha256"]==target_product[target] and direct["map"]["sha256"]==m["mapSha256"]==t["retainedPublicMap"]["rawMapSha256"] and direct["map"]["bytes"]==m["mapBytes"]==t["retainedPublicMap"]["rawMapBytes"] and direct["rootExit"]==0 and direct["relinkStatus"]=="NOT_RUN" and all(direct[k] is False for k in ("objectBytesRetained","linkedClosureApproved","rightsApproved","releaseAuthorized")) and w["releaseAuthorized"] is False,"frozen exact root evidence")
            need(t["bomStatus"]=="CANDIDATES_NOT_REVIEWED" and t["linkedMaterialObservations"]["linkedClosure"]=="UNREVIEWED_NOT_COMPLETE","frozen material authority")
            map_name="evidence/"+target+".map.gz";expected.add(map_name);P.verify_map(z,map_name,t["retainedPublicMap"])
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
    return {"product":product_path,"receipt":receipt,"report":subject_files[report_name],"subjects":subjects,"subjectFiles":subject_files,"lockSelection":proof}


def verify_attestations(result,p):
    return {n:P.verify_attestation(path,p,result["subjects"]) for n,path in result["subjectFiles"].items()}
