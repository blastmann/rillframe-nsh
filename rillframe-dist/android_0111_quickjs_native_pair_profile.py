"""Exact deterministic native candidate profile; no actual pair/admission yet."""
from pathlib import Path
import android_0111_cross_run_promotion as P

REVIEWED_PAIR_SHA="8218d5a7bfef2eb4d0570e283bdaf74afa383ee1c18ef3971bb0f02a19db0b47"
NATIVE_PAIR_ADMITTED_SHA="8218d5a7bfef2eb4d0570e283bdaf74afa383ee1c18ef3971bb0f02a19db0b47"
REVIEWED_REPRODUCTION_SHA="2fa11a64f4d7eba6d797b2232b409133ed8ddaa2fb032a1eeb7240d784a3f87a"
REPRODUCTION_FILE=Path(__file__).resolve().parent/"android-0111-quickjs-native-reproduction-review.json"
COMPARISON_FILE=Path(__file__).resolve().parent/"android-0111-quickjs-native-comparison-actual-reviewed.json"
PAIR_FILE=Path(__file__).resolve().parent/"android-0111-quickjs-native-pair-review.json"
SCOPE="frozen-quickjs-path-android-cli-pair-inputs-not-native-or-release"
RECIPE="cc4188154fd85b197c5d6bc0685c2fd7953710c6"
TREE="c346d86ea68bed6815566c00c6f6abb2f0d7ce63"
UPSTREAM={"repository":"longbridge/nsh","version":"0.11.1","commit":"9b9260cd8ce04e797729e424c6188f79715bce85","tree":"e496987694122c944f96afd6172b954a14aa07db","lockSha256":"007c1a65de43cde2634ab63f41ff65c982f508db332534f3d0543c5345ec5252","resolverReceiptSha256":"40561703ecbcf28d30efc0af37bd76d07637d6af48d258c35f70c19627fdd2d5"}
PROOF={"mode":"FROZEN_QUICKJS_PATH_CANDIDATE_ONLY","lockSha256":UPSTREAM["lockSha256"],"receiptSha256":UPSTREAM["resolverReceiptSha256"],"resolverRun":"52777478993","resolverJob":"163357602010","resolverArtifact":"18252421734","resolverArtifactSha256":"f7907eb074f400231b656e2e9838dcc9caaff73df653784dba178fea879be561","sourceProjectionSha256":"1fd9a61ff39d4c547f1e9b8c93f7dd3aea62a3eff207dd358984543e875171d7","productionPatchSha256":"59b47a9b915e922e8bb46968dd627cdf85f0df9b3a7729507165e064b144d3ad","rootManifestPatchSha256":"d4b9a4771b4d0189f693dd9fa5290e2661d13dd27b07c95c332cb710aac50825","originalArchiveSha256":"aa1c2cbf41c04874d54796c7bbc0d3128dc4e41d9035c8ef40659287d6a99939","producerActivated":False,"build":"NOT_RUN","native":"NOT_RUN","relink":"NOT_RUN","rightsApproved":False,"releaseAuthorized":False}
UPSTREAM.update({k:PROOF[k] for k in ("sourceProjectionSha256","productionPatchSha256","rootManifestPatchSha256","originalArchiveSha256")})
ARTIFACT_NAMES={"android":"android-0111-material-observation-android-frozen-quickjs-path-relink-1","linux":"linux-0111-material-observation-frozen-quickjs-path-1"}
def proof_equal(proof):
    P.need(type(proof) is dict and P.pack(proof)==P.pack(PROOF),"exact deterministic lock proof")
def graph_material(report):
    # This is source correspondence, not linked closure/rights approval.
    for target,row in report["targets"].items():
        matches=[x for x in row["declaredNormalBuildGraph"] if (x["package"],x["version"])==("quickjs-jit-macro","0.15.3")]
        P.need(len(matches)==1,"exact deterministic macro graph row")
        x=matches[0];q=x["patchedRegistryArchive"]
        P.need(x["source"] is None and x["sourceStatus"]=="PATCHED_REGISTRY_ARCHIVE" and x["archiveSha256"]==PROOF["originalArchiveSha256"] and x["archiveBytes"]==40884 and x["declaredLicense"]=="MIT" and x["noticeCandidates"]==[],"exact patched registry origin")
        P.need(q["scope"]=="EXACT_PATCHED_REGISTRY_SOURCE_NOT_LINKED_CLOSURE_OR_RIGHTS" and q["registrySource"]=="registry+https://github.com/rust-lang/crates.io-index" and q["manifest"]=={"bytes":1795,"sha256":"3e3a5f575be011ec9f1585302f8337fa06af94451ff4c23ab8f19332f2b8acae"} and P.hex64(q["packageIdSha256"]) and q["relativePath"]=="candidate-patches/quickjs-jit-macro-0.15.3" and q["baseSourceRevision"]==UPSTREAM["commit"] and q["baseSourceTree"]==UPSTREAM["tree"] and q["sourceProjectionSha256"]==PROOF["sourceProjectionSha256"] and q["cargoLockSha256"]==UPSTREAM["lockSha256"] and q["resolverReceiptSha256"]==UPSTREAM["resolverReceiptSha256"] and q["productionPatch"]["sha256"]==PROOF["productionPatchSha256"] and q["rootManifest"]["patch"]["sha256"]==PROOF["rootManifestPatchSha256"] and q["projectedFileCount"]==24 and q["rootNoticeStatus"]=="UNRESOLVED_NO_ROOT_NOTICE" and q["declaredLicense"]=="MIT" and all(q[k] is False for k in ("rightsApproved","linkedClosureApproved","releaseAuthorized")),"exact candidate-only patched source proof")
def compare_identity(pair,raw,expected_sha,validate_producer):
    a,l=pair["producers"]["android"],pair["producers"]["linux"]
    P.need(P.hex64(expected_sha) and P.sha(raw)==expected_sha,"exact separately reviewed reproduction receipt")
    r=P.parse(raw);P.need(P.pack(r)==raw,"canonical reproduction review");P.shape(r,"schema scope producerPairSha256 comparisonReceiptSha256 compare status")
    P.need(type(r["schema"]) is int and r["schema"]==1 and r["scope"]=="deterministic-quickjs-linux-reproduction-review-only" and r["producerPairSha256"]==P.sha(P.pack(P.pair_producers(pair))),"exact reproduction pair binding")
    P.need(P.hex64(r["comparisonReceiptSha256"]) and r["status"]=="ACTUAL_INDEPENDENT_BINARY_BYTE_IDENTICAL","exact independently reviewed binary comparison")
    b=r["compare"];validate_producer("linux",b,quickjs_path=True)
    P.need(a["recipe"]==l["recipe"]==b["recipe"] and a["tree"]==l["tree"]==b["tree"],"same deterministic producer recipe/tree")
    for k in ("run","job","artifactId","zipSha256"):
        P.need(len({x[k] for x in (a,l,b)})==3,"independent producer invocations")
    P.need(a["productSha256"]!=l["productSha256"] and l["productSha256"]==b["productSha256"] and l["productBytes"]==b["productBytes"],"exact reproduced Linux product")
    return r

def verify_comparison(pair,review,raw):
    P.need(type(raw) is bytes and 0<len(raw)<=65536 and P.sha(raw)==review["comparisonReceiptSha256"],"exact reviewed comparison bytes")
    d=P.parse(raw);P.need(P.pack(d)==raw,"canonical actual comparison")
    P.shape(d,"schema scope baseline compare product directStreamedBinaryComparison attestations nativeStatus rightsApproved releaseAuthorized consumerDefaultAuthorized")
    base=pair["producers"]["linux"];other=review["compare"];product={"bytes":base["productBytes"],"sha256":base["productSha256"]}
    P.need(d["schema"]==1 and d["scope"]=="ACTUAL_DETERMINISTIC_LINUX_RAW_BYTE_REPRODUCTION_AND_CRYPTO_ONLY" and d["baseline"]==base and d["compare"]==other and d["product"]==product and d["directStreamedBinaryComparison"]=={"comparedBytes":product["bytes"],"byteIdentical":True,"wholeArtifactZipByteIdentical":False} and d["nativeStatus"]=="NOT_RUN" and all(d[k] is False for k in ("rightsApproved","releaseAuthorized","consumerDefaultAuthorized")),"exact actual reproduction scope")
    c=d["attestations"];P.need(c["actualVerifiedSubjectCount"]==10 and c["baseline"]["run"]==base["run"] and c["compare"]["run"]==other["run"] and all(c[k]["verifiedSubjects"]==5 and c[k]["callerExit"]==0 and c[k]["stderrBytes"]==0 and c[k]["attempt"]==1 for k in ("baseline","compare")) and c["sharedCliReceipt"]["exactDistinctInvocationRuns"]==[base["run"],other["run"]] and c["sharedCliReceipt"]["verifiedInvocationCount"]==2 and c["exactReviewedRecipeAndTree"] is True and c["exactWorkflowRefHostedSourceAndSigner"] is True,"exact actual comparison crypto scope")
    return d
