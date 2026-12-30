"""Create reviewed-candidate draft pins; never activate native/release or update source."""
import android_0111_frozen_pair_inputs as F
import android_0111_cross_run_promotion as P
from pathlib import Path
import tempfile

def draft_pin(kind, raw, exact_identity, api):
    # exact_identity must come from the independently reviewed producer run,
    # not from untrusted artifact content. API is a caller-provided read-only
    # metadata accessor; this helper does not fetch, retain or execute anything.
    P.shape(exact_identity,"recipe tree run job artifactId artifactName zipBytes zipSha256")
    P.need(P.file_row(raw)=={"bytes":exact_identity["zipBytes"],"sha256":exact_identity["zipSha256"]},"exact reviewed wrapper")
    product,receipt,_=F.names(kind)
    report="evidence/material-observation.json"
    expected={product,receipt,report}|F.ADDITIONAL[kind]
    if kind=="android" and exact_identity["artifactName"]==F.ANDROID_RELINK_ARTIFACT_NAME:
        expected|=F.ANDROID_RELINK_SIDECARS
    z,_=P.zip_rows(raw)
    with z:
        subjects={n:P.file_row(z.read(n)) for n in sorted(expected)}
    pin={**exact_identity,"subjects":subjects,"productBytes":subjects[product]["bytes"],"productSha256":subjects[product]["sha256"],"receiptSha256":subjects[receipt]["sha256"],"reportSha256":subjects[report]["sha256"]}
    if kind=="android":pin["sdkSha256"]=subjects["evidence/preinstalled-sdk.json"]["sha256"]
    F.online_identity(kind,pin,api)
    return pin

def draft_pair(upstream, android_raw, android_identity, linux_raw, linux_identity, api):
    # Never derive source identity/lock/patch policy from the downloaded
    # product. Future deterministic frozen policy must be independently
    # reviewed and explicitly updated in F.UPSTREAM/P.PATCHES first.
    P.need(upstream==F.UPSTREAM,"exact reviewed source policy not yet rebound")
    pair={"schema":2,"scope":"frozen-four-patch-android-cli-pair-inputs-not-native-or-release","upstream":upstream,"producers":{"android":draft_pin("android",android_raw,android_identity,api),"linux":draft_pin("linux",linux_raw,linux_identity,api)},"nativeStatus":"NOT_RUN","rightsApproved":False,"releaseAuthorized":False,"consumerDefaultAuthorized":False}
    data=P.pack(pair);F.read_pair(data,P.sha(data))
    with tempfile.TemporaryDirectory() as t:
        proof=[]
        for kind,raw in (("android",android_raw),("linux",linux_raw)):
            root=Path(t)/kind;root.mkdir()
            proof.append(F.verify_artifact(kind,raw,pair["producers"][kind],root)["lockSelection"])
        P.need(proof[0]==proof[1],"exact common lock selection")
    # This is only a draft. It intentionally does NOT verify or approve
    # attestations, publish, rewrite the historical manifest, admit native
    # execution, or select a consumer lock. Separate independent review does that.
    return data
