"""Prospective GET-only main job adapter; no admission or Release mutation."""
import tempfile
from pathlib import Path
import android_0111_frozen_hosted_promotion as H
P=H.P
need=P.need
ADMITTED_OWNER_OBSERVATION=None
STEP="Verify exact official immutable release and CI candidate without mutation"

def official_rows(release, release_pin, candidate):
    tag=candidate["releaseIdentity"]["tagProposal"]
    H.release_id_row(release,tag,release_pin["id"],False)
    H.verify_published_scope(release)
    slug=H.release_browser_slug(release,tag,False)
    need(type(release.get("published_at")) is str and bool(release["published_at"]),"exact official publication timestamp")
    need(type(candidate["assets"]) is dict and len(candidate["assets"])==5,"exact five candidate assets")
    ids=H.release_asset_ids(release,slug,candidate["assets"])
    rows={n:{"assetId":i,**candidate["assets"][n]} for n,i in ids.items()}
    need(rows==release_pin["assets"],"exact owner-observed release asset IDs/bytes")
    return rows

def current_release(pin,api):
    candidate=pin["candidate"];rpin=pin["release"];tag=candidate["releaseIdentity"]["tagProposal"]
    release=api(f'releases/{rpin["id"]}')
    rows=official_rows(release,rpin,candidate)
    other=api("releases/tags/"+tag)
    need(official_rows(other,rpin,candidate)==rows,"tag and direct-ID release disagree")
    ref=api("git/ref/tags/"+tag)
    need(ref["ref"]=="refs/tags/"+tag and ref["object"]["type"]=="commit" and ref["object"]["sha"]==candidate["recipe"],"exact official lightweight tag commit")
    for n,row in rows.items():
        a=api(f'releases/assets/{row["assetId"]}')
        need(H.release_asset_row(a,tag,n,candidate["assets"][n])==row["assetId"],"exact direct-ID asset metadata")
    return release

def reviewed_owner_receipt(pin):
    # Source admission embeds and pins the actual independently reviewed owner
    # transaction receipt. This is not a signature or a hosted job observation.
    q=pin["ownerReceipt"];P.shape(q,"bytes sha256 receipt")
    r=q["receipt"];raw=P.pack(r)
    need(type(q["bytes"]) is int and len(raw)==q["bytes"] and 0<len(raw)<=65536 and P.hex64(q["sha256"]) and P.sha(raw)==q["sha256"],"exact reviewed owner transaction receipt bytes")
    P.shape(r,"schema scope repository candidateSha256 tag tagCommit release preCreatePolicy prePublishPolicy immutable draft prerelease overwritePerformed")
    candidate=pin["candidate"]
    need(type(r["schema"]) is int and r["schema"]==1 and r["scope"]=="owner-admin-exact-ci-asset-transport-observation-not-hosted" and r["repository"]==P.REPO and r["candidateSha256"]==P.sha(P.pack(candidate)) and r["tag"]==candidate["releaseIdentity"]["tagProposal"] and r["tagCommit"]==candidate["recipe"] and r["release"]==pin["release"],"exact owner transaction/candidate/release receipt")
    for k in ("preCreatePolicy","prePublishPolicy"):
        policy=r[k];P.shape(policy,"enabled enforced_by_owner")
        need(policy["enabled"] is True and type(policy["enforced_by_owner"]) is bool,"owner observed policy enabled")
    need(r["immutable"] is True and all(r[k] is False for k in ("draft","prerelease","overwritePerformed")),"owner transaction completed exact immutable release without overwrite")
    return q["sha256"]


def observe(env,output,api=H.gh,verify_crypto=H.verify_crypto):
    # Explicit source-reviewed pin only; no caller can provide an admission.
    pin=ADMITTED_OWNER_OBSERVATION
    need(type(pin) is dict,"official owner observation not admitted")
    P.shape(pin,"candidate release ownerReceipt")
    candidate=pin["candidate"];rpin=pin["release"]
    P.shape(candidate,"run job artifactId recipe tree zipBytes zipSha256 claimSha256 releaseIdentity assets")
    P.shape(rpin,"id assets")
    need(P.positive(rpin["id"]) and candidate["claimSha256"]==H.FP.APPROVED_FINAL_CLAIM_SHA==H.ADMITTED_STAGING["claimSha256"],"exact independently reviewed candidate claim")
    reviewed_owner_receipt(pin)
    H.scope("publication",env)
    need(env["RELEASE_RUN"]==str(candidate["run"]) and env["RELEASE_SOURCE"]==candidate["recipe"] and env["RELEASE_TAG"]==candidate["releaseIdentity"]["tagProposal"],"exact observation dispatch identity")
    need(isinstance(output,Path) and not output.exists() and not output.is_symlink() and output.parent.is_dir(),"fresh receipt destination")
    publication=H.publication_self(env,api)
    H.candidate_online(candidate,api)
    before=current_release(pin,api)
    with tempfile.TemporaryDirectory(prefix="nsh-observe-release-") as td:
        root=Path(td);fp=H.FP.promotion_identity(candidate["releaseIdentity"]);names=fp["assets"]
        need(set(rpin["assets"])==set(names.values()) and all(P.positive(row["bytes"]) and row["bytes"]<=H.CAP and P.hex64(row["sha256"]) for row in rpin["assets"].values()) and sum(row["bytes"] for row in rpin["assets"].values())<=H.CAP,"exact bounded canonical candidate names")
        # Independently reacquire only the five immutable Release assets. The
        # original candidate Actions wrapper remains an exact online metadata
        # prerequisite; owner preflight has previously rehashed its raw ZIP.
        for n,row in sorted(rpin["assets"].items()):
            raw=H.blob(f'releases/assets/{row["assetId"]}',{k:row[k] for k in ("bytes","sha256")},api)
            with (root/n).open("xb") as f:f.write(raw)
        need(H.verify_files(root,fp,candidate["claimSha256"])==candidate["assets"],"exact five official candidate bytes")
        for n in sorted(rpin["assets"]):verify_crypto(root/n,candidate)
        manifest=P.parse(P.G.read_file(root/names["manifest"],1<<20,candidate["assets"][names["manifest"]]["sha256"]))
        need(H.verify_files(root,fp,candidate["claimSha256"])==candidate["assets"],"exact bytes retained through crypto observation")
        after=current_release(pin,api)
        need(official_rows(before,rpin,candidate)==official_rows(after,rpin,candidate),"immutable release changed during observation")
        receipt=H.official_publication_receipt(after,candidate,manifest,publication)
        with output.open("xb") as f:f.write(P.pack(receipt))
    return 0

if __name__=="__main__":
    import argparse,os
    parser=argparse.ArgumentParser();parser.add_argument("--output",required=True,type=Path)
    observe(os.environ,parser.parse_args().output)
