"""Exact actual QuickJS path-lock candidate profile; no resolver or release authority."""
import json
import os
from pathlib import Path
import tomllib
import android_0111_four_patch_resolver as resolver
import android_0111_frozen_four_patch_lock as old
import android_0111_quickjs_path_resolver as Q
from android_0111_quickjs_path_resolver_hosted import replace,write_new

CANDIDATE_LOCK="007c1a65de43cde2634ab63f41ff65c982f508db332534f3d0543c5345ec5252"
RECEIPT_SHA="40561703ecbcf28d30efc0af37bd76d07637d6af48d258c35f70c19627fdd2d5"
PROJECTION_SHA="1fd9a61ff39d4c547f1e9b8c93f7dd3aea62a3eff207dd358984543e875171d7"
RECIPE="0b97912775f0e9111c5234834e4547ba61bda9bf"
RECIPE_TREE="bf2bd2bcbbbc5ba2b57b80d81820a86e0407df5d"
RUN="52777478993";JOB="163357602010";ARTIFACT="18252421734"
ARTIFACT_SHA="f7907eb074f400231b656e2e9838dcc9caaff73df653784dba178fea879be561"
MODE="FROZEN_QUICKJS_PATH_CANDIDATE_ONLY"
MATERIAL=Q.MATERIAL
GRAPH_SHA={
"aarch64-linux-android":"522cb0a1c6eb56274a4d79af6c5b0964d6f36031df95fb1574ddcd90f66821a5",
"armv7-linux-androideabi":"1aaae44e3df58db0927e06377305d989c8151fde605253e2f235564b1939b802",
"x86_64-linux-android":"23d44a1786fe884e0074be409f243b1a2568748fd00e8e4617e3d70bcd2c4823",
"x86_64-unknown-linux-gnu":"0da307a322219276549a05233815755c16e03ff6e75a0d31893c717a7ca81ea2"}
need=resolver.require
def verify_frozen_candidate(original,candidate,receipt,projection):
    baseline=resolver.bounded(old.MATERIAL/"Cargo.lock",1<<20)
    old.verify_frozen_candidate(original,baseline,resolver.bounded(old.MATERIAL/"resolver-receipt.json",1<<20))
    need(len(candidate)==218582 and Q.sha(candidate)==CANDIDATE_LOCK and len(receipt)==3022 and Q.sha(receipt)==RECEIPT_SHA and len(projection)==7856 and Q.sha(projection)==PROJECTION_SHA,"EXACT_QUICKJS_ACTUAL_ARTIFACT")
    Q.verify_lock_delta(baseline,candidate)
    d=json.loads(receipt,object_pairs_hook=resolver.unique)
    expected={"schema":1,"scope":"QUICKJS_PATH_RESOLVER_ONLY_NOT_BUILD","recipe":RECIPE,"recipeTree":RECIPE_TREE,"run":RUN,"attempt":1,"source":resolver.SOURCE,"tree":resolver.TREE,"oldLockSha256":old.CANDIDATE_LOCK,"newLockSha256":CANDIDATE_LOCK,"oldFrozenReceiptSha256":old.RECEIPT_SHA,"sourceProjectionSha256":PROJECTION_SHA,"sourceProjectionOnlyBeforeBuild":True,"build":"NOT_RUN","native":"NOT_RUN","relink":"NOT_RUN","rightsApproved":False,"releaseAuthorized":False,"consumerDefaultChanged":False}
    need(all(d.get(k)==v and type(d[k]) is type(v) for k,v in expected.items()) and set(d["graphs"])==set(resolver.TARGETS),"QUICKJS_RESOLVER_SCOPE")
    for t,(root,count) in resolver.TARGETS.items():
        need(d["graphs"][t]=={"root":root,"count":count,"normalizedGraphSha256":old.GRAPH_SHA[t],"pathGraphSha256":GRAPH_SHA[t],"selectedMacro":True},"EXACT_QUICKJS_GRAPH")
    need(d["oneResolutionGraph"]==d["graphs"]["x86_64-unknown-linux-gnu"] and d["oneResolutionMetadataSha256"]==d["metadataSha256"]["new-x86_64-unknown-linux-gnu"],"EXACT_ONE_RESOLUTION")
    return {"mode":MODE,"lockSha256":CANDIDATE_LOCK,"receiptSha256":RECEIPT_SHA,"resolverRun":RUN,"resolverJob":JOB,"resolverArtifact":ARTIFACT,"resolverArtifactSha256":ARTIFACT_SHA,"sourceProjectionSha256":PROJECTION_SHA,"productionPatchSha256":Q.PATCH_SHA,"rootManifestPatchSha256":Q.ROOT_PATCH_SHA,"originalArchiveSha256":Q.ARCHIVE_SHA,"producerActivated":False,"build":"NOT_RUN","native":"NOT_RUN","relink":"NOT_RUN","rightsApproved":False,"releaseAuthorized":False}
def select_lock(original):
    candidate=resolver.bounded(MATERIAL/"Cargo.lock",1<<20)
    proof=verify_frozen_candidate(original,candidate,resolver.bounded(MATERIAL/"resolver-receipt.json",1<<20),resolver.bounded(MATERIAL/"source-projection.json",1<<20))
    return candidate,proof
def source_projection(original_manifest,cargo_home):
    candidates=list((cargo_home/"registry"/"cache").glob("*/quickjs-jit-macro-0.15.3.crate"))
    need(len(candidates)==1 and candidates[0].resolve(strict=True)==candidates[0] and not candidates[0].is_symlink(),"EXACT_ORIGINAL_MACRO_ARCHIVE")
    d,root,files=Q.source_projection(resolver.bounded(candidates[0],1<<20),original_manifest,resolver.bounded(MATERIAL/"quickjs-jit-macro-0.15.3-deterministic-order.patch",1<<20),resolver.bounded(MATERIAL/"candidate-only-root-manifest-path-patch.diff",1<<20))
    b=resolver.canonical(d)+b"\n"
    need(Q.sha(b)==PROJECTION_SHA and b==resolver.bounded(MATERIAL/"source-projection.json",1<<20),"EXACT_PROJECTED_MACRO_SOURCE")
    return root,files
def verify_projected(root,original_manifest,cargo_home):
    expected,files=source_projection(original_manifest,cargo_home)
    need(resolver.bounded(root/"Cargo.toml",1<<20)==expected,"EXACT_PATCHED_ROOT")
    base=root/Q.RELATIVE_PATH;need(base.resolve(strict=True)==base and not base.is_symlink(),"EXACT_PATCHED_PATH")
    dirs={p for n in files for p in Path(n).parents};seen_dirs=set();seen=set()
    for here,children,names in os.walk(base,topdown=True,followlinks=False):
        p=Path(here);rel=p.relative_to(base);need(rel in dirs,"FOREIGN_PATCHED_DIRECTORY");seen_dirs.add(rel)
        need(all(rel/x in dirs and not (p/x).is_symlink() for x in children),"FOREIGN_PATCHED_DIRECTORY")
        for n in names:
            f=p/n;k=f.relative_to(base).as_posix()
            need(k in files and k not in seen and not f.is_symlink() and resolver.bounded(f,1<<20)==files[k],"FOREIGN_OR_CHANGED_PATCHED_FILE");seen.add(k)
    need(seen==set(files) and seen_dirs==dirs,"COMPLETE_PATCHED_PATH_INVENTORY")
    return set(files)
def stage_projected(root,original_manifest,cargo_home,selected):
    # Called only after the independently gated old frozen locked fetch.
    need(resolver.bounded(root/"Cargo.lock",1<<20)==resolver.bounded(old.MATERIAL/"Cargo.lock",1<<20) and Q.sha(selected)==CANDIDATE_LOCK,"EXACT_OLD_SEED_NEW_CANDIDATE")
    need(resolver.bounded(root/"Cargo.toml",1<<20)==original_manifest and not (root/"candidate-patches").exists(),"FRESH_EXACT_PROJECTED_NAMESPACE")
    expected,files=source_projection(original_manifest,cargo_home)
    base=root/Q.RELATIVE_PATH;base.mkdir(parents=True,exist_ok=False)
    for n,b in sorted(files.items()):
        p=base/n;p.parent.mkdir(parents=True,exist_ok=True);write_new(p,b)
    replace(root/"Cargo.toml",original_manifest,expected)
    replace(root/"Cargo.lock",resolver.bounded(old.MATERIAL/"Cargo.lock",1<<20),selected)
    verify_projected(root,original_manifest,cargo_home)
