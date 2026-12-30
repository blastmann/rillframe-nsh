"""Exact hosted-only staging and receipt for one QuickJS path resolver; no subprocess Cargo."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
import android_0111_quickjs_path_resolver as Q

R=Q.R;F=Q.F;need=Q.need
PROJECTION_SHA="1fd9a61ff39d4c547f1e9b8c93f7dd3aea62a3eff207dd358984543e875171d7"
MODES=("candidate","android_only","root_codegen_witness","resolve_reviewed_candidate_locks_only","use_frozen_four_patch_lock","root_scope_preflight_only","observe_linux_driver_only","observe_linux_effective_audit_only","prepare_linux_trace_rust","build_linux_frozen_cli_only","observe_android_relink","observe_linux_crt_only","observe_android_relink_fixture_only","use_quickjs_path_lock")
def git(root,*args):
    b=subprocess.check_output(["git",*args],cwd=root,timeout=20)
    need(len(b)<=1<<20,"GIT_OUTPUT_BOUND")
    return b
def gate(root,work,env):
    required={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/dot/android-0111-release-graph","GITHUB_RUN_ATTEMPT":"1","QUICKJS_PATH_RESOLVER_ONLY":"true"}
    need(all(env.get(k)==v for k,v in required.items()),"RESOLVER_HOST_SCOPE")
    # Exact event input set independently checked in addition to workflow job if.
    event=json.loads(R.bounded(Path(env["GITHUB_EVENT_PATH"]),1<<20),object_pairs_hook=R.unique)
    inputs=event["inputs"]
    need(set(inputs)==set(MODES)|{"resolve_quickjs_path_lock_only","expected_head","expected_tree"} and all(inputs[k]=="false" for k in MODES) and inputs["resolve_quickjs_path_lock_only"]=="true","EXCLUSIVE_RESOLVER_MODE")
    head,tree=env["EXPECTED_HEAD"],env["EXPECTED_TREE"]
    need(all(re.fullmatch("[0-9a-f]{40}",x) for x in (head,tree)) and inputs["expected_head"]==head and inputs["expected_tree"]==tree and env["GITHUB_SHA"]==head and re.fullmatch("[1-9][0-9]{1,19}",env["GITHUB_RUN_ID"]),"EXACT_RECIPE_RUN")
    ws=Path(env["GITHUB_WORKSPACE"]).resolve(strict=True);rt=Path(env["RUNNER_TEMP"]).resolve(strict=True)
    need(root==ws/"upstream" and root.resolve(strict=True)==root and work.parent==rt and work.resolve(strict=True)==work and work.name.startswith("nsh-quickjs-path-resolver."),"OWNED_HOSTED_PATHS")
    need(git(ws,"show","-s","--format=%H:%T","HEAD").strip()==(head+":"+tree).encode() and git(root,"show","-s","--format=%H:%T","HEAD").strip()==(R.SOURCE+":"+R.TREE).encode(),"EXACT_RECIPE_SOURCE")
    need(Path(env["CARGO_HOME"])==work/"cargo" and Path(env["CARGO_TARGET_DIR"])==work/"no-build-target" and not (work/"no-build-target").exists(),"ISOLATED_NO_BUILD_SCOPE")
def write_new(path,data):
    need(path.parent.is_dir() and not path.parent.is_symlink(),"OUTPUT_PARENT")
    with path.open("xb") as f:f.write(data)
def replace(path,old,new):
    need(R.bounded(path,1<<20)==old and not path.is_symlink(),"EXACT_REPLACEMENT_INPUT")
    with tempfile.NamedTemporaryFile(dir=path.parent,prefix=".nsh-resolver-",delete=False) as f:
        tmp=Path(f.name);f.write(new)
    need(R.bounded(path,1<<20)==old,"EXACT_REPLACEMENT_RECHECK")
    os.replace(tmp,path)
def status(root):
    return set(git(root,"status","--porcelain=v1","--untracked-files=all").decode().splitlines())
def seed(root,work):
    need(not status(root) and not (root/"candidate-patches").exists(),"CLEAN_ORIGINAL_SOURCE")
    original=R.bounded(root/"Cargo.lock",1<<20)
    candidate=R.bounded(F.MATERIAL/"Cargo.lock",1<<20);receipt=R.bounded(F.MATERIAL/"resolver-receipt.json",1<<20)
    F.verify_frozen_candidate(original,candidate,receipt)
    write_new(work/"old.lock",candidate)
    replace(root/"Cargo.lock",original,candidate)
    need(status(root)=={" M Cargo.lock"},"OLD_FROZEN_STAGE_ONLY")
def metadata(work,side,target):
    return json.loads(R.bounded(work/"metadata"/(side+"-"+target+".json"),64<<20),object_pairs_hook=R.unique)
def source_inputs(root,work):
    files=list((work/"cargo"/"registry"/"cache").glob("*/quickjs-jit-macro-0.15.3.crate"))
    need(len(files)==1 and files[0].resolve(strict=True)==files[0] and not files[0].is_symlink(),"EXACT_UNAMBIGUOUS_MACRO_ARCHIVE")
    raw=R.bounded(files[0],1<<20)
    original=git(root,"show","HEAD:Cargo.toml")
    report,root_bytes,projected=Q.source_projection(raw,original,R.bounded(Q.MATERIAL/"quickjs-jit-macro-0.15.3-deterministic-order.patch",1<<20),R.bounded(Q.MATERIAL/"candidate-only-root-manifest-path-patch.diff",1<<20))
    packed=R.canonical(report)+b"\n"
    need(Q.sha(packed)==PROJECTION_SHA and packed==R.bounded(Q.MATERIAL/"source-projection.json",1<<20),"EXACT_REVIEWED_SOURCE_PROJECTION")
    return packed,root_bytes,projected,original
def verify_staged(root,work):
    packed,root_bytes,projected,_=source_inputs(root,work)
    need(R.bounded(root/"Cargo.toml",1<<20)==root_bytes,"PATCHED_ROOT_MANIFEST")
    base=root/Q.RELATIVE_PATH;need(base.resolve(strict=True)==base and not base.is_symlink(),"EXACT_PROJECTED_DIRECTORY")
    expected_dirs={Path(".")} | {p for n in projected for p in Path(n).parents}
    seen_dirs=set();seen=set()
    for here,dirs,files in os.walk(base,topdown=True,followlinks=False):
        q=Path(here);rel=q.relative_to(base);need(rel in expected_dirs,"UNEXPECTED_PROJECTED_DIRECTORY");seen_dirs.add(rel)
        need(all(rel/d in expected_dirs and not (q/d).is_symlink() for d in dirs),"PROJECTED_DIRECTORY_TYPE")
        for n in files:
            f=q/n;k=f.relative_to(base).as_posix();need(k in projected and k not in seen and not f.is_symlink() and R.bounded(f,1<<20)==projected[k],"EXACT_PROJECTED_FILE");seen.add(k)
    need(seen==set(projected) and seen_dirs==expected_dirs,"COMPLETE_PROJECTED_INVENTORY")
    expected={" M Cargo.toml"," M Cargo.lock"}|{"?? "+Q.RELATIVE_PATH+"/"+n for n in projected}
    need(status(root)==expected,"EXACT_ONLY_SOURCE_STATUS")
    return packed
def stage(root,work):
    old=R.bounded(work/"old.lock",1<<20);need(Q.sha(old)==F.CANDIDATE_LOCK and R.bounded(root/"Cargo.lock",1<<20)==old and status(root)=={" M Cargo.lock"},"OLD_FROZEN_BASELINE")
    rows=R.lock_rows(tomllib.loads(old.decode()))
    for t,(package,count) in R.TARGETS.items():
        g=R.graph(metadata(work,"old",t),rows,package,{})
        need(len(g)==count and Q.sha(R.canonical(g))==F.GRAPH_SHA[t],"EXACT_OLD_GRAPH_BEFORE_OVERLAY")
    packed,root_bytes,projected,original=source_inputs(root,work);base=root/Q.RELATIVE_PATH
    need(not (root/"candidate-patches").exists(),"FRESH_PROJECTED_NAMESPACE")
    base.mkdir(parents=True,exist_ok=False)
    for n,b in sorted(projected.items()):
        p=base/n;p.parent.mkdir(parents=True,exist_ok=True);write_new(p,b)
    replace(root/"Cargo.toml",original,root_bytes)
    need(verify_staged(root,work)==packed,"EXACT_STAGE_POSTCHECK")
def check_lock(root,work):
    projection=verify_staged(root,work)
    old=R.bounded(work/"old.lock",1<<20);new=R.bounded(root/"Cargo.lock",1<<20)
    Q.verify_lock_delta(old,new)
    return projection,old,new
def finish(root,work,env):
    projection,old,new=check_lock(root,work)
    need(R.bounded(work/"new.lock",1<<20)==new,"LOCK_IMMUTABLE_DURING_POST_METADATA")
    docs={(side,target):metadata(work,side,target) for side in ("old","new") for target in R.TARGETS}
    d=Q.verify_receipt_inputs(old,new,docs,root)
    one=R.bounded(work/"one-resolution.json",64<<20)
    a,b=Q.verify_lock_delta(old,new)
    linux="x86_64-unknown-linux-gnu"
    one_graph=Q.verify_graph_delta(docs[("old",linux)],json.loads(one,object_pairs_hook=R.unique),a,b,linux,root)
    need(one_graph==d["graphs"][linux],"ONE_RESOLUTION_GRAPH_EQUALS_LOCKED_LINUX")
    d.update(oneResolutionMetadataSha256=Q.sha(one),oneResolutionGraph=one_graph,schema=1,recipe=env["GITHUB_SHA"],recipeTree=env["EXPECTED_TREE"],run=env["GITHUB_RUN_ID"],attempt=1,source=R.SOURCE,tree=R.TREE,sourceProjectionSha256=Q.sha(projection),sourceProjectionOnlyBeforeBuild=True,oldFrozenReceiptSha256=F.RECEIPT_SHA,metadataSha256={side+"-"+t:Q.sha(R.bounded(work/"metadata"/(side+"-"+t+".json"),64<<20)) for side in ("old","new") for t in R.TARGETS})
    need(not (work/"no-build-target").exists(),"NO_BUILD_OUTPUT")
    out=work/"evidence";out.mkdir(exist_ok=False)
    write_new(out/"Cargo.lock",new);write_new(out/"resolver-receipt.json",R.canonical(d)+b"\n");write_new(out/"source-projection.json",projection)
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("mode",choices=("seed","stage","check-lock","finish"));ap.add_argument("--source",type=Path,required=True);ap.add_argument("--work",type=Path,required=True);a=ap.parse_args()
    gate(a.source,a.work,os.environ)
    if a.mode=="seed":seed(a.source,a.work)
    elif a.mode=="stage":stage(a.source,a.work)
    elif a.mode=="check-lock":check_lock(a.source,a.work)
    else:finish(a.source,a.work,os.environ)
    print("QUICKJS_PATH_RESOLVER_STAGE_VERIFIED "+a.mode)
if __name__=="__main__":main()
