"""Explicit frozen-lock binding for the public hosted candidate producer only."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib

import android_0111_four_patch_resolver as resolver
import android_0111_frozen_four_patch_lock as frozen

def git(root,*args):
    raw=subprocess.check_output(["git",*args],cwd=root,timeout=20)
    resolver.require(len(raw)<=1<<20,"PRODUCER_GIT_EVIDENCE_BOUND")
    return raw

def selected_profile(quickjs_path=False):
    resolver.require(type(quickjs_path) is bool,"QUICKJS_PATH_MODE")
    if quickjs_path:
        import android_0111_frozen_quickjs_path_lock as profile
        return profile
    return frozen

def exact_cargo_home(env):
    p=Path(env.get("CARGO_HOME","/home/runner/.cargo"))
    resolver.require(p==Path("/home/runner/.cargo") and p.resolve(strict=True)==p and not p.is_symlink(),"QUICKJS_CARGO_HOME")
    return p

def canonical_quickjs_root(root):
    # Hosted workflow intentionally invokes the helper after cd upstream
    # with --source .; canonicalize that exact current-directory spelling
    # only. Absolute callers must already be canonical, never a symlink or
    # a relative traversal alias. The write gate separately binds the exact
    # hosted upstream root before this conversion.
    resolver.require(isinstance(root,Path),"QUICKJS_SOURCE_PATH_TYPE")
    if root==Path("."):
        cwd=Path.cwd()
        resolver.require(cwd.resolve(strict=True)==cwd and not cwd.is_symlink(),"QUICKJS_CURRENT_DIRECTORY")
        return cwd
    resolver.require(root.is_absolute() and root.resolve(strict=True)==root and not root.is_symlink(),"QUICKJS_NONCANONICAL_SOURCE_PATH")
    return root

def verify_lock(root, *, use_frozen=False, tracked_only=False, quickjs_path=False):
    resolver.require(type(use_frozen) is bool and type(tracked_only) is bool and type(quickjs_path) is bool and (not quickjs_path or use_frozen),
                     "PRODUCER_LOCK_MODE")
    if quickjs_path:root=canonical_quickjs_root(root)
    resolver.require(git(root,"show","-s","--format=%H:%T","HEAD").strip()==
                     (resolver.SOURCE+":"+resolver.TREE).encode(),"PRODUCER_UPSTREAM_IDENTITY")
    baseline=git(root,"show","HEAD:Cargo.lock")
    if quickjs_path:
        profile=selected_profile(True)
        selected,proof=profile.select_lock(baseline)
        files=profile.verify_projected(root,git(root,"show","HEAD:Cargo.toml"),exact_cargo_home(os.environ))
    elif use_frozen:
        selected,proof=frozen.select_lock(baseline,candidate_only=True,
                                          expected_candidate_sha256=frozen.CANDIDATE_LOCK)
    else:
        selected,proof=frozen.select_lock(baseline)
    actual=resolver.bounded(root/"Cargo.lock",1<<20)
    resolver.require(actual==selected,"PRODUCER_SELECTED_LOCK_BYTES")
    status=git(root,"status","--porcelain=v1",
               "--untracked-files=no" if tracked_only else "--untracked-files=all")
    if quickjs_path:
        expected={b" M Cargo.lock",b" M Cargo.toml"}
        if not tracked_only:
            expected|={("?? "+profile.Q.RELATIVE_PATH+"/"+n).encode() for n in files}
        resolver.require(set(status.splitlines())==expected,"QUICKJS_UNEXPECTED_SOURCE_CHANGE")
    else:
        expected=b" M Cargo.lock" if use_frozen else b""
        resolver.require(status.strip(b"\r\n")==expected,"PRODUCER_UNEXPECTED_SOURCE_CHANGE")
    return proof

def hosted_stage_gate(root, expected_sha, env, *, quickjs_path=False):
    required={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
              "GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_EVENT_NAME":"workflow_dispatch",
              "GITHUB_REF":"refs/heads/dot/android-0111-release-graph","GITHUB_RUN_ATTEMPT":"1",
              "NSH_USE_FROZEN_FOUR_PATCH_LOCK":"true"}
    resolver.require(all(env.get(k)==v for k,v in required.items()) and
                     expected_sha==selected_profile(quickjs_path).CANDIDATE_LOCK,"FROZEN_STAGE_NOT_AUTHORIZED")
    if quickjs_path:
        resolver.require(env.get("NSH_USE_QUICKJS_PATH_LOCK")=="true","QUICKJS_STAGE_NOT_AUTHORIZED")
        from android_0111_quickjs_path_resolver_hosted import MODES
        inputs=json.loads(resolver.bounded(Path(env["GITHUB_EVENT_PATH"]),1<<20),object_pairs_hook=resolver.unique)["inputs"]
        keys=set(MODES)|{"resolve_quickjs_path_lock_only","use_quickjs_path_lock"}
        resolver.require(set(inputs)==keys|{"expected_head","expected_tree"} and all(inputs[k] in ("true","false") for k in keys),"QUICKJS_EVENT_INPUTS")
        common={"candidate","root_codegen_witness","use_frozen_four_patch_lock","use_quickjs_path_lock"}
        android=common|{"android_only","observe_android_relink"}
        linux=common|{"build_linux_frozen_cli_only"}
        resolver.require({k for k in keys if inputs[k]=="true"} in (android,linux,linux|{"prepare_linux_trace_rust"}),"QUICKJS_PRODUCT_MODE")
        resolver.require(inputs["expected_head"]==env.get("EXPECTED_HEAD") and inputs["expected_tree"]==env.get("EXPECTED_TREE"),"QUICKJS_EVENT_RECIPE")
    workspace=Path(env["GITHUB_WORKSPACE"]).resolve(strict=True)
    resolver.require(not root.is_symlink() and root.resolve(strict=True)==workspace/"upstream",
                     "FROZEN_STAGE_WRONG_SOURCE")
    head,tree=env.get("EXPECTED_HEAD",""),env.get("EXPECTED_TREE","")
    resolver.require(bool(re.fullmatch("[0-9a-f]{40}",head)) and
                     bool(re.fullmatch("[0-9a-f]{40}",tree)) and
                     head==env.get("GITHUB_SHA") and
                     git(workspace,"show","-s","--format=%H:%T","HEAD").strip()==(head+":"+tree).encode(),
                     "FROZEN_STAGE_RECIPE_IDENTITY")

def stage_frozen(root, expected_sha):
    hosted_stage_gate(root,expected_sha,os.environ)
    verify_lock(root)
    path=root/"Cargo.lock"
    original=resolver.bounded(path,1<<20)
    selected,proof=frozen.select_lock(original,candidate_only=True,
                                      expected_candidate_sha256=expected_sha)
    # Exact isolated hosted source only; atomic replacement, no resolver.
    tmp=None
    try:
        with tempfile.NamedTemporaryFile(dir=root,prefix=".nsh-frozen-lock-",delete=False) as f:
            tmp=Path(f.name)
            f.write(selected)
        resolver.require(resolver.bounded(path,1<<20)==original,"FROZEN_STAGE_CHANGED_INPUT")
        os.replace(tmp,path)
        tmp=None
    finally:
        if tmp is not None:tmp.unlink()
    resolver.require(verify_lock(root,use_frozen=True)==proof,"FROZEN_STAGE_POSTCHECK")

def stage_quickjs(root,expected_sha):
    profile=selected_profile(True)
    hosted_stage_gate(root,expected_sha,os.environ,quickjs_path=True)
    root=canonical_quickjs_root(root)
    verify_lock(root,use_frozen=True)
    original=git(root,"show","HEAD:Cargo.lock")
    selected,proof=profile.select_lock(original)
    profile.stage_projected(root,git(root,"show","HEAD:Cargo.toml"),exact_cargo_home(os.environ),selected)
    resolver.require(verify_lock(root,use_frozen=True,quickjs_path=True)==proof,"QUICKJS_STAGE_POSTCHECK")

def verify_frozen_metadata(meta, target, actual_lock, *, quickjs_path=False, source_root=None):
    resolver.require(target in resolver.TARGETS and
                     resolver.sha(actual_lock)==selected_profile(quickjs_path).CANDIDATE_LOCK,"FROZEN_METADATA_LOCK")
    rows=resolver.lock_rows(tomllib.loads(actual_lock.decode("utf8")))
    root,count=resolver.TARGETS[target]
    graph=resolver.graph(meta,rows,root,{})
    resolver.require(len(graph)==count and resolver.sha(resolver.canonical(graph))==
                     selected_profile(quickjs_path).GRAPH_SHA[target],"FROZEN_METADATA_GRAPH_IDENTITY")
    if quickjs_path:
        resolver.require(source_root is not None,"QUICKJS_METADATA_SOURCE")
        from android_0111_quickjs_path_resolver import verify_path_package
        verify_path_package(meta,source_root)

def verify_product_receipt(path, product_sha, proof, env, *, quickjs_path=False):
    raw=resolver.bounded(path,4<<20)
    row=json.loads(raw,object_pairs_hook=resolver.unique)
    resolver.require((not quickjs_path or proof.get("mode")=="FROZEN_QUICKJS_PATH_CANDIDATE_ONLY") and isinstance(product_sha,str) and bool(re.fullmatch("[0-9a-f]{64}",product_sha))
                     and bool(re.fullmatch("[0-9a-f]{40}",env.get("GITHUB_SHA","")))
                     and bool(re.fullmatch("[1-9][0-9]{1,19}",env.get("GITHUB_RUN_ID","")))
                     and env.get("GITHUB_RUN_ATTEMPT")=="1"
                     and row.get("commit")==resolver.SOURCE and row.get("tree")==resolver.TREE
                     and row.get("cargoLockSha256")==selected_profile(quickjs_path).CANDIDATE_LOCK
                     and row.get("aarSha256")==product_sha and row.get("lockSelection")==proof
                     and row.get("recipe")==env.get("GITHUB_SHA") and row.get("run")==env.get("GITHUB_RUN_ID")
                     and row.get("attempt")=="1" and row.get("candidateOnly") is True,
                     "FROZEN_PRODUCT_RECEIPT_IDENTITY")
    return resolver.sha(raw)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",required=True,type=Path)
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument("--stage-frozen",action="store_true")
    group.add_argument("--stage-quickjs",action="store_true")
    group.add_argument("--verify-frozen",action="store_true")
    group.add_argument("--verify-upstream",action="store_true")
    group.add_argument("--verify-metadata",type=Path)
    p.add_argument("--expected-candidate-sha")
    p.add_argument("--target")
    p.add_argument("--quickjs-path-lock",action="store_true")
    args=p.parse_args()
    if args.stage_quickjs:
        resolver.require(args.quickjs_path_lock and args.target is None,"QUICKJS_STAGE_ARGUMENTS")
        stage_quickjs(args.source,args.expected_candidate_sha)
    elif args.stage_frozen:
        resolver.require(args.target is None and not args.quickjs_path_lock,"AMBIGUOUS_STAGE_ARGUMENTS")
        stage_frozen(args.source,args.expected_candidate_sha)
    elif args.verify_metadata is not None:
        resolver.require(args.expected_candidate_sha is None and args.target is not None,
                         "AMBIGUOUS_METADATA_ARGUMENTS")
        verify_lock(args.source,use_frozen=True,quickjs_path=args.quickjs_path_lock)
        verify_frozen_metadata(json.loads(resolver.bounded(args.verify_metadata,64<<20),
                                          object_pairs_hook=resolver.unique),args.target,
                               resolver.bounded(args.source/"Cargo.lock",1<<20),quickjs_path=args.quickjs_path_lock,source_root=args.source)
    else:
        resolver.require(args.expected_candidate_sha is None and args.target is None,
                         "AMBIGUOUS_VERIFY_ARGUMENTS")
        verify_lock(args.source,use_frozen=args.verify_frozen,quickjs_path=args.quickjs_path_lock)
    print("PRODUCER_LOCK_SELECTION_VERIFIED")

if __name__=="__main__":main()
