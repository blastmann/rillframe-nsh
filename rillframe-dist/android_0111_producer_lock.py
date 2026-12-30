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

def verify_lock(root, *, use_frozen=False, tracked_only=False):
    resolver.require(type(use_frozen) is bool and type(tracked_only) is bool,
                     "PRODUCER_LOCK_MODE")
    resolver.require(git(root,"show","-s","--format=%H:%T","HEAD").strip()==
                     (resolver.SOURCE+":"+resolver.TREE).encode(),"PRODUCER_UPSTREAM_IDENTITY")
    baseline=git(root,"show","HEAD:Cargo.lock")
    if use_frozen:
        selected,proof=frozen.select_lock(baseline,candidate_only=True,
                                          expected_candidate_sha256=frozen.CANDIDATE_LOCK)
    else:
        selected,proof=frozen.select_lock(baseline)
    actual=resolver.bounded(root/"Cargo.lock",1<<20)
    resolver.require(actual==selected,"PRODUCER_SELECTED_LOCK_BYTES")
    status=git(root,"status","--porcelain=v1",
               "--untracked-files=no" if tracked_only else "--untracked-files=all")
    expected=b" M Cargo.lock" if use_frozen else b""
    resolver.require(status.strip(b"\r\n")==expected,"PRODUCER_UNEXPECTED_SOURCE_CHANGE")
    return proof

def hosted_stage_gate(root, expected_sha, env):
    required={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
              "GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_EVENT_NAME":"workflow_dispatch",
              "GITHUB_REF":"refs/heads/dot/android-0111-release-graph","GITHUB_RUN_ATTEMPT":"1",
              "NSH_USE_FROZEN_FOUR_PATCH_LOCK":"true"}
    resolver.require(all(env.get(k)==v for k,v in required.items()) and
                     expected_sha==frozen.CANDIDATE_LOCK,"FROZEN_STAGE_NOT_AUTHORIZED")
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

def verify_frozen_metadata(meta, target, actual_lock):
    resolver.require(target in resolver.TARGETS and
                     resolver.sha(actual_lock)==frozen.CANDIDATE_LOCK,"FROZEN_METADATA_LOCK")
    rows=resolver.lock_rows(tomllib.loads(actual_lock.decode("utf8")))
    root,count=resolver.TARGETS[target]
    graph=resolver.graph(meta,rows,root,{})
    resolver.require(len(graph)==count and resolver.sha(resolver.canonical(graph))==
                     frozen.GRAPH_SHA[target],"FROZEN_METADATA_GRAPH_IDENTITY")

def verify_product_receipt(path, product_sha, proof, env):
    raw=resolver.bounded(path,4<<20)
    row=json.loads(raw,object_pairs_hook=resolver.unique)
    resolver.require(isinstance(product_sha,str) and bool(re.fullmatch("[0-9a-f]{64}",product_sha))
                     and bool(re.fullmatch("[0-9a-f]{40}",env.get("GITHUB_SHA","")))
                     and bool(re.fullmatch("[1-9][0-9]{1,19}",env.get("GITHUB_RUN_ID","")))
                     and env.get("GITHUB_RUN_ATTEMPT")=="1"
                     and row.get("commit")==resolver.SOURCE and row.get("tree")==resolver.TREE
                     and row.get("cargoLockSha256")==frozen.CANDIDATE_LOCK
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
    group.add_argument("--verify-frozen",action="store_true")
    group.add_argument("--verify-upstream",action="store_true")
    group.add_argument("--verify-metadata",type=Path)
    p.add_argument("--expected-candidate-sha")
    p.add_argument("--target")
    args=p.parse_args()
    if args.stage_frozen:
        resolver.require(args.target is None,"AMBIGUOUS_STAGE_ARGUMENTS")
        stage_frozen(args.source,args.expected_candidate_sha)
    elif args.verify_metadata is not None:
        resolver.require(args.expected_candidate_sha is None and args.target is not None,
                         "AMBIGUOUS_METADATA_ARGUMENTS")
        verify_lock(args.source,use_frozen=True)
        verify_frozen_metadata(json.loads(resolver.bounded(args.verify_metadata,64<<20),
                                          object_pairs_hook=resolver.unique),args.target,
                               resolver.bounded(args.source/"Cargo.lock",1<<20))
    else:
        resolver.require(args.expected_candidate_sha is None and args.target is None,
                         "AMBIGUOUS_VERIFY_ARGUMENTS")
        verify_lock(args.source,use_frozen=args.verify_frozen)
    print("PRODUCER_LOCK_SELECTION_VERIFIED")

if __name__=="__main__":main()
