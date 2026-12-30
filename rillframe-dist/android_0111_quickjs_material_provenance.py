"""Dormant exact patched-registry material provenance. No build or authority."""
import json, os, re, stat, subprocess, tomllib
from pathlib import Path
import android_0111_quickjs_path_resolver as Q
R=Q.R; F=Q.F; need=Q.need; sha=Q.sha
PROJECTION_SHA="1fd9a61ff39d4c547f1e9b8c93f7dd3aea62a3eff207dd358984543e875171d7"
STATUS="PATCHED_REGISTRY_ARCHIVE"
# Future caller must bind an independently reviewed actual resolver receipt.
# No candidate lock SHA is admitted by this source-only helper.

def ordinary(path, directory=False):
    need(path.is_absolute() and path.resolve(strict=True)==path,"PATCHED_PATH_ALIAS")
    for p in (path,*path.parents):
        mode=p.lstat().st_mode
        need(not stat.S_ISLNK(mode) and not p.is_symlink() and not getattr(p,"is_junction",lambda:False)(),"PATCHED_PATH_ALIAS")
    need(path.is_dir() if directory else stat.S_ISREG(path.lstat().st_mode),"PATCHED_PATH_TYPE")
    return path

def bounded(path,limit):
    return R.bounded(ordinary(path),limit)

def git(root,*args):
    raw=subprocess.check_output(["git",*args],cwd=root,timeout=20)
    need(len(raw)<=1<<20,"PATCHED_GIT_BOUND");return raw

def verified_receipt(raw,reviewed):
    need(type(reviewed) is dict and set(reviewed)=={"receiptSha256","newLockSha256","recipe","recipeTree","run"},"EXACT_REVIEWED_RESOLVER_PINS")
    need(all(type(reviewed[k]) is str and re.fullmatch("[0-9a-f]{64}",reviewed[k]) for k in ("receiptSha256","newLockSha256")) and all(type(reviewed[k]) is str and re.fullmatch("[0-9a-f]{40}",reviewed[k]) for k in ("recipe","recipeTree")) and type(reviewed["run"]) is str and re.fullmatch("[1-9][0-9]{1,19}",reviewed["run"]),"EXACT_REVIEWED_RESOLVER_PIN_SHAPE")
    need(type(raw) is bytes and 0<len(raw)<=1<<20 and sha(raw)==reviewed["receiptSha256"],"EXACT_REVIEWED_RESOLVER_RECEIPT")
    d=json.loads(raw,object_pairs_hook=R.unique)
    names="scope oldLockSha256 newLockSha256 graphs build native relink rightsApproved releaseAuthorized consumerDefaultChanged oneResolutionMetadataSha256 oneResolutionGraph schema recipe recipeTree run attempt source tree sourceProjectionSha256 sourceProjectionOnlyBeforeBuild oldFrozenReceiptSha256 metadataSha256"
    need(type(d) is dict and set(d)==set(names.split()) and R.canonical(d)+b"\n"==raw,"EXACT_RESOLVER_RECEIPT_SHAPE")
    need(type(d["schema"]) is int and d["schema"]==1 and type(d["attempt"]) is int and d["attempt"]==1 and d["scope"]=="QUICKJS_PATH_RESOLVER_ONLY_NOT_BUILD" and d["source"]==R.SOURCE and d["tree"]==R.TREE and d["oldLockSha256"]==F.CANDIDATE_LOCK and d["oldFrozenReceiptSha256"]==F.RECEIPT_SHA and d["sourceProjectionSha256"]==PROJECTION_SHA and d["sourceProjectionOnlyBeforeBuild"] is True,"EXACT_RESOLVER_SOURCE")
    need(all(d[k]==reviewed[k] for k in ("newLockSha256","recipe","recipeTree","run")) and all(d[k]=="NOT_RUN" for k in ("build","native","relink")) and all(d[k] is False for k in ("rightsApproved","releaseAuthorized","consumerDefaultChanged")),"RESOLVER_AUTHORITY_OR_PIN")
    need(type(d["graphs"]) is dict and set(d["graphs"])==set(R.TARGETS) and type(d["metadataSha256"]) is dict and set(d["metadataSha256"])=={side+"-"+t for side in ("old","new") for t in R.TARGETS},"EXACT_RESOLVER_GRAPHS")
    hex64=lambda x:type(x) is str and re.fullmatch("[0-9a-f]{64}",x) is not None
    need(hex64(d["oneResolutionMetadataSha256"]) and all(hex64(v) for v in d["metadataSha256"].values()),"RESOLVER_METADATA_DIGESTS")
    for t,g in d["graphs"].items():
        root,count=R.TARGETS[t]
        need(type(g) is dict and set(g)=={"root","count","normalizedGraphSha256","pathGraphSha256","selectedMacro"} and g["root"]==root and type(g["count"]) is int and g["count"]==count and g["normalizedGraphSha256"]==F.GRAPH_SHA[t] and hex64(g["pathGraphSha256"]) and g["selectedMacro"] is True,"EXACT_REVIEWED_TARGET_GRAPH")
    need(d["oneResolutionGraph"]==d["graphs"]["x86_64-unknown-linux-gnu"],"EXACT_ONE_RESOLUTION_GRAPH")
    return d

def projection_manifest(upstream,archive):
    ordinary(upstream,True);need(git(upstream,"show","-s","--format=%H:%T","HEAD").strip()==(R.SOURCE+":"+R.TREE).encode(),"EXACT_UPSTREAM_BASE")
    data=bounded(archive,Q.ARCHIVE_BYTES)
    production=bounded(Q.MATERIAL/"quickjs-jit-macro-0.15.3-deterministic-order.patch",1<<20)
    root_patch=bounded(Q.MATERIAL/"candidate-only-root-manifest-path-patch.diff",1<<20)
    report,root,projected=Q.source_projection(data,git(upstream,"show","HEAD:Cargo.toml"),production,root_patch)
    raw=R.canonical(report)+b"\n";need(sha(raw)==PROJECTION_SHA and bounded(Q.MATERIAL/"source-projection.json",1<<20)==raw,"EXACT_SOURCE_PROJECTION")
    need(bounded(upstream/"Cargo.toml",1<<20)==root,"EXACT_PATCHED_ROOT_MANIFEST")
    base=ordinary(upstream/Q.RELATIVE_PATH,True)
    need(set((upstream/"candidate-patches").iterdir())=={base},"EXACT_PROJECTED_NAMESPACE")
    expected_dirs={Path(".")}|{p for n in projected for p in Path(n).parents};seen_dirs=set();seen=set()
    for here,dirs,files in os.walk(base,topdown=True,followlinks=False):
        folder=ordinary(Path(here),True);rel=folder.relative_to(base);need(rel in expected_dirs,"UNEXPECTED_OVERLAY_DIRECTORY");seen_dirs.add(rel)
        for n in dirs:need(rel/n in expected_dirs and ordinary(folder/n,True)==folder/n,"EXACT_OVERLAY_DIRECTORY")
        for n in files:
            f=folder/n;k=f.relative_to(base).as_posix();need(k in projected and k not in seen and bounded(f,1<<20)==projected[k],"EXACT_PROJECTED_FILE");seen.add(k)
    need(seen==set(projected) and seen_dirs==expected_dirs and len(seen)==24,"EXACT_24_FILE_PROJECTION")
    status=set(git(upstream,"status","--porcelain=v1","--untracked-files=all").decode().splitlines())
    need(status=={" M Cargo.toml"," M Cargo.lock"}|{"?? "+Q.RELATIVE_PATH+"/"+n for n in projected},"EXACT_ONLY_OVERLAY_SOURCE_STATUS")
    need(report["archive"]["rootNoticeCandidates"]==[],"EXACT_MISSING_ROOT_NOTICE")
    return report

def metadata_package(p,upstream):
    expected=ordinary(upstream/Q.RELATIVE_PATH/"Cargo.toml")
    need(p.get("name")==Q.PKG and p.get("version")==Q.VERSION and p.get("source") is None and p.get("license")=="MIT" and p.get("manifest_path")==str(expected),"EXACT_PATCHED_METADATA_PACKAGE")
    uri,marker,fragment=p["id"].partition("#")
    need(uri=="path+"+expected.parent.as_uri() and marker=="#" and fragment in (Q.VERSION,Q.PKG+"@"+Q.VERSION),"EXACT_PATCHED_PACKAGE_ID")
    return expected

def verified_inventory_row(meta,target,package,upstream,lock,inputs):
    # No default call site. A future independently reviewed producer must pass
    # exact archived resolver receipt pins and current original archive path.
    need(type(inputs) is dict and set(inputs)=={"receipt","reviewed","archive"},"EXACT_PATCHED_INPUTS")
    d=verified_receipt(inputs["receipt"],inputs["reviewed"])
    need(target in R.TARGETS and package==R.TARGETS[target][0],"EXACT_PATCHED_TARGET")
    new=bounded(upstream/"Cargo.lock",1<<20);old=bounded(F.MATERIAL/"Cargo.lock",1<<20)
    need(sha(new)==d["newLockSha256"] and tomllib.loads(new.decode())==lock,"EXACT_PATCHED_LOCK_BYTES")
    _,rows=Q.verify_lock_delta(old,new)
    report=projection_manifest(upstream,inputs["archive"])
    g=R.graph(meta,rows,package,{Q.NEW:Q.OLD});pgraph=R.graph(meta,rows,package,{})
    need(len(g)==R.TARGETS[target][1] and sha(R.canonical(g))==d["graphs"][target]["normalizedGraphSha256"] and sha(R.canonical(pgraph))==d["graphs"][target]["pathGraphSha256"],"EXACT_CURRENT_PATCHED_GRAPH")
    matches=[p for p in meta["packages"] if (p["name"],p["version"])==(Q.PKG,Q.VERSION)]
    need(len(matches)==1,"EXACT_ONE_PATCHED_MACRO");p=matches[0];metadata_package(p,upstream)
    need(any(x[0]==Q.NEW for x in pgraph),"EXACT_SELECTED_PATCHED_MACRO")
    return {"sourceStatus":STATUS,"archiveSha256":Q.ARCHIVE_SHA,"archiveBytes":Q.ARCHIVE_BYTES,"patchedRegistryArchive":{"scope":"EXACT_PATCHED_REGISTRY_SOURCE_NOT_LINKED_CLOSURE_OR_RIGHTS","registrySource":R.REGISTRY,"relativePath":Q.RELATIVE_PATH,"manifest":report["archive"]["originalNormalizedManifest"],"packageIdSha256":sha(p["id"].encode()),"baseSourceRevision":R.SOURCE,"baseSourceTree":R.TREE,"sourceProjectionSha256":PROJECTION_SHA,"projectedFileCount":24,"productionPatch":report["productionPatch"],"rootManifest":report["rootManifest"],"resolverReceiptSha256":inputs["reviewed"]["receiptSha256"],"cargoLockSha256":d["newLockSha256"],"rootNoticeStatus":"UNRESOLVED_NO_ROOT_NOTICE","declaredLicense":"MIT","rightsApproved":False,"linkedClosureApproved":False,"releaseAuthorized":False}}
