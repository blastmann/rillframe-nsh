"""Pure source and lock-delta verifier for a future candidate-only QuickJS path patch."""
import io
import re
import tarfile
import tomllib
from pathlib import Path, PurePosixPath
import android_0111_four_patch_resolver as R
import android_0111_frozen_four_patch_lock as F

MATERIAL=Path(__file__).parent/"candidates/android-cli-0111-quickjs-deterministic"
ARCHIVE_SHA="aa1c2cbf41c04874d54796c7bbc0d3128dc4e41d9035c8ef40659287d6a99939"
ARCHIVE_BYTES=40884
PATCH_SHA="59b47a9b915e922e8bb46968dd627cdf85f0df9b3a7729507165e064b144d3ad"
ROOT_PATCH_SHA="d4b9a4771b4d0189f693dd9fa5290e2661d13dd27b07c95c332cb710aac50825"
ROOT_SHA="88a30badb5a30aa4c92132340d255a55714f1dceef44c8de66d56ffe4642d390"
ROOT_PATCHED_SHA="639c17697e8af6987b3e8f39e3bb5504e8415a6e41eac50e91e4900c9694eae7"
PKG="quickjs-jit-macro"
VERSION="0.15.3"
RELATIVE_PATH="candidate-patches/quickjs-jit-macro-0.15.3"
OLD=(PKG,VERSION,R.REGISTRY)
NEW=(PKG,VERSION,"")
EXPECTED_DEPS=["convert_case 0.12.0","indexmap","proc-macro-crate","proc-macro2","quickjs-jit-core","quote","syn 3.0.9"]
PRODUCTION_FILES={"src/methods.rs","src/module/mod.rs"}
# This source helper grants no resolver or producer execution authority.
RESOLVER_ADMITTED=False
need=R.require
sha=R.sha
def file_row(b):return {"bytes":len(b),"sha256":sha(b)}
def patch_exact(files, patch, expected_paths):
    """Only exact LF hunks, no fuzzy matching or files outside the fixed inventory."""
    lines=patch.splitlines(keepends=True);i=0;seen=set();out=dict(files)
    while i<len(lines):
        m=re.fullmatch(rb"--- a/([A-Za-z0-9_./-]+)\n",lines[i]);need(m is not None,"PATCH_HEADER")
        path=m[1].decode();i+=1
        need(path in expected_paths and path not in seen and path in files and i<len(lines) and lines[i]==b"+++ b/"+path.encode()+b"\n","PATCH_PATH")
        seen.add(path);i+=1
        original=files[path].splitlines(keepends=True);pos=0;result=[];hunks=0
        while i<len(lines) and not lines[i].startswith(b"--- "):
            m=re.fullmatch(rb"@@ -(\d+),(\d+) \+(\d+),(\d+) @@\n",lines[i]);need(m is not None,"PATCH_HUNK")
            old_start,old_count,new_start,new_count=map(int,m.groups());i+=1;hunks+=1
            start=old_start-1
            need(pos<=start<=len(original),"PATCH_POSITION")
            result.extend(original[pos:start]);pos=start
            need(len(result)==new_start-1,"PATCH_NEW_POSITION")
            used=made=0
            while i<len(lines) and lines[i][:1] in (b" ",b"-",b"+") and not lines[i].startswith(b"--- "):
                data=lines[i][1:];op=lines[i][:1];i+=1
                if op!=b"+":
                    need(pos<len(original) and original[pos]==data,"PATCH_EXACT_CONTEXT");pos+=1;used+=1
                if op!=b"-":result.append(data);made+=1
            need((used,made)==(old_count,new_count),"PATCH_HUNK_COUNT")
        need(hunks>0,"PATCH_NO_HUNKS")
        result.extend(original[pos:]);out[path]=b"".join(result)
    need(seen==expected_paths,"PATCH_EXACT_FILES")
    return out

def source_projection(archive,root_manifest,production_patch,root_patch):
    need(len(archive)==ARCHIVE_BYTES and sha(archive)==ARCHIVE_SHA,"EXACT_REGISTRY_ARCHIVE")
    need(sha(root_manifest)==ROOT_SHA and sha(production_patch)==PATCH_SHA and sha(root_patch)==ROOT_PATCH_SHA,"EXACT_PATCH_INPUTS")
    files={};fold=set();size=0;prefix=PKG+"-"+VERSION+"/"
    with tarfile.open(fileobj=io.BytesIO(archive),mode="r:gz") as z:
        for t in z:
            name=t.name.removeprefix(prefix);p=PurePosixPath(name)
            need(t.name.startswith(prefix) and t.isfile() and not t.issparse() and name==p.as_posix() and all(x not in ("",".","..") for x in name.split("/")) and re.fullmatch("[A-Za-z0-9_.+/-]+",name) and name.casefold() not in fold,"ARCHIVE_MEMBER")
            size+=t.size;need(len(files)<24 and 0<t.size<=1<<20 and size<=1<<20,"ARCHIVE_BOUND")
            fold.add(name.casefold());b=z.extractfile(t).read(t.size+1);need(len(b)==t.size,"ARCHIVE_SIZE");files[name]=b
    need(len(files)==24 and all(x in files for x in ("Cargo.toml","Cargo.toml.orig","Cargo.lock",".cargo_vcs_info.json")),"EXACT_ARCHIVE_INVENTORY")
    meta=tomllib.loads(files["Cargo.toml"].decode())
    need(meta["package"]["name"]==PKG and meta["package"]["version"]==VERSION and meta["package"]["license"]=="MIT" and meta["lib"]["proc-macro"] is True and meta["dependencies"]["indexmap"]=={"version":"2"} and meta["dev-dependencies"]=={"difference":{"version":"2"}},"EXACT_ORIGINAL_MANIFEST")
    patched=patch_exact(files,production_patch,PRODUCTION_FILES)
    root=patch_exact({"Cargo.toml":root_manifest},root_patch,{"Cargo.toml"})["Cargo.toml"]
    need(sha(root)==ROOT_PATCHED_SHA and set(k for k in files if files[k]!=patched[k])==PRODUCTION_FILES,"EXACT_PRODUCTION_CHANGES")
    original_root=tomllib.loads(root_manifest.decode());new_root=tomllib.loads(root.decode())
    need(new_root["workspace"]["exclude"]==original_root["workspace"]["exclude"]+[RELATIVE_PATH] and new_root["patch"]["crates-io"]=={PKG:{"path":RELATIVE_PATH}},"EXCLUDED_RELATIVE_PATH")
    # Preserve the original archive's normalized manifest, nested published lock,
    # VCS metadata and all other source bytes; no dev test patch or local test crate.
    notice=[n for n in files if "/" not in n and re.match(r"^(LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT)(?:[._-]|$)",n,re.I)]
    report={"schema":1,"scope":"PROSPECTIVE_QUICKJS_PATH_SOURCE_CANDIDATE_NOT_ADMITTED","archive":{"name":PKG,"version":VERSION,**file_row(archive),"registrySource":R.REGISTRY,"declaredLicense":"MIT","rootNoticeCandidates":notice,"originalNormalizedManifest":file_row(files["Cargo.toml"]),"declaredDependencies":meta["dependencies"],"declaredFeatures":meta["features"],"devDependenciesNotProductionSelection":meta["dev-dependencies"]},"path":RELATIVE_PATH,"rootManifest":{"original":file_row(root_manifest),"patch":file_row(root_patch),"patched":file_row(root)},"productionPatch":file_row(production_patch),"files":[{"path":n,"original":file_row(files[n]),"patched":file_row(patched[n]),"changed":files[n]!=patched[n]} for n in sorted(files)],"oldFrozenLockSha256":F.CANDIDATE_LOCK,"oldFrozenReceiptSha256":F.RECEIPT_SHA,"newLockSha256":None,"resolverExecuted":False,"build":"NOT_RUN","native":"NOT_RUN","relink":"NOT_RUN","rightsApproved":False,"releaseAuthorized":False,"consumerDefaultChanged":False}
    return report,root,patched

def verify_lock_delta(old_raw,new_raw):
    need(sha(old_raw)==F.CANDIDATE_LOCK,"EXACT_OLD_FROZEN_LOCK")
    a=R.lock_rows(tomllib.loads(old_raw.decode()));b=R.lock_rows(tomllib.loads(new_raw.decode()))
    need((len(a),sum(bool(k[2]) for k in a))==(852,809) and OLD in a and NEW not in a,"OLD_LOCK_INVENTORY")
    need(a[OLD]["checksum"]==ARCHIVE_SHA and a[OLD]["dependencies"]==EXPECTED_DEPS,"EXACT_MACRO_LOCK_ROW")
    need(set(b)==(set(a)-{OLD})|{NEW} and len(b)==852 and sum(bool(k[2]) for k in b)==808,"ONLY_REGISTRY_TO_PATH_ROW")
    for k,v in a.items():
        dest=NEW if k==OLD else k;w=b[dest]
        need(w.get("checksum")== (None if k==OLD else v.get("checksum")),"UNCHANGED_OTHER_CHECKSUMS")
        need(R.lock_edges(v,a,{OLD:NEW})==R.lock_edges(w,b,{}),"UNCHANGED_LOCK_EDGES")
        if k==OLD:need(set(w)=={"name","version","dependencies"},"PATH_ROW_SHAPE")
    return a,b

def verify_path_package(meta,source_root):
    rows=[p for p in meta["packages"] if (p["name"],p["version"])==(PKG,VERSION)]
    need(len(rows)==1 and rows[0]["source"] is None,"EXACT_PATH_METADATA_PACKAGE")
    p=rows[0];base=source_root.resolve(strict=True)
    expected=base/RELATIVE_PATH/"Cargo.toml"
    need(Path(p["manifest_path"])==expected and expected.resolve(strict=True)==expected and all(not q.is_symlink() for q in (base,expected.parent.parent,expected.parent,expected)),"EXACT_PATH_MANIFEST")
    uri,marker,fragment=p["id"].partition("#")
    need(uri=="path+"+expected.parent.as_uri() and marker=="#" and fragment in (VERSION,PKG+"@"+VERSION),"EXACT_PATH_PACKAGE_ID")

def verify_graph_delta(old_meta,new_meta,old_rows,new_rows,target,source_root):
    root,count=R.TARGETS[target]
    a=R.graph(old_meta,old_rows,root,{})
    b=R.graph(new_meta,new_rows,root,{NEW:OLD})
    need(len(a)==len(b)==count and sha(R.canonical(a))==F.GRAPH_SHA[target] and a==b,"EXACT_NORMALIZED_SELECTED_GRAPH")
    verify_path_package(new_meta,source_root)
    return {"root":root,"count":count,"normalizedGraphSha256":sha(R.canonical(a)),"pathGraphSha256":sha(R.canonical(R.graph(new_meta,new_rows,root,{}))),"selectedMacro":any(x[0]==OLD for x in a)}

def verify_receipt_inputs(old_raw,new_raw,metadata,source_root):
    a,b=verify_lock_delta(old_raw,new_raw)
    graphs={t:verify_graph_delta(metadata[("old",t)],metadata[("new",t)],a,b,t,source_root) for t in R.TARGETS}
    need(all(g["selectedMacro"] for g in graphs.values()),"MACRO_SELECTED_ALL_TARGETS")
    return {"scope":"QUICKJS_PATH_RESOLVER_ONLY_NOT_BUILD","oldLockSha256":sha(old_raw),"newLockSha256":sha(new_raw),"graphs":graphs,"build":"NOT_RUN","native":"NOT_RUN","relink":"NOT_RUN","rightsApproved":False,"releaseAuthorized":False,"consumerDefaultChanged":False}
