"""Dormant exact source-test-only manifest variant contract for NSH #55.
No compiler, native call, product admission or release authority in this module.
The future caller must independently verify the recipe and exact typed variant.
"""
import ast, hashlib, json, os, re, struct
import xml.etree.ElementTree as ET
from pathlib import Path, PureWindowsPath

BASE="fdb1e991146ce5cd8cdb0c43b82997183abb104a"
BASE_TREE="0ac582c5ae91db5cd29ac6fc92043eeb9ca89f7c"
# Exact single-build.rs source projection, independently computed as a real Git tree.
# The hosted variant identity is the actual approved recipe HEAD/tree, not an unreachable local commit.
PROJECTION_TREE="7578880c86e5e7b6cfa37842b25f4c28b723c61f"
BUILD_BLOB="1f29a8a41da4b60c4221f7655ed671a6eb558440"
ORIGINAL_RECIPE_PARENT="13d266f7c446d84534cd16de2603e99568cae591"
ORIGINAL_RECIPE_PARENT_TREE="6e4dcd902a5e3106e5301887d5c21d862433b9cf"
PRODUCT_REFUSAL_PARENT="5c05b94712fc77087dfbf7cd3e41a39cda6bee3e"
PRODUCT_REFUSAL_PARENT_TREE="507cd7f725dc6301f220deaa40da2d3abd1d371d"
RECIPE_PARENT="4012a69bad5c0c644374f2fe79a272140e0eb174"
RECIPE_PARENT_TREE="9fa0772e39dbae75e599e5c0a0e824be660dfbdd"
BUILD_PATH="crates/nsh-platform-windows/build.rs"
BEFORE={"bytes":1175,"sha256":"32d44c5a0cb50f68951beefdc98130e73297dc83f02787ff3b405b161e5b6858"}
AFTER={"bytes":4384,"sha256":"a6445b6a89b39ff749c08af18ea9aa2707d17b742db8c88ad6fd0bd85b030e0e"}
HOST_MANIFEST="crates/nsh-windows-host/windows.manifest"
MANIFEST={"bytes":736,"sha256":"1718c12242d1d7dc0b0a24e980f7c042b1432d069398fcca111d7123e159a8ee"}
RESOURCE={"bytes":800,"sha256":"5cfc8d95c75f3a20bff2f62539561de3bfeef33b0e3c2824ddb7ffba14075243"}
PARSER={"bytes":14725,"sha256":"1b01de56e3ceafa4dcf54b261ba2a028eed2ae7bd3446f1842777f3375168bbf"}
MARKER="RF_NSH_SOURCE_LIBTEST_MANIFEST_V1"
VALUE="source-libtest-only-v1"
TARGET="x86_64-pc-windows-msvc"
FEATURES="desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib"
ARGS=("test","--locked","--offline","--release","--target",TARGET,"-p","nsh-platform-windows","--lib","--no-default-features","--features",FEATURES,"--no-run","--message-format=json")
MAX_JSON=16<<20
MAX_PE=256<<20
ROLE_TRUE=("RF_STANDARD_USER_NATIVE_0111","RF_SOURCE_LISTING_ONLY_0111","RF_SOURCE_ORDINARY_MAPPING_ONLY_0111")
ROLE_FALSE=("RF_FULL_NATIVE_REQUEST_0111","RF_PRODUCT_FULLPATH_REPLAY_0111","RF_SOURCE_MAPPING_ONLY_0111","RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_COMPOSITE_LAYOUT_PROBE_0111")
FORBIDDEN={MARKER,"RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","__CARGO_DEFAULT_LIB_METADATA","CARGO_BUILD_BUILD_DIR","CARGO_UNSTABLE_BUILD_DIR_NEW_LAYOUT"}

def need(ok):
    if not ok:raise ValueError("SOURCE_TEST_MANIFEST_VARIANT_NONPASS")

def row(raw):
    need(type(raw) is bytes)
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"

def strict_json(raw):
    def pairs(items):
        out={}
        for k,v in items:
            need(k not in out);out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite")))

def variant_receipt(head,tree):
    need(type(head) is str and re.fullmatch(r"[0-9a-f]{40}",head) and type(tree) is str and re.fullmatch(r"[0-9a-f]{40}",tree))
    return {"schema":1,"scope":"EXACT_SOURCE_TEST_MANIFEST_VARIANT_LINEAGE_ONLY","baseCombinedRevision":BASE,"baseCombinedTree":BASE_TREE,"variantRevision":head,"variantTree":tree,"sourceProjectionTree":PROJECTION_TREE,"variantChanges":{BUILD_PATH:{"before":BEFORE,"after":AFTER}},"hostManifest":MANIFEST,"qualificationAuthority":False,"productBuildAuthorized":False,"nativeLoadAuthorized":False,"testExecutionAuthorized":False,"releaseAuthorized":False}

def git_hash(kind,body):
    return hashlib.sha1(kind.encode()+b" "+str(len(body)).encode()+b"\0"+body).hexdigest()

def projected_tree(git,build_raw):
    # Git's raw tree entries: mode SP name NUL raw object ID. Replace just
    # the exact file entry, then propagate real Git tree object IDs upward.
    need(row(build_raw)==AFTER and git_hash("blob",build_raw)==BUILD_BLOB)
    need(git(["rev-parse",BASE+"^{tree}"])==BASE_TREE.encode()+b"\n")
    need(row(git(["show",BASE+":"+BUILD_PATH]))==BEFORE and row(git(["show",BASE+":"+HOST_MANIFEST]))==MANIFEST)
    components=BUILD_PATH.split("/")
    def replace(parent,parts):
        spec=BASE+(":"+"/".join(parent) if parent else "")
        raw=git(["cat-file","tree",spec]);need(type(raw) is bytes and len(raw)<=16<<20)
        entries=[];offset=0;matches=0
        while offset<len(raw):
            sep=raw.index(b" ",offset);end=raw.index(b"\0",sep+1)
            mode,name=raw[offset:sep],raw[sep+1:end];obj=raw[end+1:end+21];need(len(obj)==20 and name)
            if name==parts[0].encode():
                matches+=1
                if len(parts)==1:
                    need(mode==b"100644" and obj.hex()==git_hash("blob",git(["show",BASE+":"+BUILD_PATH])))
                    obj=bytes.fromhex(BUILD_BLOB)
                else:
                    need(mode==b"40000")
                    child=git(["cat-file","tree",BASE+":"+"/".join(parent+[parts[0]])]);need(obj.hex()==git_hash("tree",child))
                    obj=bytes.fromhex(replace(parent+[parts[0]],parts[1:]))
            entries.append(mode+b" "+name+b"\0"+obj);offset=end+21
        need(matches==1 and offset==len(raw))
        return git_hash("tree",b"".join(entries))
    proof=replace([],components);need(proof==PROJECTION_TREE)
    return proof

def verify_recipe_variant(git,env,build_raw,manifest_raw):
    # Current recipe's exact lineage is independently checked by the existing
    # recursive producer source gate. The new projection never replaces it.
    head=env.get("GITHUB_SHA");tree=env.get("RF_EXPECTED_RECIPE_TREE")
    variant=variant_receipt(head,tree)
    need(head==env.get("RF_EXPECTED_RECIPE_SHA") and git(["rev-parse","HEAD"])==head.encode()+b"\n" and git(["rev-parse","HEAD^{tree}"])==tree.encode()+b"\n")
    need(git(["rev-list","--parents","-n","1",head])==(head+" "+RECIPE_PARENT+"\n").encode() and git(["rev-parse",RECIPE_PARENT+"^{tree}"])==RECIPE_PARENT_TREE.encode()+b"\n")
    # The original source-only variant remains an immutable exact ancestor.
    need(git(["rev-list","--parents","-n","1",RECIPE_PARENT])==(RECIPE_PARENT+" "+PRODUCT_REFUSAL_PARENT+"\n").encode() and git(["rev-parse",PRODUCT_REFUSAL_PARENT+"^{tree}"])==PRODUCT_REFUSAL_PARENT_TREE.encode()+b"\n")
    need(git(["rev-list","--parents","-n","1",PRODUCT_REFUSAL_PARENT])==(PRODUCT_REFUSAL_PARENT+" "+ORIGINAL_RECIPE_PARENT+"\n").encode() and git(["rev-parse",ORIGINAL_RECIPE_PARENT+"^{tree}"])==ORIGINAL_RECIPE_PARENT_TREE.encode()+b"\n")
    need(row(build_raw)==AFTER and git(["show",head+":"+BUILD_PATH])==build_raw and row(manifest_raw)==MANIFEST and git(["show",head+":"+HOST_MANIFEST])==manifest_raw)
    need(projected_tree(git,build_raw)==PROJECTION_TREE)
    return {"scope":"SOURCE_TEST_VARIANT_RECIPE_PROJECTION_ONLY","recipeHead":head,"recipeTree":tree,"variant":variant,"qualificationAuthority":False}

def reject_ambient(env):
    need(type(env) is dict and all(type(k) is type(v) is str for k,v in env.items()))
    need(not any(k.upper() in FORBIDDEN for k in env))

def child_environment(env,cargo,argv,recipe_proof):
    # Future owned source-listing caller only: existing independent recipe,
    # tool, graph and git lineage gates must pass before invoking this pure
    # projection. A dictionary is not actual runtime authority.
    reject_ambient(env)
    expected={"scope":"SOURCE_TEST_VARIANT_RECIPE_PROJECTION_ONLY","recipeHead":env.get("GITHUB_SHA"),"recipeTree":env.get("RF_EXPECTED_RECIPE_TREE"),"variant":variant_receipt(env.get("GITHUB_SHA"),env.get("RF_EXPECTED_RECIPE_TREE")),"qualificationAuthority":False}
    need(type(recipe_proof) is dict and canonical(recipe_proof)==canonical(expected) and type(expected["recipeHead"]) is str and re.fullmatch(r"[0-9a-f]{40}",expected["recipeHead"]) and expected["recipeHead"]==env.get("RF_EXPECTED_RECIPE_SHA") and type(expected["recipeTree"]) is str and re.fullmatch(r"[0-9a-f]{40}",expected["recipeTree"]))
    require_variant_scope(env)
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("RUNNER_OS")=="Windows" and env.get("GITHUB_RUN_ATTEMPT")=="1" and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and env.get("GITHUB_REF")=="refs/heads/dot/windows-0111-notice-candidate-intake")
    p=PureWindowsPath(cargo)
    need(type(cargo) is str and p.is_absolute() and p.name=="cargo.exe" and ".." not in p.parts and type(argv) is list and argv==[cargo,*ARGS])
    return {**env,MARKER:VALUE}

def windows_path(raw):
    need(type(raw) is str and raw)
    p=PureWindowsPath(raw);need(p.is_absolute() and ".." not in p.parts)
    return p

def select_cargo_output(raw,root,target):
    # Same selected package/profile and target as the existing actual source
    # parser, plus the actual source build-script OUT_DIR. No filename search.
    need(type(raw) is bytes and 0<len(raw)<=MAX_JSON)
    root=windows_path(root);target=windows_path(target)
    package=root/"crates/nsh-platform-windows"
    prefix="path+"+package.as_uri()+"#"
    ids={prefix+"0.11.1",prefix+"nsh-platform-windows@0.11.1"}
    selected=[];outs=[];finished=[]
    for ln in raw.splitlines():
        need(0<len(ln)<=1<<20);r=strict_json(ln);need(type(r) is dict)
        reason=r.get("reason")
        if reason=="build-finished":finished.append(r.get("success"))
        if reason=="build-script-executed" and r.get("package_id") in ids:
            out=windows_path(r["out_dir"])
            need(out.name=="out" and out.parent.parent==target/TARGET/"release/build" and re.fullmatch(r"nsh-platform-windows-[0-9a-f]{16}",out.parent.name))
            outs.append(out)
        if reason!="compiler-artifact" or r.get("executable") is None:continue
        manifest=windows_path(r["manifest_path"])
        if r.get("package_id") not in ids and manifest!=package/"Cargo.toml":continue
        t=r["target"];profile=r["profile"]
        need(r.get("package_id") in ids and manifest==package/"Cargo.toml" and t["name"]=="nsh_platform_windows" and t["kind"]==["lib"] and windows_path(t["src_path"])==package/"src/lib.rs" and profile["test"] is True)
        exe=windows_path(r["executable"])
        need(exe.parent==target/TARGET/"release/deps" and re.fullmatch(r"nsh_platform_windows-[0-9a-f]{16}\.exe",exe.name));selected.append(exe)
    need(len(finished)==1 and finished[0] is True and len(selected)==len(outs)==1)
    return selected[0],outs[0]/"source-libtest-manifest.res"

def static_parser(raw):
    # Reuse exact reviewed pure PE/manifest functions, with the actual source
    # parser's 256 MiB cap (tiny helper used 16 MiB).
    need(row(raw)==PARSER)
    names={"need","sha","canon","pe_layout","embedded_manifest","manifest_xml","common_controls_manifest","classify_manifest"}
    funcs=[x for x in ast.parse(raw).body if isinstance(x,ast.FunctionDef) and x.name in names]
    need(len(funcs)==len(names) and {x.name for x in funcs}==names)
    ns={"hashlib":hashlib,"json":json,"re":re,"struct":struct,"ET":ET,"MAX_PE":MAX_PE,"MAX_MANIFEST":64<<10}
    exec(compile(ast.Module(body=funcs,type_ignores=[]),"<exact-source-comctl>", "exec"),ns)
    return ns

def static_projection(pe,res,parser_raw,variant):
    need(type(pe) is bytes and 256<=len(pe)<=MAX_PE and row(res)==RESOURCE)
    need(type(variant) is dict and canonical(variant)==canonical(variant_receipt(variant["variantRevision"],variant["variantTree"])))
    p=static_parser(parser_raw);need(p["classify_manifest"](pe)=="v6")
    raw,lang=p["embedded_manifest"](pe);need(row(raw)==MANIFEST and type(lang) is int and lang==0)
    return {"schema":1,"scope":"SOURCE_TEST_VARIANT_EXACT_STATIC_MANIFEST_ONLY","variant":variant,"executable":row(pe),"resource":RESOURCE,"embedded":MANIFEST,"language":0,"classification":"v6","qualificationAuthority":False,"nativeLoadAuthorized":False,"testExecutionAuthorized":False,"productBuildAuthorized":False,"releaseAuthorized":False}

def held_projection(api,F,guard,raw_cargo,root,target,exe_hold,pe_raw,expected_exe,parser_raw,variant):
    # Dormant future source-first integration. Reuse the existing owner-held
    # EXE (do not reopen it or release the source lease), hold only the exact
    # selected generated RES. No launch, no authority; caller still requires
    # original natural/graph/import and ordinary CPWL listing proofs.
    need(os.name=="nt" and callable(guard));guard()
    exe,res=map(Path,select_cargo_output(raw_cargo,str(root),str(target)))
    need(F["canonical"](exe)==exe and F["canonical"](res)==res and exe_hold["path"]==exe and row(pe_raw)==exe_hold["meta"]==expected_exe and exe.stat().st_nlink==1 and res.stat().st_nlink==1)
    en=F["named_id"](exe)
    def verify_exe():
        need(F["named_id"](exe)==en and api.file_identity(exe_hold["handle"],False)==exe_hold["identity"] and exe.stat().st_nlink==1)
    with F["held_parents"](api,[res]),F["held_identity"](api,res,limit=4096) as rh:
        rn=F["named_id"](res);verify_exe();guard()
        need(rh["meta"]==RESOURCE and res.stat().st_nlink==1)
        raw=b"".join(rh["chunks"]());need(row(raw)==RESOURCE)
        projection=static_projection(pe_raw,raw,parser_raw,variant)
        guard();verify_exe()
        need(F["named_id"](res)==rn and api.file_identity(rh["handle"],False)==rh["identity"] and res.stat().st_nlink==1)
    guard();verify_exe()
    return projection

def require_variant_scope(env):
    reject_ambient(dict(env))
    need(all(env.get(k)=="true" for k in ROLE_TRUE) and all(env.get(k,"false")=="false" for k in ROLE_FALSE) and env.get("RF_PRODUCT_MANAGED_LINK_PROBE_0111")=="off" and "RF_PRODUCT_LINK_JOB_POLICY_JSON" not in env)

def source_mode(build_raw,env):
    # The ordinary historical source remains unchanged. The reviewed variant
    # is never admitted in product, standalone compile or legacy listing mode.
    need(not any(k.upper()==MARKER for k in env))
    if row(build_raw)==BEFORE:return False
    need(row(build_raw)==AFTER);require_variant_scope(env);return True

def validate_projection(projection,variant,exe):
    need(type(variant) is dict and variant==variant_receipt(variant["variantRevision"],variant["variantTree"]))
    expected={"schema":1,"scope":"SOURCE_TEST_VARIANT_EXACT_STATIC_MANIFEST_ONLY","variant":variant,"executable":exe,"resource":RESOURCE,"embedded":MANIFEST,"language":0,"classification":"v6","qualificationAuthority":False,"nativeLoadAuthorized":False,"testExecutionAuthorized":False,"productBuildAuthorized":False,"releaseAuthorized":False}
    need(type(projection) is dict and canonical(projection)==canonical(expected))
    return projection

def validate_typed_receipt(row,expected,meta):
    variant=variant_receipt(expected["recipeHeadSha"],expected["recipeTree"])
    need(type(row) is dict and row.get("schema")==3 and type(row["schema"]) is int and row.get("scope")=="ORDINARY_SOURCE_TEST_VARIANT_FIRST_ONLY" and row.get("status")=="ACTUAL_SOURCE_TEST_VARIANT_COMPILE_ONLY_REVIEW_REQUIRED")
    need(type(row.get("sourceTestVariant")) is dict and canonical(row["sourceTestVariant"])==canonical(variant) and row.get("liveHoldEstablishedForSourceListing") is True and row.get("liveHoldEstablishedForProduct") is False and row.get("failedStage") is None and row.get("failureReason") is None)
    need(row.get("baseCombinedSourceRevision")==BASE and row.get("baseCombinedSourceTree")==BASE_TREE and "combinedSourceRevision" not in row and "combinedSourceTree" not in row)
    need(row.get("compile",{}).get("actualTestExe")==meta and all(row.get(k) is False for k in ("productBuildAuthorized","nativeLoadAuthorized","testExecutionAuthorized","releaseAuthorized")))
    validate_projection(row.get("staticManifestProjection"),variant,meta)
    return row
