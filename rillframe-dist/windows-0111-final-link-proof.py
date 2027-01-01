"""Source-only candidate: one final root-link witness and isolated ACL staging.
No native/rights approval, no public raw logs; wire only after exact review.
"""
import ctypes as C
from contextlib import contextmanager,ExitStack
from ctypes import wintypes as WT
import hashlib,json,os,queue,re,runpy,subprocess,sys,threading,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
OLD=runpy.run_path(str(HERE/"observe-windows-desktop-prelink.py"))
W=OLD["W"]
CAP=64<<20
ARG_CAP=OLD["ARG_CAP"]
TARGET="x86_64-pc-windows-msvc"
DLL="nsh_platform_windows.dll"

def need(ok,reason):
    if not ok:raise ValueError(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(path):
    path=Path(path);need(path.is_absolute() and path.resolve(strict=True)==path,"noncanonical-path")
    return W["canonical_owned_name"](path)
def exact_new_path(path):
    path=Path(path);need(path.is_absolute() and ".." not in path.parts and path.parent==canonical(path.parent),"noncanonical-output")
    need(not path.exists() and not path.is_symlink(),"output-exists")
    return path

# Diagnostic only: bounded exact source roles/line coordinates, no exception
# text, caller paths, argv, environment values or process identifiers.
FAILURE_ROLES = {
    "windows-0111-final-link-proof.py":"FINAL_LINK",
    "windows-0111-product-root-route.py":"ROOT_ROUTE",
    "windows-0111-product-debug-route.py":"DEBUG_PRODUCT_ROUTE",
    "windows-0111-product-debug-plan.py":"DEBUG_PRODUCT_PLAN",
    "windows_0111_product_debug_identity.py":"DEBUG_PRODUCT_IDENTITY",
    "windows-0111-product-owned-link.py":"OWNED_LINK",
    "windows-0111-pe-review.py":"PRODUCT_PE_REVIEW",
    "windows_0111_fullpath_rsp.py":"PRODUCT_MAP_REVIEW",
    "windows-0111-product-fullpath-seam.py":"SEAM",
    "windows-0111-product-fullpath-replay-plan.py":"PLAN",
    "windows-0111-product-controlled-evidence.py":"CONTROLLED",
    "windows-0111-source-compile-diagnostic.py":"SOURCE_FIRST",
    "windows-0111-toolchain-observation.py":"TOOLCHAIN",
    "observe-windows-0111-producer.py":"PRODUCER",
    "observe-windows-desktop-prelink.py":"PRELINK",
    "windows-0111-map-member-proof.py":"MAP",
    "windows-0111-restricted-access-observation.py":"HELD",
}
# These two additional source roles are limited to the fixed structural
# observer functions, not other response/metadata processing in their modules.
FAILURE_FUNCTIONS={"windows-0111-pe-review.py":frozenset(("inspect","read","mapping","symbol","directory","libraries","import_review")),
                   "windows_0111_fullpath_rsp.py":frozenset(("map_origins",))}
FAILURE_KINDS=frozenset(("VALIDATION","MISSING_KEY","OS","COMMAND","TIMEOUT","RUNTIME","OTHER"))
FAILURE_MARKER="product-root-failure.json"
DEBUG_PROFILE_COUNTS=("debugCount","breproCount","altDefaultCount","altProducerCount","altOtherCount","natvisCount","unknownNatvisCount","duplicateNatvisCount")
DEBUG_PROFILE_ROLES=frozenset(("DEBUG","ALT_DEFAULT","ALT_PRODUCER","ALT_OTHER","BREPRO","NATVIS_OTHER","DEBUGGER_INTRINSIC","DEBUGGER_LIBALLOC","DEBUGGER_LIBCORE","DEBUGGER_LIBSTD","DEBUGGER_WINDOWS_CORE","DEBUGGER_WINDOWS_STRINGS","DEBUGGER_WINDOWS_RESULT"))
def valid_debug_profile(row):
    return (type(row) is dict and set(row)==set(DEBUG_PROFILE_COUNTS)|{"definitionAnchor","orderedRoles"} and
            all(type(row[k]) is int and 0<=row[k]<=16384 for k in DEBUG_PROFILE_COUNTS) and
            row["unknownNatvisCount"]+row["duplicateNatvisCount"]<=row["natvisCount"] and
            type(row["definitionAnchor"]) is bool and type(row["orderedRoles"]) is list and
            len(row["orderedRoles"])==min(24,sum(row[k] for k in DEBUG_PROFILE_COUNTS[:6])) and
            all(type(k) is str and k in DEBUG_PROFILE_ROLES for k in row["orderedRoles"]))
INPUT_OPTION_ROLES=frozenset(("LIBPATH","DEF","DEFAULTLIB","NODEFAULTLIB","WHOLEARCHIVE"))
INPUT_OPTION_SHAPES=frozenset(("UPPER","CASE_VARIANT","BARE_EXISTING","MISSING_COLON","EMPTY_OPERAND"))
def valid_input_option_profile(row):
    if not (type(row) is dict and set(row)=={"argumentCount","roles","firstMalformed"} and
            type(row["argumentCount"]) is int and 0<row["argumentCount"]<=16000 and
            type(row["roles"]) is dict and set(row["roles"])==INPUT_OPTION_ROLES):return False
    counts=row["roles"]
    if not all(type(v) is dict and set(v)==INPUT_OPTION_SHAPES and all(type(n) is int and 0<=n<=row["argumentCount"] for n in v.values()) for v in counts.values()):return False
    if sum(sum(v.values()) for v in counts.values())>row["argumentCount"]:return False
    if any((v["BARE_EXISTING"]!=0 if role!="NODEFAULTLIB" else v["MISSING_COLON"]!=0) for role,v in counts.items()):return False
    bad=row["firstMalformed"]
    return (type(bad) is dict and set(bad)=={"ordinal","role","shape"} and type(bad["ordinal"]) is int and
            0<=bad["ordinal"]<row["argumentCount"] and type(bad["role"]) is str and bad["role"] in INPUT_OPTION_ROLES and
            type(bad["shape"]) is str and bad["shape"] in ("MISSING_COLON","EMPTY_OPERAND") and counts[bad["role"]][bad["shape"]]>0)
INPUT_OPERAND_ROLES=frozenset(("DEFAULTLIB","NODEFAULTLIB","WHOLEARCHIVE"))
INPUT_OPERAND_SHAPES=frozenset(("BARE_SIMPLE_NO_SUFFIX","BARE_SIMPLE_OTHER_SUFFIX","BARE_RESERVED_DEVICE","DRIVE_FORWARD_SLASH","DRIVE_RELATIVE","DRIVE_DOT_OR_TRAILING_ALIAS","DRIVE_LEXICAL_REJECTED","DRIVE_CANONICAL_OTHER_SUFFIX","UNC_OR_DEVICE","RELATIVE_PATH","QUOTED_CONTROL_OR_NONASCII","OTHER_LEAF"))
INPUT_OPERAND_CRT=frozenset(("NONE","LIBCMT","MSVCRT","LIBCMTD","MSVCRTD"))
def valid_input_operand_profile(row):
    if not (type(row) is dict and set(row)=={"argumentCount","invalidCount","byRole","invalidRows"} and
        type(row["argumentCount"]) is int and 0<row["argumentCount"]<=16000 and type(row["invalidCount"]) is int and 0<row["invalidCount"]<=row["argumentCount"] and
        type(row["byRole"]) is dict and set(row["byRole"])==INPUT_OPERAND_ROLES and all(type(n) is int and 0<=n<=row["invalidCount"] for n in row["byRole"].values()) and
        sum(row["byRole"].values())==row["invalidCount"] and type(row["invalidRows"]) is list and len(row["invalidRows"])==min(4,row["invalidCount"])):return False
    previous=-1;seen=dict.fromkeys(INPUT_OPERAND_ROLES,0)
    for item in row["invalidRows"]:
        if not (type(item) is dict and set(item)=={"ordinal","role","shape","utf8Length","sha256","crtRole"} and
            type(item["ordinal"]) is int and previous<item["ordinal"]<row["argumentCount"] and type(item["role"]) is str and item["role"] in INPUT_OPERAND_ROLES and
            type(item["shape"]) is str and item["shape"] in INPUT_OPERAND_SHAPES and type(item["utf8Length"]) is int and 0<item["utf8Length"]<=16<<20 and
            type(item["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}",item["sha256"]) is not None and type(item["crtRole"]) is str and item["crtRole"] in INPUT_OPERAND_CRT):return False
        if item["crtRole"]!="NONE":
            # Exact four public CRT names, case-insensitive ASCII only. Bind
            # the claimed enum to the digest without disclosing spelling.
            from itertools import product
            name=item["crtRole"]
            if item["shape"]!="BARE_SIMPLE_NO_SUFFIX" or item["utf8Length"]!=len(name) or not any(sha("".join(chars).encode("ascii"))==item["sha256"] for chars in product(*[(c.lower(),c.upper()) for c in name])):return False
        previous=item["ordinal"];seen[item["role"]]+=1
    return all(n<=row["byRole"][role] for role,n in seen.items())
RSP_PROFILE_OPTIONS=frozenset(("NATVIS","DEF","DEFAULTLIB","NODEFAULTLIB","WHOLEARCHIVE","LIBPATH","PDB","PDBALTPATH","OUT","IMPLIB","MAP","LINKREPROFULLPATHRSP","BARE","OTHER"))
RSP_PROFILE_SHAPES=frozenset(("DRIVE_ABSOLUTE","DRIVE_FORWARD_SLASH","DRIVE_RELATIVE","EXTENDED","DEVICE","UNC","ROOT_RELATIVE","OPTION","RELATIVE"))
RSP_PROFILE_CHECKS=frozenset(("QUOTE","OPTION","LENGTH","DRIVE_FORM","CONTROL","FORBIDDEN_CHAR","EXTRA_COLON","DOT_SEGMENT","AMBIGUOUS_END","DEVICE_STEM","SUFFIX"))
RSP_PROFILE_MATCHES=frozenset(("DIRECT_EXACT","DEBUGGER_EXACT","OUTPUT_EXACT","DIRECT_CASE_ONLY","DEBUGGER_CASE_ONLY","OUTPUT_CASE_ONLY","OTHER"))
RSP_PROFILE_SUFFIXES=frozenset((".obj",".o",".lib",".rlib",".def",".exp",".natvis",".res",".pdb",".dll",".map",".rsp","OTHER"))
RSP_PROFILE_REASONS=frozenset(("EXACT_TYPED_RSP_ENCODING","EXACT_TYPED_RSP_CONTROL","EXACT_TYPED_RSP_ROW_COUNT","EXACT_BOTH_REGISTRY_INPUT_ROLES","EXACT_SELECTED_INPUT_ROLES","EXACT_NONOVERLAPPING_INPUT_ROOTS","EXACT_DIRECT_PREHELD_SCOPE","EXACT_TYPED_RSP_QUOTE","EXACT_TYPED_NATVIS","EXACT_TYPED_DEF","EXACT_TYPED_BARE_INPUT","NO_OUTPUT_OR_ALIASED_INPUT","EXACT_RECOVERED_SELECTED_ROLE","EXACT_RECOVERED_REGISTRY_IMPORT","EXACT_TYPED_COMPLETE_INPUT_SCOPE","EXACT_BOTH_RECOVERED_REGISTRY_IMPORTS","EXACT_RECOVERED_DEFAULT_CRT","EXACT_DEBUG_CANONICAL_LEXICAL","noncanonical linker path","linker path segment alias","linker device alias","OTHER_VALIDATION"))
def valid_rsp_failure_profile(row):
    if not (type(row) is dict and set(row)=={"reason","status","rowCount","invalidCount","optionCounts","shapeCounts","malformedOptionCounts","malformedShapeCounts","matchCounts","checkCounts","firstMalformed"} and
        type(row["reason"]) is str and row["reason"] in RSP_PROFILE_REASONS and type(row["status"]) is str and row["status"] in ("DECODE_REFUSED","ROW_BOUND_REFUSED","LEXICAL_CENSUS") and
        type(row["rowCount"]) is int and 0<=row["rowCount"]<=16384 and type(row["invalidCount"]) is int and 0<=row["invalidCount"]<=row["rowCount"] and
        (row["rowCount"]>0)==(row["status"]=="LEXICAL_CENSUS")):return False
    n=row["rowCount"];bad=row["invalidCount"]
    for key,roles,total in (("optionCounts",RSP_PROFILE_OPTIONS,n),("shapeCounts",RSP_PROFILE_SHAPES,n),("malformedOptionCounts",RSP_PROFILE_OPTIONS,bad),("malformedShapeCounts",RSP_PROFILE_SHAPES,bad),("matchCounts",RSP_PROFILE_MATCHES,n),("checkCounts",RSP_PROFILE_CHECKS,None)):
        c=row[key]
        if not (type(c) is dict and set(c)==roles and all(type(v) is int and 0<=v<=(n if total is not None else bad) for v in c.values())):return False
        if total is not None and sum(c.values())!=total:return False
    if sum(row["checkCounts"].values())<bad:return False
    if any(v>row[allkey][k] for badkey,allkey in (("malformedOptionCounts","optionCounts"),("malformedShapeCounts","shapeCounts")) for k,v in row[badkey].items()):return False
    items=row["firstMalformed"]
    if type(items) is not list or len(items)!=min(12,bad):return False
    prior=-1;oc={k:0 for k in RSP_PROFILE_OPTIONS};sc={k:0 for k in RSP_PROFILE_SHAPES};mc={k:0 for k in RSP_PROFILE_MATCHES};cc={k:0 for k in RSP_PROFILE_CHECKS}
    for x in items:
        if not (type(x) is dict and set(x)=={"ordinal","option","shape","suffix","match","checks","characterCount"} and type(x["ordinal"]) is int and prior<x["ordinal"]<n and
            type(x["option"]) is str and x["option"] in RSP_PROFILE_OPTIONS and type(x["shape"]) is str and x["shape"] in RSP_PROFILE_SHAPES and
            type(x["suffix"]) is str and x["suffix"] in RSP_PROFILE_SUFFIXES and type(x["match"]) is str and x["match"] in RSP_PROFILE_MATCHES and
            type(x["characterCount"]) is int and 0<=x["characterCount"]<=32761 and type(x["checks"]) is list and all(type(v) is str and v in RSP_PROFILE_CHECKS for v in x["checks"]) and
            1<=len(x["checks"])==len(set(x["checks"]))):return False
        prior=x["ordinal"];oc[x["option"]]+=1;sc[x["shape"]]+=1;mc[x["match"]]+=1
        for k in x["checks"]:cc[k]+=1
    return all(v<=row[key][k] for key,c in (("malformedOptionCounts",oc),("malformedShapeCounts",sc),("matchCounts",mc),("checkCounts",cc)) for k,v in c.items()) and (bad>12 or (cc==row["checkCounts"] and oc==row["malformedOptionCounts"] and sc==row["malformedShapeCounts"]))
def failure_projection(error):
    kind=("TIMEOUT" if isinstance(error,subprocess.TimeoutExpired) else
          "COMMAND" if isinstance(error,subprocess.SubprocessError) else
          "MISSING_KEY" if isinstance(error,KeyError) else
          "VALIDATION" if isinstance(error,ValueError) else
          "OS" if isinstance(error,OSError) else
          "RUNTIME" if isinstance(error,RuntimeError) else "OTHER")
    frames=[];tb=error.__traceback__
    while tb is not None:
        source=Path(tb.tb_frame.f_code.co_filename)
        role=FAILURE_ROLES.get(source.name)
        selected=FAILURE_FUNCTIONS.get(source.name)
        if role and (selected is None or tb.tb_frame.f_code.co_name in selected) and source==HERE/source.name and 0<tb.tb_lineno<=10000:
            frames.append({"role":role,"line":tb.tb_lineno})
        tb=tb.tb_next
    result={"kind":kind,"frames":frames[-6:]}
    profile=getattr(error,"debug_profile",None)
    if kind=="VALIDATION" and any(x["role"]=="DEBUG_PRODUCT_PLAN" for x in result["frames"]):
        if valid_debug_profile(profile):result["debugProfile"]=profile
        input_profile=getattr(error,"input_option_profile",None)
        if "debugProfile" not in result and valid_input_option_profile(input_profile):result["inputOptionProfile"]=input_profile
        operand_profile=getattr(error,"input_operand_profile",None)
        if "debugProfile" not in result and "inputOptionProfile" not in result and valid_input_operand_profile(operand_profile):result["inputOperandProfile"]=operand_profile
        rsp_profile=getattr(error,"rsp_failure_profile",None)
        if set(result)=={"kind","frames"} and valid_rsp_failure_profile(rsp_profile):result["rspFailureProfile"]=rsp_profile
    return result
def valid_failure_projection(row):
    return (type(row) is dict and set(row) in ({"kind","frames"},{"kind","frames","debugProfile"},{"kind","frames","inputOptionProfile"},{"kind","frames","inputOperandProfile"},{"kind","frames","rspFailureProfile"}) and
            type(row["kind"]) is str and row["kind"] in FAILURE_KINDS and
            type(row["frames"]) is list and len(row["frames"])<=6 and
            all(type(x) is dict and set(x)=={"role","line"} and
                type(x["role"]) is str and x["role"] in FAILURE_ROLES.values() and
                type(x["line"]) is int and 0<x["line"]<=10000 for x in row["frames"]) and
("debugProfile" not in row or row["kind"]=="VALIDATION" and valid_debug_profile(row["debugProfile"]) and any(x.get("role")=="DEBUG_PRODUCT_PLAN" for x in row["frames"] if type(x) is dict)) and
            ("inputOptionProfile" not in row or row["kind"]=="VALIDATION" and valid_input_option_profile(row["inputOptionProfile"]) and any(x["role"]=="DEBUG_PRODUCT_PLAN" for x in row["frames"])) and
            ("inputOperandProfile" not in row or row["kind"]=="VALIDATION" and valid_input_operand_profile(row["inputOperandProfile"]) and any(x["role"]=="DEBUG_PRODUCT_PLAN" for x in row["frames"])) and
            ("rspFailureProfile" not in row or row["kind"]=="VALIDATION" and valid_rsp_failure_profile(row["rspFailureProfile"]) and any(x["role"]=="DEBUG_PRODUCT_PLAN" for x in row["frames"])))
PARENT_BOUNDARIES=frozenset(("ROOT_SETUP","PARENT_SOURCE_HOLD","COMPILE_PROXY","PROXY_HOLD","CARGO_ROOT","PROXY_FINISH","PARENT_SOURCE_RECHECK","PROXY_SCOPE_CLOSE"))
def parent_failure_row(env,boundary,error,proxy):
    row={"scope":"PRODUCT_LOCKED_DLL_FAILURE_ONLY","boundary":boundary,
         "recipe":env["RF_EXPECTED_RECIPE_SHA"],"tree":env["RF_EXPECTED_RECIPE_TREE"],
         "runId":int(env["GITHUB_RUN_ID"]),"runAttempt":1,
         "parent":failure_projection(error),"proxy":proxy,"releaseAuthorized":False}
    need(valid_parent_failure(row,env),"bounded parent failure shape")
    return row
def valid_parent_failure(row,env):
    return (type(row) is dict and set(row)=={"scope","boundary","recipe","tree","runId","runAttempt","parent","proxy","releaseAuthorized"} and
            row["scope"]=="PRODUCT_LOCKED_DLL_FAILURE_ONLY" and row["boundary"] in PARENT_BOUNDARIES and
            row["recipe"]==env.get("RF_EXPECTED_RECIPE_SHA") and row["tree"]==env.get("RF_EXPECTED_RECIPE_TREE") and
            type(row["runId"]) is int and str(row["runId"])==env.get("GITHUB_RUN_ID") and type(row["runAttempt"]) is int and row["runAttempt"]==1 and env.get("GITHUB_RUN_ATTEMPT")=="1" and
            row["releaseAuthorized"] is False and valid_failure_projection(row["parent"]) and (row["proxy"] is None or valid_failure_envelope(row["proxy"],env)))
def failure_marker_path(env):
    need(env.get("RF_PRODUCT_FULLPATH_REPLAY_0111")=="true","product failure scope")
    run=env.get("GITHUB_RUN_ID","");need(re.fullmatch(r"[1-9][0-9]{0,18}",run) is not None,"product failure run")
    work=canonical(Path(env["RUNNER_TEMP"])/("nsh-0111-producer-"+run))
    runner=canonical(work/"final-link-proxy")
    need(Path(env["NSH_PRELINK_RECEIPT"])==runner/"receipt.json","product failure location")
    return runner/FAILURE_MARKER
def failure_envelope(env,error):
    recipe=env["RF_EXPECTED_RECIPE_SHA"];tree=env["RF_EXPECTED_RECIPE_TREE"]
    need(all(re.fullmatch(r"[0-9a-f]{40}",v) for v in (recipe,tree)) and env.get("GITHUB_RUN_ATTEMPT")=="1","product failure identity")
    return {"scope":"EXACT_ROOT_LINK_FAILURE_ONLY","recipe":recipe,"tree":tree,
            "runId":int(env["GITHUB_RUN_ID"]),"runAttempt":1,"failure":failure_projection(error),"releaseAuthorized":False}
def valid_failure_envelope(row,env):
    return (type(row) is dict and set(row)=={"scope","recipe","tree","runId","runAttempt","failure","releaseAuthorized"} and
            row["scope"]=="EXACT_ROOT_LINK_FAILURE_ONLY" and row["recipe"]==env.get("RF_EXPECTED_RECIPE_SHA") and
            row["tree"]==env.get("RF_EXPECTED_RECIPE_TREE") and type(row["runId"]) is int and str(row["runId"])==env.get("GITHUB_RUN_ID") and
            type(row["runAttempt"]) is int and row["runAttempt"]==1 and env.get("GITHUB_RUN_ATTEMPT")=="1" and
            row["releaseAuthorized"] is False and valid_failure_projection(row["failure"]))
def write_product_failure(env,error):
    # No admission effect. Exclusive fresh output under exact owned runner only.
    p=exact_new_path(failure_marker_path(env));row=failure_envelope(env,error)
    need(valid_failure_envelope(row,env),"product failure shape")
    raw=(json.dumps(row,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
    need(len(raw)<=(8192 if "rspFailureProfile" in row["failure"] else 2048),"product failure size")
    with p.open("xb") as out:out.write(raw)
def read_product_failure(env):
    # Failure-only, never a qualification or input to a subsequent launch.
    try:
        p=canonical(failure_marker_path(env))
        with p.open("rb") as f:raw=f.read(8193)
        need(0<len(raw)<=8192,"product failure size")
        row=json.loads(raw)
        need(valid_failure_envelope(row,env) and raw==(json.dumps(row,sort_keys=True,separators=(",",":"))+"\n").encode("ascii"),"product failure shape")
        need(len(raw)<=(8192 if "rspFailureProfile" in row["failure"] else 2048),"product failure size")
        return row
    except (OSError,ValueError,KeyError):return None

def api_scope():
    # Existing reviewed same-host Win32 module; no API instantiated at import.
    return runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))["APIs"]()

def named_id(path):
    st=path.lstat();return (st.st_dev,st.st_ino,st.st_mode,getattr(st,"st_file_attributes",0))

@contextmanager
def held_identity(api,path,directory=False,acl=False,limit=512<<20,*,read_at=False):
    path=canonical(path);before_named=named_id(path)
    access=0x20000|(0x40000 if acl else 0)|(0x80 if directory else 0x80000000)
    # Regular input: FILE_SHARE_READ only; directories: READ|WRITE, never
    # DELETE. A child may write its own output but cannot rename the held root.
    handle=api.open(str(path),access,3 if directory else 1,None,3,0x200000|(0x2000000 if directory else 0),None)
    need(handle not in (None,C.c_void_p(-1).value),"held-open")
    try:
        def check_path():
            buf=C.create_unicode_buffer(32768)
            need(0<api.final(handle,buf,len(buf),0)<len(buf) and buf.value.casefold()==("\\\\?\\"+str(path)).casefold() and named_id(path)==before_named and canonical(path)==path,"held-path-changed")
        check_path();identity=api.file_identity(handle,directory)
        def chunks():
            size=identity[3];need(not directory and integer(size,1,limit) and api.seek(handle,0,None,0),"held-file-size")
            remaining=size
            while remaining:
                n=min(remaining,1<<20);buf=C.create_string_buffer(n);got=WT.DWORD()
                need(api.read(handle,buf,n,C.byref(got),None) and got.value==n,"held-file-read")
                remaining-=n;yield buf.raw
        def meta():
            digest=hashlib.sha256();size=0
            for b in chunks():digest.update(b);size+=len(b)
            return {"bytes":size,"sha256":digest.hexdigest()}
        expected=None if directory else meta()
        item={"handle":handle,"identity":identity,"meta":expected,"chunks":chunks,"path":path}
        if read_at:
            need(not directory and type(read_at) is bool,"held-read-at-role")
            def exact_read_at(offset,count):
                need(type(offset) is int and type(count) is int and 0<=offset<identity[3] and 0<count<=min(1<<20,identity[3]-offset),"held-read-at-bound")
                check_path()
                need(api.file_identity(handle,False)==identity and api.seek(handle,offset,None,0),"held-read-at-identity")
                buf=C.create_string_buffer(count);got=WT.DWORD()
                need(api.read(handle,buf,count,C.byref(got),None) and got.value==count and api.file_identity(handle,False)==identity,"held-read-at-bytes")
                check_path();return buf.raw
            item["read_at"]=exact_read_at
        yield item
        check_path()
        now=api.file_identity(handle,directory)
        # Directory write times can change when the owned child writes files;
        # volume/index and no-delete path binding must not change.
        need((now[:3]==identity[:3] if directory else now==identity) and (directory or meta()==expected),"held-identity-changed")
    finally:need(api.close(handle),"held-close")

@contextmanager
def held_parents(api,paths):
    dirs={parent for p in paths for parent in Path(p).parents}
    need(0<len(dirs)<=256,"ancestor-bound")
    with ExitStack() as stack:
        for path in sorted(dirs,key=lambda p:(len(p.parts),str(p).casefold())):
            stack.enter_context(held_identity(api,path,True))
        yield

@contextmanager
def held_inputs(api,observed,extra_parents=()):
    # All exact observed response/direct archives held before invocation,
    # retained until its terminal result and post-read. No caller-provided
    # raw paths are emitted. Hash matches earlier parsed response bytes.
    paths=[path for _,path,_ in observed];need(len(paths)<=1056,"held-input-count")
    with held_parents(api,[*paths,*extra_parents]),ExitStack() as stack:
        held={}
        for root,path,row in observed:
            need(W["held_path"](root,path)==path,"held-input-root")
            expected={k:row[k] for k in ("bytes","sha256")}
            if path not in held:held[path]=stack.enter_context(held_identity(api,path,limit=expected["bytes"]))
            need(held[path]["meta"]==expected,"held-input-digest")
        yield held

def expand_root_args(args,scratch):
    need(type(args) is list and 0<len(args)<=ARG_CAP and all(type(a) is str for a in args),"argument-bound")
    expanded=[];witness=[];total=0
    for a in args:
        if not a.startswith("@"):
            expanded.append(a);continue
        path=OLD["path_under"](scratch,a[1:]);need(path is not None and Path(a[1:])==path and canonical(path)==path,"response-outside")
        need(0<path.stat().st_size<=OLD["CAP"]-total and len(witness)<32,"response-bound")
        with path.open("rb") as stream:raw=stream.read(OLD["CAP"]-total+1)
        total+=len(raw);need(0<len(raw)<=OLD["CAP"] and total<=OLD["CAP"],"response-bound")
        tokens=OLD["response_tokens"](raw)
        need(tokens is not None and all(not t.startswith("@") for t in tokens),"response-unrecognized")
        expanded.extend(tokens);witness.append((path,len(raw),sha(raw)))
        need(len(expanded)<=ARG_CAP,"expanded-bound")
    need(0<len(expanded)<=ARG_CAP,"expanded-bound")
    return expanded,witness

def bind_all_direct_spellings(expanded,target,observed):
    # Historical projection deduplicates physical archives. Preserve that
    # sanitized count, but hold every independently named direct target
    # operand (including ordinary hardlinks) through actual link.
    result=list(observed);known={path for root,path,_ in observed};physical={}
    for root,path,row in observed:
        if root==target:physical[W["path_identity"](path.lstat())]=row
    for arg in expanded:
        if arg.upper().startswith(("/DEFAULTLIB:","-DEFAULTLIB:","/NODEFAULTLIB:","-NODEFAULTLIB:","/WHOLEARCHIVE:","-WHOLEARCHIVE:","/LIBPATH:","-LIBPATH:")):continue
        name=Path(arg)
        if not name.is_absolute() or name.suffix.casefold() not in (".lib",".rlib"):continue
        # Non-target operands remain unresolved, not claimed covered.
        if not name.is_relative_to(target):continue
        actual=OLD["path_under"](target,arg)
        need(actual is not None and name==actual and canonical(actual)==actual,"direct-alias")
        if actual in known:continue
        row=physical.get(W["path_identity"](actual.lstat()));need(row is not None,"direct-input-missing")
        result.append((target,actual,row));known.add(actual)
        need(len(result)<=1056,"held-input-count")
    return result

def root_binding(args,scratch,target,map_path):
    expanded,witness=expand_root_args(args,scratch)
    def values(name):
        found=[]
        for x in expanded:
            prefix=x[:len(name)+2]
            if prefix.upper() in ("/"+name+":","-"+name+":"):
                found.append(x[len(name)+2:])
            elif x.upper() in ("/"+name,"-"+name):raise ValueError("malformed-option")
        return found
    out=values("OUT");maps=values("MAP")
    verbose=[x for x in expanded if x.upper().startswith(("/VERBOSE","-VERBOSE"))]
    need(len(out)==len(maps)==1 and verbose==["/VERBOSE:LIB"],"root-options")
    allowed={target/TARGET/"release"/DLL,target/TARGET/"release"/"deps"/DLL}
    actual=Path(out[0]);need(actual in allowed and actual.name==DLL,"foreign-output")
    need(Path(maps[0])==map_path,"foreign-map")
    exact_new_path(actual);exact_new_path(map_path)
    return actual,witness,sha(OLD["body"](expanded))

def bounded_link(linker,args,raw_path,timeout=2400,popen=subprocess.Popen):
    # Only this scoped child invocation. Bounded queue, retained local-only
    # log, no raw args or diagnostics forwarded to GitHub stdout/stderr.
    need(0<timeout<=2400,"timeout-bound")
    digest=hashlib.sha256();size=0;events=queue.Queue(maxsize=2);stop=threading.Event()
    def emit(item):
        while not stop.is_set():
            try:events.put(item,timeout=.1);return
            except queue.Full:pass
    with raw_path.open("xb") as output:
        child=popen([str(linker),*args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        def reader():
            try:
                while not stop.is_set():
                    chunk=child.stdout.read(1<<20)
                    if not chunk:break
                    emit(chunk)
                emit(None)
            except OSError:emit(False)
            finally:child.stdout.close()
        worker=threading.Thread(target=reader,daemon=True);worker.start();deadline=time.monotonic()+timeout
        try:
            while True:
                remaining=deadline-time.monotonic();need(remaining>0,"link-timeout")
                try:chunk=events.get(timeout=min(remaining,.25))
                except queue.Empty:continue
                if chunk is None:break
                need(type(chunk) is bytes,"link-read")
                size+=len(chunk);need(size<=CAP,"link-log-bound");digest.update(chunk);output.write(chunk)
            need(child.wait(timeout=max(.01,deadline-time.monotonic()))==0,"link-exit")
            need(size>0,"link-log-empty")
        finally:
            stop.set()
            if child.poll() is None:child.kill();child.wait(timeout=10)
            # Reader owns its pipe. Do not close a blocked buffered stream
            # from the main thread or enter Popen.__exit__ (unbounded wait).
            worker.join(timeout=10)
            need(not worker.is_alive(),"link-reader-drain")
    need(raw_path.stat().st_size==size,"link-log-changed")
    return {"bytes":size,"sha256":digest.hexdigest()}


LOADED=re.compile(r"^\s*Loaded\s+(.+?\.(?:rlib|lib|a)\x22?)\(([^()\r\n]{1,512})\)\s*$",re.I)
SEARCHING=re.compile(r"^\s*Searching\b",re.I)
FOUND=re.compile(r"^\s*Found\s+(?:__imp_)?__CxxFrameHandler4\s*$",re.I)
REFERENCED=re.compile(r"^\s*Referenced in\s+(.+)$",re.I)

def project_verbose(raw):
    need(type(raw) is bytes and 0<len(raw)<=CAP,"verbose-bound")
    # Direct LINK output, no Rust/Cargo diagnostic prefixes or JSON escape
    # decoding. Unknown encoding or malformed lines stay unresolved.
    loaded=[];search=unknown=causal=0;lines=raw.decode("ascii",errors="replace").splitlines()
    for i,line in enumerate(lines):
        if SEARCHING.match(line):search+=1
        if re.match(r"^\s*Loaded\b",line,re.I):
            m=LOADED.fullmatch(line) if len(line)<=4096 and "\ufffd" not in line else None
            if m is None:unknown+=1;continue
            name=m.group(1).strip();name=name[1:-1] if len(name)>1 and name[0]==name[-1]==chr(34) else name
            if chr(34) in name:unknown+=1;continue
            loaded.append(sha(line.strip().encode("ascii")));need(len(loaded)<=8192,"verbose-event-bound")
        if FOUND.fullmatch(line) and i+2<len(lines):
            ref=REFERENCED.fullmatch(lines[i+1]);member=LOADED.fullmatch(lines[i+2])
            if ref and member and "cxx_guard" in ref[1].lower() and "vcruntime" in member[1].lower():causal+=1
    return {"rawSha256":sha(raw),"searchingRows":search,"loadedRows":len(loaded)+unknown,"unparsedLoadedRows":unknown,"loadedRowHashes":sorted(set(loaded)),"fh4AdjacentCausalCandidates":causal,"completeLinkedClosureVerified":False}

def project_map(raw):
    summary=W["map_rows"](raw)
    # An origin name without a member suffix is still an observed map row,
    # never a loaded archive identity; preserve the existing parser's counts.
    archive_rows=summary.pop("archiveRows");need(len(archive_rows)<=4096,"map-archive-bound")
    return {**summary,"archiveOriginNameHashes":[[sha(n.encode("ascii")),count] for n,count in sorted(archive_rows.items())],"completeLinkedClosureVerified":False}

def preflight_linker(linker,expected):
    need(type(expected) is dict and set(expected)=={"size","sha256","version","bannerSha256"},"linker-preflight")
    actual=OLD["hash_executable"](linker)
    need(actual=={"bytes":expected["size"],"sha256":expected["sha256"]},"linker-identity")
    return actual

def prepare(work,source,target,env,linker,expected,compiler,compiler_meta,apis_factory=api_scope,*,quiet_diagnostic=False):
    need(type(quiet_diagnostic) is bool and (not quiet_diagnostic or (env.get("RF_PRODUCT_MANAGED_LINK_PROBE_0111")=="product-argv" and env.get("RF_PRODUCT_FULLPATH_REPLAY_0111")=="false")),"diagnostic stdout scope")
    quiet={"stderr":subprocess.DEVNULL} if quiet_diagnostic else {}
    if env.get("RF_PRODUCT_FULLPATH_REPLAY_0111","false")=="true":
        runpy.run_path(str(HERE/"windows-0111-product-root-route.py"))["admit_route"](env)
    # Compiler is the exact absolute OS/pinned toolchain path from independently
    # reviewed rustup/toolchain preflight, not a PATH lookup or shim.
    work=canonical(work);target=canonical(target);linker=canonical(linker);compiler=canonical(compiler)
    need(compiler.name.casefold()=="rustc.exe" and file_meta(compiler_meta,CAP),"compiler-identity")
    observed=preflight_linker(linker,expected);api=apis_factory()
    with held_identity(api,work,True) as owner:stage_anchor=(work,owner["identity"][:3],named_id(work))
    scratch=work/"final-link-scratch";scratch.mkdir();runner=work/"final-link-proxy";runner.mkdir();proxy=runner/"link.exe"
    shim=canonical(HERE/"windows-desktop-prelink-proxy.rs")
    with held_parents(api,[linker,compiler,shim,proxy]),held_identity(api,compiler,limit=CAP) as comp,held_identity(api,linker,limit=CAP) as real,held_identity(api,shim,limit=4096) as _source:
        need(comp["meta"]==compiler_meta and real["meta"]==observed,"compiler-or-linker-changed")
        version=subprocess.check_output([str(compiler),"-vV"],cwd=source,env=env,timeout=30,**quiet)
        need(0<len(version)<=4096 and b"rustc 1.99.1 (58cf8f9c3 2026-10-13)" in version.splitlines() and b"commit-hash: 58cf8f9c35b355199727627d07ae34a4e2846d67" in version.splitlines() and b"host: x86_64-pc-windows-msvc" in version.splitlines(),"compiler-version")
        subprocess.run([str(compiler),"--edition=2021",str(shim),"--target",TARGET,"-C","linker="+str(linker),"-o",str(proxy)],cwd=source,env=env,check=True,timeout=120,**({"stdout":subprocess.DEVNULL,**quiet} if quiet_diagnostic else {}))
    proxy_meta=OLD["hash_executable"](proxy)
    child_env=dict(env,TEMP=str(scratch),TMP=str(scratch),NSH_PRELINK_PYTHON=str(Path(sys.executable).resolve(strict=True)),NSH_PRELINK_HELPER=str(HERE/"windows-0111-final-link-proof.py"),NSH_PRELINK_TARGET=str(target),NSH_PRELINK_SCRATCH=str(scratch),NSH_PRELINK_LINKER=str(linker),NSH_PRELINK_LINKER_SHA=observed["sha256"],NSH_PRELINK_RECEIPT=str(runner/"receipt.json"),NSH_PRELINK_MAP=str(work/"desktop-link.map"))
    return proxy,child_env,observed,proxy_meta,compiler_meta,stage_anchor


def invoke(args):
    e=os.environ
    product_route=None
    if e.get("RF_PRODUCT_FULLPATH_REPLAY_0111","false")=="true":
        product_route=runpy.run_path(str(HERE/"windows-0111-product-root-route.py"))
        product_route["admit_route"](e)
    linker=canonical(Path(e["NSH_PRELINK_LINKER"]));scratch=canonical(Path(e["NSH_PRELINK_SCRATCH"]));target=canonical(Path(e["NSH_PRELINK_TARGET"]));receipt=Path(e["NSH_PRELINK_RECEIPT"]);mapped=Path(e["NSH_PRELINK_MAP"])
    need(receipt.parent==canonical(receipt.parent) and receipt.name=="receipt.json" and receipt.parent.parent==scratch.parent==mapped.parent,"receipt-location")
    api=api_scope()
    with held_identity(api,linker,limit=CAP) as tool:
        before=tool["meta"];need(before["sha256"]==e["NSH_PRELINK_LINKER_SHA"],"linker-identity")
        actual,responses,expanded_sha=root_binding(args,scratch,target,mapped)
        arguments,observed=OLD["inspect_arguments"](args,scratch,target)
        need(arguments["unparsedResponseFiles"]==0,"unparsed-response")
        expanded,again=expand_root_args(args,scratch)
        need(again==responses and sha(OLD["body"](expanded))==expanded_sha,"response-parse-changed")
        observed=bind_all_direct_spellings(expanded,target,observed)
        standard_map=e.get("RF_STANDARD_USER_NATIVE_0111","false")=="true"
        map_module=None;critical={}
        with held_inputs(api,observed,[linker,actual,mapped,receipt]) as held,ExitStack() as map_holds:
            # A distinct standard-native-only MAP path; old v6 direct
            # receipt and generic loaded-only observations remain unchanged.
            if standard_map:
                map_module=runpy.run_path(str(HERE/"windows-0111-map-member-proof.py"))
                need(map_module["historical"]((HERE/"windows-0111-link-format-actual-success-52803889349.json").read_bytes()),"exact tiny historical grammar")
                selected=map_module["locate_critical"](expanded,e,canonical(Path.cwd()),target,linker,canonical)
                map_holds.enter_context(held_parents(api,list(selected.values())))
                for name,path in selected.items():
                    critical[name]=map_holds.enter_context(held_identity(api,path,limit=map_module["MAX_ARCHIVE"]))
                need(critical["vcruntime.lib"]["meta"]=={"sha256":map_module["VC_SHA"],"bytes":map_module["VC_SIZE"]},"exact held observed VC archive")

            # Rebind parser inputs to exact pinned response digests. This
            # closes a parse-to-hold replacement window; all further actual
            # linker reads use the still-held names and no-delete ancestors.
            for path,size,digest in responses:need(path in held and held[path]["meta"]=={"bytes":size,"sha256":digest},"response-changed")
            with receipt.with_suffix(".intent").open("xb") as f:f.write(b"one final root DLL link\n")
            product_proof=None
            if product_route is None:
                log=bounded_link(linker,args,receipt.parent/"linker-output.txt")
            else:
                log,product_proof=product_route["run_product_root"](e,args,linker,scratch,target,actual,mapped,receipt,api,held)
            deadline=time.monotonic()+180
            output=W["file_hash"](target,canonical(actual),128<<20,deadline)
            map_meta=W["file_hash"](mapped.parent,canonical(mapped),CAP,deadline)
            if standard_map:
                need(map_module["locate_critical"](expanded,e,canonical(Path.cwd()),target,linker,canonical)==selected,"critical archive search changed")
                with held_identity(api,canonical(actual),limit=128<<20) as pe_file,held_identity(api,canonical(mapped),limit=CAP) as map_file:
                    need(pe_file["meta"]==output and map_file["meta"]==map_meta,"same root held PE/MAP")
                    proof=map_module["observe"](b"".join(map_file["chunks"]()),b"".join(critical[map_module["GUARD"]+".lib"]["chunks"]()),b"".join(critical["vcruntime.lib"]["chunks"]()),b"".join(pe_file["chunks"]()),log,expanded_sha)
                    need(proof["rootDll"]==output and proof["map"]==map_meta,"same root MAP proof binding")
                # Output held and rehashed, critical archives remain held
                # until enclosing scope exits; sidecar accepted only after
                # direct receipt appears following all held postchecks.
                proof_raw=map_module["canonical"](proof);need(0<len(proof_raw)<=64<<10,"bounded MAP proof")
        if standard_map:
            with (receipt.parent/"map-member-proof.json").open("xb") as f:f.write(proof_raw)
        if product_proof is not None:
            # Private sanitized review evidence only. No producer/default or
            # retention/release authority is inferred from a same-Job replay.
            with (receipt.parent/"product-fullpath-replay.json").open("xb") as f:f.write(product_proof)
        result={"schema":"windows-0111-direct-root-link-v1","arguments":arguments,"expandedArgumentSha256":expanded_sha,"linkerExecutable":before,"linkExitCode":0,"linkerDiagnostic":log,"rootDll":output,"map":map_meta,"rawArgumentsIncluded":False,"rawResponseIncluded":False,"rawNativeDiagnosticsIncluded":False,"completeProvenanceVerified":False,"nativeLoadAuthorized":False}
        if product_proof is not None:
            result["schema"]="windows-0111-direct-root-link-product-v2"
            result["productReplay"]={"bytes":len(product_proof),"sha256":sha(product_proof)}
        raw=OLD["body"](result);need(len(raw)<=2<<20,"receipt-bound")
        with receipt.open("xb") as f:f.write(raw)


def ishash(value):return type(value) is str and re.fullmatch(r"[0-9a-f]{64}",value) is not None
def integer(value,lower,upper):return type(value) is int and lower<=value<=upper
def file_meta(value,maximum):
    return type(value) is dict and set(value)=={"bytes","sha256"} and integer(value["bytes"],1,maximum) and ishash(value["sha256"])

def validate_direct_receipt(result,expected_linker,*,product=False):
    need(type(product) is bool,"exact direct receipt mode")
    keys="schema arguments expandedArgumentSha256 linkerExecutable linkExitCode linkerDiagnostic rootDll map rawArgumentsIncluded rawResponseIncluded rawNativeDiagnosticsIncluded completeProvenanceVerified nativeLoadAuthorized".split()
    if product:keys.append("productReplay")
    need(type(result) is dict and set(result)==set(keys) and result["schema"]==("windows-0111-direct-root-link-product-v2" if product else "windows-0111-direct-root-link-v1") and type(result["linkExitCode"]) is int and result["linkExitCode"]==0 and result["linkerExecutable"]==expected_linker and file_meta(expected_linker,CAP) and ishash(result["expandedArgumentSha256"]) and all(result[k] is False for k in ("rawArgumentsIncluded","rawResponseIncluded","rawNativeDiagnosticsIncluded","completeProvenanceVerified","nativeLoadAuthorized")),"receipt-identity")
    if product:need(file_meta(result["productReplay"],4<<20),"product replay digest")
    need(file_meta(result["linkerDiagnostic"],CAP) and file_meta(result["rootDll"],128<<20) and file_meta(result["map"],CAP),"receipt-product")
    a=result["arguments"];keys="argumentCount argumentEncoding argumentSha256 responseFiles directArchiveInputs unresolvedArchiveArguments unresolvedArchiveArgumentRows unparsedResponseFiles archiveListComplete librarySearchResolved".split()
    need(type(a) is dict and set(a)==set(keys) and integer(a["argumentCount"],1,ARG_CAP) and a["argumentEncoding"]=="ordered-json-string-list-v1" and ishash(a["argumentSha256"]) and type(a["unparsedResponseFiles"]) is int and a["unparsedResponseFiles"]==0 and a["archiveListComplete"] is False and a["librarySearchResolved"] is False,"root-arguments")
    OLD["validate_unresolved_projection"](a)
    responses=a["responseFiles"];need(type(responses) is list and len(responses)<=32,"response-receipt")
    for row in responses:need(type(row) is dict and set(row)=={"bytes","sha256","tokenizationRecognized"} and row["tokenizationRecognized"] is True and file_meta({k:row[k] for k in ("bytes","sha256")},OLD["CAP"]),"response-receipt")
    need(sum(r["bytes"] for r in responses)<=OLD["CAP"],"response-receipt-budget")
    archives=a["directArchiveInputs"];need(type(archives) is list and 0<len(archives)<=1024,"archive-receipt")
    previous=-1
    for row in archives:
        need(type(row) is dict and set(row)=={"ordinal","basename","bytes","sha256"} and integer(row["ordinal"],previous+1,ARG_CAP-1) and type(row["basename"]) is str and row["basename"]==row["basename"].lower() and W["ARCHIVE"].fullmatch(row["basename"]) and file_meta({k:row[k] for k in ("bytes","sha256")},512<<20),"archive-receipt")
        previous=row["ordinal"]
    need(sum(r["bytes"] for r in archives)+sum(r["bytes"] for r in responses)<=OLD["HASH_CAP"],"archive-receipt-budget")

_PROXY_SCOPE_KEY=object()
class CompiledProxyScope:
    # In-process proof only, never serialized or accepted from input JSON.
    __slots__=("active","work","path","meta","handle","_api","_identity","_named")
    def __init__(self,key,work,proxy,item,api):
        need(key is _PROXY_SCOPE_KEY,"proxy-scope-required")
        self.active=True;self.work=work;self.path=proxy;self.meta=item["meta"];self.handle=item["handle"];self._api=api;self._identity=item["identity"];self._named=named_id(proxy)
    def verify(self,work,expected):
        need(self.active is True and self.work==work and self.path==work/"final-link-proxy"/"link.exe" and self.meta==expected and canonical(self.path)==self.path and named_id(self.path)==self._named,"proxy-scope-required")
        buf=C.create_unicode_buffer(32768)
        need(0<self._api.final(self.handle,buf,len(buf),0)<len(buf) and buf.value.casefold()==("\\\\?\\"+str(self.path)).casefold() and self._api.file_identity(self.handle,False)==self._identity,"proxy-held-identity")

@contextmanager
def held_compiled_proxy(work,proxy,expected_proxy,stage_anchor,apis_factory=api_scope):
    # Mandatory caller scope: from before root Cargo launch until finish
    # returns; release and recheck must precede acceptance/public receipt.
    work=canonical(work);proxy=canonical(proxy)
    need(proxy==work/"final-link-proxy"/"link.exe" and file_meta(expected_proxy,CAP) and type(stage_anchor) is tuple and len(stage_anchor)==3 and stage_anchor[0]==work and stage_anchor[2]==named_id(work),"proxy-scope")
    api=apis_factory()
    with held_parents(api,[proxy]),held_identity(api,work,True) as anchor,held_identity(api,proxy,limit=CAP) as item:
        need(anchor["identity"][:3]==stage_anchor[1] and item["meta"]==expected_proxy,"proxy-identity")
        scope=CompiledProxyScope(_PROXY_SCOPE_KEY,work,proxy,item,api)
        try:yield scope
        finally:scope.active=False

def finish(work,dll,map_path,expected_linker,expected_proxy,*,proxy_scope,product_env=None):
    work=canonical(work);runner=canonical(work/"final-link-proxy")
    need(type(proxy_scope) is CompiledProxyScope,"proxy-scope-required");proxy_scope.verify(work,expected_proxy)
    receipt=canonical(runner/"receipt.json")
    need(0<receipt.stat().st_size<=2<<20,"receipt-bound");result=W["parse_line"](receipt.read_bytes())
    product=product_env is not None
    validate_direct_receipt(result,expected_linker,product=product)
    log=canonical(runner/"linker-output.txt");deadline=time.monotonic()+180
    need(W["file_hash"](runner,log,CAP,deadline)==result["linkerDiagnostic"] and W["file_hash"](map_path.parent,canonical(map_path),CAP,deadline)==result["map"],"receipt-output")
    # Cargo's final hardlink/copy must match the exact proxy output bytes.
    need(W["file_hash"](dll.parent,canonical(dll),128<<20,deadline)==result["rootDll"] and OLD["hash_executable"](runner/"link.exe")==expected_proxy,"receipt-product")
    def bounded_read(path,meta):
        with path.open("rb") as f:raw=f.read(meta["bytes"]+1)
        need(len(raw)==meta["bytes"] and sha(raw)==meta["sha256"],"receipt-output-changed")
        return raw
    projected={**result,"proxyExecutable":expected_proxy,"verboseProjection":project_verbose(bounded_read(log,result["linkerDiagnostic"])),"mapProjection":project_map(bounded_read(map_path,result["map"]))}
    if product:
        route=runpy.run_path(str(HERE/"windows-0111-product-root-route.py"))
        route["admit_route"](product_env)
        p=canonical(runner/"product-fullpath-replay.json")
        raw=bounded_read(p,result["productReplay"])
        route["verify_local_receipt"](raw,result["rootDll"],result["map"],result["linkerDiagnostic"],product_env)

    proxy_scope.verify(work,expected_proxy)
    return projected,log

# DACL only, protected new stage handles. No name-based Set-Acl, no
# privileges or parent/system/cache ACL changes. OWNER RIGHTS RC suppresses
# implicit owner WRITE_DAC; actual restricted AccessCheck must still follow.
def stage_sddl(sid,directory):
    need(type(sid) is str and re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",sid),"stage-owner")
    flags="OICI" if directory else ""
    return "D:P"+"".join(f"(A;{flags};{rights};;;{who})" for rights,who in (("FA","SY"),("FA",sid),("0x1200a9","BU"),("RC","OW")))

def win_api(lib,name,restype,args):
    f=getattr(lib,name);f.restype=restype;f.argtypes=args;return f

def _apply_owned_stage_dacl(api,directory_handle,file_handle):
    # Private helper takes only live handles minted by stage_candidate. It
    # cannot resolve/mutate an arbitrary caller-provided file/directory name.
    adv=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True);k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    P=C.c_void_p;H=WT.HANDLE;D=WT.DWORD;B=WT.BOOL
    class TokenUser(C.Structure):_fields_=[("sid",P),("attributes",D)]
    convert_sid=win_api(adv,"ConvertSidToStringSidW",B,[P,C.POINTER(P)])
    convert_sd=win_api(adv,"ConvertStringSecurityDescriptorToSecurityDescriptorW",B,[WT.LPCWSTR,D,C.POINTER(P),C.POINTER(D)])
    get_dacl=win_api(adv,"GetSecurityDescriptorDacl",B,[P,C.POINTER(B),C.POINTER(P),C.POINTER(B)])
    set_info=win_api(adv,"SetSecurityInfo",D,[H,D,D,P,P,P,P])
    control=win_api(adv,"GetSecurityDescriptorControl",B,[P,C.POINTER(WT.WORD),C.POINTER(D)])
    free=win_api(k,"LocalFree",H,[H])
    with api.current_token(query_only=True) as token:
        buf=api.token_info(token,1);need(len(buf)>=C.sizeof(TokenUser),"stage-owner")
        user=TokenUser.from_buffer_copy(buf);need(api.validsid(user.sid),"stage-owner")
        text=P();need(convert_sid(user.sid,C.byref(text)) and bool(text.value),"stage-owner")
        try:sid=C.wstring_at(text);need(len(sid)<=128,"stage-owner")
        finally:need(free(text) is None,"stage-owner-free")
    for held,directory in ((directory_handle,True),(file_handle,False)):
        desc=P();size=D();need(convert_sd(stage_sddl(sid,directory),1,C.byref(desc),C.byref(size)) and 0<size.value<=65536,"stage-dacl-build")
        try:
            present=B();defaulted=B();dacl=P();need(get_dacl(desc,C.byref(present),C.byref(dacl),C.byref(defaulted)) and bool(present.value) and bool(dacl.value),"stage-dacl-build")
            # SE_FILE_OBJECT / DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION.
            need(set_info(held,1,0x80000004,None,None,dacl,None)==0,"stage-dacl-apply")
            reread=P();need(api.security(held,1,4,None,None,None,None,C.byref(reread))==0 and bool(reread.value),"stage-dacl-recheck")
            try:
                flags=WT.WORD();rev=D();need(control(reread,C.byref(flags),C.byref(rev)) and flags.value&0x1000,"stage-dacl-protection")
                actual=B();acl=P();default=B();need(get_dacl(reread,C.byref(actual),C.byref(acl),C.byref(default)) and actual.value and acl.value,"stage-dacl-recheck")
                # ACL header size (WORD at offset2) is bounded and exact. No
                # raw SID/DACL is emitted; compare actual material in memory.
                want_size=int.from_bytes(C.string_at(dacl,4)[2:4],"little");got_size=int.from_bytes(C.string_at(acl,4)[2:4],"little")
                need(8<=want_size==got_size<=65535 and C.string_at(dacl,want_size)==C.string_at(acl,got_size),"stage-dacl-differs")
            finally:need(free(reread) is None,"stage-dacl-free")
        finally:need(free(desc) is None,"stage-dacl-free")

def stage_candidate(work,dll,expected_sha,env,*,stage_anchor,apis_factory=api_scope,apply_acl=_apply_owned_stage_dacl,observe=None):
    work=canonical(work);dll=canonical(dll);need(dll.name==DLL and callable(apply_acl) and (observe is None or callable(observe)),"stage-product")
    observed=None
    need(type(stage_anchor) is tuple and len(stage_anchor)==3 and stage_anchor[0]==work and stage_anchor[2]==named_id(work),"stage-anchor")
    api=apis_factory(); stage=work/"restricted-candidate";destination=stage/DLL
    # Anchor and source remain held throughout creation, copy and ACL apply.
    with held_parents(api,[work,dll]),held_identity(api,work,True) as anchor,held_identity(api,dll,limit=128<<20) as source:
        need(anchor["identity"][:3]==stage_anchor[1] and source["meta"]["sha256"]==expected_sha,"stage-anchor-or-product")
        exact_new_path(stage);stage.mkdir();stage_named=named_id(stage)
        with held_identity(api,stage,True,acl=True) as staged_dir:
            need(stage_named==named_id(stage) and stage.parent==work,"stage-created-identity")
            # Exclusive create, held source bytes (not a new named read).
            with destination.open("xb") as dst:
                count=0
                for b in source["chunks"]():count+=len(b);need(count<=source["meta"]["bytes"],"stage-product-size");dst.write(b)
                need(count==source["meta"]["bytes"],"stage-product-size")
                copied=named_id(destination)
            with held_identity(api,destination,acl=True,limit=128<<20) as staged_file:
                need(copied==named_id(destination) and staged_file["meta"]==source["meta"],"stage-product-changed")
                apply_acl(api,staged_dir["handle"],staged_file["handle"])
                if observe is not None:observed=observe(destination)
                # Held contexts recheck path/identity/file bytes after ACL.
                need(named_id(stage)==stage_named and named_id(destination)==copied and named_id(work)==stage_anchor[2],"stage-post-identity")
    return (destination,observed) if observe is not None else destination


def observe_stage_parents(candidate,api,impersonation,impstate,mapped_readonly):
    """Called only inside the existing restricted-token held-role scope.
    Parents remain untouched. If any actual ancestor is writable/unavailable,
    the later trust decision stays blocked; do not rewrite host parent DACLs.
    """
    from contextlib import ExitStack
    candidate=canonical(candidate);need(candidate.parent.name=="restricted-candidate" and candidate.name==DLL,"stage-scope")
    parents=list(candidate.parent.parents);need(0<len(parents)<=16,"stage-parent-bound")
    rows=[]
    with ExitStack() as stack:
        for i,parent in enumerate(parents):
            need(canonical(parent)==parent,"stage-parent-path")
            handle,fingerprint,_=stack.enter_context(api.held(parent,True));need(ishash(fingerprint),"parent-held-id")
            row=api.effective_access(handle,impersonation)
            need(type(row) is dict and set(row)=={"securityDescriptorSha256","accessCheckApiSuccess","accessStatus","maximumAllowedMappedAccess","readOnlyCandidate"} and ishash(row["securityDescriptorSha256"]) and all(type(row[k]) is bool for k in ("accessCheckApiSuccess","accessStatus","readOnlyCandidate")) and integer(row["maximumAllowedMappedAccess"],0,0xffffffff) and row["readOnlyCandidate"]==bool(row["accessCheckApiSuccess"] and row["accessStatus"] and mapped_readonly(row["maximumAllowedMappedAccess"])),"parent-access-shape")
            rows.append({"ordinal":i,"heldIdentitySha256":fingerprint,"impersonationIdentitySha256":impstate["identitySha256"],**row})
    return {"schema":"windows-0111-stage-parent-access-v1","candidateParentCount":len(rows),"rows":rows,"allReadOnlyCandidate":all(r["readOnlyCandidate"] for r in rows),"nativeLoadAuthorized":False,"completeTrustVerified":False}

if __name__=="__main__":
    try:invoke(sys.argv[1:])
    except Exception as error:
        if os.environ.get("RF_PRODUCT_FULLPATH_REPLAY_0111")=="true":
            try:write_product_failure(os.environ,error)
            except (OSError,ValueError,KeyError):pass
        print("final_root_link_witness_refused",file=sys.stderr);sys.exit(1)
