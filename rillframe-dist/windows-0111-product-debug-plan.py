"""Dormant product debug-dialect plan. Pure source/held-callback projection only.

No native API, process, publication or admission entry. Existing non-debug
planner/parser remain immutable. Actual output shape and product input grammar
must still pass this bounded exact projection on the same real link.
"""
import hashlib,json,re,runpy,time
from contextlib import ExitStack,contextmanager
from pathlib import Path
HERE=Path(__file__).resolve().parent
PLAN_SHA="e1463b2cc25864148375bb307ee0c30a5959b3c39be0780cb1e8094a56c1ce69"
IDENTITY_SHA="d9e19de54447125fac2f93f45ec38a69b3a11a1c376a4ea8b09b8c68ca557a93"
TINY_SHA="5e161f9d9eef806ae3442056d14be4aee55d17c76effdfeeec326ae5678053dd"
TINY_FILE="windows-0111-product-debug-fixture-actual-53030199545.json"
NATVIS=("intrinsic.natvis","liballoc.natvis","libcore.natvis","libstd.natvis")
DEBUG_ROLES=tuple("DEBUGGER_"+n.split(".")[0].upper() for n in NATVIS)
# Exact selected normal registry dependencies, independently source-scanned
# against prior actual graph 53037375798 and the current unchanged Cargo.lock.
# rustc 58cf8f9c debugger_visualizer.rs derives Ord on src bytes first; after
# metadata path removal, raw payload sort gives these contiguous indices.
# Prior actual graph SHA 9e581c6968ef33e5f6bee71c892d9461c889154377f75d9a24b11729bb3b8eec;
# remaining 34 archive scan SHA 0f94103fd5e3d12f0b163207edd76f8c22eba8e652f569d4ed0e328628df5d86.
# Unconditional lib.rs attribute source digests (same role order):
# core 1c147a297b8bbcbbdb38a6ae1abb000a1eeb9592303ff1eb475baf2f3218932e
# strings 9b4c7e1380c335d8dc8b84662dfefe960ddbc8c5bafbf5e532425451c66ce88b
# result 6944b7aaa6363b09665b4eaf6820dd82fcc130a0b97fd501c502f90848b6b0fc
# Rustc back/link.rs generates the local-crate indexed files in output.parent
# /rustc<6> alongside lib.def (TempDirBuilder and pinned tempfile 3.23.0,
# archive 2d31c77bdf42a745371d260a26ca7163f1e0924b64afa0b688e61b5a9fa02f16).
# This is source-derived, not a claim that the prior failed conjunct was proven.
DEPENDENCY_VISUALIZERS=(
    ("windows-core","0.62.2","b8e83a14d34d0623b51dce9581199302a221863196a1dde71a7663a4c2be9deb","DEBUGGER_WINDOWS_CORE",530,"4edd10bdfc6827212e412e57e24f184182035d871c8bb859c6eaccc2ad8d258e"),
    ("windows-strings","0.5.1","7837d08f69c77cf6b07689544538e017c1bfcf57e34b4c0ff58e6c2cd3b37091","DEBUGGER_WINDOWS_STRINGS",2166,"e1461f43c6789279ca04cc34e0d614f26162265c862e9c111d251efb843a3798"),
    ("windows-result","0.4.1","7781fa89eaf60850ac3d2da7af8e5242a5ea78d1a11c49bf2910bb5a73853eb5","DEBUGGER_WINDOWS_RESULT",689,"bf9b0a697612a38d1edb2396c09ad136cd98a2e34bd0132c57adc6a486fe03fe"),
)
PRODUCT_DEBUG_ROLES=DEBUG_ROLES+tuple(x[3] for x in DEPENDENCY_VISUALIZERS)
DEBUG_SOURCE_LOCK="4417a2b850fec4fea659715cbe6a492040fde86a2d882fb7d459cb4b383f9a9f"
def source_debugger_basis(graph):
    need(type(graph) is dict and graph.get("cargoLockSha256")==DEBUG_SOURCE_LOCK and type(graph.get("packages")) is list,"EXACT_DEBUGGER_GRAPH_LOCK")
    for name,version,archive,_,_,_ in DEPENDENCY_VISUALIZERS:
        rows=[x for x in graph["packages"] if x.get("name")==name and x.get("version")==version]
        need(len(rows)==1 and rows[0].get("scope")=="normal" and rows[0].get("source")=="registry+https://github.com/rust-lang/crates.io-index" and rows[0].get("sourceArchiveVerified") is True and rows[0].get("sourceArchiveSha256")==archive,"EXACT_DEBUGGER_GRAPH_ARCHIVE")
    return True
# MSVC documents case-insensitive option NAMES, not operand spelling:
# learn.microsoft.com/en-us/cpp/build/reference/linker-options
# This exact product dialect alone accepts known ASCII name case. The old
# generic planner bytes and its historical upper-case policy remain unchanged.
INPUT_OPTION_ROLES=("LIBPATH","DEF","DEFAULTLIB","NODEFAULTLIB","WHOLEARCHIVE")
INPUT_OPTION_SHAPES=("UPPER","CASE_VARIANT","BARE_EXISTING","MISSING_COLON","EMPTY_OPERAND")
class DebugInputOptionFailure(ValueError):
    def __init__(self,projection):
        super().__init__("EXACT_PRODUCT_INPUT_OPTION_SHAPE")
        self.input_option_profile=projection
# Failure-only projection. No path/operand/name is emitted or opened, and
# no new operand is admitted. Existing generic grammar is still authoritative.
OPERAND_ROLES=("DEFAULTLIB","NODEFAULTLIB","WHOLEARCHIVE")
OPERAND_SHAPES=("BARE_SIMPLE_NO_SUFFIX","BARE_SIMPLE_OTHER_SUFFIX","BARE_RESERVED_DEVICE","DRIVE_FORWARD_SLASH","DRIVE_RELATIVE","DRIVE_DOT_OR_TRAILING_ALIAS","DRIVE_LEXICAL_REJECTED","DRIVE_CANONICAL_OTHER_SUFFIX","UNC_OR_DEVICE","RELATIVE_PATH","QUOTED_CONTROL_OR_NONASCII","OTHER_LEAF")
CRT_ROLES=("LIBCMT","MSVCRT","LIBCMTD","MSVCRTD")
# Exact observed lower-case value (ordinal39) only; not a generic extension rule.
# Microsoft /DEFAULTLIB searches a library; no claim that arbitrary suffixless
# library names work. Actual argv is never rewritten, even in replay.
DEFAULT_FILE="windows-0111-product-argv-actual-53073242749.json"
DEFAULT_WITNESS_SHA="21b13f2eff41944402cbf24165f012c0e272ee9b1f3ab74b5682a4788899db7b"
DEFAULT_CRT_META={"bytes":8163522,"sha256":"e61d5927b64d5448675b403b3cb43c33ae737237408cc18a8944da3d27b8acdb"}
DEFAULT_CRT_ROLE="MSVC_MSVCRT_SEARCHED_DEFAULT"
# Exact actual first returned product response 53111474564: one malformed
# DEFAULTLIB row, already direct-held ordinary drive absolute .lib. The
# selected operand must still resolve to this plan's exact held CRT role;
# the finite historical observation does not name or identify its bytes.
DEFAULT_RSP_WITNESS="windows-0111-product-rsp-defaultlib-actual-53111474564.json"
DEFAULT_RSP_SHA256="4dd8e37242e33fe863c87deba58d5d9126334a7c6584514adc5fe0ce74f0992c"
def default_rsp_basis():
    raw=(HERE/DEFAULT_RSP_WITNESS).read_bytes()
    need(len(raw)==2134 and sha(raw)==DEFAULT_RSP_SHA256,"EXACT_RECOVERED_DEFAULT_CRT")
    r=json.loads(raw);p=r["proxy"];g=p["failure"]["rspFailureProfile"]
    need(raw==body(r)+b"\n" and r["runId"]==p["runId"]==53111474564 and r["runAttempt"]==p["runAttempt"]==1 and
         r["recipe"]==p["recipe"]=="3b0566addaff338807430f84155cf6b440ff9441" and r["tree"]==p["tree"]=="dac0cf74f7cba7aa3c72cd7dbe4d674b9ad4e55c" and
         r["releaseAuthorized"] is p["releaseAuthorized"] is False and g["status"]=="LEXICAL_CENSUS" and g["rowCount"]==46 and g["invalidCount"]==1 and
         g["optionCounts"]["DEFAULTLIB"]==g["malformedOptionCounts"]["DEFAULTLIB"]==g["checkCounts"]["OPTION"]==1 and
         g["firstMalformed"]==[{"ordinal":1,"option":"DEFAULTLIB","shape":"DRIVE_ABSOLUTE","suffix":".lib","match":"DIRECT_EXACT","checks":["OPTION"],"characterCount":99}],
         "EXACT_RECOVERED_DEFAULT_CRT")
    return DEFAULT_CRT_ROLE

# Exact actual ordered direct registry import dependencies, not Cargo registry
# directory admission or a general source/linked/rights claim.
REGISTRY_BASIS_SHA="2a0f7ee76bb760e0ed5b88db1db1cb752aef4aa9c101d0e0382c2e6bb60dfce9"
REGISTRY_BASIS_FILE="windows-0111-product-search-actual-53087050122.json"
REGISTRY_SEARCH_SHA="1bcd85f525b82b76ed7e1b002bf095d5a573e443a2b939783cbe976df3271b62"
REGISTRY_ROLES=("registry-windows-msvc-052","registry-windows-msvc-053")
REGISTRY_BUILD_META={"bytes":198,"sha256":"6d40bd2c0ed4cbea5126dfcd89d72f229c7d986540cbf0dc34acc1017f1de20f"}

def exact_default_token(a):
    role,colon,value=input_option(a)
    return role=="DEFAULTLIB" and colon==":" and value=="msvcrt"
def default_basis():
    raw=(HERE/DEFAULT_FILE).read_bytes();need(len(raw)==1724 and sha(raw)==DEFAULT_WITNESS_SHA,"EXACT_DEFAULT_CRT_WITNESS")
    row=json.loads(raw);c=row["child"]
    need(raw==body(row)+b"\n" and c["runId"]==53073242749 and c["runAttempt"]==1 and c["recipeHead"]=="d6d9502ad59c3adc60b39bf2f3da0c1c6d1156f6" and c["recipeTree"]=="bd9ca414b21feb8cbea26ffd9fa2137aad9bccb2" and c["linkerSha256"]==F["LINKER"]["sha256"] and c["status"]=="KNOWN_OPERAND_GRAMMAR_REFUSED" and c["inputOperandProfile"]=={"argumentCount":65,"invalidCount":1,"byRole":{"DEFAULTLIB":1,"NODEFAULTLIB":0,"WHOLEARCHIVE":0},"invalidRows":[{"ordinal":39,"role":"DEFAULTLIB","shape":"BARE_SIMPLE_NO_SUFFIX","utf8Length":6,"sha256":sha(b"msvcrt"),"crtRole":"MSVCRT"}]} and c["productRootLinkInvoked"] is False and row["rootOutputAbsent"] is True,"EXACT_DEFAULT_CRT_DIAGNOSTIC_ONLY")
    tiny=(HERE/"windows-0111-tiny-fullpath-actual-pass-52907964478.json").read_bytes()
    need(sha(tiny)==P["APPROVED_TINY_ACTUAL_SHA256"],"EXACT_DEFAULT_CRT_PRIOR_TINY")
    t=json.loads(tiny);need(t["runId"]==52907964478 and t["observations"]["msvcrt.lib"]=={"size":DEFAULT_CRT_META["bytes"],"sha256":DEFAULT_CRT_META["sha256"]},"EXACT_DEFAULT_CRT_PRIOR_BYTES")
    return DEFAULT_CRT_ROLE

def default_library_path(plan,roots):
    need(plan.get("searchedDefaultLibrary")==DEFAULT_CRT_ROLE and "msvc-lib" in roots,"EXACT_DEFAULT_CRT_ROLE")
    return str(path(roots["msvc-lib"])/"msvcrt.lib")
def default_library_metadata(plan,roots,held,deadline):
    n=default_library_path(plan,roots);need(n in held,"EXACT_PREHELD_DEFAULT_CRT")
    row=held_meta(held[n],n,F["MAX_FILE"],deadline)
    need(row["meta"]==DEFAULT_CRT_META,"EXACT_CURRENT_DEFAULT_CRT_BYTES")
    return {"role":DEFAULT_CRT_ROLE,"pathSha256":sha(n.encode("utf-8")),**row}

def default_search_scope(plan,roots,names,probe):
    # Probe only two fixed safe leaf names in the actual held search directories;
    # caller performs ordinary lstat (no foreign opens). No extension inference.
    wanted=default_library_path(plan,roots)
    need(type(names) in (dict,set) and 0<len(names)<=256 and wanted==str(path(wanted)) and roots["msvc-lib"] in names,"EXACT_DEFAULT_CRT_SEARCH_ROOT")
    for root in names:
        p=path(root)
        for leaf in ("msvcrt","msvcrt.lib"):
            n=str(p/leaf);need(probe(n) is (n==wanted),"EXACT_DEFAULT_CRT_SEARCH_COLLISION")
    return wanted
class DebugInputOperandFailure(ValueError):
    def __init__(self,projection):
        super().__init__("EXACT_PRODUCT_INPUT_OPERAND_GRAMMAR")
        self.input_operand_profile=projection
def operand_shape(value):
    if any(ord(c)<32 or ord(c)>126 or c=='"' for c in value):
        return "QUOTED_CONTROL_OR_NONASCII"
    if value.startswith(("\\\\","//")):return "UNC_OR_DEVICE"
    if re.match(r"^[A-Za-z]:",value):
        if "/" in value:return "DRIVE_FORWARD_SLASH"
        if not value[2:].startswith("\\"):return "DRIVE_RELATIVE"
        parts=value[3:].split("\\")
        if any(not p or p in (".","..") or p[-1] in ". " for p in parts):return "DRIVE_DOT_OR_TRAILING_ALIAS"
        try:P["path"](value)
        except ValueError:return "DRIVE_LEXICAL_REJECTED"
        return "DRIVE_CANONICAL_OTHER_SUFFIX"
    if "/" in value or "\\" in value:return "RELATIVE_PATH"
    if re.fullmatch(r"[A-Za-z0-9_+.-]{1,180}",value):
        stem=value.split(".",1)[0].upper()
        if stem in {"CON","PRN","AUX","NUL","CLOCK$","CONIN$","CONOUT$"} or re.fullmatch(r"(?:COM|LPT)[1-9]",stem):return "BARE_RESERVED_DEVICE"
        return "BARE_SIMPLE_OTHER_SUFFIX" if "." in value else "BARE_SIMPLE_NO_SUFFIX"
    return "OTHER_LEAF"
def operand_diagnostics(expanded,*,product_default=False):
    counts=dict.fromkeys(OPERAND_ROLES,0);rows=[]
    for i,arg in enumerate(expanded):
        role,colon,value=input_option(arg)
        if role not in OPERAND_ROLES or not colon or not value or (product_default and exact_default_token(arg)):continue
        try:P["allowed_input_operand"](value)
        except ValueError:
            counts[role]+=1
            if len(rows)<4:
                raw=value.encode("utf-8","surrogatepass");upper=value.upper() if value.isascii() else ""
                crt=next((r for r in CRT_ROLES if upper in (r,r+".LIB")),"NONE")
                rows.append({"ordinal":i,"role":role,"shape":operand_shape(value),"utf8Length":len(raw),"sha256":sha(raw),"crtRole":crt})
    if rows:raise DebugInputOperandFailure({"argumentCount":len(expanded),"invalidCount":sum(counts.values()),"byRole":counts,"invalidRows":rows})
def input_option(a):
    prefix,colon,operand=a.partition(":")
    role=prefix[1:].upper() if prefix.startswith("/") and prefix.isascii() else ""
    return (role,colon,operand) if role in INPUT_OPTION_ROLES else (None,"","")
def input_options(expanded,*,product_default=False):
    """Validate known fixed prefixes; no operand is opened, logged or changed.
    The validation copy only changes ASCII option-name case. The original
    ordered token is restored exactly in both output argument projections."""
    need(type(expanded) is list and len(expanded)<=P["MAX_ARGS"],"EXACT_INPUT_OPTION_ARG_BOUND")
    counts={r:dict.fromkeys(INPUT_OPTION_SHAPES,0) for r in INPUT_OPTION_ROLES}
    canonical=list(expanded);replacements={};bad=[]
    for i,a in enumerate(expanded):
        role,colon,operand=input_option(a)
        if role is None:continue
        name="/"+role
        if not colon:shape="BARE_EXISTING" if role=="NODEFAULTLIB" else "MISSING_COLON"
        elif not operand:shape="EMPTY_OPERAND"
        else:shape="UPPER" if a.startswith(name+":") else "CASE_VARIANT"
        counts[role][shape]+=1
        if shape in ("MISSING_COLON","EMPTY_OPERAND"):
            bad.append({"ordinal":i,"role":role,"shape":shape})
        elif shape=="CASE_VARIANT":
            canonical[i]=name+":"+operand
            replacements[i]=(canonical[i],a)
    if bad:
        raise DebugInputOptionFailure({"argumentCount":len(expanded),"roles":counts,"firstMalformed":bad[0]})
    if product_default:
        count=sum(exact_default_token(a) for a in expanded)
        need(count<=1,"EXACT_SINGLE_DEFAULT_CRT_TOKEN")
        if count:default_basis()
    operand_diagnostics(expanded,product_default=product_default) # historical default unchanged
    return canonical,replacements
class DebugProfileFailure(ValueError):
    def __init__(self,code,projection):
        super().__init__(code)
        self.debug_profile=projection
def debugger_candidates(expanded,rust_sysroot,out):
    # Lexical only. No path from an unrecognized operand is opened.
    root=path(rust_sysroot)/"lib"/"rustlib"/"etc";output=path(out)
    sysnames={str(root/n):role for n,role in zip(NATVIS,DEBUG_ROLES)}
    input_options(expanded,product_default=True) # exact V2 witness only
    definition=[value for a in expanded for role,colon,value in (input_option(a),) if role=="DEF" and colon]
    generated={}
    if len(definition)==1:
        try:
            d=path(definition[0]);parent=d.parent
            # lib.def is always emitted for this MSVC cdylib; symbols.o is
            # conditional in add_linked_symbol_object. If present as a direct
            # operand it must share the exact compiler-owned root directory.
            symbols=[a for a in expanded if a.lower().endswith("\\symbols.o") and not a.startswith("/")]
            if d.name=="lib.def" and str(parent.parent)==str(output.parent) and re.fullmatch(r"rustc[A-Za-z0-9]{6}",parent.name) and (not symbols or symbols==[str(parent/"symbols.o")]):
                generated={str(parent/f"nsh_platform_windows-{i}.natvis"):row[3] for i,row in enumerate(DEPENDENCY_VISUALIZERS)}
        except ValueError:pass
    known=sysnames|generated
    result={};roles=[];count=0;unknown=0;duplicates=0;sequence=[]
    debug_count=brepro=alt_default=alt_producer=alt_other=0
    for a in expanded:
        u=a.upper()
        if u=="/DEBUG":debug_count+=1;sequence.append("DEBUG")
        elif u.startswith("/PDBALTPATH:"):
            code="ALT_DEFAULT" if a==PDBALT[0] else "ALT_PRODUCER" if a==PDBALT[1] else "ALT_OTHER"
            alt_default+=code=="ALT_DEFAULT";alt_producer+=code=="ALT_PRODUCER";alt_other+=code=="ALT_OTHER";sequence.append(code)
        elif u=="/BREPRO":brepro+=1;sequence.append("BREPRO")
        elif u.startswith("/NATVIS:"):
            count+=1;n=a.split(":",1)[1];role=known.get(n)
            if role is None:unknown+=1;sequence.append("NATVIS_OTHER");continue
            roles.append(role);sequence.append(role)
            if n in result:duplicates+=1
            result[n]=role
    projection={"debugCount":debug_count,"breproCount":brepro,"altDefaultCount":alt_default,"altProducerCount":alt_producer,"altOtherCount":alt_other,"natvisCount":count,"unknownNatvisCount":unknown,"duplicateNatvisCount":duplicates,"definitionAnchor":bool(generated),"orderedRoles":sequence[:24]}
    def require(ok,code):
        if not ok:raise DebugProfileFailure(code,projection)
    require(debug_count==brepro==alt_default==alt_producer==1 and alt_other==0 and count==7 and unknown==duplicates==0 and set(roles)==set(PRODUCT_DEBUG_ROLES),"EXACT_PROFILE_DEBUG_FLAGS")
    require(set(roles[:4])==set(DEBUG_ROLES) and tuple(roles[4:])==PRODUCT_DEBUG_ROLES[4:] and sequence==["DEBUG","ALT_DEFAULT",*roles,"ALT_PRODUCER","BREPRO"],"EXACT_PROFILE_DEBUG_ORDER")
    return result

PDBALT=("/PDBALTPATH:%_PDB%","/PDBALTPATH:nsh_platform_windows.pdb")
FILE_ROLES=("dll","map","rsp","implib","exp","pdb")
CAPS={"dll":128<<20,"map":64<<20,"rsp":16<<20,"implib":128<<20,"exp":128<<20,"pdb":512<<20}
BARE_SUFFIXES=frozenset((".obj",".o",".lib",".rlib"))
ADMITTED=False
# Verified stable runtime r4 output allowlist is historical basis only. The
# current 0.11.1 observer does not stage or export debug sidecars. A future
# release must separately prove its exact new allowlist, rights and relink.
RUNTIME_R4_BASIS={"releaseId":502555649,"zipBytes":20036722,"zipSha256":"d3f329a1c28baa20de07249b0361a8197d1d30e8db6f438f3d57cd163b377a56","memberCount":859,"noticeCount":849,"recipe":"490c58c3fc9d7147eb9223cd81ac7964358b586c","packageRecipeBlob":"052e78918b74fedad92999f7ed2060969e4e076b","headerRecipeBlob":"528a763037f71bb386f3ccf121d181e9c1f33dd6","bomSha256":"9a925a02ca9698c19e4bdf67ac0d16077f4ccf60fc0c5afb5e3d4fcd7ddd4580","receiptSha256":"0f827804333f302983a21a51c422451fb896e71cc541132d25fe7f4627c9dedc","provenanceBytes":151321,"provenanceSha256":"cbef81cb91cdafda070c1644204af695901602e51b6dff690dd62f7d1c7747aa","dllBytes":46072832,"dllSha256":"3b7f2b15119c31e150b0bcbd539cfbb221d8f823573b5216b7707f1c67c492dc"}
def output_policy():
    return {"schema":2,"scope":"DORMANT_RUNTIME_DLL_OBSERVATION_WITH_GENERATED_DEBUG_SIDECAR_EVIDENCE","historicalRuntimePackage":RUNTIME_R4_BASIS.copy(),"mandatoryRawEquality":["dll","rsp"],"observedEachRawRole":list(FILE_ROLES),"generatedDebugOutputsNotAdmittedAsInputs":["pdb","exp"],"shippingAllowlistCurrentVerified":False,"debugSidecarsSemanticEquivalenceVerified":False,"allOutputReproducibilityVerified":False,"actualProductAuthorized":False,"retentionAuthorized":False,"rightsApproved":False,"releaseAuthorized":False}
def need(ok,reason):
    if not ok:raise ValueError(reason)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def body(row):return json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def exact_source(name,pin):
    p=HERE/name;need(sha(p.read_bytes())==pin,"EXACT_DEBUG_DEPENDENCY")
    return runpy.run_path(str(p))
P=exact_source("windows-0111-product-fullpath-replay-plan.py",PLAN_SHA)
F=P["F"]
I=exact_source("windows_0111_product_debug_identity.py",IDENTITY_SHA)
B=exact_source("windows-0111-product-search-diagnostic.py",REGISTRY_SEARCH_SHA)
def registry_specs():
    need(tuple(x[0] for x in B["REGISTRY"])==REGISTRY_ROLES,"EXACT_REGISTRY_ROLE_PINS")
    return {v[0]:{"leaf":v[5],"archiveMeta":{"bytes":v[3],"sha256":v[4]},"buildMeta":REGISTRY_BUILD_META.copy(),"libraryMeta":{"bytes":v[6],"sha256":v[7]}} for v in B["REGISTRY"]}
def registry_basis():
    raw=(HERE/REGISTRY_BASIS_FILE).read_bytes();need(len(raw)==5461 and sha(raw)==REGISTRY_BASIS_SHA,"EXACT_ACTUAL_REGISTRY_PROBE")
    row=json.loads(raw);c=row["child"];q=c["searchProfile"]
    need(raw==body(row)+b"\n" and row["schema"]==c["schema"]==2 and c["runId"]==53087050122 and c["runAttempt"]==1 and c["recipeHead"]=="279ca124d8e3dbd7df8a41b170c1f87723fa23c1" and c["recipeTree"]=="7615d9dd2165bc25100beb8084461931a48c3912" and c["linkerSha256"]==F["LINKER"]["sha256"] and c["currentV2KnownInputOptionsPassed"] is True and c["productRootLinkInvoked"] is False and row["rootOutputAbsent"] is True and B["validate"](q),"EXACT_ACTUAL_REGISTRY_PROBE_BINDING")
    need(q["currentSearchPassed"] is False and q["hypotheticalKnownRegistrySearchPassed"] is q["physicalCoverageComplete"] is True and tuple(x["role"] for x in q["rows"] if not x["currentAccepted"])==REGISTRY_ROLES and all(x["physical"]=="HELD_EXACT" for x in q["rows"]) and all(x["occurrences"]==1 and x["sourceArchiveMatched"] is x["extractedLibraryMatched"] is True for x in q["registryMaterials"]) and q["directScope"]["byRole"]["OTHER"]==0 and all(q["directScope"]["byRole"][role]==1 for role in REGISTRY_ROLES) and q["crt"]["coverageComplete"] is q["crt"]["expectedBytesMatched"] is True and q["crt"]["competingObjects"]==q["crt"]["probeErrors"]==0,"EXACT_ACTUAL_REGISTRY_ROLE_WITNESS")
    return registry_specs()
def registry_graph_basis(graph):
    # Existing B builds only these two exact source identities from verified
    # same-run normal archive/lock graph. No user or machine path is used here.
    need(tuple(B["expected_registry"](r"C:\graph-only",graph))==REGISTRY_ROLES,"EXACT_CURRENT_REGISTRY_GRAPH")
    return True

def registry_materials(expanded,plan,home,graph):
    registry_basis();registry_graph_basis(graph);materials=B["expected_registry"](home,graph)
    specs=registry_specs();registry=path(home)/"registry"
    selected=[]
    for a in expanded:
        role,colon,value=input_option(a)
        if role=="LIBPATH" and colon and path(value).is_relative_to(registry):selected.append(value)
    need(selected==[materials[role]["root"] for role in REGISTRY_ROLES],"EXACT_ORDERED_REGISTRY_LIBPATH")
    actual=[n for n in plan["explicitInputs"] if path(n).is_relative_to(registry)]
    need(set(actual)=={m["library"] for m in materials.values()} and len(actual)==2,"EXACT_REGISTRY_DIRECT_SCOPE")
    for role,m in materials.items():
        n=m["library"];need(expanded.count(n)==1 and plan["firstExpandedProjection"].count(n)==plan["secondArgs"].count(n)==1,"EXACT_SINGLE_REGISTRY_DIRECT_ARG")
        m["buildSource"]=str(path(m["root"]).parent/"build.rs");m["buildMeta"]=specs[role]["buildMeta"]
    return materials

def registry_roots(base,materials):
    need(set(base).isdisjoint(REGISTRY_ROLES) and tuple(materials)==REGISTRY_ROLES,"EXACT_REGISTRY_ROOT_ROLES")
    roots={**base,**{role:m["root"] for role,m in materials.items()}};placed=list(map(path,roots.values()))
    need(all(a!=b and not a.is_relative_to(b) and not b.is_relative_to(a) for i,a in enumerate(placed) for b in placed[i+1:]),"EXACT_DISJOINT_REGISTRY_ROOTS")
    return roots

def registry_hold_projection(materials,direct,extra,dirs,dir_names,deadline):
    need(tuple(materials)==REGISTRY_ROLES and set(extra)=={m[k] for m in materials.values() for k in ("archive","buildSource")},"EXACT_REGISTRY_EXTRA_HOLDS")
    rows=[];specs=registry_specs()
    for role,m in materials.items():
        root=m["root"];name=m["library"];h=dirs[root];need(str(h["path"])==root and type(h["identity"]) is tuple and len(h["identity"])==6,"EXACT_REGISTRY_HELD_DIRECTORY")
        need(dir_names(root)==[specs[role]["leaf"]],"EXACT_REGISTRY_LIB_DIRECTORY_CLOSURE")
        q={"role":role,"rootPathSha256":sha(root.encode("utf-8")),"rootIdentitySha256":sha(body(list(h["identity"])))}
        for kind,key,meta,handles in (("sourceArchive","archive","archiveMeta",extra),("buildSource","buildSource","buildMeta",extra),("importLibrary","library","libraryMeta",direct)):
            n=m[key];need(n in handles,"EXACT_REGISTRY_HELD_MATERIAL")
            observed=held_meta(handles[n],n,F["MAX_FILE"],deadline);need(observed["meta"]==specs[role][meta]==m[meta],"EXACT_REGISTRY_CURRENT_MATERIAL_BYTES")
            q[kind]={"pathSha256":sha(n.encode("utf-8")),**observed}
        rows.append(q)
    physical_roles_disjoint(direct,extra,{m["root"]:dirs[m["root"]] for m in materials.values()})
    return rows

def path(n):
    p=P["path"](n);need(str(p)==n,"EXACT_DEBUG_CANONICAL_LEXICAL")
    return p
def basis(raw):
    need(type(raw) is bytes and len(raw)==11859 and sha(raw)==TINY_SHA,"EXACT_ACTUAL_DEBUG_FIXTURE")
    r=json.loads(raw);need(raw==body(r)+b"\n","EXACT_TINY_CANONICAL")
    need(r["runId"]==53030199545 and r["runAttempt"]==1 and r["recipeHead"]=="f09f384ee69c52b97b496f357c2e9a581643bfff" and r["recipeTree"]=="a0d9b9c0d7e3c92053b0d291473b3b2242bd10b7","EXACT_TINY_RUN")
    need(r["actualFixtureComplete"] is True and all(r[k] is False for k in ("actualProductProofVerified","productInputsUsed","productReplayQualified","releaseAuthorized","publicationAllowed","rightsApproved")),"TINY_OBSERVATION_ONLY")
    need(r["recoveredDebuggerRoles"]==list(DEBUG_ROLES) and r["recoveredDirectRoles"]==["FIXTURE_DEF","FIXTURE_OBJ"],"TINY_TYPED_ROLES")
    a,b=(r["jobs"][k] for k in ("first","second"))
    need(all(j["job"]["rootExitCode"]==0 and j["job"]["controlledAuxiliaryDrain"] is True and j["job"]["naturalDrain"] is False and j["job"]["jobActive"]==0 and j["job"]["jobTotal"]==3 and set(j["outputs"])==set(FILE_ROLES) and j["job"]["controlledAuxiliaryProof"]["preOutput"]==j["job"]["controlledAuxiliaryProof"]["postOutput"]==j["outputs"] for j in (a,b)),"TINY_BOTH_CONTROLLED_LINKS")
    need({k:a["outputs"][k]==b["outputs"][k] for k in FILE_ROLES}==dict.fromkeys(FILE_ROLES,True)|{"pdb":False,"exp":False},"TINY_RAW_EQUALITY")
    o=r["observation"];need(o["dllBytesEqual"] is o["identityEqual"] is o["reproEqual"] is True and o["pdbBytesEqual"] is False and all(o[k]["pdbMatchesCodeview"] is True for k in ("first","second")),"TINY_PDB_PAIR")
    return r
def held_meta(h,n,cap,deadline):
    need(type(h) is dict and str(h["path"])==n and type(h["identity"]) is tuple and len(h["identity"])==6 and all(type(i) is int and i>=0 for i in h["identity"]) and F["valid_meta"](h["meta"],cap) and h["identity"][3]==h["meta"]["bytes"],"EXACT_DEBUG_HELD_OBJECT")
    P["stream"](h["chunks"],h["meta"],deadline)
    return {"meta":h["meta"].copy(),"identitySha256":sha(body(list(h["identity"])))}
def physical_roles_disjoint(*groups):
    """Exact volume/file-index roles, not full metadata hash (which could
    differ on a changed same-file object). Caller excludes deliberate direct
    and recovered handles of the same exact input from duplicate groups."""
    seen=set()
    for group in groups:
        need(type(group) is dict,"EXACT_PHYSICAL_ROLE_GROUP")
        for h in group.values():
            identity=h["identity"]
            need(type(identity) is tuple and len(identity)==6 and all(type(i) is int and i>=0 for i in identity),"EXACT_PHYSICAL_ROLE_IDENTITY")
            key=identity[:3];need(key not in seen,"EXACT_DISTINCT_PHYSICAL_ROLES");seen.add(key)
    return True
def debugger_holds(rust_sysroot,held,*,deadline,product_paths=None):
    """Caller must obtain sysroot from exact current held rustc and retain these
    exact selected independent no-follow/no-delete file and ancestor handles. No discovery
    or opening is done here; prior run physical identities are not reused."""
    root=path(rust_sysroot)/"lib"/"rustlib"/"etc"
    names=[str(root/n) for n in NATVIS];roles=dict(zip(names,DEBUG_ROLES)) if product_paths is None else product_paths
    names=list(roles);need(type(held) is dict and set(held)==set(names),"EXACT_DEBUGGER_INPUT_SET")
    b=basis((HERE/TINY_FILE).read_bytes())["debuggerInputs"]
    result={}
    expected={role:{k:b[leaf][k] for k in ("bytes","sha256")} for role,leaf in zip(DEBUG_ROLES,NATVIS)} | {x[3]:{"bytes":x[4],"sha256":x[5]} for x in DEPENDENCY_VISUALIZERS}
    for n in names:
        m=held_meta(held[n],n,1<<20,deadline)
        need(m["meta"]==expected[roles[n]],"EXACT_CURRENT_NATVIS_BYTES")
        result[n]=m
    physical_roles_disjoint(held)
    return result
def debug_plan(expanded,work,target,out,mapfile,env,rust_sysroot,debugger,*,product=False):
    """Plan v2 rejects unproved flags and keeps original token ordering. Native
    activation is deliberately separate; this method cannot confer authority."""
    P["response_bytes"](expanded)
    root=path(rust_sysroot)/"lib"/"rustlib"/"etc";roles=debugger_candidates(expanded,rust_sysroot,out) if product else dict(zip([str(root/n) for n in NATVIS],DEBUG_ROLES));expected=list(roles)
    need(type(debugger) is dict and list(debugger)==expected,"ORDERED_EXACT_DEBUGGER_HOLDS")
    witness=basis((HERE/TINY_FILE).read_bytes())["debuggerInputs"]
    meta_by_role={role:{k:witness[leaf][k] for k in ("bytes","sha256")} for role,leaf in zip(DEBUG_ROLES,NATVIS)} | {x[3]:{"bytes":x[4],"sha256":x[5]} for x in DEPENDENCY_VISUALIZERS}
    need(all(type(debugger[n]) is dict and set(debugger[n])=={"meta","identitySha256"} and debugger[n]["meta"]==meta_by_role[roles[n]] and F["HEX"].fullmatch(debugger[n]["identitySha256"]) for n in expected) and len({r["identitySha256"] for r in debugger.values()})==len(expected),"EXACT_DEBUGGER_BOUND_PROJECTION")
    values=[];alts=[];plain=[];insert=[];debug_count=0;debug_sequence=[];searched_default=None
    for a in expanded:
        upper=a.upper()
        if upper=="/DEBUG":
            debug_count+=1;debug_sequence.append("/DEBUG");insert.append((len(plain),a))
        elif product and exact_default_token(a):
            need(searched_default is None,"EXACT_SINGLE_DEFAULT_CRT_TOKEN")
            searched_default=default_basis();insert.append((len(plain),a))
        elif upper.startswith("/NATVIS:"):
            n=a.split(":",1)[1];path(n);values.append(n);debug_sequence.append("/NATVIS:"+n);insert.append((len(plain),a))
        elif upper.startswith("/PDBALTPATH:"):
            need(a in PDBALT,"EXACT_PDB_ALT_LITERAL");alts.append(a);debug_sequence.append(a)
            if a==PDBALT[0]:insert.append((len(plain),a))
            else:plain.append(a)
        else:
            need(upper!="/DEBUG:NONE","NO_CONFLICTING_DEBUG_MODE")
            if upper=="/BREPRO":debug_sequence.append("/BREPRO")
            plain.append(a)
    need(debug_count==1 and values==expected and alts==list(PDBALT) and sum(a.upper()=="/BREPRO" for a in expanded)==1,"EXACT_PROFILE_DEBUG_FLAGS")
    need(debug_sequence==["/DEBUG",PDBALT[0],*("/NATVIS:"+n for n in expected),PDBALT[1],"/BREPRO"],"EXACT_PROFILE_DEBUG_ORDER")    # Generic plan still validates all unchanged common flags/paths.
    validated,replacements=input_options(plain) if product else (plain,{})
    base=P["plan"](validated,work,target,out,mapfile,env)
    definition_args=[value for a in plain for role,colon,value in (input_option(a),) if role=="DEF" and colon] if product else [a[5:] for a in plain if a.startswith("/DEF:")]
    need(len(definition_args)==1 and sum(a.startswith("/IMPLIB:") for a in plain)==1,"EXACT_DEF_IMPLIB_FLAGS")
    definition=definition_args[0]
    need(path(definition).suffix.lower()==".def","EXACT_DEFINITION")
    need(all(path(n).suffix.lower() in BARE_SUFFIXES|{".def",".exp"} for n in base["explicitInputs"]) and base["explicitInputs"].count(definition)==1,"EXACT_PRODUCT_LINKED_INPUT_SUFFIX")
    for n in base["explicitInputs"]:
        if path(n).suffix.lower() in (".obj",".o",".def",".exp"):
            need(sum(a==n or (input_option(a)[0] in ("DEF","DEFAULTLIB","NODEFAULTLIB","WHOLEARCHIVE") if product else a.partition(":")[0] in ("/DEF","/DEFAULTLIB","/NODEFAULTLIB","/WHOLEARCHIVE")) and a.partition(":")[2]==n for a in plain)==1,"EXACT_SINGLE_DIRECT_NONARCHIVE")
    first=list(base["firstExpandedProjection"]);second=list(base["secondArgs"])
    # Generic validation rewrites only three exact output flags; each known
    # input option is positional and untouched apart from the copy above.
    need(len(first)==len(second)==len(plain)+1,"EXACT_PRODUCT_OPTION_POSITIONAL_PLAN")
    for i,(normalized,original) in replacements.items():
        need(first[i]==second[i]==normalized,"EXACT_PRODUCT_OPTION_RESTORE")
        first[i]=second[i]=original
    for index,a in reversed(insert):
        first.insert(index,a);second.insert(index,a)
    need(first==expanded+[base["firstExtraOption"]],"ORIGINAL_DEBUG_ORDER")
    output=path(out);out2=path(base["secondOutput"])
    expect_import=output.with_suffix(".dll.lib")
    need("/IMPLIB:"+str(expect_import) in plain,"EXACT_RUST_DLL_IMPLIB")
    def output_roles(dll,map_path,rsp,implib):
        return {"dll":str(dll),"map":map_path,"rsp":rsp,"implib":str(implib),"exp":str(implib.with_suffix(".exp")),"pdb":str(dll.with_suffix(".pdb"))}
    one=output_roles(output,mapfile,base["firstRsp"],expect_import)
    two=output_roles(out2,base["secondMap"],base["secondRsp"],out2.with_suffix(".dll.lib"))
    all_output=[*one.values(),*two.values(),base["secondResponsePath"]]
    need(len({path(n) for n in all_output})==13 and all(len(n)<260 for n in all_output),"EXACT_SIX_DISJOINT_OUTPUTS")
    need(not set(map(path,all_output))&set(map(path,[*base["explicitInputs"],*expected])),"NO_GENERATED_INPUT_COLLISION")
    need(set(base["firstOutputs"])==set(one.values())-set((one["exp"],one["pdb"])) and set(base["secondOutputs"])==set(two.values())-set((two["exp"],two["pdb"]))|{base["secondResponsePath"]},"EXACT_COMMON_OUTPUT_PLAN")
    return {"schema":2,"scope":"DORMANT_PRODUCT_DEBUG_OBSERVATION_PLAN","actualTinySha256":TINY_SHA,"firstExpandedProjection":first,"secondArgs":second,"secondResponse":P["response_bytes"](second),"firstExtraOption":base["firstExtraOption"],"secondResponsePath":base["secondResponsePath"],"debuggerInputs":expected,"debuggerRoles":roles,"explicitInputs":base["explicitInputs"],"searchedDefaultLibrary":searched_default,"definition":definition,"firstOutputs":one,"secondOutputs":two,"actualProductAuthorized":False,"releaseAuthorized":False}
# Failure-only lexical census; no path/open/resolve, original parser still sole
# admission. Only finite enums and counts leave this function (no names/hashes).
RSP_OPTIONS=("NATVIS","DEF","DEFAULTLIB","NODEFAULTLIB","WHOLEARCHIVE","LIBPATH","PDB","PDBALTPATH","OUT","IMPLIB","MAP","LINKREPROFULLPATHRSP")
RSP_SHAPES=("DRIVE_ABSOLUTE","DRIVE_FORWARD_SLASH","DRIVE_RELATIVE","EXTENDED","DEVICE","UNC","ROOT_RELATIVE","OPTION","RELATIVE")
RSP_CHECKS=("QUOTE","OPTION","LENGTH","DRIVE_FORM","CONTROL","FORBIDDEN_CHAR","EXTRA_COLON","DOT_SEGMENT","AMBIGUOUS_END","DEVICE_STEM","SUFFIX")
RSP_MATCHES=("DIRECT_EXACT","DEBUGGER_EXACT","OUTPUT_EXACT","DIRECT_CASE_ONLY","DEBUGGER_CASE_ONLY","OUTPUT_CASE_ONLY","OTHER")
RSP_SUFFIXES=(".obj",".o",".lib",".rlib",".def",".exp",".natvis",".res",".pdb",".dll",".map",".rsp")
RSP_REASONS=frozenset(("EXACT_TYPED_RSP_ENCODING","EXACT_TYPED_RSP_CONTROL","EXACT_TYPED_RSP_ROW_COUNT","EXACT_BOTH_REGISTRY_INPUT_ROLES","EXACT_SELECTED_INPUT_ROLES","EXACT_NONOVERLAPPING_INPUT_ROOTS","EXACT_DIRECT_PREHELD_SCOPE","EXACT_TYPED_RSP_QUOTE","EXACT_TYPED_NATVIS","EXACT_TYPED_DEF","EXACT_TYPED_BARE_INPUT","NO_OUTPUT_OR_ALIASED_INPUT","EXACT_RECOVERED_SELECTED_ROLE","EXACT_RECOVERED_REGISTRY_IMPORT","EXACT_TYPED_COMPLETE_INPUT_SCOPE","EXACT_BOTH_RECOVERED_REGISTRY_IMPORTS","EXACT_RECOVERED_DEFAULT_CRT","EXACT_DEBUG_CANONICAL_LEXICAL","noncanonical linker path","linker path segment alias","linker device alias"))
def rsp_failure_profile(raw,plan,direct,error,roots=None):
    import unicodedata
    reason=str(error) if str(error) in RSP_REASONS else "OTHER_VALIDATION"
    result={"reason":reason,"status":"DECODE_REFUSED","rowCount":0,"invalidCount":0,
            "optionCounts":dict.fromkeys((*RSP_OPTIONS,"BARE","OTHER"),0),
            "shapeCounts":dict.fromkeys(RSP_SHAPES,0),"malformedOptionCounts":dict.fromkeys((*RSP_OPTIONS,"BARE","OTHER"),0),"malformedShapeCounts":dict.fromkeys(RSP_SHAPES,0),"matchCounts":dict.fromkeys(RSP_MATCHES,0),"checkCounts":dict.fromkeys(RSP_CHECKS,0),"firstMalformed":[]}
    if type(raw) is not bytes or not 0<len(raw)<=F["MAX_RSP"] or not raw.startswith(b"\xff\xfe"):return result
    try:lines=raw[2:].decode("utf-16-le","strict").replace("\r\n","\n").split("\n")
    except UnicodeError:return result
    if lines and lines[-1]=="":lines.pop()
    if not 0<len(lines)<=F["MAX_ROWS"]:
        result["status"]="ROW_BOUND_REFUSED";return result
    result.update(status="LEXICAL_CENSUS",rowCount=len(lines))
    known={"DIRECT":set(direct),"DEBUGGER":set(plan["debuggerInputs"]),
           "OUTPUT":set(plan["firstOutputs"].values())|set(plan["secondOutputs"].values())|{plan["secondResponsePath"]}}
    folded={k:{v.casefold() for v in names} for k,names in known.items()}
    known_default=None
    if roots is not None and plan.get("searchedDefaultLibrary")==DEFAULT_CRT_ROLE:
        try:known_default=default_library_path(plan,roots)
        except ValueError:pass
    for ordinal,line in enumerate(lines):
        quoted=len(line)>=6 and line[0]==line[-1]=='"' and '"' not in line[1:-1]
        token=line[1:-1] if len(line)>=2 and line[0]==line[-1]=='"' else line
        operand=token;option="BARE"
        if token.startswith(("/","-")):
            key,colon,value=token[1:].partition(":")
            option=key.upper() if key.isascii() and key.upper() in RSP_OPTIONS else "OTHER"
            if colon:operand=value
        checks=[]
        if not quoted:checks.append("QUOTE")
        exact_default=option=="DEFAULTLIB" and token.startswith("/") and known_default is not None and operand==known_default and direct.get(operand)==DEFAULT_CRT_META
        if (option not in ("NATVIS","DEF","BARE") and not exact_default) or (option in ("NATVIS","DEF") and not token.startswith("/")):checks.append("OPTION")
        if not 4<=len(operand)<=32760:checks.append("LENGTH")
        if re.fullmatch(r"[A-Za-z]:\\[^\\]+(?:\\[^\\]+)*",operand) is None:checks.append("DRIVE_FORM")
        if any(ord(c)<32 or ord(c)==127 or unicodedata.category(c).startswith("C") for c in operand):checks.append("CONTROL")
        if any(c in '/"<>|?*' for c in operand):checks.append("FORBIDDEN_CHAR")
        if ":" in operand[2:]:checks.append("EXTRA_COLON")
        parts=operand[3:].split("\\")
        if any(v in (".","..") for v in parts):checks.append("DOT_SEGMENT")
        if any(v.endswith(("."," ")) and v not in (".","..") for v in parts):checks.append("AMBIGUOUS_END")
        if any(v.split(".",1)[0].upper() in {"CON","PRN","AUX","NUL","CLOCK$","CONIN$","CONOUT$"} or re.fullmatch(r"(?:COM|LPT)[1-9\u00b9\u00b2\u00b3]",v.split(".",1)[0].upper()) for v in parts):checks.append("DEVICE_STEM")
        if operand.startswith(("\\\\.\\","\\??\\")):shape="DEVICE"
        elif operand.startswith("\\\\?\\"):shape="EXTENDED"
        elif operand.startswith("\\\\"):shape="UNC"
        elif re.match(r"^[A-Za-z]:\\",operand):shape="DRIVE_ABSOLUTE"
        elif re.match(r"^[A-Za-z]:/",operand):shape="DRIVE_FORWARD_SLASH"
        elif re.match(r"^[A-Za-z]:",operand):shape="DRIVE_RELATIVE"
        elif operand.startswith("\\"):shape="ROOT_RELATIVE"
        elif operand.startswith(("/","-")):shape="OPTION"
        else:shape="RELATIVE"
        suffix=next((v for v in RSP_SUFFIXES if operand.casefold().endswith(v)),"OTHER")
        if ((option=="NATVIS" and suffix!=".natvis") or (option=="DEF" and suffix!=".def") or
            (option=="BARE" and suffix not in BARE_SUFFIXES and not (suffix==".exp" and operand in plan["explicitInputs"] and operand in direct))):checks.append("SUFFIX")
        match=next((k+"_EXACT" for k,v in known.items() if operand in v),"OTHER")
        if match=="OTHER":match=next((k+"_CASE_ONLY" for k,v in folded.items() if operand.casefold() in v),"OTHER")
        result["optionCounts"][option]+=1;result["shapeCounts"][shape]+=1;result["matchCounts"][match]+=1
        for check in checks:result["checkCounts"][check]+=1
        if checks:
            result["invalidCount"]+=1
            result["malformedOptionCounts"][option]+=1;result["malformedShapeCounts"][shape]+=1
            if len(result["firstMalformed"])<12:
                result["firstMalformed"].append({"ordinal":ordinal,"option":option,"shape":shape,"suffix":suffix,"match":match,"checks":checks,"characterCount":min(len(operand),32761)})
    return result

def typed_rsp(raw,plan,roots,direct):
    try:return _typed_rsp(raw,plan,roots,direct)
    except ValueError as error:
        # Diagnostics may never replace the actual strict rejection.
        try:error.rsp_failure_profile=rsp_failure_profile(raw,plan,direct,error,roots)
        except (ValueError,TypeError,KeyError,AttributeError):pass
        raise

def _typed_rsp(raw,plan,roots,direct):
    """Finite typed RSP projection; bare archives/objects keep exact ordered
    entries, including repeated exact archive occurrences; casefold aliases
    fail. No arbitrary path opening; future native owner obtains all handles."""
    need(type(raw) is bytes and 0<len(raw)<=F["MAX_RSP"] and raw.startswith(b"\xff\xfe"),"EXACT_TYPED_RSP_ENCODING")
    try:s=raw[2:].decode("utf-16-le","strict")
    except UnicodeError:raise ValueError("EXACT_TYPED_RSP_ENCODING") from None
    need("\0" not in s and "\r" not in s.replace("\r\n",""),"EXACT_TYPED_RSP_CONTROL")
    lines=s.replace("\r\n","\n").split("\n")
    if lines[-1]=="":lines.pop()
    need(6<=len(lines)<=F["MAX_ROWS"],"EXACT_TYPED_RSP_ROW_COUNT")
    extra=set(roots)&set(REGISTRY_ROLES)
    need(not extra or extra==set(REGISTRY_ROLES),"EXACT_BOTH_REGISTRY_INPUT_ROLES")
    allowed=F["ROLES"]|{"msvc-atlmfc-lib"}|extra
    need(type(roots) is dict and 0<len(roots)<=len(allowed) and set(roots)<=allowed,"EXACT_SELECTED_INPUT_ROLES")
    placed={k:path(v) for k,v in roots.items()}
    need(all(a!=b and not a.is_relative_to(b) and not b.is_relative_to(a) for i,a in enumerate(placed.values()) for b in list(placed.values())[i+1:]),"EXACT_NONOVERLAPPING_INPUT_ROOTS")
    debugger=plan["debuggerInputs"];definition=plan["definition"]
    expected=plan["explicitInputs"]
    need(type(direct) is dict and set(expected)<=set(direct) and bool(direct) and len(direct)<=P["MAX_FILES"] and all(F["valid_meta"](m,F["MAX_FILE"]) for m in direct.values()),"EXACT_DIRECT_PREHELD_SCOPE")
    blocked={path(n) for n in (*plan["firstOutputs"].values(),*plan["secondOutputs"].values(),plan["secondResponsePath"],*debugger)}
    wanted_default=None;default_seen=0
    if plan.get("searchedDefaultLibrary") is not None:
        need(default_rsp_basis()==DEFAULT_CRT_ROLE,"EXACT_RECOVERED_DEFAULT_CRT")
        wanted_default=default_library_path(plan,roots)
        need(direct.get(wanted_default)==DEFAULT_CRT_META,"EXACT_RECOVERED_DEFAULT_CRT")
    debugseen=[];defs=0;rows=[];names=[];spellings={}
    for line in lines:
        need(len(line)>=6 and line[0]==line[-1]=='"' and '"' not in line[1:-1],"EXACT_TYPED_RSP_QUOTE")
        t=line[1:-1]
        if t[:8].isascii() and t[:8].upper()=="/NATVIS:":
            n=t[8:];path(n);need(n in debugger and n not in debugseen,"EXACT_TYPED_NATVIS")
            debugseen.append(n);rows.append(("debugger",plan["debuggerRoles"][n],n));continue
        is_default=wanted_default is not None and t[:12].isascii() and t[:12].upper()=="/DEFAULTLIB:"
        if t[:5].isascii() and t[:5].upper()=="/DEF:":
            n=t[5:];need(n==definition and defs==0,"EXACT_TYPED_DEF");defs+=1
        elif is_default:
            n=t[12:];need(n==wanted_default and default_seen==0,"EXACT_RECOVERED_DEFAULT_CRT");default_seen+=1
        else:
            n=t;need(path(n).suffix.lower() in BARE_SUFFIXES or (path(n).suffix.lower()==".exp" and n in expected and n in direct),"EXACT_TYPED_BARE_INPUT")
            need(wanted_default is None or n!=wanted_default,"EXACT_RECOVERED_DEFAULT_CRT")
        q=path(n);need(q not in blocked and (q not in spellings or spellings[q]==n and q.suffix.lower() in (".lib",".rlib")),"NO_OUTPUT_OR_ALIASED_INPUT")
        spellings[q]=n
        roles=[k for k,r in placed.items() if q!=r and q.is_relative_to(r)]
        need(len(roles)==1,"EXACT_RECOVERED_SELECTED_ROLE")
        if is_default:need(roles[0]=="msvc-lib" and direct.get(n)==DEFAULT_CRT_META,"EXACT_RECOVERED_DEFAULT_CRT")
        if roles[0] in extra:
            spec=registry_specs()[roles[0]];wanted=str(path(roots[roles[0]])/spec["leaf"])
            need(n==wanted and n in expected and direct.get(n)==spec["libraryMeta"],"EXACT_RECOVERED_REGISTRY_IMPORT")
        names.append(n);rows.append(("linked",roles[0],n))
    need(debugseen==debugger and defs==1 and set(direct)<=set(names) and len(set(names))<=P["MAX_FILES"],"EXACT_TYPED_COMPLETE_INPUT_SCOPE")
    for role in extra:
        wanted=str(path(roots[role])/registry_specs()[role]["leaf"])
        need(wanted in names and direct.get(wanted)==registry_specs()[role]["libraryMeta"],"EXACT_BOTH_RECOVERED_REGISTRY_IMPORTS")
    if wanted_default is not None:
        candidates=[n for n in names if path(n).name.casefold() in ("msvcrt","msvcrt.lib")]
        need(default_seen==1 and candidates==[wanted_default] and direct.get(wanted_default)==DEFAULT_CRT_META,"EXACT_RECOVERED_DEFAULT_CRT")
    return rows
def implicit_recovered_case(name,canonical):
    path(name);path(canonical)
    ascii_fold=str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz")
    need(name.translate(ascii_fold)==canonical.translate(ascii_fold),"EXACT_IMPLICIT_RECOVERED_ASCII_CASE")

def observed_recovered_row(name,role,h,source_id,deadline,*,direct_preheld):
    """V2 only: raw first-RSP spelling and the physically held name differ
    at most by ASCII case for an implicit recovered file. The actual adapter
    F.held_identity has already checked the named chain, ordinary canonical
    file and final handle identity, and holds it no-write/no-delete.
    Historical run 53122587655 reached P.observed_row's exact-held predicate;
    the original individual failed conjunct was not retained. A local real
    ordinary Windows file reproduced the raw/canonical case-only refusal."""
    need(type(direct_preheld) is bool,"EXACT_RECOVERED_DIRECT_MARKER")
    canonical=str(h["path"])
    if canonical==name:return P["observed_row"](name,role,h,source_id,deadline)
    # Do not broaden direct input admission, Unicode folding or path aliases.
    # The raw lexical operand stays the row key, replay order and path digest.
    need(not direct_preheld,"EXACT_DIRECT_RECOVERED_SPELLING")
    implicit_recovered_case(name,canonical)
    row=P["observed_row"](canonical,role,h,source_id,deadline)
    # P validates full held stream/physical identity against the canonical
    # name. Preserve that identity hash, never rewrite the held handle path.
    return {**row,"pathSha256":sha(name.encode("utf-8"))}

@contextmanager
def held_typed_recovered(plan,raw,roots,direct_held,debugger_held,rust_sysroot,source_evidence,held_parents,held_file,*,deadline):
    """Caller supplies exact currently live held direct inputs and separately
    held debugger files. Implicit files are post-first observations only."""
    direct={n:h["meta"].copy() for n,h in direct_held.items()}
    rows=typed_rsp(raw,plan,roots,direct)
    debug=debugger_holds(rust_sysroot,debugger_held,deadline=deadline,product_paths=plan["debuggerRoles"])
    need(list(debug)==plan["debuggerInputs"],"EXACT_SEPARATE_DEBUGGER_HOLDS")
    linked=[(role,n) for kind,role,n in rows if kind=="linked"]
    unique={n:role for role,n in linked}
    need(set(source_evidence)<=set(unique),"EXACT_SOURCE_EVIDENCE_SCOPE")
    first_direct={n:held_meta(h,n,F["MAX_FILE"],deadline) for n,h in direct_held.items()}
    with held_parents(tuple(unique)),ExitStack() as stack:
        handles={};byname={};held_names={};total=0
        for n,role in unique.items():
            need(time.monotonic()<deadline,"EXACT_RECOVERED_HOLD_DEADLINE")
            h=stack.enter_context(held_file(n,roots[role],F["MAX_FILE"]))
            p=observed_recovered_row(n,role,h,source_evidence.get(n),deadline,direct_preheld=n in first_direct)
            if n in first_direct:
                need(held_meta(h,n,F["MAX_FILE"],deadline)==first_direct[n],"EXACT_DIRECT_RECOVERED_IDENTITY")
            total+=p["bytes"];need(total<=F["MAX_TOTAL"],"EXACT_RECOVERED_AGGREGATE")
            handles[n]=h;byname[n]=p;held_names[n]=str(h["path"])
        physical_roles_disjoint(handles,debugger_held)
        metadata=[{"ordinal":i,**byname[n]} for i,(_,n) in enumerate(linked)]
        frozen=body(metadata);state={"closed":False,"handles":dict(handles),"linkedRows":metadata,"debuggerRows":debug,"typedRows":list(rows),"firstRsp":F["meta"](raw),"firstImplicitPreheld":False}
        yield state
        need(state["closed"] is False and state["typedRows"]==rows and body(state["linkedRows"])==frozen and state["debuggerRows"]==debug and state["firstRsp"]==F["meta"](raw) and set(state["handles"])==set(handles) and all(state["handles"][n] is h for n,h in handles.items()),"EXACT_RECOVERED_STATE_CHANGED")
        for n,role in unique.items():
            need(str(handles[n]["path"])==held_names[n],"EXACT_RECOVERED_CANONICAL_NAME_CHANGED")
            need(observed_recovered_row(n,role,handles[n],source_evidence.get(n),deadline,direct_preheld=n in first_direct)==byname[n],"EXACT_RECOVERED_CLOSE_CHANGED")
        need(all(held_meta(h,n,F["MAX_FILE"],deadline)==first_direct[n] for n,h in direct_held.items()),"EXACT_DIRECT_CLOSE_CHANGED")
        need(debugger_holds(rust_sysroot,debugger_held,deadline=deadline,product_paths=plan["debuggerRoles"])==debug,"EXACT_DEBUGGER_CLOSE_CHANGED")
        physical_roles_disjoint(handles,debugger_held)
    state["closed"]=True;state["linkedRowsSha256"]=sha(frozen);state["handles"].clear()
def replay_arguments(plan,raw,roots,direct):
    rows=typed_rsp(raw,plan,roots,direct)
    # Preserve original argument order/options and search literals. Each typed
    # recovered direct input is independently bound exactly once; no appending
    # implicit inputs to an original link (would duplicate archive semantics).
    names=[n for k,_,n in rows if k=="linked"]
    need(all(n in names for n in plan["explicitInputs"]),"EXACT_RECOVERED_DIRECT_SET")
    args=list(plan["secondArgs"])
    for a in args:
        if P["LEAF"].fullmatch(a):
            need(len({n for n in names if path(n).name.casefold()==a.casefold()})==1,"EXACT_RESOLVED_BARE_ARCHIVE")
    need(P["response_bytes"](args)==plan["secondResponse"],"EXACT_REPLAY_FLAGS_ORDER")
    return args,rows
def compare_returned_rsp(plan,first,second,roots,direct):
    a=typed_rsp(first,plan,roots,direct);b=typed_rsp(second,plan,roots,direct)
    need(a==b,"EXACT_RECOVERED_ORDER")
    # Retain raw equality distinctly; conservative new plan requires it, not a
    # normalized byte comparison. Both lists independently parsed.
    need(first==second,"EXACT_RETURNED_RESPONSE_BYTES")
    return a
def output_snapshot(plan,phase,held,*,deadline):
    need(phase in ("first","second") and type(held) is dict and set(held)==set(FILE_ROLES),"EXACT_SIX_OUTPUT_HOLDS")
    names=plan[phase+"Outputs"]
    r={role:held_meta(held[role],names[role],CAPS[role],deadline) for role in FILE_ROLES}
    physical_roles_disjoint(held)
    return r
def close_output_projection(first_before,first_after,first_final,second_before,second_after,second_final):
    need(first_before==first_after==first_final and second_before==second_after==second_final,"OUTPUT_PRE_POST_FINAL_CHANGED")
    need(all(type(x) is dict and set(x)==set(FILE_ROLES) for x in (first_final,second_final)),"EXACT_SIX_OUTPUT_METADATA")
    for rows in (first_final,second_final):
        need(all(type(row) is dict and set(row)=={"meta","identitySha256"} and F["valid_meta"](row["meta"],CAPS[k]) and F["HEX"].fullmatch(row["identitySha256"]) for k,row in rows.items()),"EXACT_SIX_OUTPUT_META_SHAPE")
    need(len({r["identitySha256"] for rows in (first_final,second_final) for r in rows.values()})==12,"OUTPUT_CROSS_JOB_PHYSICAL_ALIAS")
    equal={k:first_final[k]["meta"]==second_final[k]["meta"] for k in FILE_ROLES}
    need(equal["dll"] and equal["rsp"],"MANDATORY_ROOT_DLL_RSP_RAW_DIGEST_EQUALITY")
    return {"schema":2,"scope":"HELD_SIX_OUTPUT_METADATA_OBSERVATION_ONLY","rawDigestEquality":equal,"allOutputDigestEqual":all(equal.values()),"first":first_final,"second":second_final,"fullRawByteEqualityVerified":False,"productReplayQualified":False,"rightsApproved":False,"publicationAllowed":False,"releaseAuthorized":False}

def compare_output_bytes(plan,first_held,second_held,first_snapshot,second_snapshot,*,deadline):
    """Exact unnormalized bytes while both sets of caller-held handles live.
    Native owner must retain/recheck snapshots around this entire comparison."""
    need(output_snapshot(plan,"first",first_held,deadline=deadline)==first_snapshot and output_snapshot(plan,"second",second_held,deadline=deadline)==second_snapshot,"EXACT_SIX_COMPARE_HANDLES")
    physical_roles_disjoint(first_held,second_held)
    equal={}
    for role in FILE_ROLES:
        a,b=first_held[role],second_held[role]
        ma,mb=first_snapshot[role],second_snapshot[role]
        need(held_meta(a,str(a["path"]),CAPS[role],deadline)==ma and held_meta(b,str(b["path"]),CAPS[role],deadline)==mb,"EXACT_COMPARE_HANDLE_BINDING")
        ha,hb=hashlib.sha256(),hashlib.sha256();na=nb=0;same=True
        la,lb=iter(a["chunks"]()),iter(b["chunks"]())
        while True:
            need(time.monotonic()<=deadline,"EXACT_OUTPUT_COMPARE_DEADLINE")
            x,y=next(la,None),next(lb,None)
            if x is None and y is None:break
            for chunk in (x,y):
                need(chunk is None or type(chunk) is bytes and 0<len(chunk)<=1<<20,"EXACT_OUTPUT_COMPARE_CHUNKS")
            if x is not None:
                na+=len(x);ha.update(x);need(na<=ma["meta"]["bytes"],"EXACT_OUTPUT_COMPARE_LENGTH")
            if y is not None:
                nb+=len(y);hb.update(y);need(nb<=mb["meta"]["bytes"],"EXACT_OUTPUT_COMPARE_LENGTH")
            same=same and x==y
        need({"bytes":na,"sha256":ha.hexdigest()}==ma["meta"] and {"bytes":nb,"sha256":hb.hexdigest()}==mb["meta"],"EXACT_OUTPUT_COMPARE_BYTES")
        need(same==(ma["meta"]==mb["meta"]),"EXACT_OUTPUT_BYTE_DIGEST_CONSISTENCY")
        equal[role]=same
    need(equal["dll"] and equal["rsp"],"MANDATORY_ROOT_DLL_RSP_RAW_BYTES")
    return equal

def observe_held_pairs(plan,first_held,second_held,*,first_before,first_after,second_before,second_after,deadline):
    """Pure adapter: caller attaches read_at to the SAME native-held file
    record; it must be exact handle-relative no-follow read with size/identity
    rechecks. The adapter has no native implementation or product authority."""
    first_initial=output_snapshot(plan,"first",first_held,deadline=deadline)
    second_initial=output_snapshot(plan,"second",second_held,deadline=deadline)
    need(first_before==first_after==first_initial and second_before==second_after==second_initial,"EXACT_OUTPUT_PRE_PAIR_STABILITY")
    observations={}
    for tag,held,snapshot in (("first",first_held,first_initial),("second",second_held,second_initial)):
        def reader(role):
            h=held[role];n=plan[tag+"Outputs"][role];m=snapshot[role]
            def read_at(offset,count):
                need(time.monotonic()<=deadline and str(h["path"])==n and h["meta"]==m["meta"] and sha(body(list(h["identity"])))==m["identitySha256"] and callable(h.get("read_at")),"EXACT_PAIR_HELD_READ")
                return h["read_at"](offset,count)
            return read_at
        result=I["observe_pair"](reader("dll"),snapshot["dll"]["meta"]["bytes"],reader("pdb"),snapshot["pdb"]["meta"]["bytes"])
        need(result["pdbMatchesCodeview"] is True and len(result["repro"])==1,"EXACT_ONE_REPRO_PAIR_OBSERVATION")
        observations[tag]=result
    need(observations["first"]==observations["second"],"EXACT_CODEVIEW_REPRO_PAIR_EQUALITY")
    equal=compare_output_bytes(plan,first_held,second_held,first_initial,second_initial,deadline=deadline)
    first_final=output_snapshot(plan,"first",first_held,deadline=deadline)
    second_final=output_snapshot(plan,"second",second_held,deadline=deadline)
    r=close_output_projection(first_before,first_after,first_final,second_before,second_after,second_final)
    need(r["rawDigestEquality"]==equal,"EXACT_SIX_RAW_DIGEST_CONSISTENCY")
    r.update({"rawByteEquality":equal,"identityObservation":observations,"codeviewIdentityEqual":True,"reproEqual":True,"fullRawByteEqualityVerified":all(equal.values()),"fullPairSymbolTrustVerified":False,"actualProductProofVerified":False,"productReplayQualified":False})
    return r
