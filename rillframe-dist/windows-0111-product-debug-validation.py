"""Pure schema-2 debug replay sidecar subvalidation, no independent authority.

Caller pins the reviewed dormant debug plan D and validates the common sidecar,
source lineage, managed Job lifetime, physical ownership and raw evidence.
This subvalidator only verifies exact typed-input and six-output projections.
"""
import hashlib,re

DEBUG_PLAN_SHA256="18af4f7fceafd9ad56dcdcbfbdf387fce3d481504fa8d5fc15081695da16d21c"
TINY_SHA256="5e161f9d9eef806ae3442056d14be4aee55d17c76effdfeeec326ae5678053dd"
FILE_ROLES=("dll","map","rsp","implib","exp","pdb")
CAPS={"dll":128<<20,"map":64<<20,"rsp":16<<20,"implib":128<<20,"exp":128<<20,"pdb":512<<20}
DEBUG_META={
    "DEBUGGER_INTRINSIC":{"bytes":30319,"sha256":"b02c8ed02c876061d2ff782fb1517c10c83bf09dd4e7503dcd528515c04e4c62"},
    "DEBUGGER_LIBALLOC":{"bytes":8033,"sha256":"aa59eb147bedcc03a7596e4b08ff386290d824dbd6b60a4076b9c593d84749c6"},
    "DEBUGGER_LIBCORE":{"bytes":4461,"sha256":"840c5d32034d0881337a749a371fda83090a6e871c73c79fce30addf74f72c7a"},
    "DEBUGGER_LIBSTD":{"bytes":4773,"sha256":"2752f6eb93700921f0a08881c8abd9aa6a7354e1c962825070ebe7410dd7f16a"},
    "DEBUGGER_WINDOWS_CORE":{"bytes":530,"sha256":"4edd10bdfc6827212e412e57e24f184182035d871c8bb859c6eaccc2ad8d258e"},
    "DEBUGGER_WINDOWS_STRINGS":{"bytes":2166,"sha256":"e1461f43c6789279ca04cc34e0d614f26162265c862e9c111d251efb843a3798"},
    "DEBUGGER_WINDOWS_RESULT":{"bytes":689,"sha256":"bf9b0a697612a38d1edb2396c09ad136cd98a2e34bd0132c57adc6a486fe03fe"},
}
SYSROOT_ROLES=tuple(DEBUG_META)[:4]
DEPENDENCY_ROLES=tuple(DEBUG_META)[4:]
DEBUGGER_COUNT=len(DEBUG_META)
REGISTRY_ROLES=("registry-windows-msvc-052","registry-windows-msvc-053")
LINKED_ROLES=frozenset(("target","rust-target-lib","msvc-lib","msvc-atlmfc-lib","sdk-um","sdk-ucrt","owned-root-scratch",*REGISTRY_ROLES))
SUFFIXES=frozenset((".obj",".o",".lib",".rlib",".def",".exp"))
OUTPUT_KEYS="schema scope rawDigestEquality allOutputDigestEqual first second fullRawByteEqualityVerified productReplayQualified rightsApproved publicationAllowed releaseAuthorized rawByteEquality identityObservation codeviewIdentityEqual reproEqual fullPairSymbolTrustVerified actualProductProofVerified"
FALSE_OUTPUT=("productReplayQualified","rightsApproved","publicationAllowed","releaseAuthorized","fullPairSymbolTrustVerified","actualProductProofVerified")
MAX_ROWS=16384;MAX_FILES=1056
def need(ok,reason):
    if not ok:raise ValueError(reason)
def exact(row,keys):
    return type(row) is dict and set(row)==set(keys.split())
def digest(v):
    return type(v) is str and re.fullmatch(r"[0-9a-f]{64}",v) is not None
def uint(v,lo,hi):
    return type(v) is int and lo<=v<=hi
def meta(v,cap,empty=False):
    return exact(v,"bytes sha256") and uint(v["bytes"],0 if empty else 1,cap) and digest(v["sha256"]) and (v["bytes"]!=0 or v["sha256"]==hashlib.sha256(b"").hexdigest())

def identity_pair(row):
    need(exact(row,"codeview repro pdbMatchesCodeview") and row["pdbMatchesCodeview"] is True,"EXACT_DEBUG_PAIR_SHAPE")
    c=row["codeview"]
    need(exact(c,"basename guid age") and c["basename"]=="nsh_platform_windows.pdb" and type(c["guid"]) is str and re.fullmatch(r"[0-9a-f]{32}",c["guid"]) is not None and c["guid"]!="0"*32 and uint(c["age"],1,2**32-1),"EXACT_DEBUG_CODEVIEW")
    repro=row["repro"];need(type(repro) is list and len(repro)==1,"EXACT_DEBUG_ONE_REPRO")
    r=repro[0];need(exact(r,"kind payload") and r["kind"] in ("EMPTY","LENGTH_PREFIXED_BYTES") and meta(r["payload"],4096,True),"EXACT_DEBUG_REPRO")
    need(r["payload"]["bytes"]==0 if r["kind"]=="EMPTY" else 5<=r["payload"]["bytes"]<=4096,"EXACT_DEBUG_REPRO_LENGTH")
    return row

def validate_debug(side,D):
    """Validate V2 debug extra fields and their exact inverse to common rows.

    No native operation, filesystem access, raw path reconstruction or product
    qualification. Metadata equality is a claim from the pinned owner, not a
    replacement for its independently checked actual byte/handle comparison.
    """
    need(type(D) is dict and D["ADMITTED"] is False and D["TINY_SHA"]==TINY_SHA256 and D["FILE_ROLES"]==FILE_ROLES and D["CAPS"]==CAPS and tuple(D["DEBUG_ROLES"])==SYSROOT_ROLES and tuple(D["PRODUCT_DEBUG_ROLES"])==tuple(DEBUG_META),"EXACT_DEBUG_PLAN_DEPENDENCY")
    need(type(side) is dict and type(side.get("schema")) is int and side["schema"]==2 and side.get("debugPlanSha256")==DEBUG_PLAN_SHA256,"EXACT_DEBUG_SIDECAR_VERSION")
    o=side["debugObservation"]
    need(exact(o,OUTPUT_KEYS) and type(o["schema"]) is int and o["schema"]==2 and o["scope"]=="HELD_SIX_OUTPUT_METADATA_OBSERVATION_ONLY" and all(o[k] is False for k in FALSE_OUTPUT),"EXACT_DEBUG_OUTPUT_OBSERVATION")
    # Hash-based aliases only at this structural boundary; owner separately
    # verifies actual volume/file-index disjointness before projecting hashes.
    identities=set();paths=set()
    def unique_identity(value):
        need(digest(value) and value not in identities,"EXACT_DEBUG_IDENTITY_DISJOINT")
        identities.add(value)
    for tag in ("first","second"):
        rows=o[tag];need(type(rows) is dict and set(rows)==set(FILE_ROLES),"EXACT_DEBUG_SIX_OUTPUTS")
        for k in FILE_ROLES:
            r=rows[k]
            need(exact(r,"meta identitySha256") and meta(r["meta"],CAPS[k]),"EXACT_DEBUG_OUTPUT_META")
            unique_identity(r["identitySha256"])
        need(all(side[tag+suffix]==rows[k]["meta"] for k,suffix in (("dll","Dll"),("map","Map"),("rsp","Rsp"))),"EXACT_DEBUG_COMMON_OUTPUT_BINDING")
        # Existing caller validates all controlled-member and termination fields.
        # This only binds all six output records to the same pre/post callback.
        job=side[tag+"ManagedClaim"];need(type(job) is dict and type(job["controlledAuxiliaryDrain"]) is bool,"EXACT_DEBUG_CONTROL_KIND")
        if job["controlledAuxiliaryDrain"]:
            c=job["controlledAuxiliaryProof"];bound={k:rows[k]["meta"] for k in FILE_ROLES}
            need(type(c) is dict and c["preOutput"]==c["postOutput"]==bound,"EXACT_DEBUG_CONTROLLED_OUTPUT_BINDING")
        else:need("controlledAuxiliaryProof" not in job,"EXACT_DEBUG_NATURAL_NO_CONTROL")
    eq={k:o["first"][k]["meta"]==o["second"][k]["meta"] for k in FILE_ROLES}
    need(eq["dll"] and eq["rsp"] and all(type(o[k]) is dict and set(o[k])==set(FILE_ROLES) and all(type(v) is bool for v in o[k].values()) and o[k]==eq for k in ("rawDigestEquality","rawByteEquality")),"EXACT_DEBUG_RAW_EQUALITY")
    need(o["allOutputDigestEqual"] is all(eq.values()) and o["fullRawByteEqualityVerified"] is all(eq.values()),"EXACT_DEBUG_RAW_ALL_FLAGS")
    pair=o["identityObservation"]
    need(exact(pair,"first second") and identity_pair(pair["first"])==identity_pair(pair["second"]) and o["codeviewIdentityEqual"] is o["reproEqual"] is True,"EXACT_DEBUG_PAIR_EQUALITY")
    debugger=side["debuggerRows"]
    need(type(debugger) is list and len(debugger)==DEBUGGER_COUNT,"EXACT_DEBUGGER_ROWS")
    debug_inverse=[]
    roles=[]
    for row in debugger:
        need(exact(row,"role pathSha256 meta identitySha256") and type(row["role"]) is str and row["role"] in DEBUG_META,"EXACT_DEBUGGER_ROLE")
        expected=row["role"];roles.append(expected)
        need(meta(row["meta"],1<<20) and row["meta"]==DEBUG_META[expected] and digest(row["pathSha256"]) and row["pathSha256"] not in paths,"EXACT_DEBUGGER_ROW")
        unique_identity(row["identitySha256"]);paths.add(row["pathSha256"])
        debug_inverse.append(("debugger",expected,row["pathSha256"]))
    need(set(roles[:4])==set(SYSROOT_ROLES) and tuple(roles[4:])==DEPENDENCY_ROLES,"EXACT_DEBUGGER_ROLE_ORDER")
    linked=side["inputRows"]
    need(type(linked) is list and 1<=len(linked)<=MAX_ROWS-DEBUGGER_COUNT,"EXACT_DEBUG_LINKED_ROWS")
    bypath={};linked_inverse=[];total=0;definitions=0
    for i,row in enumerate(linked):
        need(exact(row,"ordinal pathSha256 role suffix bytes sha256 physicalIdentitySha256 sourceEvidenceSha256") and type(row["ordinal"]) is int and row["ordinal"]==i and row["role"] in LINKED_ROLES and row["suffix"] in SUFFIXES and digest(row["pathSha256"]) and digest(row["physicalIdentitySha256"]) and meta({k:row[k] for k in ("bytes","sha256")},512<<20) and row["sourceEvidenceSha256"] is None,"EXACT_DEBUG_LINKED_ROW")
        p=row["pathSha256"];item={k:v for k,v in row.items() if k!="ordinal"}
        if p in bypath:
            need(row["suffix"] in (".lib",".rlib") and bypath[p]==item,"EXACT_DEBUG_REPEATED_ARCHIVE_ONLY")
        else:
            need(p not in paths,"EXACT_DEBUG_PATH_DISJOINT");paths.add(p);unique_identity(row["physicalIdentitySha256"])
            bypath[p]=item;total+=row["bytes"]
        definitions+=row["suffix"]==".def"
        linked_inverse.append(("linked",row["role"],p))
    need(definitions==1 and uint(side["uniqueInputCount"],1,MAX_FILES) and side["uniqueInputCount"]==len(bypath) and uint(side["unattributedInputCount"],1,MAX_ROWS) and side["unattributedInputCount"]==len(linked) and total<=4<<30,"EXACT_DEBUG_LINKED_COUNTS")
    default=side["preheldDefaultLibrary"]
    need(exact(default,"role pathSha256 meta identitySha256") and default["role"]==D["DEFAULT_CRT_ROLE"] and default["meta"]==D["DEFAULT_CRT_META"] and digest(default["pathSha256"]) and digest(default["identitySha256"]),"EXACT_PREHELD_DEFAULT_CRT_PROJECTION")
    row=bypath.get(default["pathSha256"])
    need(row is not None and row["role"]=="msvc-lib" and row["suffix"]==".lib" and {k:row[k] for k in ("bytes","sha256")}==default["meta"] and row["physicalIdentitySha256"]==default["identitySha256"],"EXACT_RECOVERED_DEFAULT_CRT_PROJECTION")
    registry=side["registryMaterials"];specs=D["registry_specs"]()
    need(tuple(specs)==REGISTRY_ROLES and type(registry) is list and len(registry)==2,"EXACT_REGISTRY_MATERIAL_ROWS")
    for row,role in zip(registry,REGISTRY_ROLES):
        need(exact(row,"role rootPathSha256 rootIdentitySha256 sourceArchive buildSource importLibrary") and row["role"]==role and digest(row["rootPathSha256"]) and row["rootPathSha256"] not in paths,"EXACT_REGISTRY_ROOT_PROJECTION")
        paths.add(row["rootPathSha256"]);unique_identity(row["rootIdentitySha256"])
        for key,pin in (("sourceArchive","archiveMeta"),("buildSource","buildMeta"),("importLibrary","libraryMeta")):
            x=row[key];need(exact(x,"pathSha256 meta identitySha256") and x["meta"]==specs[role][pin] and digest(x["pathSha256"]) and digest(x["identitySha256"]),"EXACT_REGISTRY_MATERIAL_PROJECTION")
            if key=="importLibrary":
                item=bypath.get(x["pathSha256"])
                need(item is not None and item["role"]==role and item["suffix"]==".lib" and {k:item[k] for k in ("bytes","sha256")}==x["meta"] and item["physicalIdentitySha256"]==x["identitySha256"] and {p for p,v in bypath.items() if v["role"]==role}=={x["pathSha256"]},"EXACT_RECOVERED_REGISTRY_PROJECTION")
            else:
                need(x["pathSha256"] not in paths,"EXACT_REGISTRY_SOURCE_PATH_DISTINCT");paths.add(x["pathSha256"]);unique_identity(x["identitySha256"])
    typed=side["typedRows"]
    need(type(typed) is list and len(typed)==len(linked)+DEBUGGER_COUNT and len(typed)<=MAX_ROWS,"EXACT_DEBUG_TYPED_ROWS")
    seen={"debugger":[],"linked":[]}
    for i,row in enumerate(typed):
        need(exact(row,"ordinal kind role pathSha256") and type(row["ordinal"]) is int and row["ordinal"]==i and row["kind"] in seen and digest(row["pathSha256"]),"EXACT_DEBUG_TYPED_ROW")
        seen[row["kind"]].append((row["kind"],row["role"],row["pathSha256"]))
    need(seen["debugger"]==debug_inverse and seen["linked"]==linked_inverse,"EXACT_DEBUG_TYPED_INVERSE")
    # Optional additional common receipt records are checked when present.
    # Common schema validation still requires and fully validates them.
    if "firstArgumentBinding" in side:
        response=side["firstArgumentBinding"]["responseRows"]
        need(type(response) is list and len(response)<=32,"EXACT_DEBUG_ORIGINAL_RESPONSES")
        for row in response:unique_identity(row["identitySha256"])
    if "secondArgumentResponse" in side:unique_identity(side["secondArgumentResponse"]["identitySha256"])
    return True
