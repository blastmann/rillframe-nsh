"""Exact original-byte 0.11.1 package renderer. No CLI, network or authority.
Legacy JSON/file-entry/ZIP naming conventions; separate new schema.
The hosted caller must use an independently reviewed official-proof verifier.
"""
import hashlib,io,json,re,zipfile
from windows_0111_package_intake_contract import inspect_intake,SAME_JOB,PRODUCT_SAME_JOB,same_job_contract,LATER
ARCHIVE="nsh-windows-x64-desktop-v1-d3d11.zip"
BOM="release-bom.json"
RECEIPT="release-receipt.json"
DLL="bin/nsh_platform_windows.dll"
CLI="bin/nsh.exe"
LIMIT=128<<20
META=4<<20
MAX_TOTAL=320<<20
# Exact public root license at the main and reviewed 0.11.1 producer source.
ROOT_LICENSE="LICENSE-APACHE"
ROOT_LICENSE_BYTES=10297
ROOT_LICENSE_SHA256="ec75427ad955e3c740f22e7dc3f6db6fc5b2cc1d9135c2af91cece8dd47a2d38"
# Consumer-compatible bounded two-component notice paths (not arbitrary trees).
NOTICE=re.compile(r"licenses/[A-Za-z0-9][A-Za-z0-9._+-]{0,109}/[A-Za-z0-9][A-Za-z0-9._+-]{0,129}")
WINDOWS_RESERVED={"CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10))}
HEADERS={"include/nsh_desktop_embed_v1.h","include/nsh_desktop_embed_v2.h","include/nsh_desktop_embed_v3.h",
         "include/nsh_windows_d3d11_target_v1.h","include/nsh_windows_d3d11_target_v2.h","include/nsh_windows_desktop_host_v1.h"}
TRANSPORT_MAP={(role,f):"evidence/"+("standard-user-foreign-summary.json" if role=="foreign_native" and f=="summary.json" else f)
               for role,(_,names) in SAME_JOB.items() for f in names}
PRODUCT_TRANSPORT_MAP={**TRANSPORT_MAP,
    **{("producer",n):"evidence/"+n for n in ("product-fullpath-replay.json","product-replay-structural-review.json","product-layout-step.json","standard-source-first.json")},
    ("producer","product-layout.json"):"evidence/native-layout.json"}
RAW_NAMES={"nsh.exe","nsh_platform_windows.dll"}
RAW_MANIFEST="candidate-intake.json"
FALSE_FIELDS={"externalCallerVerified","hardwareAcceptance","rightsApproved","packageApproved","releaseAuthorized","consumerLockAuthorized","retentionAuthorized"}
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def declaration_entry(raw):return {"bytes":len(raw),"sha256":sha(raw)}
def file_entry(raw):return {"sha256":sha(raw),"size":len(raw)}
def json_bytes(row):return (json.dumps(row,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
def canonical(row):return (json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
def read(raw):
    need(type(raw) is bytes and 0<len(raw)<=META,"metadata bound")
    def unique(items):
        d={}
        for k,v in items:
            need(k not in d,"duplicate metadata key");d[k]=v
        return d
    def nonfinite(_):raise ValueError("nonfinite metadata")
    v=json.loads(raw.decode("ascii"),object_pairs_hook=unique,parse_constant=nonfinite)
    need(type(v) is dict,"metadata object");return v
def bounded(raw,cap):need(type(raw) is bytes and 0<len(raw)<=cap,"bounded bytes required")
def raw_members(raw, *, product=False):
    bounded(raw,MAX_TOTAL)
    names=RAW_NAMES|set((PRODUCT_TRANSPORT_MAP if product else TRANSPORT_MAP).values())|{RAW_MANIFEST}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        items=z.infolist();need(len(items)==len(names) and {x.filename for x in items}==names,"exact raw member inventory")
        need(sum(x.file_size for x in items)<=MAX_TOTAL,"expanded transport bound")
        out={}
        for x in items:
            need(not x.is_dir() and x.compress_type==zipfile.ZIP_STORED and x.flag_bits==0 and x.file_size==x.compress_size
                 and x.date_time==(1980,1,1,0,0,0) and x.create_system==3 and x.external_attr==(0o100644<<16),"exact original transport archive format")
            cap=LIMIT if x.filename in RAW_NAMES else META
            need(0<x.file_size<=cap,"raw member bound")
            body=z.read(x);need(len(body)==x.file_size,"raw member size");out[x.filename]=body
        return out
def exact_records(actual,records):
    need(type(actual) is dict and set(actual)==set(records),"exact independent member names")
    for key,body in actual.items():
        bounded(body,META);need(declaration_entry(body)==records[key],"independent evidence bytes mismatch")
def check_transport(declaration,identity,transport,same_job,later,policy,bom,source_closure):
    need(inspect_intake(declaration,identity).state=="SHAPE_VALID_NOT_ADMITTED","intake declaration mismatch")
    bounded(transport,MAX_TOTAL);need(sha(transport)==declaration["inputs"]["rawTransportSha256"],"raw transport hash")
    product=same_job_contract(declaration["sameJob"]) is PRODUCT_SAME_JOB
    mapping=PRODUCT_TRANSPORT_MAP if product else TRANSPORT_MAP
    files=raw_members(transport,product=product);raw=files.pop(RAW_MANIFEST);manifest=read(raw)
    expected_fields={"schema","status","recipe","source","sourceTree","lockSha256","files"}|FALSE_FIELDS
    if product:expected_fields|={"productSourceTestVariant","productVariantPolicySha256"}
    need(raw==canonical(manifest) and set(manifest)==expected_fields
         and type(manifest["schema"]) is int and manifest["schema"]==(2 if product else 1) and manifest["status"]=="CANDIDATE_TRANSPORT_PENDING_EXTERNAL_CALLER"
         and all(manifest[k] is False for k in FALSE_FIELDS),"pending transport manifest only")
    need(canonical(manifest["recipe"])==canonical({"recipeHead":identity["recipeCommit"],"recipeTree":identity["recipeTree"],"runId":identity["runId"]})
         and (product or (manifest["source"]==identity["sourceCommit"] and manifest["sourceTree"]==identity["sourceTree"]))
         and manifest["lockSha256"]==identity["lockSha256"],"transport identity")
    need(canonical(manifest["files"])==canonical({k:declaration_entry(v) for k,v in files.items()}),"transport member commitments")
    need(declaration_entry(files["nsh.exe"])==declaration["rawCandidate"]["files"]["sameSourceCli"]
         and declaration_entry(files["nsh_platform_windows.dll"])==declaration["rawCandidate"]["files"]["engineDll"],"original binary commitments")
    need(type(same_job) is dict and set(same_job)==set(SAME_JOB) and type(later) is dict and set(later)==LATER,"independent evidence groups")
    for role,rows in same_job.items():
        exact_records(rows,declaration["sameJob"][role]["files"])
        for item,body in rows.items():
            if (role,item) in mapping:need(files[mapping[role,item]]==body,"independent original evidence differs")
    if product:
        first=read(files["evidence/standard-source-first.json"])
        source=read(files["evidence/standard-user-source-evidence.json"])
        review=read(files["evidence/product-replay-structural-review.json"])
        side=read(files["evidence/product-fullpath-replay.json"])
        proof={"recipeHead":identity["recipeCommit"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"runAttempt":1,
            "receiptSha256":sha(files["evidence/standard-source-first.json"]),"graphSha256":sha(files["evidence/cargo-review.json"]),
            "layoutReceiptSha256":sha(files["evidence/native-layout.json"]),"layoutStepSha256":sha(files["evidence/product-layout-step.json"])}
        v=first["sourceTestVariant"]
        # In product mode the package source identity means actual recipe
        # full source/tree; the old combined base remains separate evidence.
        need(type(v["schema"]) is int and v["schema"]==1 and v["scope"]=="EXACT_SOURCE_TEST_MANIFEST_VARIANT_LINEAGE_ONLY"
             and v["variantRevision"]==identity["sourceCommit"]==identity["recipeCommit"]
             and v["variantTree"]==identity["sourceTree"]==identity["recipeTree"]
             and v["baseCombinedRevision"]==manifest["source"]==first["baseCombinedSourceRevision"]
             and v["baseCombinedTree"]==manifest["sourceTree"]==first["baseCombinedSourceTree"]
             and canonical(v)==canonical(manifest["productSourceTestVariant"])
             and type(manifest["productVariantPolicySha256"]) is str and re.fullmatch("[0-9a-f]{64}",manifest["productVariantPolicySha256"])
             and manifest["productVariantPolicySha256"]==first["productVariantPolicySha256"]
             and all(v.get(k) is False for k in ("qualificationAuthority","nativeLoadAuthorized","testExecutionAuthorized","productBuildAuthorized","releaseAuthorized")), "exact source variant identity")
        need(type(first["schema"]) is int and first["schema"]==4 and first["scope"]=="PRODUCT_SOURCE_TEST_VARIANT_FIRST_ONLY"
             and first["status"]=="ACTUAL_PRODUCT_SOURCE_TEST_VARIANT_COMPILE_ONLY_REVIEW_REQUIRED"
             and canonical({k:first[k] for k in ("recipeHeadSha","recipeTree","runId","runAttempt")}) ==
                 canonical({"recipeHeadSha":identity["recipeCommit"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"runAttempt":1})
             and first["liveHoldEstablishedForProduct"] is True and first["liveHoldEstablishedForSourceListing"] is False
             and canonical(source["source"]["sourceCompile"])==canonical(first)
             and canonical(review["sourceFirst"])==canonical(side["sourceFirst"])==canonical(proof)
             and canonical(review["sidecar"])==canonical(declaration_entry(files["evidence/product-fullpath-replay.json"]))
             and canonical(review["directRootDll"])==canonical(side["firstDll"])==canonical(side["secondDll"])==canonical(declaration_entry(files["nsh_platform_windows.dll"]))
             and all(r.get("releaseAuthorized") is False for r in (first,source,review,side)), "typed product replay subject")
    for role,body in later.items():
        bounded(body,META);need(declaration_entry(body)==declaration["later"][role]["receipt"],"later independent receipt mismatch")
    for name,body in (("policySha256",policy),("bomSha256",bom),("sourceClosureSha256",source_closure)):
        bounded(body,META);need(sha(body)==declaration["inputs"][name],"review material commitment")
    return files
def notice_names_valid(names):
    if not names:return False
    prefixes={}
    for name in names:
        if type(name) is not str or not NOTICE.fullmatch(name):return False
        parts=name.split("/")
        if any(part.endswith(".") or part.split(".")[0].upper() in WINDOWS_RESERVED for part in parts):return False
        prefix="/".join(parts[:-1])
        if prefixes.setdefault(prefix.casefold(),prefix)!=prefix:return False
    return True

def reviewed_members(policy,bom,identity,static):
    p=read(policy);b=read(bom)
    # New reviewed format: no automatic reuse of r4 lock or 443-member graph.
    expected={"schemaVersion":2,"target":identity["target"],"sourceRevision":identity["sourceCommit"],
              "sourceTree":identity["sourceTree"],"lockSha256":identity["lockSha256"],
              "featuresSha256":identity["featuresSha256"],"bomSha256":sha(bom)}
    need(set(p)==set(expected)|{"staticMembers"} and all(type(p[k]) is type(v) and p[k]==v for k,v in expected.items()),"exact 0.11.1 policy metadata")
    pins=p["staticMembers"];need(type(pins) is dict and type(static) is dict and set(static)==set(pins)
         and HEADERS|{ROOT_LICENSE}<=set(pins) and len(pins)<=2000
         and all(type(x) is str for x in pins) and len({x.casefold() for x in pins})==len(pins),"exact reviewed member set")
    bounded(static[ROOT_LICENSE],ROOT_LICENSE_BYTES)
    need(len(static[ROOT_LICENSE])==ROOT_LICENSE_BYTES and sha(static[ROOT_LICENSE])==pins[ROOT_LICENSE]==ROOT_LICENSE_SHA256,"exact public root Apache license")
    notices=set(pins)-HEADERS-{ROOT_LICENSE};need(notice_names_valid(notices),"exact notice names")
    need(set(b)=={"schemaVersion","sourceRevision","sourceTree","target","packages","nativeNotices"} and type(b["schemaVersion"]) is int and b["schemaVersion"]==2
         and all(b[k]==expected[k] for k in ("sourceRevision","sourceTree","target")) and type(b["packages"]) is dict and b["packages"],"reviewed BOM shape")
    mentioned=set()
    for rows in [*b["packages"].values(),b["nativeNotices"]]:
        need(type(rows) is list and rows and len(rows)==len(set(rows)) and set(rows)<=notices,"notice references");mentioned.update(rows)
    need(mentioned==notices,"exact notice closure references")
    for name,body in static.items():
        bounded(body,512<<10);need(sha(body)==pins[name],"static member digest")
    # Actual graph coverage and legal/relink sufficiency are validated by official reviewer, not inferred here.
    return dict(static)
def render_package(declaration,identity,transport,same_job,later,policy,bom,source_closure,static_members,*,verify_official_review):
    """Pure package bytes, no write/upload/release. No production caller exists.
    A reviewed hosted verifier must independently authenticate all producer and later
    run/artifact receipts, bind exact bytes and verify actual source/native/rights/
    relink evidence. Tests may simulate the interface; never production authority.
    The callback must return None only on real complete verification, otherwise raise.
    """
    files=check_transport(declaration,identity,transport,same_job,later,policy,bom,source_closure)
    static=reviewed_members(policy,bom,identity,static_members)
    need(callable(verify_official_review),"independent official proof verifier required")
    # Immutable bytes and independently copied declarations; no boolean PASS escape.
    snapshot=canonical(declaration);identity_snapshot=canonical(identity)
    need(verify_official_review(snapshot,identity_snapshot,transport,
         tuple((r,tuple(sorted(m.items()))) for r,m in sorted(same_job.items())),
         tuple(sorted(later.items())),policy,bom,source_closure,tuple(sorted(static.items()))) is None,"official review incomplete")
    need(canonical(declaration)==snapshot and canonical(identity)==identity_snapshot,"declaration changed during review")
    # Bind authenticated independent proof commitments to the output, not just
    # to the transient verification callback. Use the exact reviewed snapshot.
    verified_declaration=json.loads(snapshot)
    proof_commitments={"rawCandidate":verified_declaration["rawCandidate"],
        "sameJob":verified_declaration["sameJob"],"later":verified_declaration["later"]}
    proof_binding={"intakeDeclarationSha256":sha(snapshot),"independentProofCommitments":proof_commitments}
    payload={**static,DLL:files["nsh_platform_windows.dll"],CLI:files["nsh.exe"],BOM:bom}
    provenance={"schemaVersion":2,"purpose":"windows-desktop-0111-package-candidate",
                "provenance":dict(identity),"reviewPolicySha256":sha(policy),"sourceClosureSha256":sha(source_closure),
                "rawTransportSha256":sha(transport),"target":identity["target"],"abiMajor":1,
                "bomSha256":sha(bom),"files":{k:file_entry(v) for k,v in payload.items()},
                **proof_binding,"publishEligible":False,"releaseAuthorized":False}
    manifest=json_bytes(provenance);bounded(manifest,META)
    need(len(manifest)+sum(map(len,payload.values()))<=MAX_TOTAL,"expanded package bound")
    output=io.BytesIO()
    # Legacy deterministic sorted entries, fixed timestamp/mode, deflate level 6.
    with zipfile.ZipFile(output,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
        for n,v in sorted({**payload,"provenance.json":manifest}.items()):
            info=zipfile.ZipInfo(n,(1980,1,1,0,0,0));info.external_attr=0o100644<<16;info.create_system=3
            z.writestr(info,v,compress_type=zipfile.ZIP_DEFLATED,compresslevel=6)
    archive=output.getvalue();bounded(archive,MAX_TOTAL)
    sidecar=f"{sha(archive)}  {ARCHIVE}\n".encode("ascii")
    parts={ARCHIVE:archive,ARCHIVE+".sha256":sidecar,BOM:bom}
    receipt=json_bytes({"schemaVersion":2,"purpose":"windows-desktop-0111-package-candidate",
                 "identity":dict(identity),"rawTransportSha256":sha(transport),"reviewPolicySha256":sha(policy),
                 "sourceClosureSha256":sha(source_closure),"files":{k:file_entry(v) for k,v in parts.items()},
                 **proof_binding,"publishEligible":False,"releaseAuthorized":False,"consumerLockAuthorized":False,
                 "attestationVerified":False})
    return {**parts,RECEIPT:receipt}
