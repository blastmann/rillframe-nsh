"""Dormant source-only plan for a second Android direct-driver invocation.
No CLI, subprocess, workflow integration, release or rights authority.
The future caller must establish actual held input/driver/output identities.
"""
import re
from pathlib import PurePosixPath
from android_0111_root_link_witness import ROOTS,need,pack,sha,validate_driver_pin,validate_root_receipt

ANDROID=set(ROOTS)-{"x86_64-unknown-linux-gnu"}
HEX=re.compile(r"[0-9a-f]{64}")

def path(value):
    need(type(value) is str and value and not any(ord(c)<32 or ord(c)==127 for c in value) and "//" not in value,"RELINK_PATH")
    p=PurePosixPath(value);need(p.is_absolute() and str(p)==value and ".." not in p.parts,"RELINK_PATH")
    return p

def slots(args,output,mapfile):
    need(type(args) is list and 0<len(args)<=100000 and len(pack(args))<=8<<20 and all(type(x) is str and not any(ord(c)<32 or ord(c)==127 for c in x) for x in args),"RELINK_ARGV")
    outs=[];maps=[]
    for i,a in enumerate(args):
        if a=="-o":
            need(i+1<len(args) and args[i+1]==str(output),"RELINK_OUTPUT_ARG");outs.append(i+1)
        elif a.startswith("-Wl,-Map,"):
            need(a=="-Wl,-Map,"+str(mapfile),"RELINK_MAP_ARG");maps.append(i)
        elif a.startswith(("--output","--Map","-Map","-Wl,-Map","-Wl,--Map","-Wl,-o,","-Wl,--output")) or a.startswith("-o=") or (a.startswith("-o") and not a.startswith("-object")):
            raise ValueError("RELINK_OUTPUT_ALIAS")
        elif a.startswith("--config"):
            raise ValueError("RELINK_UNACCOUNTED_CONFIG")
        elif a.startswith("-Xlinker"):
            need(a=="-Xlinker" and i+1<len(args) and not args[i+1].startswith(("-o","--output","-Map","--Map","@","--config")),"RELINK_OUTPUT_ALIAS")
        elif a.startswith("-Wl,"):
            parts=a[4:].split(",")
            need(not any(x.startswith(("-o","--output","-Map","--Map","@","--config")) for x in parts),"RELINK_OUTPUT_ALIAS")
    need(len(outs)==len(maps)==1,"RELINK_OUTPUT_MAP_UNIQUE")
    return outs[0],maps[0]

def plan(argv,expanded,source,audit,target,output,mapfile):
    """Only edit the two direct argv values; never rewrite any response file.
    If output/map were actually in a response, fail closed for future review.
    Returned argv is private in-memory input; only digests may be exported.
    """
    need(target in ANDROID,"RELINK_ANDROID_ONLY")
    source,audit,output,mapfile=map(path,(source,audit,output,mapfile));outdir=source/"target"/target/"release"/"deps"
    need(output.parent==outdir and re.fullmatch(r"libnsh(?:-[0-9a-f]{16})?\.so",output.name) and mapfile==audit/(target+".map") and not audit.is_relative_to(source) and not source.is_relative_to(audit),"RELINK_ROOT_SCOPE")
    oi,mi=slots(argv,output,mapfile);slots(expanded,output,mapfile)
    # Existing prepare/binding/flatten are the authority for response scope,
    # driver, root objects and lexical source. The caller still needs actual
    # fresh-path/held-input checks immediately before each real invocation.
    new_output=audit/(target+".relink.so");new_map=audit/(target+".relink.map")
    other=list(argv);other[oi]=str(new_output);other[mi]="-Wl,-Map,"+str(new_map)
    need(len(other)==len(argv) and {i for i,(a,b) in enumerate(zip(argv,other)) if a!=b}=={oi,mi},"RELINK_ARGV_DIFF")
    return other,{"schema":1,"scope":"SAME_ROOT_DRIVER_RELINK_PLAN_NOT_EXECUTED","target":target,"originalArgvSha256":sha(pack(argv)),"relinkArgvSha256":sha(pack(other)),"originalArgumentCount":len(argv),"changedArgumentIndexes":[oi,mi],"outputIdentity":"audit/"+new_output.name,"mapIdentity":"audit/"+new_map.name,"actualRelink":"NOT_RUN","releaseAuthorized":False}

def map_inventory(observation,root_tokens):
    """Exact map-observation identity set, not a complete linked-material BOM."""
    need(type(observation) is dict and observation.get("linkedClosure")=="UNREVIEWED_NOT_COMPLETE" and set(observation)=={"files","linkedClosure","observedOccurrences","unresolvedTokenSha256"},"RELINK_MAP_SCOPE")
    files=observation["files"];need(type(files) is list and 0<len(files)<=20000 and type(observation["observedOccurrences"]) is int and observation["observedOccurrences"]>0,"RELINK_MAP_FILES")
    unresolved=observation["unresolvedTokenSha256"];need(type(unresolved) is list and len(unresolved)==len(set(unresolved)) and set(unresolved)<=set(root_tokens),"RELINK_UNRESOLVED_NONROOT")
    rows={}
    for q in files:
        need(type(q) is dict and set(q)=={"identity","bytes","sha256","observedMemberCount","observedMembers"},"RELINK_MAP_FILE")
        identity=q["identity"];need(type(identity) is str and not any(ord(c)<32 or ord(c)==127 for c in identity) and "//" not in identity and str(PurePosixPath(identity))==identity and not PurePosixPath(identity).is_absolute() and ".." not in PurePosixPath(identity).parts and identity.split('/')[0] in ("workspace","rust","android-ndk","cargo","runner-temp"),"RELINK_MAP_IDENTITY")
        need(identity not in rows and type(q["bytes"]) is int and 0<q["bytes"]<=1<<30 and type(q["sha256"]) is str and HEX.fullmatch(q["sha256"]),"RELINK_MAP_FILE_PIN")
        mm=q["observedMembers"];need(type(mm) is list and len(mm)<=100000 and len(set(mm))==len(mm)==q["observedMemberCount"] and type(q["observedMemberCount"]) is int and all(type(h) is str and HEX.fullmatch(h) for h in mm),"RELINK_MAP_MEMBER_SET")
        rows[identity]={"bytes":q["bytes"],"sha256":q["sha256"],"observedMembers":sorted(mm)}
    need(sum(q["bytes"] for q in rows.values())<=2<<30,"RELINK_MAP_BYTES_CAP")
    return {"files":rows,"unresolvedRootTokens":sorted(unresolved),"observedOccurrences":observation["observedOccurrences"]}

def compare_observed_maps(first,second,root_tokens):
    """Require equal scope/file/member inventories; never call this closure."""
    a=map_inventory(first,root_tokens);b=map_inventory(second,root_tokens)
    need(a==b,"RELINK_MAP_INPUT_OR_MEMBER_CHANGED")
    return {"observedMapInputsSha256":sha(pack(a)),"observedFileCount":len(a["files"]),"observedOccurrences":a["observedOccurrences"],"observedBytes":sum(q["bytes"] for q in a["files"].values()),"unresolvedRootTokens":a["unresolvedRootTokens"],"linkedClosureApproved":False}

def validate_byte_match(first_root_receipt,plan_receipt,first_map_observation,second_map_observation,first_map_raw,second_map_raw,actual,*,source,linked,expected_driver):
    """Validate a future trusted-caller exact second-link observation only.
    This cannot issue the formal material_review PASS row. Raw actual execution
    proof and independently reviewed rights/linked/source disposition are still
    required. No synthetic or absent result may be passed as actual.
    """
    need(type(plan_receipt) is dict and set(plan_receipt)=={"schema","scope","target","originalArgvSha256","relinkArgvSha256","originalArgumentCount","changedArgumentIndexes","outputIdentity","mapIdentity","actualRelink","releaseAuthorized"} and type(plan_receipt["schema"]) is int and plan_receipt["schema"]==1 and plan_receipt["scope"]=="SAME_ROOT_DRIVER_RELINK_PLAN_NOT_EXECUTED" and plan_receipt["actualRelink"]=="NOT_RUN" and plan_receipt["releaseAuthorized"] is False,"RELINK_PLAN_SHAPE")
    target=plan_receipt.get("target");count=plan_receipt["originalArgumentCount"];indexes=plan_receipt["changedArgumentIndexes"]
    need(target in ANDROID and type(count) is int and 1<count<=100000 and type(indexes) is list and len(indexes)==2 and all(type(i) is int and 0<=i<count for i in indexes) and indexes[0]>0 and indexes[0]!=indexes[1] and indexes[0]-1!=indexes[1],"RELINK_PLAN_INDEXES")
    need(all(type(plan_receipt[k]) is str and HEX.fullmatch(plan_receipt[k]) for k in ("originalArgvSha256","relinkArgvSha256")) and plan_receipt["originalArgvSha256"]!=plan_receipt["relinkArgvSha256"] and plan_receipt["outputIdentity"]=="audit/"+target+".relink.so" and plan_receipt["mapIdentity"]=="audit/"+target+".relink.map","RELINK_PLAN_IDENTITY")
    # Reuse the unchanged full existing root receipt validator, including
    # exact source/outdir, ELF root identity/path token and held flag, root
    # and response caps, driver pin, map/output byte and digest binding.
    source=path(str(source));root_tokens=validate_root_receipt(first_root_receipt,target,source,linked,expected_driver)
    need(first_root_receipt["argvSha256"]==plan_receipt["originalArgvSha256"] and first_root_receipt["argumentCount"]==count,"RELINK_FIRST_ROOT_BINDING")
    need(all(type(x) is bytes and 0<len(x)<=256<<20 for x in (first_map_raw,second_map_raw)) and first_root_receipt["map"]=={"bytes":len(first_map_raw),"sha256":sha(first_map_raw)},"RELINK_ORIGINAL_MAP_BYTES")
    map_comparison=compare_observed_maps(first_map_observation,second_map_observation,root_tokens)
    original=first_root_receipt["linkedOutput"];driver=validate_driver_pin(first_root_receipt["driver"])
    expected={"schema","scope","target","originalArgvSha256","relinkArgvSha256","driver","relinkExit","firstOutputHeldPreAndPost","rootAndResponsesHeldPreAndPost","allObservedInputsHeldPreAndPost","explicitNonMapInputsHeldPreAndPost","toolchainIdentityRechecked","observedMapInputsSha256","originalOutput","relinkedOutput","relinkedMapSha256","outputBytesRetained","linkedClosureApproved","rightsApproved","releaseAuthorized"}
    need(type(actual) is dict and set(actual)==expected and type(actual["schema"]) is int and actual["schema"]==1 and actual["scope"]=="ACTUAL_SAME_ROOT_DRIVER_SECOND_LINK_OBSERVATION_NOT_RELEASE" and actual["target"]==target,"RELINK_ACTUAL_SHAPE")
    need(actual["originalArgvSha256"]==plan_receipt["originalArgvSha256"] and actual["relinkArgvSha256"]==plan_receipt["relinkArgvSha256"] and validate_driver_pin(actual["driver"])==driver and type(actual["relinkExit"]) is int and actual["relinkExit"]==0,"RELINK_ACTUAL_DRIVER")
    need(all(actual[k] is True for k in ("firstOutputHeldPreAndPost","rootAndResponsesHeldPreAndPost","allObservedInputsHeldPreAndPost","explicitNonMapInputsHeldPreAndPost","toolchainIdentityRechecked")) and all(actual[k] is False for k in ("outputBytesRetained","linkedClosureApproved","rightsApproved","releaseAuthorized")),"RELINK_ACTUAL_HOLD_AUTHORITY")
    need(map_comparison.get("linkedClosureApproved") is False and actual["observedMapInputsSha256"]==map_comparison.get("observedMapInputsSha256") and actual["relinkedMapSha256"]==sha(second_map_raw),"RELINK_ACTUAL_MAP")
    for x in (actual["originalOutput"],actual["relinkedOutput"]):
        need(type(x) is dict and set(x)=={"bytes","sha256"} and type(x["bytes"]) is int and 0<x["bytes"]<=1<<30 and type(x["sha256"]) is str and HEX.fullmatch(x["sha256"]),"RELINK_OUTPUT_PIN")
    need(actual["originalOutput"]=={"bytes":original["bytes"],"sha256":original["sha256"]}==actual["relinkedOutput"],"RELINK_OUTPUT_BYTE_MISMATCH")
    return {"scope":"SAME_ROOT_LINK_BYTE_MATCH_CANDIDATE_NOT_INDEPENDENT_RELEASE_REVIEW","target":target,"actualObservationSha256":sha(pack(actual)),"originalSha256":original["sha256"],"rebuiltOrRelinkedSha256":actual["relinkedOutput"]["sha256"],"actualRelinkCandidate":"BYTE_MATCH","linkedClosureApproved":False,"rightsApproved":False,"releaseAuthorized":False}
