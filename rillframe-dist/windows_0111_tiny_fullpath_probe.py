"""Dormant exact tiny MSVC actual-input response capability, no process entry."""
import hashlib
import json
import runpy
from pathlib import Path, PureWindowsPath

HERE=Path(__file__).resolve().parent
SOURCE=HERE/"windows_0111_fullpath_rsp.py"
SOURCE_SHA="1202f7dd20ef668da3f121c9302b5ca37669deae202cec2325c73f1370fcb2be"
ORIGINAL_TINY_POLICY_SHA="2b1a1efeace41b7ace5c9c017b332bb79de483cd9de2d79e4e92b2597ad19c2b"
MAX_RSP=64<<10
CAPTURE_SCOPE="TINY_LINK_FULLPATH_EXACT_V1"
PRELAUNCH_STAGES=("exact-output","held-ancestors","held-inputs","exact-argv","capture-identity","capture-permit")
ROLES=("root-entry","guard-archive","msvc-vcruntime","msvc-msvcrt","sdk-ucrt")
def need(ok,msg="tiny fullpath response NONPASS"):
    if not ok:raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
need(sha(SOURCE.read_bytes())==SOURCE_SHA,"exact dormant fullpath source")
F=runpy.run_path(str(SOURCE))
def policy():
    return {"schema":1,"scope":"EXISTING_TINY_LINK_FORMAT_ACTUAL_INPUT_PATHS_ONLY",
            "previousTinyPolicySha256":ORIGINAL_TINY_POLICY_SHA,"projectionSourceSha256":SOURCE_SHA,
            "linker":F["LINKER"],"inputRoles":list(ROLES),"maxRspBytes":MAX_RSP,
            "captureScope":CAPTURE_SCOPE,"exactPriorArgvCount":15,"exactAugmentedArgvCount":16,"verifyResponseBeforeControlSignal":True,
            "previousFullpathFailureSha256":"13678204ddcdc2daae42db4abd219926bd558ac35e973ee34b272b758ff34d11",
            "product":False,"cargo":False,"relink":False,"rawPayload":False,"release":False}
def admitted(policy_sha,old_sha):
    if policy_sha is None:return False
    need(old_sha==ORIGINAL_TINY_POLICY_SHA and sha(canonical(policy()))==policy_sha,
         "exact tiny fullpath policy not admitted")
    return True
def preflight(policy_sha,old_sha, actual_linker):
    need(admitted(policy_sha,old_sha),"tiny fullpath probe dormant")
    need(type(actual_linker) is dict and set(actual_linker)=={"size","sha256","version","bannerSha256"} and
         F["HEX"].fullmatch(actual_linker["bannerSha256"]) and
         {"bytes":actual_linker["size"],"sha256":actual_linker["sha256"],"version":actual_linker["version"]}==F["LINKER"],
         "exact reviewed tiny LINK.exe unsupported")
def prepare(approval_sha, argv, out_rsp, expected_paths, env):
    need(admitted(approval_sha,ORIGINAL_TINY_POLICY_SHA),
         "tiny fullpath probe dormant")
    need(type(argv) is list and len(argv)>5 and all(type(a) is str for a in argv)
         and not any(a.upper().startswith(("/LINKREPRO","-LINKREPRO")) for a in argv)
         and not any(k.casefold() in {"link","_link_"} for k in env),
         "unexpected LINK argument or environment")
    need(type(expected_paths) is dict and tuple(expected_paths)==ROLES and
         len({F["path_literal"](p) for p in expected_paths.values()})==5
         and argv[-5:]==list(expected_paths.values()),"exact five tiny linker input operands")
    p=F["path_literal"](out_rsp)
    need(p.name=="root-link-inputs.rsp" and p.parent==PureWindowsPath(expected_paths["root-entry"]).parent and len(out_rsp)<260,"tiny response output identity")
    return [*argv,"/LINKREPROFULLPATHRSP:"+out_rsp]
def stream_meta(chunks,limit):
    d=hashlib.sha256();n=0
    for b in chunks():
        need(type(b) is bytes and 0<len(b)<=1<<20,"held tiny input chunk")
        n+=len(b);need(n<=limit,"held tiny input bound");d.update(b)
    need(n>0,"empty held tiny input")
    return {"bytes":n,"sha256":d.hexdigest()}
def evaluate(raw, expected_paths, original_meta, held):
    """Exact pre/post held input files; no fallback or raw names in result."""
    need(type(raw) is bytes and 0<len(raw)<=MAX_RSP,"tiny response size bound")
    need(tuple(expected_paths)==tuple(original_meta)==tuple(held)==ROLES,"exact held tiny roles")
    paths=F["parse_rsp"](raw)
    by_name={p:k for k,p in expected_paths.items()}
    need(len(paths)==5 and len(set(paths))==5 and set(paths)==set(by_name),
         "actual tiny response input closure differs")
    for k in ROLES:
        h=held[k];old=original_meta[k]
        need(F["valid_meta"](old,16<<20) and str(h["path"])==expected_paths[k] and h["meta"]==old
             and stream_meta(h["chunks"],old["bytes"])==old,"held tiny input bytes changed")
    return {"schema":1,"scope":"TINY_ACTUAL_INPUT_PATH_RESPONSE_MATCH_REVIEW_REQUIRED",
            "response":{"bytes":len(raw),"sha256":sha(raw)},"actualInputCount":len(paths),
            "uniqueInputCount":len(set(paths)),"orderedRoleSha256":sha(canonical([by_name[p] for p in paths])),
            "inputMetadataSha256":sha(canonical(original_meta)),"exactFivePrePostHeldInputs":True,
            "rawPathsIncluded":False,"product":False,"cargo":False,"relink":False,"release":False}
def failure(raw):
    """Bounded negative receipt; never print parser exception or raw path."""
    need(type(raw) is bytes and 0<len(raw)<=MAX_RSP,"tiny response bound")
    try:
        paths=F["parse_rsp"](raw);count=len(paths)
    except ValueError:
        count=None
    try:
        text=(raw[2:].decode("utf-16-le") if raw.startswith(b"\xff\xfe") else raw[3:].decode("utf-8") if raw.startswith(b"\xef\xbb\xbf") else raw.decode("ascii"))
        physical=len(text.splitlines())
    except UnicodeError:physical=None
    return {"response":{"bytes":len(raw),"sha256":sha(raw)},
            "parsedInputCount":count,"physicalLineCount":physical,"status":"TINY_RESPONSE_NONPASS","rawPathsIncluded":False,
            "release":False}

def prelaunch_failure(stage):
    need(stage in PRELAUNCH_STAGES,"unknown tiny prelaunch stage")
    return {"status":"TINY_FULLPATH_PRELAUNCH_NONPASS","substage":stage,"linkerInvoked":False,
            "rawPathsIncluded":False,"release":False}

def validate_control_response(row, expected_input_metadata_sha):
    # Exact sanitized actual held-response result from the reviewed caller;
    # not a replacement for the caller's raw-response/physical hold checks.
    need(type(row) is dict and set(row)=={"schema","scope","response","actualInputCount","uniqueInputCount","orderedRoleSha256",
         "inputMetadataSha256","exactFivePrePostHeldInputs","rawPathsIncluded","product","cargo","relink","release"},
         "tiny fullpath control response shape")
    need(type(row["schema"]) is int and row["schema"]==1 and row["scope"]=="TINY_ACTUAL_INPUT_PATH_RESPONSE_MATCH_REVIEW_REQUIRED"
         and F["valid_meta"](row["response"],MAX_RSP) and type(row["actualInputCount"]) is int and row["actualInputCount"]==5
         and type(row["uniqueInputCount"]) is int and row["uniqueInputCount"]==5
         and type(row["orderedRoleSha256"]) is str and F["HEX"].fullmatch(row["orderedRoleSha256"])
         and type(expected_input_metadata_sha) is str and F["HEX"].fullmatch(expected_input_metadata_sha)
         and row["inputMetadataSha256"]==expected_input_metadata_sha and row["exactFivePrePostHeldInputs"] is True
         and all(row[k] is False for k in ("rawPathsIncluded","product","cargo","relink","release")),
         "tiny held response required before control")
    return row
