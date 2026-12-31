"""Dormant exact root-link two-pass plan; no linker, Win32, file or process entry.
First implicit inputs are POST-link evidence only. Only a later independently
reviewed actual caller can supply retained native input handles to the replay.
"""
from contextlib import ExitStack, contextmanager
import hashlib,json,re,runpy,time
from pathlib import Path
from pathlib import PureWindowsPath as W
HERE=Path(__file__).resolve().parent
HELPER_SHA="1202f7dd20ef668da3f121c9302b5ca37669deae202cec2325c73f1370fcb2be"
APPROVED_POLICY_SHA256="0da62c58ae1d90548d2e66fa9c1872d39ad878463465de46aae44843f1751814"
APPROVED_TINY_ACTUAL_SHA256="6e01f7828774fde461a1aa62b6d053e4b15a71ff807d09084a4d5bfba9f88a09"
TARGET="x86_64-pc-windows-msvc";DLL="nsh_platform_windows.dll"
MAX_ARGS=16000;MAX_RESPONSE=16<<20;MAX_FILES=1056
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def body(o):return json.dumps(o,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
source=HERE/"windows_0111_fullpath_rsp.py"
need(sha(source.read_bytes())==HELPER_SHA,"exact reviewed fullpath parser")
F=runpy.run_path(str(source))
def policy(tiny):
    need(type(tiny) is str and F["HEX"].fullmatch(tiny),"tiny actual evidence digest")
    return {"schema":1,"scope":"EXACT_SAME_JOB_SECOND_LINK_INPUT_HOLD_CANDIDATE_ONLY",
            "tinyActualReviewedSha256":tiny,"fullpathHelperSha256":HELPER_SHA,"linker":F["LINKER"],
            "maxFiles":MAX_FILES,"maxInputBytes":F["MAX_TOTAL"],"firstImplicitPreheld":False,
            "secondExactOrderedInputs":True,"binaryByteEqualityRequired":True,
            "sourceIdentityCausalClaim":False,"release":False}
def require_admitted(actual_linker,tiny):
    need(APPROVED_POLICY_SHA256 is not None and APPROVED_TINY_ACTUAL_SHA256 is not None
         and tiny==APPROVED_TINY_ACTUAL_SHA256 and sha(body(policy(tiny)))==APPROVED_POLICY_SHA256,
         "PRODUCT_FULLPATH_REPLAY_DORMANT")
    need(actual_linker==F["LINKER"],"unreviewed root LINK.exe")

# Conservative source-only dialect. No guessed unknown options, PDB/debug,
# incremental/LTCG, profile DB, manifest sidecar, signing or executable flags.
# Actual Rust root arguments must be independently observed before enabling.
PLAIN=frozenset(("/NOLOGO","/DLL","/NOENTRY","/MACHINE:X64","/NODEFAULTLIB","/INCREMENTAL:NO","/OPT:REF","/OPT:ICF","/OPT:REF,ICF","/OPT:NOREF","/OPT:NOICF","/VERBOSE:LIB","/DYNAMICBASE","/NXCOMPAT","/HIGHENTROPYVA","/GUARD:CF","/CETCOMPAT","/BREPRO","/MANIFEST:NO","/DEBUG:NONE"))
LEAF=re.compile(r"[A-Za-z0-9_+.-]{1,180}(?:\.lib|\.rlib)\Z",re.I)
def path(s):return F["path_literal"](s)
def exact_output(s,expected):
    need(type(s) is str and path(s)==expected and s==str(expected),"foreign or aliased output")
def allowed_input_operand(a):
    if LEAF.fullmatch(a):
        stem=a.split(".",1)[0].upper()
        need(stem not in {"CON","PRN","AUX","NUL","CLOCK$","CONIN$","CONOUT$"} and re.fullmatch(r"(?:COM|LPT)[1-9]",stem) is None,"reserved bare archive device")
        return
    p=path(a);need(str(p)==a and p.suffix.lower() in F["SUFFIXES"],"unknown root operand")
def response_bytes(args):
    # Existing reviewed Rust response parser recognizes exactly one literal
    # quoted token per line. No implicit option insertion or quoting guess.
    # Controlled hosted replay only: ASCII until actual tool grammar witnesses
    # more. This is not a restriction on general product/user file paths.
    need(type(args) is list and 0<len(args)<=MAX_ARGS and all(type(a) is str and a and not a.startswith("@") and not any(c in a for c in ('"', '\r','\n','\0')) and not a.endswith("\\") and all(32<=ord(c)<=126 for c in a) for a in args),"unsafe root response token")
    raw=b"\xff\xfe"+("\r\n".join('"'+a+'"' for a in args)+"\r\n").encode("utf-16-le")
    need(0<len(raw)<=MAX_RESPONSE,"response byte bound")
    return raw
def plan(expanded,work,target,actual_out,map_path,env):
    """Returns local plans only; no actual invocation. Caller must hold original
    args/response and every output ancestor, exclusive fresh names, no LINK env.
    Requires no external output or ambiguous MSVC option; rejects unknown actual
    dialect until separately reviewed. Both commands are exact ordered tokens.
    """
    work=path(work);target=path(target);out=path(actual_out);mapfile=path(map_path)
    need(out in (target/TARGET/"release"/DLL,target/TARGET/"release"/"deps"/DLL)
         and mapfile==work/"desktop-link.map" and target!=work,"root output scope")
    need(type(env) is dict and not any(k.casefold() in ("link","_link_") for k in env),"ambient LINK options")
    response_bytes(expanded) # bound and simple exact args, no nested @
    replay=work/"final-link-replay";rsp1=work/"final-link-proxy"/"root-link-inputs.rsp";rsp2=replay/"root-link-inputs.rsp"
    out2=replay/DLL;map2=replay/"desktop-link.map";arg2=replay/"replay-arguments.rsp"
    need(all(len(str(p))<260 for p in (rsp1,rsp2,out2,map2,arg2)),"replay path bound")
    seen={};second=[];explicit=[]
    for a in expanded:
        key,value=(a.split(":",1)+[None])[:2] if ":" in a else (a,None)
        u=key.upper()
        if u in ("/OUT","/MAP","/IMPLIB"):
            need(value is not None and a.startswith(u+":") and u not in seen,"ambiguous root output flag")
            want=out if u=="/OUT" else mapfile if u=="/MAP" else out.with_suffix(".dll.lib")
            if u=="/IMPLIB":
                # Allow only exact known sibling import output, either MSVC
                # stem or Rust dll.lib. No inferred basename elsewhere.
                candidate=path(value);need(candidate in (out.with_suffix(".lib"),out.with_suffix(".dll.lib")),"foreign implib")
                want=candidate
            exact_output(value,want);seen[u]=value
            second.append(u+":"+str(out2 if u=="/OUT" else map2 if u=="/MAP" else replay/want.name))
        elif a=="/PDBALTPATH:nsh_platform_windows.pdb":
            # Exact already observed producer non-output filename hint only.
            second.append(a)
        elif a.upper() in PLAIN:
            second.append(a)
        elif u in ("/LIBPATH","/DEF","/DEFAULTLIB","/NODEFAULTLIB","/WHOLEARCHIVE"):
            need(value is not None and a.startswith(u+":") and value,"malformed input option")
            if u=="/LIBPATH":
                need(str(path(value))==value,"aliased search root")
            elif u=="/DEF":
                need(str(path(value))==value and path(value).suffix.lower()==".def","foreign definition input");explicit.append(value)
            else:
                allowed_input_operand(value)
                if not LEAF.fullmatch(value):explicit.append(value)
            second.append(a)
        else:
            need(not a.startswith(("/","-")),"unknown root option")
            allowed_input_operand(a);second.append(a)
            if not LEAF.fullmatch(a):explicit.append(a)
    need(set(seen) in ({"/OUT","/MAP"},{"/OUT","/MAP","/IMPLIB"})
         and sum(a.upper()=="/VERBOSE:LIB" for a in expanded)==1 and sum(a.upper()=="/DLL" for a in expanded)==1,"exact root flags")
    first=[*expanded,"/LINKREPROFULLPATHRSP:"+str(rsp1)]
    second.append("/LINKREPROFULLPATHRSP:"+str(rsp2))
    # These are actual-output options only. Fresh parent, observed file names,
    # no retry in existing output directory; native caller must prove absence.
    outputs1=[*seen.values(),str(rsp1)];outputs2=[str(out2),str(map2),str(rsp2),str(arg2)]
    if "/IMPLIB" in seen:outputs2.append(str(replay/path(seen["/IMPLIB"]).name))
    need(len({path(x) for x in outputs1+outputs2})==len(outputs1+outputs2),"output alias")
    need(bool(explicit) and len({path(x) for x in explicit})==len(set(explicit)) and not set(map(path,explicit))&set(map(path,outputs1+outputs2)),"aliased explicit input or output collision")
    return {"explicitInputs":list(dict.fromkeys(explicit)),"firstExtraOption":first[-1],"firstExpandedProjection":first,"secondArgs":second,"firstRsp":str(rsp1),"secondRsp":str(rsp2),"secondResponse":response_bytes(second),"secondResponsePath":str(arg2),"secondOutput":str(out2),"secondMap":str(map2),"firstOutputs":outputs1,"secondOutputs":outputs2}

def path_rows(raw,roots,direct,explicit):
    need(type(roots) is dict and 0<len(roots)<=len(F["ROLES"]) and set(roots)<=F["ROLES"],"exact input root roles")
    placed={k:path(v) for k,v in roots.items()}
    need(len(set(placed.values()))==len(placed),"ambiguous roots")
    names=F["parse_rsp"](raw)
    unique=set(names);need(len(unique)<=MAX_FILES and len({path(n) for n in names})==len(unique),"input alias/count")
    need(type(direct) is dict and type(explicit) is list and bool(explicit) and len(explicit)==len(set(explicit)) and set(explicit)<=set(direct) and 0<len(direct)<=MAX_FILES and set(direct)<=unique and all(F["valid_meta"](m,F["MAX_FILE"]) for m in direct.values()),"preheld direct scope")
    records={}
    for n in names:
        p=path(n);roles=[k for k,r in placed.items() if p!=r and p.is_relative_to(r)]
        need(len(roles)==1,"unknown or overlapping input root")
        records[n]=roles[0]
    return names,records
def stream(chunks,meta,deadline):
    s=F["Stream"](chunks,meta,deadline);s.finish()
def observed_row(name,role,h,source_id,deadline):
    need(str(h["path"])==name and F["valid_meta"](h["meta"],F["MAX_FILE"]) and type(h["identity"]) is tuple and len(h["identity"])==6 and all(type(x) is int and x>=0 for x in h["identity"]) and h["identity"][3]==h["meta"]["bytes"],"exact held file")
    need(source_id is None or type(source_id) is str and F["HEX"].fullmatch(source_id),"reviewed source evidence digest")
    stream(h["chunks"],h["meta"],deadline)
    return {"pathSha256":sha(name.encode("utf-8")),"role":role,"suffix":path(name).suffix.lower(),**h["meta"],"physicalIdentitySha256":sha(body(list(h["identity"]))),"sourceEvidenceSha256":source_id}

@contextmanager
def held_recovered_inputs(first_rsp,roots,direct,explicit,source_evidence,held_parents,held_file):
    """Future native owner adapter only. Existing v6 held_identity/held_parents
    provides real no-follow/no-delete/read-only identity checks. These pure
    projections cannot turn a supplied callback into actual proof. Names and
    handles stay local. Source evidence is separate attribution, never inferred
    from leaf name; absent evidence stays null. Current gate remains dormant.
    """
    names,roles=path_rows(first_rsp,roots,direct,explicit)
    need(type(source_evidence) is dict and set(source_evidence)<=set(roles),"source evidence scope")
    source_evidence=dict(source_evidence);deadline=time.monotonic()+F["MAX_SECONDS"];state={"closed":False,"rows":None,"names":list(names),"handles":{},"firstRsp":F["meta"](first_rsp)}
    with held_parents(tuple(roles)),ExitStack() as stack:
        byname={};total=0
        for n,role in roles.items():
            need(time.monotonic()<=deadline,"held input time bound")
            h=stack.enter_context(held_file(n,roots[role],F["MAX_FILE"]))
            r=observed_row(n,role,h,source_evidence.get(n),deadline)
            need(n not in direct or h["meta"]==direct[n],"direct input bytes changed")
            total+=r["bytes"];need(total<=F["MAX_TOTAL"],"held aggregate input bound")
            byname[n]=r;state["handles"][n]=h
        state["rows"]=[{"ordinal":i,**byname[n]} for i,n in enumerate(names)];frozen=body(state["rows"]);handles=dict(state["handles"])
        yield state
        need(body(state["rows"])==frozen and state["names"]==names and set(state["handles"])==set(handles) and all(state["handles"][n] is h for n,h in handles.items()),"held projection mutated")
        # All handles must remain live across the intentional second link.
        for n,role in roles.items():
            need(observed_row(n,role,state["handles"][n],source_evidence.get(n),deadline)==byname[n],"held input changed before close")
    state["closed"]=True;state["rowsSha256"]=sha(frozen);state["handles"].clear()

def binary_compare(first,second):
    # Caller supplies two live owner-held root output handles, not hashes
    # alone. Existing v6 chunks are deterministic 1MiB reads. No timestamps,
    # signature, PDB or path normalization. Any unequal byte is NONPASS.
    a,b=first["meta"],second["meta"]
    need(F["valid_meta"](a,128<<20) and a==b,"root binary differs; no normalized equivalence assumed")
    left=iter(first["chunks"]());right=iter(second["chunks"]());d=hashlib.sha256();size=0
    while True:
        x,y=next(left,None),next(right,None)
        if x is None and y is None:break
        need(type(x) is bytes and type(y) is bytes and 0<len(x)<=1<<20 and x==y,"held root binary bytes differ")
        size+=len(x);need(size<=a["bytes"],"held binary size bound");d.update(x)
    need(size==a["bytes"] and d.hexdigest()==a["sha256"],"held binary recheck differs")
    return a,b

def compare(first_rsp,second_rsp,roots,direct,explicit,state,first_dll,second_dll):
    # Exact response *order*, not equal sorted basenames. No positive result
    # before the native caller's full hold/recheck and actual Job proof.
    first,roles=path_rows(first_rsp,roots,direct,explicit);second,second_roles=path_rows(second_rsp,roots,direct,explicit)
    need(first==second and roles==second_roles and state["closed"] is True and not state["handles"] and state["names"]==first and state["firstRsp"]==F["meta"](first_rsp),"second input set/order/held scope differs")
    rows=state["rows"];need(type(rows) is list and len(rows)==len(first) and sha(body(rows))==state["rowsSha256"],"held row inverse")
    need(all(r["ordinal"]==i and r["pathSha256"]==sha(n.encode("utf-8")) and r["role"]==roles[n] for i,(n,r) in enumerate(zip(first,rows))),"held row mismatch")
    first_meta,second_meta=binary_compare(first_dll,second_dll)
    receipt={"schema":1,"scope":"REVIEW_REQUIRED_SECOND_HELD_INPUT_PROJECTION_NOT_RELEASE","firstRsp":F["meta"](first_rsp),"secondRsp":F["meta"](second_rsp),"firstDll":first_meta,"secondDll":second_meta,"inputRows":rows,
             "uniqueInputCount":len(roles),"unattributedInputCount":sum(1 for r in rows if r["sourceEvidenceSha256"] is None),"strictBinaryBytesEqual":True,"firstImplicitPreheld":False,
             "rawNamesIncluded":False,"completeLinkedClosureVerified":False,"sourceCorrespondenceVerified":False,"cleanRelinkVerified":False,"rightsApproved":False,"retentionAuthorized":False,"releaseAuthorized":False}
    need(len(body(receipt))<=4<<20,"sanitized receipt bound")
    return receipt
