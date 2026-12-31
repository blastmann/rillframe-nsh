"""Dormant product debug-dialect plan. Pure source/held-callback projection only.

No native API, process, publication or admission entry. Existing non-debug
planner/parser remain immutable. Actual output shape and product input grammar
must still pass this bounded exact projection on the same real link.
"""
import hashlib,json,runpy,time
from contextlib import ExitStack,contextmanager
from pathlib import Path
HERE=Path(__file__).resolve().parent
PLAN_SHA="e1463b2cc25864148375bb307ee0c30a5959b3c39be0780cb1e8094a56c1ce69"
IDENTITY_SHA="d9e19de54447125fac2f93f45ec38a69b3a11a1c376a4ea8b09b8c68ca557a93"
TINY_SHA="5e161f9d9eef806ae3442056d14be4aee55d17c76effdfeeec326ae5678053dd"
TINY_FILE="windows-0111-product-debug-fixture-actual-53030199545.json"
NATVIS=("intrinsic.natvis","liballoc.natvis","libcore.natvis","libstd.natvis")
DEBUG_ROLES=tuple("DEBUGGER_"+n.split(".")[0].upper() for n in NATVIS)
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
def debugger_holds(rust_sysroot,held,*,deadline):
    """Caller must obtain sysroot from exact current held rustc and retain these
    four independent no-follow/no-delete file and ancestor handles. No discovery
    or opening is done here; prior run physical identities are not reused."""
    root=path(rust_sysroot)/"lib"/"rustlib"/"etc"
    names=[str(root/n) for n in NATVIS];need(type(held) is dict and set(held)==set(names),"EXACT_DEBUGGER_INPUT_SET")
    b=basis((HERE/TINY_FILE).read_bytes())["debuggerInputs"]
    result={}
    for leaf,n in zip(NATVIS,names):
        m=held_meta(held[n],n,1<<20,deadline)
        need(m["meta"]=={k:b[leaf][k] for k in ("bytes","sha256")},"EXACT_CURRENT_NATVIS_BYTES")
        result[n]=m
    physical_roles_disjoint(held)
    return result
def debug_plan(expanded,work,target,out,mapfile,env,rust_sysroot,debugger):
    """Plan v2 rejects unproved flags and keeps original token ordering. Native
    activation is deliberately separate; this method cannot confer authority."""
    P["response_bytes"](expanded)
    root=path(rust_sysroot)/"lib"/"rustlib"/"etc";expected=[str(root/n) for n in NATVIS]
    need(type(debugger) is dict and list(debugger)==expected,"ORDERED_EXACT_DEBUGGER_HOLDS")
    witness=basis((HERE/TINY_FILE).read_bytes())["debuggerInputs"]
    need(all(type(debugger[n]) is dict and set(debugger[n])=={"meta","identitySha256"} and debugger[n]["meta"]=={k:witness[leaf][k] for k in ("bytes","sha256")} and F["HEX"].fullmatch(debugger[n]["identitySha256"]) for n,leaf in zip(expected,NATVIS)) and len({r["identitySha256"] for r in debugger.values()})==4,"EXACT_DEBUGGER_BOUND_PROJECTION")
    values=[];alts=[];plain=[];insert=[];debug_count=0;debug_sequence=[]
    for a in expanded:
        upper=a.upper()
        if upper=="/DEBUG":
            debug_count+=1;debug_sequence.append("/DEBUG");insert.append((len(plain),a))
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
    base=P["plan"](plain,work,target,out,mapfile,env)
    need(sum(a.startswith("/DEF:") for a in plain)==1 and sum(a.startswith("/IMPLIB:") for a in plain)==1,"EXACT_DEF_IMPLIB_FLAGS")
    definition=next(a.split(":",1)[1] for a in plain if a.startswith("/DEF:"))
    need(path(definition).suffix.lower()==".def","EXACT_DEFINITION")
    need(all(path(n).suffix.lower() in BARE_SUFFIXES|{".def",".exp"} for n in base["explicitInputs"]) and base["explicitInputs"].count(definition)==1,"EXACT_PRODUCT_LINKED_INPUT_SUFFIX")
    for n in base["explicitInputs"]:
        if path(n).suffix.lower() in (".obj",".o",".def",".exp"):
            need(sum(a==n or a.partition(":")[0] in ("/DEF","/DEFAULTLIB","/NODEFAULTLIB","/WHOLEARCHIVE") and a.partition(":")[2]==n for a in plain)==1,"EXACT_SINGLE_DIRECT_NONARCHIVE")
    first=list(base["firstExpandedProjection"]);second=list(base["secondArgs"])
    for index,a in reversed(insert):
        first.insert(index,a);second.insert(index,a)
    need(first==expanded+[base["firstExtraOption"]],"ORIGINAL_DEBUG_ORDER")
    output=path(out);out2=path(base["secondOutput"])
    expect_import=output.with_suffix(".dll.lib")
    need("/IMPLIB:"+str(expect_import) in plain,"EXACT_RUST_DLL_IMPLIB")
    def roles(dll,map_path,rsp,implib):
        return {"dll":str(dll),"map":map_path,"rsp":rsp,"implib":str(implib),"exp":str(implib.with_suffix(".exp")),"pdb":str(dll.with_suffix(".pdb"))}
    one=roles(output,mapfile,base["firstRsp"],expect_import)
    two=roles(out2,base["secondMap"],base["secondRsp"],out2.with_suffix(".dll.lib"))
    all_output=[*one.values(),*two.values(),base["secondResponsePath"]]
    need(len({path(n) for n in all_output})==13 and all(len(n)<260 for n in all_output),"EXACT_SIX_DISJOINT_OUTPUTS")
    need(not set(map(path,all_output))&set(map(path,[*base["explicitInputs"],*expected])),"NO_GENERATED_INPUT_COLLISION")
    need(set(base["firstOutputs"])==set(one.values())-set((one["exp"],one["pdb"])) and set(base["secondOutputs"])==set(two.values())-set((two["exp"],two["pdb"]))|{base["secondResponsePath"]},"EXACT_COMMON_OUTPUT_PLAN")
    return {"schema":2,"scope":"DORMANT_PRODUCT_DEBUG_OBSERVATION_PLAN","actualTinySha256":TINY_SHA,"firstExpandedProjection":first,"secondArgs":second,"secondResponse":P["response_bytes"](second),"firstExtraOption":base["firstExtraOption"],"secondResponsePath":base["secondResponsePath"],"debuggerInputs":expected,"explicitInputs":base["explicitInputs"],"definition":definition,"firstOutputs":one,"secondOutputs":two,"actualProductAuthorized":False,"releaseAuthorized":False}
def typed_rsp(raw,plan,roots,direct):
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
    allowed=F["ROLES"]|{"msvc-atlmfc-lib"}
    need(type(roots) is dict and 0<len(roots)<=len(allowed) and set(roots)<=allowed,"EXACT_SELECTED_INPUT_ROLES")
    placed={k:path(v) for k,v in roots.items()}
    need(all(a!=b and not a.is_relative_to(b) and not b.is_relative_to(a) for i,a in enumerate(placed.values()) for b in list(placed.values())[i+1:]),"EXACT_NONOVERLAPPING_INPUT_ROOTS")
    debugger=plan["debuggerInputs"];definition=plan["definition"]
    expected=plan["explicitInputs"]
    need(type(direct) is dict and set(expected)<=set(direct) and bool(direct) and len(direct)<=P["MAX_FILES"] and all(F["valid_meta"](m,F["MAX_FILE"]) for m in direct.values()),"EXACT_DIRECT_PREHELD_SCOPE")
    blocked={path(n) for n in (*plan["firstOutputs"].values(),*plan["secondOutputs"].values(),plan["secondResponsePath"],*debugger)}
    debugseen=[];defs=0;rows=[];names=[];spellings={}
    for line in lines:
        need(len(line)>=6 and line[0]==line[-1]=='"' and '"' not in line[1:-1],"EXACT_TYPED_RSP_QUOTE")
        t=line[1:-1]
        if t[:8].isascii() and t[:8].upper()=="/NATVIS:":
            n=t[8:];path(n);need(n in debugger and n not in debugseen,"EXACT_TYPED_NATVIS")
            debugseen.append(n);rows.append(("debugger",DEBUG_ROLES[debugger.index(n)],n));continue
        if t[:5].isascii() and t[:5].upper()=="/DEF:":
            n=t[5:];need(n==definition and defs==0,"EXACT_TYPED_DEF");defs+=1
        else:
            n=t;need(path(n).suffix.lower() in BARE_SUFFIXES or (path(n).suffix.lower()==".exp" and n in expected and n in direct),"EXACT_TYPED_BARE_INPUT")
        q=path(n);need(q not in blocked and (q not in spellings or spellings[q]==n and q.suffix.lower() in (".lib",".rlib")),"NO_OUTPUT_OR_ALIASED_INPUT")
        spellings[q]=n
        roles=[k for k,r in placed.items() if q!=r and q.is_relative_to(r)]
        need(len(roles)==1,"EXACT_RECOVERED_SELECTED_ROLE")
        names.append(n);rows.append(("linked",roles[0],n))
    need(debugseen==debugger and defs==1 and set(direct)<=set(names) and len(set(names))<=P["MAX_FILES"],"EXACT_TYPED_COMPLETE_INPUT_SCOPE")
    return rows
@contextmanager
def held_typed_recovered(plan,raw,roots,direct_held,debugger_held,rust_sysroot,source_evidence,held_parents,held_file,*,deadline):
    """Caller supplies exact currently live held direct inputs and separately
    held debugger files. Implicit files are post-first observations only."""
    direct={n:h["meta"].copy() for n,h in direct_held.items()}
    rows=typed_rsp(raw,plan,roots,direct)
    debug=debugger_holds(rust_sysroot,debugger_held,deadline=deadline)
    need(list(debug)==plan["debuggerInputs"],"EXACT_SEPARATE_DEBUGGER_HOLDS")
    linked=[(role,n) for kind,role,n in rows if kind=="linked"]
    unique={n:role for role,n in linked}
    need(set(source_evidence)<=set(unique),"EXACT_SOURCE_EVIDENCE_SCOPE")
    first_direct={n:held_meta(h,n,F["MAX_FILE"],deadline) for n,h in direct_held.items()}
    with held_parents(tuple(unique)),ExitStack() as stack:
        handles={};byname={};total=0
        for n,role in unique.items():
            need(time.monotonic()<deadline,"EXACT_RECOVERED_HOLD_DEADLINE")
            h=stack.enter_context(held_file(n,roots[role],F["MAX_FILE"]))
            p=P["observed_row"](n,role,h,source_evidence.get(n),deadline)
            if n in first_direct:
                need(held_meta(h,n,F["MAX_FILE"],deadline)==first_direct[n],"EXACT_DIRECT_RECOVERED_IDENTITY")
            total+=p["bytes"];need(total<=F["MAX_TOTAL"],"EXACT_RECOVERED_AGGREGATE")
            handles[n]=h;byname[n]=p
        physical_roles_disjoint(handles,debugger_held)
        metadata=[{"ordinal":i,**byname[n]} for i,(_,n) in enumerate(linked)]
        frozen=body(metadata);state={"closed":False,"handles":dict(handles),"linkedRows":metadata,"debuggerRows":debug,"typedRows":list(rows),"firstRsp":F["meta"](raw),"firstImplicitPreheld":False}
        yield state
        need(state["closed"] is False and state["typedRows"]==rows and body(state["linkedRows"])==frozen and state["debuggerRows"]==debug and state["firstRsp"]==F["meta"](raw) and set(state["handles"])==set(handles) and all(state["handles"][n] is h for n,h in handles.items()),"EXACT_RECOVERED_STATE_CHANGED")
        for n,role in unique.items():
            need(P["observed_row"](n,role,handles[n],source_evidence.get(n),deadline)==byname[n],"EXACT_RECOVERED_CLOSE_CHANGED")
        need(all(held_meta(h,n,F["MAX_FILE"],deadline)==first_direct[n] for n,h in direct_held.items()),"EXACT_DIRECT_CLOSE_CHANGED")
        need(debugger_holds(rust_sysroot,debugger_held,deadline=deadline)==debug,"EXACT_DEBUGGER_CLOSE_CHANGED")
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
