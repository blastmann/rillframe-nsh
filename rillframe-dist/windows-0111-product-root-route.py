"""Dormant concrete same-job root replay route; no new workflow or authority.
Only the existing final-link proxy may use this route after exact admission.
The original DLL remains the only downstream candidate, and must byte-match
an independent second output. No SDK objects or raw paths are exported.
"""
import hashlib,json,runpy,time
from contextlib import ExitStack,contextmanager
from pathlib import Path
HERE=Path(__file__).resolve().parent
MODE="RF_PRODUCT_FULLPATH_REPLAY_0111"
POLICY_ENV="RF_PRODUCT_LINK_JOB_POLICY_JSON"
TARGET="x86_64-pc-windows-msvc"
SOURCE_SHA_ENV="RF_PRODUCT_SOURCE_FIRST_SHA256"
OWNER_SHA="98d2b24eab51e3297c3d3b0fd04dfb2ae0fef0f3abaf33f1fa33d88f514cbafa"
SEAM_SHA="77e11854734c1fb29ed83c0e1e8d8e07ccbb9e93d0231dfeecb1033e14440659"
FINAL_SHA="c24a79aee9a38105723e5cf6acc305738164cc5a37196eab4f483cc2d886da08"

def need(ok,why):
    if not ok:raise ValueError(why)

def sha(b):return hashlib.sha256(b).hexdigest()
def body(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def exact_source(name,pin):
    p=HERE/name;need(sha(p.read_bytes())==pin,"product-root route source pin")
    return runpy.run_path(str(p))

def admit_route(env):
    # No file/launch authority supplied by ambient mode alone. Owner literal,
    # planner literal, tiny witness, seam literal and source pins must all pass.
    need(env.get(MODE)=="true","product root route not selected")
    O=exact_source("windows-0111-product-owned-link.py",OWNER_SHA)
    need(O["APPROVED_PRODUCT_JOB_SHA256"] is not None,"PRODUCT_JOB_DORMANT")
    text=env.get(POLICY_ENV);need(type(text) is str and 0<len(text)<=32768,"exact product job material policy")
    try:policy=json.loads(text)
    except (TypeError,ValueError):raise ValueError("exact product job material policy") from None
    need(body(policy).decode("ascii")==text,"canonical product job material policy")
    O["policy_gate"](policy,env);O["exact_recipe"](policy,env)
    S=exact_source("windows-0111-product-fullpath-seam.py",SEAM_SHA);raw=(HERE/S["TINY_FILE"]).read_bytes();S["admit"](raw,policy["linker"])
    F=exact_source("windows-0111-final-link-proof.py",FINAL_SHA)
    return O,S,F,policy,raw

def exact_env(env,name):
    found=[v for k,v in env.items() if k.casefold()==name.casefold()]
    need(len(found)==1 and type(found[0]) is str and found[0],"exact toolchain root environment")
    return found[0]

def input_roots(F,env,linker,target,scratch):
    # Derive roles only from the exact already configured toolchain and target.
    # No recursive discovery, file search heuristic or caller role mapping.
    canonical=F["canonical"]
    compiler=canonical(Path(exact_env(env,"RUSTC")))
    need(compiler.name.casefold()=="rustc.exe" and compiler.parent.name.casefold()=="bin","exact Rust library root")
    sdk_raw=exact_env(env,"WindowsSdkDir");version=exact_env(env,"WindowsSDKVersion")
    # VS development environment convention: exactly one terminal separator.
    sdk_name=sdk_raw[:-1] if sdk_raw.endswith("\\") else sdk_raw
    version=version[:-1] if version.endswith("\\") else version
    import re
    need(re.fullmatch(r"10\.0\.[0-9]{1,6}\.0",version) is not None,"exact SDK version")
    sdk=canonical(Path(sdk_name));need(str(sdk)==sdk_name and sdk.name=="10" and sdk.parent.name.casefold()=="windows kits","exact Windows SDK root")
    need(linker.name=="link.exe" and tuple(x.casefold() for x in linker.parts[-4:-1])==("bin","hostx64","x64"),"exact MSVC library root")
    rows={"target":target,"owned-root-scratch":scratch,"rust-target-lib":compiler.parent.parent/"lib"/"rustlib"/TARGET/"lib","msvc-lib":linker.parents[3]/"lib"/"x64","sdk-um":sdk/"Lib"/version/"um"/"x64","sdk-ucrt":sdk/"Lib"/version/"ucrt"/"x64"}
    placed={k:canonical(v) for k,v in rows.items()}
    need(all(a!=b and not a.is_relative_to(b) and not b.is_relative_to(a) for i,a in enumerate(placed.values()) for b in list(placed.values())[i+1:]),"overlapping input root roles")
    return {k:str(v) for k,v in placed.items()}

def exact_product_paths(F,env,work,target,scratch,receipt,mapped,cwd):
    import re
    run=exact_env(env,"GITHUB_RUN_ID");need(re.fullmatch(r"[1-9][0-9]{0,18}",run) is not None,"exact product run")
    canonical=F["canonical"];runner=canonical(Path(exact_env(env,"RUNNER_TEMP")))
    expected=canonical(runner/("nsh-0111-producer-"+run));root=canonical(HERE.parent)
    need(work==expected and target==work/"cargo" and scratch==work/"final-link-scratch" and receipt==work/"final-link-proxy"/"receipt.json" and mapped==work/"desktop-link.map" and cwd==str(root),"exact current owned product paths/cwd")
    need(Path(exact_env(env,"CARGO_TARGET_DIR"))==target,"exact current Cargo target")
    return root

@contextmanager
def held_source_first(F,env,work,api,expected_sha=None):
    # The exact same existing source-first validator/graph/layout, not a new
    # assertion of native success. Actual parent retains the live source EXE;
    # proxy independently reads the immutable current receipt and graph handles.
    D=runpy.run_path(str(HERE/"windows-0111-source-compile-diagnostic.py"))
    rp=work/"standard-source-first.json";gp=work/"evidence"/"cargo-review.json"
    with F["held_parents"](api,[rp,gp]),F["held_identity"](api,rp,limit=256<<10) as rh,F["held_identity"](api,gp,limit=D["O"]["MAX_JSON"]) as gh:
        def inspect_current():
            _,identity,layout,step=D["require_source_first_admission"](env)
            raw=b"".join(rh["chunks"]());graph_raw=b"".join(gh["chunks"]());row=json.loads(raw)
            need(raw==D["canonical"](row) and (expected_sha is None or sha(raw)==expected_sha) and rh["meta"]=={"bytes":len(raw),"sha256":sha(raw)} and gh["meta"]=={"bytes":len(graph_raw),"sha256":sha(graph_raw)},"actual held current source/graph receipts")
            graph=D["O"]["exact_json"](graph_raw);M=D["M"]
            need(graph["sourceRevision"]==identity["recipeHeadSha"] and graph["sourceTree"]==identity["recipeTree"] and graph["cargoLockSha256"]==M["LOCK"],"exact current source graph identity")
            M["verify_graph"](graph_raw,{"cargoReviewSha256":sha(graph_raw)})
            binding={"currentSameRun":{"candidatePlan":{"recipeHead":identity["recipeHeadSha"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"source":M["SOURCE"],"tree":M["TREE"],"lockSha256":M["LOCK"]},"exactGraphSha256":sha(graph_raw),"currentLayoutReceiptSha256":D["sha"](layout),"currentLayoutExternalStepSha256":D["sha"](D["canonical"](step))}}
            D["validate_source_first_receipt"](row,binding);need(row["schema"]==2,"exact current source-first schema")
            proof={"receiptSha256":sha(raw),"graphSha256":sha(graph_raw),"layoutReceiptSha256":D["sha"](layout),"layoutStepSha256":D["sha"](D["canonical"](step)),"recipeHead":identity["recipeHeadSha"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"runAttempt":identity["runAttempt"]}
            return {"binding":binding,"proof":proof,"receipt":row}
        result=inspect_current();frozen=body(result)
        yield result
        need(body(result)==frozen and body(inspect_current())==frozen,"current held source-first binding changed")

def hold_parent_source_first(env,lease,root,work,target,stack):
    _,_,F,_,_=admit_route(env)
    need(lease is not None,"actual source-first live lease required")
    exact_product_paths(F,env,work,target,work/"final-link-scratch",work/"final-link-proxy"/"receipt.json",work/"desktop-link.map",str(root))
    # Real existing source EXE/ancestor lease stays in the producer's ExitStack.
    held=stack.enter_context(held_source_first(F,env,work,F["api_scope"]()))
    parent_source_recheck(env,lease,root,work,target,held)
    return held

def parent_source_recheck(env,lease,root,work,target,held):
    admit_route(env);need(lease is not None,"actual source-first live lease required")
    _,receipt,_=lease.verify(held["binding"],root,target,work,env)
    need(receipt==held["receipt"] and sha(body(receipt)+b"\n")==held["proof"]["receiptSha256"],"live parent source-first receipt changed")
    return True

def run_product_root(env,args,linker,scratch,target,actual,mapped,receipt,api,legacy_held):
    # Called inside F.invoke's existing held linker/response/archive/ancestor
    # scope. Re-admit before consulting any caller-supplied handle or path.
    O,S,F,policy,tiny=admit_route(env);P=S["P"];work=receipt.parent.parent;cwd=str(F["canonical"](Path.cwd()));effective=dict(env)
    exact_product_paths(F,effective,work,target,scratch,receipt,mapped,cwd)
    source_sha=exact_env(effective,SOURCE_SHA_ENV)
    need(len(source_sha)==64 and all(c in "0123456789abcdef" for c in source_sha),"exact parent source-first receipt SHA")
    with held_source_first(F,effective,work,api,source_sha) as source:
        roots=input_roots(F,effective,linker,target,scratch)
        responses={a[1:]:legacy_held[Path(a[1:])] for a in args if a.startswith("@")}
        expanded,binding=S["expand_held"](args,responses,str(scratch))
        plan=P["plan"](expanded,str(work),str(target),str(actual),str(mapped),effective)
        names,_=O["search_names"](plan["firstExpandedProjection"],plan["secondArgs"],effective,cwd,roots,P["path"])
        replay=work/"final-link-replay";F["exact_new_path"](replay)
        for name in plan["firstOutputs"]:F["exact_new_path"](Path(name))
        deadline=time.monotonic()+policy["maxSeconds"]
        # All absolute explicit objects/definitions as well as archives and every
        # actual search root are genuinely held before first launch. Prior archive
        # evidence remains separately retained by the legacy outer owner.
        def role_of(name):
            q=P["path"](name);roles=[k for k,r in roots.items() if q!=P["path"](r) and q.is_relative_to(P["path"](r))]
            need(len(roles)==1,"explicit/recovered input outside exact role")
            return roots[roles[0]]
        with F["held_parents"](api,[Path(n) for n in (*names,*plan["explicitInputs"],*plan["firstOutputs"],str(replay))]),ExitStack() as first_scope:
            dirs={n:first_scope.enter_context(F["held_identity"](api,Path(n),True)) for n in sorted(names)}
            direct={}
            for n in plan["explicitInputs"]:
                role_of(n);q=F["canonical"](Path(n));need(str(q)==n,"explicit canonical input")
                direct[n]=legacy_held[q] if q in legacy_held else first_scope.enter_context(F["held_identity"](api,q,limit=P["F"]["MAX_FILE"]))
            context=S["execution_binding"](cwd,effective,roots,dirs)
            first=O["capture_product_link"](policy,effective,str(linker),"first",args,responses,binding,str(scratch),str(work),str(target),str(actual),str(mapped),cwd,roots,dirs,context,direct,None,None,deadline)
            first_job,first_stdout,first_stderr,first_members=first
            need(first_stderr==b"" and type(first_stdout) is bytes and first_job["stdout"]==P["F"]["meta"](first_stdout) and 0<len(first_stdout)<=16<<20,"first root stream evidence")
            # Hold first output and actual MSVC input-list response before reading.
            for name in plan["firstOutputs"]:F["canonical"](Path(name))
            rsp1=first_scope.enter_context(F["held_identity"](api,Path(plan["firstRsp"]),limit=P["MAX_RESPONSE"]))
            dll1=first_scope.enter_context(F["held_identity"](api,actual,limit=128<<20))
            map1=first_scope.enter_context(F["held_identity"](api,mapped,limit=64<<20))
            first_rsp=b"".join(rsp1["chunks"]());need(P["F"]["meta"](first_rsp)==rsp1["meta"],"actual first fullpath response")
            first_map=map1["meta"].copy();second_evidence={}
            @contextmanager
            def held_parents(names):
                with F["held_parents"](api,[Path(n) for n in names]):yield
            @contextmanager
            def held_file(name,root,limit):
                need(role_of(name)==root,"recovered role changed")
                with F["held_identity"](api,Path(name),limit=limit) as h:yield h
            @contextmanager
            def second_scope(reviewed,state):
                need(reviewed==plan and not state["closed"],"exact second route plan")
                F["exact_new_path"](replay);replay.mkdir()
                with F["held_identity"](api,replay,True),ExitStack() as second_files:
                    for n in reviewed["secondOutputs"]:F["exact_new_path"](Path(n))
                    arg=Path(reviewed["secondResponsePath"])
                    with arg.open("xb") as out:out.write(reviewed["secondResponse"])
                    argument=second_files.enter_context(F["held_identity"](api,arg,limit=P["MAX_RESPONSE"]))
                    @contextmanager
                    def invoke():
                        j,stdout,stderr,members=O["capture_product_link"](policy,effective,str(linker),"second",args,responses,binding,str(scratch),str(work),str(target),str(actual),str(mapped),cwd,roots,dirs,context,direct,state["handles"],argument,deadline)
                        need(stderr==b"" and type(stdout) is bytes and j["stdout"]==P["F"]["meta"](stdout),"second root stream evidence")
                        for n in reviewed["secondOutputs"]:F["canonical"](Path(n))
                        need({str(q) for q in replay.iterdir()}==set(reviewed["secondOutputs"]),"unplanned second output")
                        with F["held_identity"](api,Path(reviewed["secondRsp"]),limit=P["MAX_RESPONSE"]) as response,F["held_identity"](api,Path(reviewed["secondOutput"]),limit=128<<20) as dll,F["held_identity"](api,Path(reviewed["secondMap"]),limit=64<<20) as map2:
                            raw=b"".join(response["chunks"]());need(P["F"]["meta"](raw)==response["meta"],"actual second fullpath response")
                            second_evidence.update(map=map2["meta"].copy(),members=members)
                            yield {"job":j,"rsp":raw,"dll":dll}
                    yield {"argumentResponse":argument,"invoke":invoke}
            result=S["second_candidate"](tiny,policy["linker"],args,responses,binding,str(scratch),str(work),str(target),str(actual),str(mapped),cwd,effective,dirs,context,[*args,plan["firstExtraOption"]],first_job,first_rsp,dll1,roots,direct,{},held_parents,held_file,second_scope)
            need(result["strictBinaryBytesEqual"] is True and result["releaseAuthorized"] is False and set(second_evidence)=={"map","members"},"strict second root bytes/records")
            # First output stays the root consumed by Cargo. Exact first stdout
            # retained locally as legacy map evidence, never raw in new projection.
            result.update(firstMap=first_map,secondMap=second_evidence["map"],firstMembers=first_members,secondMembers=second_evidence["members"],actualOwnerRouteObserved=True,actualProcessProofVerified=False,nativeOwnerAdmissionVerified=False,sourceFirst=source["proof"].copy())
            proof=body(result)+b"\n";need(len(proof)<=4<<20,"bounded product root proof")
            log=first_job["stdout"].copy()
            with (receipt.parent/"linker-output.txt").open("xb") as out:out.write(first_stdout)
            need(F["canonical"](actual)==actual and map1["meta"]==first_map,"first retained product identity")
        return log,proof


def verify_local_receipt(raw,dll,map_meta,log,env):
    need(type(raw) is bytes and 0<len(raw)<=4<<20,"bounded product replay receipt")
    r=json.loads(raw);need(raw==body(r)+b"\n","canonical product replay receipt")
    need(r["scope"]=="REVIEW_REQUIRED_SECOND_HELD_INPUT_PROJECTION_NOT_RELEASE" and r["strictBinaryBytesEqual"] is r["actualOwnerRouteObserved"] is True and r["firstDll"]==r["secondDll"]==dll and r["firstMap"]==map_meta and r["firstManagedClaim"]["stdout"]==log,"actual first product/second replay binding")
    for claim,tag in ((r["firstManagedClaim"],"first"),(r["secondManagedClaim"],"second")):
        if claim["controlledAuxiliaryDrain"]:
            out=claim["controlledAuxiliaryProof"]["postOutput"];need(all(out[k]==r[tag+suffix] for k,suffix in (("dll","Dll"),("map","Map"),("rsp","Rsp"))),"exact local controlled output binding")
    source=r["sourceFirst"]
    need(set(source)=={"receiptSha256","graphSha256","layoutReceiptSha256","layoutStepSha256","recipeHead","recipeTree","runId","runAttempt"} and source["receiptSha256"]==exact_env(env,SOURCE_SHA_ENV) and source["recipeHead"]==exact_env(env,"RF_EXPECTED_RECIPE_SHA") and source["recipeTree"]==exact_env(env,"RF_EXPECTED_RECIPE_TREE") and str(source["runId"])==exact_env(env,"GITHUB_RUN_ID") and type(source["runAttempt"]) is int and source["runAttempt"]==1,"current source-first product receipt binding")
    need(all(r[k] is False for k in ("actualProcessProofVerified","nativeOwnerAdmissionVerified","firstImplicitPreheld","rawNamesIncluded","completeLinkedClosureVerified","sourceCorrespondenceVerified","cleanRelinkVerified","rightsApproved","retentionAuthorized","releaseAuthorized")),"no product replay authority")
    return True
