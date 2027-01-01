"""Exact V2 observation-only product root route; no standalone launch entry.

Caller admits immutable product owner/material and current source-first scope.
Every process launch stays in the existing product owner. No package, source
attribution, retention, publication or release authority.
"""
import hashlib,json,time
from contextlib import ExitStack,contextmanager
from pathlib import Path
DEBUG_PLAN_SHA="328abd9125adc76d9611c631e442a6fc21e5b34d3e11db1c7ac10d230dba50a6"
def need(ok,code):
    if not ok:raise ValueError(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def body(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def held_raw(h,cap):
    raw=b"".join(h["chunks"]())
    need(0<len(raw)<=cap and h["meta"]=={"bytes":len(raw),"sha256":sha(raw)},"DEBUG_HELD_RAW_BINDING")
    return raw
def check_control_output(job,snapshot):
    if job["controlledAuxiliaryDrain"]:
        p=job["controlledAuxiliaryProof"]
        need(p["preOutput"]==p["postOutput"]=={k:v["meta"] for k,v in snapshot.items()},"DEBUG_CONTROLLED_SIX_OUTPUT_BINDING")
def run(R,O,S,F,D,policy,tiny,effective,args,linker,scratch,target,actual,mapped,receipt,api,legacy_held):
    # Source identity and ordinary canonical cwd/path assumptions remain intact.
    need(policy["schema"]==2 and policy["debugPlanSha256"]==DEBUG_PLAN_SHA and policy["controlledAuxiliaryAllowed"] is True,"DEBUG_ROUTE_ADMISSION")
    work=receipt.parent.parent;cwd=str(F["canonical"](Path.cwd()))
    R["exact_product_paths"](F,effective,work,target,scratch,receipt,mapped,cwd)
    source_sha=R["exact_env"](effective,R["SOURCE_SHA_ENV"])
    need(len(source_sha)==64 and all(c in "0123456789abcdef" for c in source_sha),"DEBUG_SOURCE_FIRST_SHA")
    with R["held_source_first"](F,effective,work,api,source_sha) as source,ExitStack() as live:
        base_roots=R["input_roots"](F,effective,linker,target,scratch);home=R["exact_registry_home"](F,effective)
        responses={a[1:]:legacy_held[Path(a[1:])] for a in args if a.startswith("@")}
        expanded,binding=S["expand_held"](args,responses,str(scratch))
        deadline=time.monotonic()+policy["maxSeconds"]
        compiler=F["canonical"](Path(R["exact_env"](effective,"RUSTC")))
        need(compiler.name.casefold()=="rustc.exe" and compiler.parent.name=="bin","DEBUG_EXACT_CURRENT_RUSTC")
        sysroot=F["canonical"](compiler.parent.parent)
        D["source_debugger_basis"](source["graph"])
        debugger_roles=D["debugger_candidates"](expanded,str(sysroot),str(actual))
        dbgpaths=[F["canonical"](Path(n)) for n in debugger_roles]
        need([str(p) for p in dbgpaths]==list(debugger_roles),"DEBUG_EXACT_GENERATED_LEXICAL_IDENTITY")
        live.enter_context(F["held_parents"](api,[compiler,*dbgpaths]))
        # Actual presently selected Rust compiler path and all seven exact data files
        # stay held through both links; content matches exact prior public pins.
        compiler_held=live.enter_context(F["held_identity"](api,compiler,limit=64<<20))
        debugger={str(p):live.enter_context(F["held_identity"](api,p,limit=1<<20)) for p in dbgpaths}
        debug_binding=D["debugger_holds"](str(sysroot),debugger,deadline=deadline,product_paths=debugger_roles)
        plan=D["debug_plan"](expanded,str(work),str(target),str(actual),str(mapped),effective,str(sysroot),debug_binding,product=True)
        plan_fixed=body({k:v for k,v in plan.items() if k!="secondResponse"});response_fixed=plan["secondResponse"]
        materials=D["registry_materials"](expanded,plan,home,source["graph"]);roots=D["registry_roots"](base_roots,materials)
        for m in materials.values():
            q=F["W"]["held_path"](Path(home),Path(m["root"]));need(str(q)==m["root"],"DEBUG_EXACT_REGISTRY_ROOT_PHYSICAL")
        names,_=O["search_names"](plan["firstExpandedProjection"],plan["secondArgs"],effective,cwd,roots,S["P"]["path"])
        replay=work/"final-link-replay";F["exact_new_path"](replay)
        for n in plan["firstOutputs"].values():F["exact_new_path"](Path(n))
        live.enter_context(F["held_parents"](api,[Path(n) for n in (*names,*plan["explicitInputs"],*plan["firstOutputs"].values(),str(replay))]))
        dirs={n:live.enter_context(F["held_identity"](api,Path(n),True)) for n in sorted(names)}
        registry_extra={}
        for m in materials.values():
            for key,meta in (("archive","archiveMeta"),("buildSource","buildMeta")):
                n=m[key];q=F["W"]["held_path"](Path(home),Path(n));need(str(q)==n,"DEBUG_EXACT_REGISTRY_SOURCE_PHYSICAL")
                live.enter_context(F["held_parents"](api,[q]));registry_extra[n]=live.enter_context(F["held_identity"](api,q,limit=m[meta]["bytes"]))
        def role_of(n):
            q=D["path"](n);roles=[k for k,r in roots.items() if q!=D["path"](r) and q.is_relative_to(D["path"](r))]
            need(len(roles)==1,"DEBUG_INPUT_ROLE")
            return roots[roles[0]]
        # The searched CRT is not an explicit direct argument: bind the
        # exact current selected MSVC file separately, retaining the raw token.
        default_name=D["default_search_scope"](plan,roots,dirs,O["default_leaf_present"])
        need(default_name not in plan["explicitInputs"],"DEBUG_DEFAULT_NOT_EXPLICIT")
        live.enter_context(F["held_parents"](api,[Path(default_name)]))
        direct={}
        for n in [*plan["explicitInputs"],default_name]:
            input_root=role_of(n);q=F["canonical"](Path(n));need(str(q)==n,"DEBUG_EXPLICIT_CANONICAL")
            if input_root in {m["root"] for m in materials.values()}:
                need(any(n==m["library"] and input_root==m["root"] for m in materials.values()) and str(F["W"]["held_path"](Path(input_root),q))==n,"DEBUG_EXACT_REGISTRY_IMPORT_PHYSICAL")
            direct[n]=legacy_held[q] if q in legacy_held else live.enter_context(F["held_identity"](api,q,limit=D["F"]["MAX_FILE"]))
        # The outer old archive/response holds remain intact. No lost direct
        # archive from that prior parser can be silently omitted in V2.
        need(set(str(p) for p in legacy_held)<=set(direct)|set(responses),"DEBUG_LEGACY_DIRECT_HOLD_SCOPE")
        default_fixed=D["default_library_metadata"](plan,roots,direct,deadline)
        registry_fixed=D["registry_hold_projection"](materials,direct,registry_extra,dirs,O["registry_leaf_names"],deadline)
        direct_fixed={n:(h["meta"].copy(),h["identity"]) for n,h in direct.items()}
        D["physical_roles_disjoint"](direct,registry_extra,debugger,responses,{"compiler":compiler_held})
        context=S["execution_binding"](cwd,effective,roots,dirs)
        def rebind():
            now,b=S["expand_held"](args,responses,str(scratch))
            need(now==expanded and b==binding and R["input_roots"](F,effective,linker,target,scratch)==base_roots and R["exact_registry_home"](F,effective)==home and S["execution_binding"](cwd,effective,roots,dirs)==context,"DEBUG_EXECUTION_CONTEXT_CHANGED")
            need(D["debugger_holds"](str(sysroot),debugger,deadline=deadline,product_paths=debugger_roles)==debug_binding,"DEBUG_DEBUGGER_CHANGED")
            current=D["debug_plan"](now,str(work),str(target),str(actual),str(mapped),effective,str(sysroot),debug_binding,product=True)
            need(body({k:v for k,v in current.items() if k!="secondResponse"})==plan_fixed and current["secondResponse"]==response_fixed,"DEBUG_PLAN_CHANGED")
            need(D["default_search_scope"](plan,roots,dirs,O["default_leaf_present"])==default_name and D["default_library_metadata"](plan,roots,direct,deadline)==default_fixed,"DEBUG_DEFAULT_CRT_CHANGED")
            need(D["registry_materials"](now,current,home,source["graph"])==materials and D["registry_hold_projection"](materials,direct,registry_extra,dirs,O["registry_leaf_names"],deadline)==registry_fixed,"DEBUG_CURRENT_REGISTRY_CHANGED")
            for n,h in direct.items():S["verify_input"](h,n,*direct_fixed[n])
        rebind()
        def capture(tag,recovered,argument,out_handles,prior):
            return O["capture_product_link"](policy,effective,str(linker),tag,args,responses,binding,str(scratch),str(work),str(target),str(actual),str(mapped),cwd,roots,dirs,context,direct,recovered,argument,deadline,{"debuggerHeld":debugger,"compilerHeld":compiler_held,"registryHeld":registry_extra,"outputStack":live,"outputHandles":out_handles,"firstOutputHandles":prior})
        first_handles={}
        first,stdout,stderr,members1=capture("first",None,None,first_handles,{})
        need(stderr==b"" and type(stdout) is bytes and first["stdout"]==D["F"]["meta"](stdout) and 0<len(stdout)<=16<<20,"DEBUG_FIRST_ROOT_STREAM")
        S["validate_managed_link"](first,[*args,plan["firstExtraOption"]],policy["linker"],context,debug=True)
        frozen1=body(first)
        first_snapshot=D["output_snapshot"](plan,"first",first_handles,deadline=deadline)
        check_control_output(first,first_snapshot)
        first_rsp=held_raw(first_handles["rsp"],16<<20)
        D["physical_roles_disjoint"](direct,registry_extra,debugger,responses,first_handles,{"compiler":compiler_held})
        rebind()
        @contextmanager
        def held_parents(paths):
            with F["held_parents"](api,[Path(n) for n in paths]):yield
        @contextmanager
        def held_file(n,root,limit):
            need(role_of(n)==root,"DEBUG_RECOVERED_ROLE_CHANGED")
            with F["held_identity"](api,Path(n),limit=limit) as h:yield h
        with D["held_typed_recovered"](plan,first_rsp,roots,direct,debugger,str(sysroot),{},held_parents,held_file,deadline=deadline) as state:
            rebind()
            second_args,typed=D["replay_arguments"](plan,first_rsp,roots,{n:h["meta"] for n,h in direct.items()})
            need(second_args==plan["secondArgs"] and typed==state["typedRows"],"DEBUG_RECOVERED_REPLAY_PLAN")
            D["physical_roles_disjoint"](state["handles"],registry_extra,debugger,responses,first_handles,{"compiler":compiler_held})
            F["exact_new_path"](replay);replay.mkdir()
            live.enter_context(F["held_identity"](api,replay,True))
            for n in (*plan["secondOutputs"].values(),plan["secondResponsePath"]):F["exact_new_path"](Path(n))
            argument_path=Path(plan["secondResponsePath"])
            with argument_path.open("xb") as out:out.write(response_fixed)
            argument=live.enter_context(F["held_identity"](api,argument_path,limit=16<<20))
            arg_binding=S["held_argument_response"](argument,plan)
            D["physical_roles_disjoint"](state["handles"],registry_extra,debugger,responses,first_handles,{"argument":argument,"compiler":compiler_held})
            second_handles={}
            second,stdout2,stderr2,members2=capture("second",state["handles"],argument,second_handles,first_handles)
            need(stderr2==b"" and type(stdout2) is bytes and second["stdout"]==D["F"]["meta"](stdout2),"DEBUG_SECOND_ROOT_STREAM")
            S["validate_managed_link"](second,["@"+plan["secondResponsePath"]],policy["linker"],context,debug=True)
            frozen2=body(second)
            need(second["rootIdentitySha256"]!=first["rootIdentitySha256"],"DEBUG_DISTINCT_LINK_ROOTS")
            need({str(q) for q in replay.iterdir()}==set(plan["secondOutputs"].values())|{plan["secondResponsePath"]},"DEBUG_SECOND_OUTPUT_DIRECTORY_CLOSURE")
            second_snapshot=D["output_snapshot"](plan,"second",second_handles,deadline=deadline)
            check_control_output(second,second_snapshot)
            second_rsp=held_raw(second_handles["rsp"],16<<20)
            ordered=D["compare_returned_rsp"](plan,first_rsp,second_rsp,roots,{n:h["meta"] for n,h in direct.items()})
            need(ordered==typed,"DEBUG_SECOND_TYPED_ORDER")
            D["physical_roles_disjoint"](state["handles"],registry_extra,debugger,responses,first_handles,second_handles,{"argument":argument,"compiler":compiler_held})
            observation=D["observe_held_pairs"](plan,first_handles,second_handles,first_before=first_snapshot,first_after=first_snapshot,second_before=second_snapshot,second_after=second_snapshot,deadline=deadline)
            # Exact current owner and original inputs remain live at final pair.
            rebind()
            need(body(first)==frozen1 and body(second)==frozen2 and S["held_argument_response"](argument,plan)==arg_binding,"DEBUG_FINAL_JOB_ARGUMENT_RECHECK")
            D["physical_roles_disjoint"](state["handles"],registry_extra,debugger,responses,first_handles,second_handles,{"argument":argument,"compiler":compiler_held})
        need(state["closed"] is True and not state["handles"],"DEBUG_RECOVERED_CLOSE")
        rebind()
        need(D["output_snapshot"](plan,"first",first_handles,deadline=deadline)==first_snapshot and D["output_snapshot"](plan,"second",second_handles,deadline=deadline)==second_snapshot and S["held_argument_response"](argument,plan)==arg_binding,"DEBUG_FINAL_ALL_SIX_RECHECK")
        check_control_output(first,first_snapshot);check_control_output(second,second_snapshot)
        linked=state["linkedRows"]
        need(sha(body(linked))==state["linkedRowsSha256"],"DEBUG_LINKED_CLOSED_ROWS")
        debugger_rows=[{"role":role,"pathSha256":sha(n.encode("utf-8")),**debug_binding[n]} for n,role in plan["debuggerRoles"].items()]
        typed_rows=[{"ordinal":i,"kind":kind,"role":role,"pathSha256":sha(n.encode("utf-8"))} for i,(kind,role,n) in enumerate(ordered)]
        result={"schema":2,"scope":"REVIEW_REQUIRED_SECOND_HELD_INPUT_PROJECTION_NOT_RELEASE","firstRsp":first_snapshot["rsp"]["meta"],"secondRsp":second_snapshot["rsp"]["meta"],"firstDll":first_snapshot["dll"]["meta"],"secondDll":second_snapshot["dll"]["meta"],"inputRows":linked,"uniqueInputCount":len({r["pathSha256"] for r in linked}),"unattributedInputCount":len(linked),"strictBinaryBytesEqual":True,"firstImplicitPreheld":False,"rawNamesIncluded":False,"completeLinkedClosureVerified":False,"sourceCorrespondenceVerified":False,"cleanRelinkVerified":False,"rightsApproved":False,"retentionAuthorized":False,"releaseAuthorized":False,"firstArgumentBinding":binding,"secondArgumentResponse":arg_binding,"tinyWitness":S["tiny_witness"](tiny),"firstManagedClaim":first,"secondManagedClaim":second,"actualProcessProofVerified":False,"nativeOwnerAdmissionVerified":False,"firstMap":first_snapshot["map"]["meta"],"secondMap":second_snapshot["map"]["meta"],"firstMembers":members1,"secondMembers":members2,"actualOwnerRouteObserved":True,"sourceFirst":source["proof"].copy(),"debugPlanSha256":DEBUG_PLAN_SHA,"debugObservation":observation,"debuggerRows":debugger_rows,"typedRows":typed_rows,"preheldDefaultLibrary":default_fixed,"registryMaterials":registry_fixed}
        proof=body(result)+b"\n";need(len(proof)<=4<<20,"DEBUG_BOUNDED_PRODUCT_RECEIPT")
        log=first["stdout"].copy()
        with (receipt.parent/"linker-output.txt").open("xb") as out:out.write(stdout)
        need(F["canonical"](actual)==actual,"DEBUG_FIRST_ROOT_OUTPUT_IDENTITY")
    # All retained native file/ancestor/context managers close/recheck before
    # returning the candidate sidecar to the existing direct receipt owner.
    return log,proof
