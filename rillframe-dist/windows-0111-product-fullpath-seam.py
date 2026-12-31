"""Dormant product root second-link seam. No native API, launch or admission.
Existing tiny witness proves the pinned option only. Native owner integration
must independently supply real held files and exact bounded Job observations.
"""
import ast,copy,hashlib,itertools,json,runpy,time
from contextlib import ExitStack
from pathlib import Path
HERE=Path(__file__).resolve().parent
TINY_SHA="6e01f7828774fde461a1aa62b6d053e4b15a71ff807d09084a4d5bfba9f88a09"
TINY_FILE="windows-0111-tiny-fullpath-actual-pass-52907964478.json"
PLANNER_SHA="e1463b2cc25864148375bb307ee0c30a5959b3c39be0780cb1e8094a56c1ce69"
OWNER_ADMISSION_SHA256="2414914e50593dd6f7bae40687f87b76dc67f2442c138a6aff7a00af03376456"
CONTROLLED_LEAF_SHA="957e73ffbced5789acea845100939a972ab735f66348d59580542a8d20bd6ccc"
ORIGIN={"repository":"blastmann/rillframe-nsh","run":52907964478,"job":163804125616,"attempt":1,"artifact":18308087699,"archiveBytes":6073,"archiveSha256":"dba2b0ac244b115d4c4d7c3a80352e37e0665640c1f9a9a8254b83d3bf4e7cd9","recipe":"ad73011622e7132997c179ba9bee7bfd47f7457b","tree":"82b9b6e5021c2682d2ec2140d7b9392e03a392cb","workflow":".github/workflows/rillframe-windows-desktop-release-r2.yml","artifactName":"nsh-windows-0111-tiny-link-format-only","member":"format-evidence.json"}
ROLES=("root-entry","guard-archive","msvc-vcruntime","msvc-msvcrt","sdk-ucrt")
TAGS={"guard","entry","archive","archive-symbols","object-symbols","link","imports"}
def need(ok,reason):
    if not ok:raise ValueError(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def body(o):return canonical(o)[:-1]
def exact(o,keys):return type(o) is dict and set(o)==set(keys.split())
def digest(s):return type(s) is str and len(s)==64 and all(c in "0123456789abcdef" for c in s)
def meta(o,maximum,allow_empty=False):
    return exact(o,"bytes sha256") and type(o["bytes"]) is int and (0 if allow_empty else 1)<=o["bytes"]<=maximum and digest(o["sha256"]) and (o["bytes"]!=0 or o["sha256"]==sha(b""))
def asmeta(row):return {"bytes":row["size"],"sha256":row["sha256"]}
def tiny_witness(raw):
    need(type(raw) is bytes and len(raw)==20733 and sha(raw)==TINY_SHA,"exact official tiny final receipt")
    r=json.loads(raw);need(raw==canonical(r),"canonical retained tiny receipt")
    need(all(r[k]==v for k,v in {"repository":ORIGIN["repository"],"runId":ORIGIN["run"],"runAttempt":1,"recipeHeadSha":ORIGIN["recipe"],"recipeTree":ORIGIN["tree"],"workflowPath":ORIGIN["workflow"],"status":"ACTUAL_FORMAT_OBSERVED_REVIEW_REQUIRED","failedStage":None,"scope":"TINY_HOSTED_MSVC_LINK_FORMAT_ONLY"}.items()),"official tiny identity")
    need(all(r[k] is False for k in ("candidateLoaded","cargoInvoked","fixtureExecuted","linkedClosureVerified","releaseAuthorized")),"tiny authority")
    o=r["observations"];f=o["fullpathProbe"];cmd=o["commands"]
    need(set(cmd)==TAGS and "postSourcePending" not in o and o["stableToolchainComparison"]["matches"] is True,"exact final tiny commands")
    need(f["scope"]=="TINY_ACTUAL_INPUT_PATH_RESPONSE_MATCH_REVIEW_REQUIRED" and f["actualInputCount"]==f["uniqueInputCount"]==5 and f["exactFivePrePostHeldInputs"] is True and all(f[k] is False for k in ("rawPathsIncluded","product","cargo","relink","release")) and meta(f["response"],16<<20),"exact tiny response capability")
    orders=[x for x in itertools.permutations(ROLES) if sha(canonical(list(x)))==f["orderedRoleSha256"]]
    need(orders==[ROLES],"exact tiny ordered observation")
    rows=dict(zip(ROLES,[asmeta(cmd["entry"]["output"]),asmeta(cmd["archive"]["output"]),asmeta(o["vcruntime.lib"]),asmeta(o["msvcrt.lib"]),asmeta(o["ucrt.lib"])]))
    need(all(meta(v,16<<20) for v in rows.values()) and sha(canonical(rows))==f["inputMetadataSha256"],"actual tiny metadata digest")
    for tag,c in cmd.items():
        need(c["rootExitCode"]==0 and c["jobActiveProcesses"]==0 and c["stderrBytes"]==0 and c["stdoutEof"] is c["stderrEof"] is True and not c["jobObservation"]["invalidIdentity"] and c["jobObservation"]["latestUnknownCount"]==0 and not c["jobObservation"]["latestActiveIdentitySha256"],"tiny command drain")
        if tag in ("guard","entry","link"):
            aux=c["controlledAuxiliary"];ref=o["residualToolCandidate"]
            need(c["controlledAuxiliaryDrain"] is c["forcedTermination"] is True and c["naturalDrain"] is False and aux["basename"]=="vctip.exe" and aux["imageSha256"]==ref["sha256"] and aux["signatureSha256"]==ref["signatureSha256"] and aux["jobActiveProcesses"]==0 and aux["jobTotalProcesses"]==3,"tiny controlled scope only")
        else:need(c["naturalDrain"] is True and c["forcedTermination"] is c["controlledAuxiliaryDrain"] is False,"natural tiny command")
    linked=o["existingLinkedProjection"]
    need(o["directOwnedLinkInvocationObserved"] is True and linked["records"]==[] and linked["loadedRows"]==0 and linked["completeLinkedClosureVerified"] is False and o["existingParserMatchedKnownArchive"] is False and o["existingParserFh4CausalRows"]==0,"no causal tiny row invention")
    tool=o["toolchain"]["tools"]["link.exe"]
    return {"origin":dict(ORIGIN),"receiptSha256":TINY_SHA,"linker":{"bytes":tool["size"],"sha256":tool["sha256"],"version":tool["version"]},"response":f["response"],"roleOrder":list(orders[0]),"inputMetadataSha256":f["inputMetadataSha256"],"tinyOnly":True,"productClosure":False,"productAuxiliaryTerminationAuthorized":False,"release":False}
source=HERE/"windows-0111-product-fullpath-replay-plan.py"
need(sha(source.read_bytes())==PLANNER_SHA,"exact reviewed planner")
P=runpy.run_path(str(source))
def controlled_leaf():
    path=HERE/"windows-0111-product-controlled-evidence.py";need(sha(path.read_bytes())==CONTROLLED_LEAF_SHA,"exact controlled product evidence source");return runpy.run_path(str(path))
def owner_policy(witness):
    return {"schema":1,"scope":"DORMANT_EXACT_SAME_JOB_PRODUCT_ROOT_REPLAY","tinyReceiptSha256":witness["receiptSha256"],"tinyOrigin":witness["origin"],"plannerSha256":PLANNER_SHA,"controlledAuxiliaryAllowed":True,"controlledTinyReceiptSha256":controlled_leaf()["RECEIPT_SHA"],"firstImplicitPreheld":False,"releaseAuthorized":False}
def admit(raw,actual_linker):
    witness=tiny_witness(raw)
    need(OWNER_ADMISSION_SHA256 is not None and sha(body(owner_policy(witness)))==OWNER_ADMISSION_SHA256,"PRODUCT_ROOT_OWNER_DORMANT")
    P["require_admitted"](actual_linker,TINY_SHA)
    need(actual_linker==witness["linker"],"exact tiny pinned LINK")
    return witness
def validate_managed_link(row,argv,linker,context_sha,*,debug=False):
    # Future actual managed owner must construct these observations from live
    # process/Job evidence. Never admit a tiny proof or inferred child exit.
    keys="scope argvSha256 executionContextSha256 linker rootIdentitySha256 assignedBeforeResume rootExitCode jobTotal jobActive allLifetimeMembersObserved stdoutEof stderrEof stdout stderr naturalDrain forcedTermination controlledAuxiliaryDrain authority"
    controlled=row.get("controlledAuxiliaryDrain") is True
    basis="productControlledBasisSha256" in row
    need(exact(row,keys+(" controlledAuxiliaryProof" if controlled else "")+(" productControlledBasisSha256" if basis else "")),"exact managed link shape")
    if basis:need(row["productControlledBasisSha256"]==controlled_leaf()["RECEIPT_SHA"],"exact product controlled basis")
    need(not controlled or basis,"controlled product requires exact reviewed basis")
    need(row["scope"]=="EXACT_PRODUCT_ROOT_MANAGED_LINK_ONLY" and row["argvSha256"]==sha(body(argv)) and row["linker"]==linker and digest(context_sha) and row["executionContextSha256"]==context_sha and digest(row["rootIdentitySha256"]),"exact managed root identity")
    need(type(row["rootExitCode"]) is int and row["rootExitCode"]==0 and type(row["jobTotal"]) is int and 1<=row["jobTotal"]<=4096 and type(row["jobActive"]) is int and row["jobActive"]==0,"exact managed root/Job result")
    need(all(row[k] is True for k in ("assignedBeforeResume","allLifetimeMembersObserved","stdoutEof","stderrEof")) and row["authority"] is False,"exact product lifetime and EOF")
    if controlled:
        Ctl=controlled_leaf();proof=row["controlledAuxiliaryProof"];Ctl["actual_basis"]()
        need(row["jobTotal"]==3 and row["forcedTermination"] is True and row["naturalDrain"] is False,"separate product controlled outcome")
        Ctl["checked_proof"](proof,proof["identitySha256"],product=True,debug=debug)
        need(proof["identitySha256"]!=row["rootIdentitySha256"],"auxiliary cannot be root")
    else:need(row["naturalDrain"] is True and row["forcedTermination"] is row["controlledAuxiliaryDrain"] is False,"no unknown drain")
    need(meta(row["stdout"],16<<20,True) and meta(row["stderr"],16<<20,True) and row["stderr"]["bytes"]==0,"bounded complete root streams")
    return row
def verify_input(handle,expected_name,expected_meta,expected_identity):
    need(str(handle["path"])==expected_name and handle["meta"]==expected_meta and handle["identity"]==expected_identity,"explicit input identity changed across first and second")
    P["stream"](handle["chunks"],expected_meta,time.monotonic()+P["F"]["MAX_SECONDS"])
# Exact existing Rust response grammar, without executing the old prelink
# module or its native imports. Native owner supplies live held file contexts.
RESPONSE_PARSER_SHA="cf1c3353b80619d0518ae005333df9ac86a6de1c5d4e2266ecf793bb972f1f1b"
def response_parser():
    raw=(HERE/"observe-windows-desktop-prelink.py").read_bytes()
    need(sha(raw)==RESPONSE_PARSER_SHA,"exact original response parser")
    node=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name=="response_tokens")
    ns={"CAP":16<<20,"ARG_CAP":16000};exec(compile(ast.Module(body=[node],type_ignores=[]),"exact-response-parser","exec"),ns)
    return ns["response_tokens"]
def expand_held(original,held_responses,scratch):
    need(type(original) is list and 0<len(original)<=16000 and all(type(a) is str and a for a in original) and type(held_responses) is dict,"original argv bound")
    root=P["path"](scratch);expected=[a[1:] for a in original if a.startswith("@")]
    need(len(expected)<=32 and len(expected)==len(set(expected)) and set(expected)==set(held_responses),"exact original response roles")
    parser=response_parser();expanded=[];rows=[];total=0
    for a in original:
        if not a.startswith("@"):
            expanded.append(a);continue
        n=a[1:];q=P["path"](n);need(str(q)==n and q!=root and q.is_relative_to(root),"exact response scratch")
        h=held_responses[n];m=h["meta"];ident=h["identity"]
        need(str(h["path"])==n and meta(m,16<<20) and type(ident) is tuple and len(ident)==6 and all(type(x) is int and x>=0 for x in ident) and ident[3]==m["bytes"],"held original response identity")
        total+=m["bytes"];need(total<=16<<20,"original response aggregate cap")
        raw=bytearray()
        for chunk in h["chunks"]():
            need(type(chunk) is bytes and 0<len(chunk)<=1<<20 and len(raw)+len(chunk)<=m["bytes"],"held response stream")
            raw.extend(chunk)
        raw=bytes(raw);need({"bytes":len(raw),"sha256":sha(raw)}==m,"held original response bytes")
        tokens=parser(raw);need(tokens is not None and all(not t.startswith("@") for t in tokens),"unknown/nested response")
        expanded.extend(tokens);need(len(expanded)<=16000,"expanded argument bound")
        rows.append({"pathSha256":sha(n.encode("utf8")),"identitySha256":sha(body(list(ident))),**m})
    P["response_bytes"](expanded)
    return expanded,{"argvSha256":sha(body(original)),"expandedSha256":sha(body(expanded)),"responseRows":rows}
def execution_binding(cwd,env,roots,held_directories):
    # Future native owner holds these exact directories before first launch.
    # Local environment is only hashed, never emitted raw or reconstructed.
    work=P["path"](cwd);need(str(work)==cwd and type(env) is dict and all(type(k) is type(v) is str for k,v in env.items()) and len({k.casefold() for k in env})==len(env),"canonical owner environment")
    need(not any(k.casefold() in ("link","_link_") for k in env),"ambient LINK options")
    base_names=set(roots.values())|{cwd}
    need(type(held_directories) is dict and base_names<=set(held_directories) and len(held_directories)<=256,"exact cwd/search directory holds")
    names=set(held_directories)
    need(len({n.casefold() for n in names})==len(names) and all(n in base_names or sum(P["path"](n).is_relative_to(P["path"](r)) for r in roots.values())==1 for n in names),"unheld/foreign search directory role")
    rows=[]
    for n in sorted(names):
        need(str(P["path"](n))==n,"canonical directory path")
        h=held_directories[n];ident=h["identity"]
        need(str(h["path"])==n and type(ident) is tuple and len(ident)==6 and all(type(x) is int and x>=0 for x in ident),"held directory identity")
        rows.append({"pathSha256":sha(n.encode("utf8")),"identitySha256":sha(body(list(ident)))})
    return sha(body({"cwdSha256":sha(cwd.encode("utf8")),"envSha256":sha(body(env)),"rootRoles":{k:sha(v.encode("utf8")) for k,v in roots.items()},"directoryRows":rows}))
def held_argument_response(handle,plan):
    raw=plan["secondResponse"];m={"bytes":len(raw),"sha256":sha(raw)};ident=handle["identity"]
    need(str(handle["path"])==plan["secondResponsePath"] and handle["meta"]==m and type(ident) is tuple and len(ident)==6 and all(type(x) is int and x>=0 for x in ident) and ident[3]==len(raw),"exact held second argument response")
    data=bytearray()
    for chunk in handle["chunks"]():
        need(type(chunk) is bytes and 0<len(chunk)<=1<<20 and len(data)+len(chunk)<=len(raw),"second argument response bound")
        data.extend(chunk)
    need(bytes(data)==raw and response_parser()(bytes(data))==plan["secondArgs"],"second argument response bytes/roundtrip")
    return {"bytes":len(raw),"sha256":m["sha256"],"identitySha256":sha(body(list(ident)))}
def second_candidate(raw,linker,original_argv,held_responses,first_argument_binding,scratch,work,target,actual_out,map_path,cwd,env,held_directories,first_context_sha,first_args,first_job,first_rsp,first_dll,roots,direct_held,source_evidence,held_parents,held_file,second_scope):
    # Deliberately disconnected from production. Actual caller must own and
    # retain first response/map/DLL, direct inputs and argv across this seam,
    # and verify every implicit fresh output/name before admitting its run.
    # This helper validates candidate projections, not native provenance.
    witness=admit(raw,linker)
    expanded,binding=expand_held(original_argv,held_responses,scratch)
    need(binding==first_argument_binding,"original first argument/response binding changed")
    plan=P["plan"](expanded,work,target,actual_out,map_path,env)
    frozen_plan=copy.deepcopy(plan);callback_plan=copy.deepcopy(frozen_plan)
    def exact_plan():
        need(plan==frozen_plan and callback_plan==frozen_plan and P["plan"](expanded,work,target,actual_out,map_path,env)==frozen_plan,"product replay plan changed")
    need(type(original_argv) is list and original_argv and all(type(x) is str for x in original_argv) and type(first_args) is list and first_args==[*original_argv,plan["firstExtraOption"]],"first exact added option")
    context_sha=execution_binding(cwd,env,roots,held_directories);need(context_sha==first_context_sha,"first execution context changed")
    validate_managed_link(first_job,first_args,linker,context_sha);first_frozen=body(first_job)
    if first_job["controlledAuxiliaryDrain"]:
        output=first_job["controlledAuxiliaryProof"]["postOutput"];need(output["dll"]==first_dll["meta"] and output["rsp"]==P["F"]["meta"](first_rsp),"first held controlled output binding")
    explicit=plan["explicitInputs"];need(type(direct_held) is dict and set(explicit)<=set(direct_held),"exact explicit prehold")
    direct={n:h["meta"] for n,h in direct_held.items()}
    fixed={n:(h["meta"].copy(),h["identity"]) for n,h in direct_held.items()}
    for n,h in direct_held.items():verify_input(h,n,*fixed[n])
    def rebind():
        now,b=expand_held(original_argv,held_responses,scratch);need(now==expanded and b==binding and execution_binding(cwd,env,roots,held_directories)==context_sha,"original arguments/response/context changed")
        exact_plan()
        need(body(first_job)==first_frozen,"first managed claim changed");validate_managed_link(first_job,first_args,linker,context_sha)
    with ExitStack() as second_exit:
        with P["held_recovered_inputs"](first_rsp,roots,direct,explicit,source_evidence,held_parents,held_file) as state:
            for n,h in direct_held.items():verify_input(state["handles"][n],n,*fixed[n])
            # Future owner writes one fresh held response from plan and invokes
            # this exact second argv only; no retry, no generic launch fallback.
            rebind()
            prepared=second_exit.enter_context(second_scope(callback_plan,state))
            exact_plan()
            need(exact(prepared,"argumentResponse invoke") and callable(prepared["invoke"]),"exact second owner preparation")
            response_frozen=held_argument_response(prepared["argumentResponse"],frozen_plan)
            exact_plan()
            second=second_exit.enter_context(prepared["invoke"]())
            need(exact(second,"job rsp dll"),"exact second owner projection")
            exact_plan()
            second_argv=["@"+frozen_plan["secondResponsePath"]]
            validate_managed_link(second["job"],second_argv,linker,context_sha)
            if second["job"]["controlledAuxiliaryDrain"]:
                output=second["job"]["controlledAuxiliaryProof"]["postOutput"];need(output["dll"]==second["dll"]["meta"] and output["rsp"]==P["F"]["meta"](second["rsp"]),"second held controlled output binding")
            second_frozen=body(second["job"])
            need(second["job"]["rootIdentitySha256"]!=first_job["rootIdentitySha256"],"distinct exact second root")
            def recheck_second():
                exact_plan()
                need(body(second["job"])==second_frozen and held_argument_response(prepared["argumentResponse"],frozen_plan)==response_frozen,"second managed claim/argument response changed")
                validate_managed_link(second["job"],second_argv,linker,context_sha)
            for n,h in direct_held.items():verify_input(h,n,*fixed[n])
            rebind();recheck_second()
        rebind();recheck_second()
        receipt=P["compare"](first_rsp,second["rsp"],roots,direct,explicit,state,first_dll,second["dll"])
        for n,h in direct_held.items():verify_input(h,n,*fixed[n])
        rebind();recheck_second()
    rebind()
    need(body(second["job"])==second_frozen,"second managed claim changed on owner exit");validate_managed_link(second["job"],second_argv,linker,context_sha)
    return {**receipt,"firstArgumentBinding":binding,"secondArgumentResponse":response_frozen,"tinyWitness":witness,"firstManagedClaim":json.loads(first_frozen),"secondManagedClaim":json.loads(second_frozen),"actualProcessProofVerified":False,"nativeOwnerAdmissionVerified":False}
