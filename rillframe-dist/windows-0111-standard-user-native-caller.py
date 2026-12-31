"""Dormant same-job candidate layout and fixed foreign-series caller."""
import hashlib,json,os,runpy,secrets,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));G=N["G"];need=N["need"]
C=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"));P=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl.py"))
sha=N["sha"]
def effective_policy(policy,head):
    base=C["runtime_policy"](policy,head);extra={}
    for n in N["layout_extra_source_names"]():
        raw=subprocess.check_output(["git","show",head+":rillframe-dist/"+n],cwd=HERE.parent,timeout=30)
        p=C["ordinary"](HERE/n,False);need(0<len(raw)<=1<<20 and p.read_bytes()==raw);extra[n]=sha(raw)
    row={**base,"modulePins":N["layout_pins"](),"sourcePins":{**base["sourcePins"],**extra}}
    need(sorted(row["sourcePins"])==N["layout_source_names"]())
    if os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="false":N["preload_fixture_source"]()
    return row
def read_raw(path,cap):
    p=C["ordinary"](path,False);n=p.stat().st_size;need(0<n<=cap)
    raw=p.read_bytes();need(len(raw)==n);return raw
def save(path,row):
    raw=G["canonical"](row);need(0<len(raw)<=512<<10)
    runpy.run_path(str(HERE/"windows-desktop-source-paths.py"))["require_no_private_paths"](raw)
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    need(read_raw(path,512<<10)==raw);return sha(raw)
def identity():
    N["require_admission"]();need(os.name=="nt")
    observer=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"));head=observer["run"](["git","rev-parse","HEAD"]);tree=observer["run"](["git","rev-parse","HEAD^{tree}"])
    observer["hosted_identity"](os.environ,head,tree);observer["attest_source_paths"]()
    runner=C["ordinary"](Path(os.environ["RUNNER_TEMP"]).resolve(strict=True),True);run=int(os.environ["GITHUB_RUN_ID"])
    return observer,{"recipeHead":head,"recipeTree":tree,"runId":run},runner
def expected(base,policy):return {**base,"nonce":secrets.token_hex(16),"policySha256":sha(G["canonical"](policy))}
def workflow_output(runner,values):
    out=C["ordinary"](Path(os.environ["GITHUB_OUTPUT"]),False);need(out.is_relative_to(runner) and out.parent.name=="_runner_file_commands")
    with out.open("a",encoding="ascii",newline="\n") as f:
        for k,v in values.items():f.write(k+"="+str(v)+"\n")
def validate_pending_layout_report(report,scope,F):
    # A distinct failure-only diagnostic, never a layout receipt or qualification.
    # The candidate must have passed the exact same layout and collision checks,
    # but the mandatory full post-source attestation has not yet succeeded.
    false_fields=("postSourceAttestationVerified","externalCallerVerified","cargoInvoked","candidateLoaded","nativeProductAuthorized","releaseAuthorized","retentionAuthorized","acceptanceAuthorized")
    need(G["exact"](report,"schema scope status recipe probePolicySha256 ownedCandidate ownedCandidateSha256 "+" ".join(false_fields)) and type(report["schema"]) is int and report["schema"]==1 and report["scope"]=="EXACT_COMPOSITE_LAYOUT_POST_SOURCE_NONPASS_ONLY" and report["status"]=="NONPASS")
    need(report["recipe"]=={k:scope[k] for k in ("recipeHead","recipeTree","runId")} and all(report[k] is False for k in false_fields))
    need(F["PROBE_POLICY_SHA256"] is not None and report["probePolicySha256"]==F["PROBE_POLICY_SHA256"] and report["probePolicySha256"]==F["sha"](F["canonical"](F["probe_policy"]())))
    candidate=report["ownedCandidate"]
    need(report["ownedCandidateSha256"]==sha(G["canonical"](candidate)))
    F["validate_layout"](candidate,scope)
    N["validate_collision_free_baseline"](candidate["runtimeManifest"]["modules"],candidate["childProof"]["moduleSubset"])
    return report

def pending_layout_report(owned,scope,F):
    report={"schema":1,"scope":"EXACT_COMPOSITE_LAYOUT_POST_SOURCE_NONPASS_ONLY","status":"NONPASS","recipe":{k:scope[k] for k in ("recipeHead","recipeTree","runId")},"probePolicySha256":F["PROBE_POLICY_SHA256"],"ownedCandidate":owned,"ownedCandidateSha256":sha(G["canonical"](owned)),"postSourceAttestationVerified":False,"externalCallerVerified":False,"cargoInvoked":False,"candidateLoaded":False,"nativeProductAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False,"acceptanceAuthorized":False}
    return validate_pending_layout_report(report,scope,F)

def baseline(*,probe=False):
    need(type(probe) is bool and probe is (os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="true") and os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="false")
    observer,base,runner=identity();policy=G["require_native_admission"](os.environ);scope=expected(base,policy)
    dest=runner/(f"nsh-0111-composite-layout-probe-{base['runId']}" if probe else f"nsh-0111-standard-native-layout-{base['runId']}");need(not dest.exists() and not (runner/"nsh-desktop-cargo").exists() and not (runner/f"nsh-0111-producer-{base['runId']}").exists());dest.mkdir(exist_ok=False)
    F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"));direct_diagnostic=locale_diagnostic=None;pending_published=False
    try:
        with F["locale_context"]():row=P["run_preflight"](effective_policy(policy,base["recipeHead"]),scope,native_layout=True)
        F["validate_layout"](row,scope)
        N["validate_collision_free_baseline"](row["runtimeManifest"]["modules"],row["childProof"]["moduleSubset"])
        if probe:
            # Write a separate immutable, explicitly NONPASS candidate before
            # the interruptible second full source attestation. It is never
            # permitted to satisfy validate_layout_report or the final selector.
            need(not (runner/"nsh-desktop-cargo").exists() and not (runner/("rf-standard-preflight-"+scope["nonce"])).exists())
            pending=pending_layout_report(row,scope,F)
            pending_sha=save(dest/"layout-probe-pending.json",pending)
            workflow_output(runner,{"run_id":base["runId"],"layout_pending_receipt_sha":pending_sha,"layout_pending_evidence_ready":"true"})
            pending_published=True
        observer["attest_source_paths"]();need(not (runner/"nsh-desktop-cargo").exists() and not (runner/("rf-standard-preflight-"+scope["nonce"])).exists());status=0
    except Exception as problem:
        # The validated pending diagnostic is immutable and still NONPASS.
        if pending_published:return 2
        row=P["failure"](scope,problem);status=2
        if type(problem) is P["PreflightFailure"]:
            if problem.directClaim is not None:direct_diagnostic=F["validate_claim_diagnostic"](problem.directClaim)
            if problem.localeCapture is not None:locale_diagnostic=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))["validate_capture_diagnostic"](problem.localeCapture)
    if probe or status!=0:
        report={"schema":1,"scope":"EXACT_COMPOSITE_LAYOUT_PROBE_ONLY" if probe else "EXACT_COMPOSITE_LAYOUT_NONPASS_ONLY","status":"PENDING_EXTERNAL_CALLER" if status==0 else "NONPASS","recipe":base,"probePolicySha256":F["PROBE_POLICY_SHA256"] if probe else None,"owned":row,"directClaimDiagnostic":direct_diagnostic,"localeCaptureDiagnostic":locale_diagnostic,"externalCallerVerified":False,"cargoInvoked":False,"candidateLoaded":False,"nativeProductAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False}
        F["validate_layout_report"](report,scope)
        row=report
    digest=save(dest/("layout-probe.json" if probe else "native-layout.json"),row);workflow_output(runner,{"run_id":base["runId"],"layout_receipt_sha":digest,"layout_evidence_ready":"true"})
    return status
def composite_probe_only():
    F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"));F["require_probe_external"](os.environ)
    os.environ["RF_STANDARD_USER_NATIVE_0111"]="true"
    try:return baseline(probe=True)
    finally:os.environ["RF_STANDARD_USER_NATIVE_0111"]="false"
def locale_only():
    need(os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="false")
    L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"));L["require_admission"](os.environ)
    # Internal native-layout context only in this process and exact child.
    # The workflow's full-native input remains false, no product fallthrough.
    os.environ["RF_STANDARD_USER_NATIVE_0111"]="true"
    try:
        L["require_admission"](os.environ,internal=True);observer,base,runner=identity();policy=G["require_native_admission"](os.environ);scope=expected(base,policy)
        dest=runner/f"nsh-0111-locale-loader-{base['runId']}";need(not dest.exists() and not (runner/"nsh-desktop-cargo").exists() and not (runner/f"nsh-0111-producer-{base['runId']}").exists());dest.mkdir(exist_ok=False)
        capture_diagnostic=None
        try:
            row=P["run_preflight"](effective_policy(policy,base["recipeHead"]),scope,native_layout=True);P["validate_locale_pending"](row,scope)
            observer["attest_source_paths"]();need(not (runner/"nsh-desktop-cargo").exists() and not (runner/( "rf-standard-preflight-"+scope["nonce"])).exists() and not (runner/f"nsh-0111-producer-{base['runId']}").exists());status=0
        except Exception as problem:
            row=P["failure"](scope,problem);P["validate_failure"](row,scope);status=2
            if type(problem) is P["PreflightFailure"] and problem.localeCapture is not None:
                capture_diagnostic=L["validate_capture_diagnostic"](problem.localeCapture)
                members=row["jobDiagnostic"]["memberDiagnostic"]
                if members is not None:
                    roots=[r for r in members["members"] if r["role"]=="ROOT"]
                    need(len(roots)==1 and roots[0]["identitySha256"]==capture_diagnostic["rootIdentitySha256"])
                root_exit=row["jobDiagnostic"]["rootExit"];before=capture_diagnostic["beforeCleanup"]
                if root_exit is not None and before is not None and before["rootExit"] is not None:need(root_exit==before["rootExit"])
        report={"schema":2,"captureDiagnostic":capture_diagnostic,"scope":"EXACT_CPWL_SYSTEM_LOADER_ONLY","status":"PENDING_EXTERNAL_CALLER" if status==0 else "NONPASS","recipe":base,"localePolicySha256":L["POLICY_SHA256"],"owned":row,"externalCallerVerified":False,"cargoInvoked":False,"candidateLoaded":False,"nativeProductAuthorized":False,"releaseAuthorized":False}
        digest=save(dest/"locale-loader.json",report);workflow_output(runner,{"locale_evidence_ready":"true","run_id":base["runId"],"locale_receipt_sha":digest});return status
    finally:os.environ["RF_STANDARD_USER_NATIVE_0111"]="false"
def layout_step(base,runner,env):
    need(env.get("RF_STANDARD_LAYOUT_OUTCOME")=="success" and env.get("RF_STANDARD_LAYOUT_RUN_ID")==str(base["runId"]) and G["digest"](env.get("RF_STANDARD_LAYOUT_RECEIPT_SHA")))
    raw=read_raw(runner/f"nsh-0111-standard-native-layout-{base['runId']}"/"native-layout.json",128<<10);need(sha(raw)==env["RF_STANDARD_LAYOUT_RECEIPT_SHA"])
    row=json.loads(raw);need(raw==G["canonical"](row));scope={**base,"nonce":row["nonce"],"policySha256":sha(G["canonical"](G["require_native_admission"](env)))};runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))["validate_layout"](row,scope);N["validate_collision_free_baseline"](row["runtimeManifest"]["modules"],row["childProof"]["moduleSubset"])
    step={**base,"runAttempt":1,"jobName":"observe-windows-0111-producer","stepName":"Separate current CPWL native-layout preflight","outcome":"success","receiptSha256":sha(raw)}
    return raw,step
def foreign_series():
    N["require_self_foreign"]()
    D=runpy.run_path(str(HERE/"windows-0111-source-compile-diagnostic.py"));D["require_source_first_pins"](D["source_first_policy"]())
    need(os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="false" and os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="false")
    observer,base,runner=identity();policy=G["require_native_admission"](os.environ);raw,step=layout_step(base,runner,os.environ)
    # Only the one same-job producer work root and canonical plan; no arbitrary
    # path or untrusted user argument is accepted. The caller later requires
    # actual separate workflow outcome for final qualification.
    work=C["ordinary"](runner/f"nsh-0111-producer-{base['runId']}",True);plan_raw=read_raw(work/"standard-user-native-plan.json",128<<10);plan=json.loads(plan_raw);need(plan_raw==G["canonical"](plan))
    need(plan["currentSameRun"]["currentLayoutReceiptSha256"]==sha(raw) and plan["currentSameRun"]["currentLayoutExternalStepSha256"]==sha(G["canonical"](step)))
    receipt=read_raw(work/"evidence/producer-evidence.json",4<<20);graph=read_raw(work/"evidence/cargo-review.json",4<<20)
    Q=runpy.run_path(str(HERE/"windows-0111-standard-user-native-plan.py"));prior=Q["HISTORY"]
    transport=runpy.run_path(str(HERE/"windows-0111-product-evidence-transport.py"));product=transport["selected"](os.environ)
    product_inputs=transport["evidence_inputs"](work,graph,raw,G["canonical"](step)) if product else None
    if product:
        need(read_raw(work/"product-layout.json",4<<20)==raw and read_raw(work/"product-layout-step.json",256<<10)==G["canonical"](step))
    recomputed=Q["bind_current_layout"](Q["build_plan"](receipt,graph,(prior/"standard-user-cpwl-preflight.json").read_bytes(),(prior/"external-caller-observation.json").read_bytes(),product=product,product_inputs=product_inputs),raw,step)
    # Recompute the exact same held direct MAP+PE+VC evidence instead of
    # trusting the serialized plan or dropping the original blocker list.
    MP=runpy.run_path(str(HERE/"windows-0111-map-member-proof.py"));bound=MP["bind_current_work"](work,Q["M"]["strict_json"](receipt));recomputed=N["bind_current_map"](recomputed,bound);need(recomputed==plan)
    # Producer must have completed exact independent source27 and WARP
    # evidence; never continue to a candidate mapping after source nonpass.
    source_raw=read_raw(work/"standard-user-source-evidence.json",128<<10);source=json.loads(source_raw);need(source_raw==G["canonical"](source));Q["validate_source_observation"](source,plan);need(source["schema"]==3 and read_raw(work/"standard-source-first.json",256<<10)==G["canonical"](source["source"]["sourceCompile"]))
    dest=work/"standard-user-foreign-evidence";need(not dest.exists());dest.mkdir(exist_ok=False);effective=effective_policy(policy,base["recipeHead"]);results=[];seen=set();roots=set();users=set()
    for case in N["CASES"]:
        scope=expected(base,policy);need(scope["nonce"] not in seen);seen.add(scope["nonce"])
        intent=N["foreign_intent"](plan,scope,case,work,sha(source_raw))
        try:
            row=P["run_preflight"](effective,scope,native_layout=True,native_intent=intent);P["validate_self_typed_foreign_pending"](row,scope,intent)
            root=row["job"]["rootIdentitySha256"];user=row["account"]["userSidSha256"]
            need(root not in roots and user not in users and not (runner/("rf-standard-preflight-"+scope["nonce"])).exists());roots.add(root);users.add(user);status=0
        except Exception as problem:
            failed=P["failure"](scope,problem)
            row={"schema":1,"status":"STANDARD_USER_FOREIGN_NONPASS","case":case,**scope,"jobDiagnostic":failed["jobDiagnostic"],"cleanupDetail":failed["cleanupDetail"],"accountCleanupVerified":failed["accountCleanupVerified"],"candidateLoadObserved":"UNKNOWN","foreignAbiPass":False,"releaseAuthorized":False};status=2
        digest=save(dest/(Path(case).stem+".json"),row);results.append({"case":case,"receiptSha256":digest,"status":row["status"]})
        if status:break
    observer["attest_source_paths"]()
    pending={"schema":1,"scope":"SAME_RUN_STANDARD_USER_NATIVE_ONLY","status":"PENDING_EXTERNAL_CALLER" if len(results)==3 and status==0 else "NONPASS","recipe":base,"layoutSha256":sha(raw),"sourceSha256":sha(source_raw),"planSha256":sha(plan_raw),"foreign":results,"externalCallerVerified":False,"actualProductUiAcceptance":False,"hardwareAcceptance":False,"rightsApproved":False,"packageApproved":False,"releaseAuthorized":False,"retentionAuthorized":False}
    save(dest/"summary.json",pending);workflow_output(runner,{"foreign_evidence_ready":"true","run_id":base["runId"]})
    return 0 if pending["status"]=="PENDING_EXTERNAL_CALLER" else 2
if __name__=="__main__":
    try:
        need(len(sys.argv)==2 and sys.argv[1] in ("baseline","foreign","locale","composite-probe"))
        if sys.argv[1]=="locale":code=locale_only()
        elif sys.argv[1]=="composite-probe":code=composite_probe_only()
        else:
            need(os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="false" and os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="false");N["require_admission"]();code=baseline() if sys.argv[1]=="baseline" else foreign_series()
    except Exception:code=2;print("STANDARD_USER_NATIVE_NOT_ADMITTED_OR_NONPASS")
    raise SystemExit(code)
