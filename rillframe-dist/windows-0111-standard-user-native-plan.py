"""Dormant, pure standard-user native plan; no launcher or execution authority.
Historical successful CPWL is harmless-only, externally witnessed, not v6/native.
"""
import hashlib,json,runpy
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
M=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
P=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl.py"))
R=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
D=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))
HISTORY=HERE/"producer-evidence-history/52759534341"
RAW_SHA="c7b3f82619229bc10f10f09148044d330d50085e118ad046e66a48fbbdafe1de"
WITNESS_SHA="7ae898e5e6a772fc7530487eb27e737bb8b434fa2cbe635427fe07a04a4fb428"
RECIPE="7c2bd79bca36b6947a50f58209509e5c64beb8b8"
TREE="55de0f83ed79303e23fb94ed4368ee5410c022db"
POLICY_SHA256=None
def need(ok,msg):G["need"](ok,msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def raw_json(raw,size,digest):
    need(type(raw) is bytes and len(raw)==size and sha(raw)==digest,"exact retained independent historical bytes")
    doc=M["strict_json"](raw);need(raw==G["canonical"](doc),"historical canonical bytes")
    return doc
def historical_harmless(raw,witness_raw):
    # Pin the independently checked original bytes, do not rewrite the raw
    # embedded pending self-attestation or use a current source projection
    # to pretend it is the historical 43-file checkout.
    row=raw_json(raw,52340,RAW_SHA);w=raw_json(witness_raw,2708,WITNESS_SHA)
    need(row["schema"]==3 and row["status"]=="STANDARD_USER_CPWL_PENDING_EXTERNAL_CALLER" and row["externalCallerVerified"] is False and row["recipeHead"]==RECIPE and row["recipeTree"]==TREE and row["runId"]==52759534341 and row["policySha256"]=="dbf93de44e13726241ef2a078563fdf800e0f658533092b45d53e59184e7a2ed","exact historical harmless receipt")
    need(w["scope"]=="HISTORICAL_HOSTED_HARMLESS_CPWL_EXTERNAL_CALLER_ONLY" and w["recipeHead"]==row["recipeHead"] and w["recipeTree"]==row["recipeTree"] and w["runId"]==row["runId"] and w["runAttempt"]==1 and w["event"]=="workflow_dispatch" and w["repository"]==w["headRepository"]==G["REPO"] and w["ref"]==G["REF"] and w["workflowId"]==470318517 and w["jobId"]==163296465460 and w["runStatus"]==w["jobStatus"]=="completed" and w["runConclusion"]==w["jobConclusion"]=="success","exact external official run/job witness")
    steps={x["number"]:x for x in w["stepOutcomes"]};need(len(steps)==len(w["stepOutcomes"]) and steps[3]["conclusion"]==steps[4]["conclusion"]==steps[5]["conclusion"]=="success" and steps[4]["name"]=="Separate harmless CPWL standard-user preflight" and steps[5]["name"]=="Upload only sanitized CPWL standard-user preflight metadata" and all(steps[i]["conclusion"]=="skipped" for i in range(6,14)),"exact external preflight success, build/native skipped")
    need(w["artifact"]["id"]==18243718926 and w["artifact"]["memberSha256"]==sha(raw) and w["artifact"]["memberBytes"]==len(raw),"actual artifact member witness")
    need(all(row[k] is False and w[k] is False for k in ("cargoInvoked","candidateLoaded","nativeLoadAuthorized","releaseAuthorized","retentionAuthorized")),"historical scope cannot claim native or release")
    before=G["validate_token"](row["token"],row["account"]["userSidSha256"]);child=P["child_token"](before,row["actualChildToken"])
    P["A"]["validate_provisioning"](row["membershipProvisioning"],complete=True)
    need(all(v is True for v in row["cleanup"].values()) and len(row["cleanup"])==13,"historical owned cleanup")
    jobs=D["exact_two_drained"](row["memberDiagnostic"],0,child["sessionId"]);root=next(x for x in jobs["members"] if x["role"]=="ROOT")
    j=row["job"];need(j["rootExit"]==0 and j["totalProcesses"]==2 and j["activeProcesses"]==0 and j["naturalDrain"] is True and j["assignedBeforeResume"] is True and j["forcedTermination"] is False and j["timeout"] is False and j["rootIdentitySha256"]==root["identitySha256"] and j["executableSha256"]==root["executableSha256"],"historical exact owned Job")
    manifest=row["runtimeManifest"];proof=row["childProof"]
    need(manifest["schema"]==3 and len(manifest["modules"])==79 and len(manifest["stdlib"])==137 and len(manifest["sources"])==43 and manifest["modules"]==R["cpwl_module_pins"]() and sha(G["canonical"](manifest))=="8ed6970d6a1d95cb1ef9a56fa2249f405d3e6ec54e7d86c798f5348c9934a7a8","historical manifest exact")
    R["verify_subset"](manifest["modules"],proof["moduleSubset"]);R["verify_subset"](manifest["stdlib"],proof["stdlibSubset"])
    need(proof["moduleSubset"]["count"]==34 and proof["stdlibSubset"]["count"]==137 and proof["sourceMaterialSha256"]==sha(G["canonical"](manifest["sources"])),"historical actual material proof")
    claim={"nonce":row["nonce"],"token":child,"privilegeNames":list(P["A"]["PRIVILEGE_NAMES"]),"profileIdentitySha256":row["profileIdentitySha256"],"runtimeManifestSha256":sha(G["canonical"](manifest)),**{k:row["ownedUI"][k] for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256")}}
    capture=row["fileCapture"];env={"schema":1,"claim":claim,"claimIdentitySha256":capture["claimIdentitySha256"],"resultIdentitySha256":capture["resultIdentitySha256"]}
    P["validate_capture_receipt"](capture,G["canonical"](proof),G["canonical"](env))
    return {"scope":"HISTORICAL_HARMLESS_STANDARD_USER_PREFLIGHT_ONLY","status":"ACTUAL_EXTERNAL_CALLER_SUCCESS","recipeHead":RECIPE,"recipeTree":TREE,"runId":row["runId"],"jobId":w["jobId"],"rawPendingSha256":RAW_SHA,"externalWitnessSha256":WITNESS_SHA,"rawExternalCallerVerified":False,"actualHostedExternalSuccess":True,"stdlibCount":137,"modulePins":79,"actualMappedModules":34,"sourceCount":43,"exactOwnedCleanup":True,"nativeLoadAuthorized":False,"releaseAuthorized":False}
def historical():
    return historical_harmless((HISTORY/"standard-user-cpwl-preflight.json").read_bytes(),(HISTORY/"external-caller-observation.json").read_bytes())
def fixture_contract():
    # Source tests run only from the same locked source test executable;
    # foreign tests map the separately verified actual candidate DLL.
    need(len(M["CASES"])==27 and M["D3D"] not in M["CASES"] and len(M["FOREIGN"])==3,"exact reviewed fixtures")
    return {"source":{"scope":"SAME_RUN_SOURCE_TEST_EXECUTABLE_NOT_CANDIDATE_DLL","namedTests":list(M["CASES"]),"ignoredFixture":M["D3D"],"requireActualHostedWarpCapability":True,"hardwareAcceptance":False},
            "foreign":{"scope":"SAME_RUN_STANDARD_USER_ACTUAL_CANDIDATE_DLL_ONLY","cases":[{"name":k,"arguments":list(M["RESTRICT"]["CASES"][k]),"marker":M["MARKERS"][k]} for k in M["FOREIGN"]],"actualHiddenD3dReadbackCase":"test-desktop-host-r3.py","nativeProductUiAcceptance":False}}
def build_plan(receipt_raw,graph_raw,harmless_raw,witness_raw,*,product=False,product_inputs=None):
    prior=historical_harmless(harmless_raw,witness_raw)
    need(type(receipt_raw) is bytes and 0<len(receipt_raw)<=4<<20 and type(graph_raw) is bytes and 0<len(graph_raw)<=4<<20,"bounded same-run evidence bytes")
    doc=M["strict_json"](receipt_raw);common=M["build_same_run_plan"](doc,graph_raw,product=product,product_inputs=product_inputs)
    N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));ordinary_gate={"scope":"SEPARATE_ACTUAL_STANDARD_TOKEN_STAGE_REQUIRED","historicalRestrictedStageNonpass":"SAME_RUN_READONLY_STAGE" in common["nativeAdmissionBlockers"],"historicalRestrictedPlanBlockers":common["nativeAdmissionBlockers"],"remainingNonstageBlockers":N["standard_nonstage_blockers"](common),"currentOrdinaryStageVerified":False,"requiresFreshSuspendedTokenStageProof":True,"releaseAuthorized":False}
    # Existing common v6 graph/lock/PE/FH4/signature/link guards stay intact.
    # Restricted read-only observations are evidence, NOT the normal-user
    # stage/child admission (and cannot retroactively make a restricted PASS).
    return {"schema":1,"scope":"SAME_RUN_WINDOWS_0111_STANDARD_USER_NATIVE_PLAN_ONLY","status":"NOT_ADMITTED",
            "historicalHarmless":prior,"currentSameRun":{"harmlessPreflightRequiredBeforeCargo":True,"freshExternalStepSuccessRequired":True,"preflightReceiptVerified":False,"candidatePlan":common,"ordinaryStageGate":ordinary_gate,"originalProducerReceiptSha256":sha(receipt_raw),"exactGraphSha256":sha(graph_raw)},
            "fixtureContract":fixture_contract(),"requiredCurrentProofs":["CURRENT_OWNED_HARMLESS_CPWL_PENDING_AND_EXTERNAL_STEP_SUCCESS","EXACT_CURRENT_V6_CARGO_PE_FH4_LINK_SIGNATURE_AND_GRAPH","OWNED_SOURCE_TEST_EXECUTABLE_27_AND_WARP_D3D_FIXTURE","CURRENT_STANDARD_TOKEN_HELD_STAGE_ACCESS_AND_ALL_RUNTIME_MODULES","THREE_FRESH_CPWL_TYPED_FOREIGN_CASES_AND_EXACT_CAPTURE","ACTUAL_FINAL_EXTERNAL_CALLER_AND_COMPLETE_OWNED_CLEANUP"],
            "restrictedBaseline":{"status":"NOT_PASS","receiptSha256":G["RESTRICTED_RECEIPT"]},
            "nativePolicySha256":POLICY_SHA256,"cargoAuthorized":False,"nativeLoadAuthorized":False,"actualSourceTests":False,"actualD3dFixture":False,"actualForeignAbi":False,"hardwareAcceptance":False,"actualProductUiAcceptance":False,"linkedMaterialComplete":False,"rightsApproved":False,"relinkVerified":False,"packageApproved":False,"releaseAuthorized":False,"retentionAuthorized":False}
def bind_current_layout(plan,raw,step):
    """Pure future same-job gate record; workflow ownership must be reviewed.
    This does not create native approval or claim this current run occurred.
    """
    need(type(plan) is dict and plan["status"]=="NOT_ADMITTED" and plan["nativePolicySha256"] is None and plan["nativeLoadAuthorized"] is False and plan["cargoAuthorized"] is False,"dormant native plan")
    c=plan["currentSameRun"];p=c["candidatePlan"]
    need(type(raw) is bytes and 0<len(raw)<=128<<10,"bounded current layout receipt")
    row=M["strict_json"](raw);need(raw==G["canonical"](row),"current layout canonical")
    scope={"recipeHead":p["recipeHead"],"recipeTree":p["recipeTree"],"runId":p["runId"],"nonce":row["nonce"],"policySha256":row["policySha256"]}
    extra={}
    if row["schema"]==8:
        F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"));F["validate_layout"](row,scope)
        L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"));pin=L["policy"]()["expectedExistingSystemHost"]
        relevant={r["relative"]:{k:r[k] for k in ("sha256","size","identitySha256")} for r in row["sourceDirectSystemProof"]["rows"]}
        relevant["ucrtbase.dll"]={**{k:pin[k] for k in ("sha256","size")},"identitySha256":row["localeLoader"]["hostIdentitySha256"]}
        extra={"sourceRuntimePins":relevant}
    else:P["validate_pending"](row,scope,native_layout=True)
    need(G["exact"](step,"recipeHead recipeTree runId runAttempt jobName stepName outcome receiptSha256") and all(step[k]==scope[k] for k in ("recipeHead","recipeTree","runId")) and type(step["runAttempt"]) is int and step["runAttempt"]==1 and step["jobName"]=="observe-windows-0111-producer" and step["stepName"]=="Separate current CPWL native-layout preflight" and step["outcome"]=="success" and step["receiptSha256"]==sha(raw),"separate exact same-job external step evidence")
    need(not row["externalCallerVerified"] and not row["candidateLoaded"] and not row["cargoInvoked"] and not row["nativeLoadAuthorized"],"layout proof harmless-only")
    # Immutable structural binding; the future actual workflow independently
    # proves step ownership and checks this before build and native execution.
    return {**plan,"currentSameRun":{**c,"preflightReceiptVerified":True,"currentLayoutReceiptSha256":sha(raw),"currentLayoutExternalStepSha256":sha(G["canonical"](step)),"currentLayoutProofNonce":row["nonce"],"currentLayoutExternalStepVerified":False,**extra}}
def standard_source_policy():
    N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));p=N["native_policy"]();tools=p["tools"]
    d3d=next(r for r in N["layout_pins"]() if r["base"]=="system32" and r["relative"]=="d3d11.dll")
    return {"scope":"STANDARD_USER_NATIVE_SOURCE_FIXTURE_ONLY","cargoSha256":tools["cargoProxy"]["sha256"],"pythonSha256":tools["python"]["sha256"],"linkerSha256":tools["link.exe"]["sha256"],"d3d11Sha256":d3d["sha256"],"sourceExeAllowedImports":sorted(set(p["sourceExeAllowedImports"])|{"oleacc.dll","propsys.dll","api-ms-win-crt-locale-l1-1-0.dll"}),"allowHostedD3dFixture":True,"releaseAuthorized":False,"retentionAuthorized":False}
def validate_source_observation(row,plan):
    E=runpy.run_path(str(HERE/"windows-0111-native-evidence.py"));policy=standard_source_policy()
    need(G["exact"](row,"schema status planSha256 source hardwareAcceptance releaseAuthorized externalCallerVerified") and type(row["schema"]) is int and row["schema"] in (1,2,3) and row["status"]=="SOURCE_FIXTURES_PENDING_EXTERNAL_CALLER" and row["planSha256"]==sha(G["canonical"](plan)) and all(row[k] is False for k in ("hardwareAcceptance","releaseAuthorized","externalCallerVerified")),"exact source observation scope")
    N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));N["require_current_map"](plan["currentSameRun"]["candidatePlan"]);need(not N["ordinary_stage_gate"](plan)["remainingNonstageBlockers"],"current map and ordinary plan guard")
    allowed=policy["sourceExeAllowedImports"] if row["schema"]==3 else N["native_policy"]()["sourceExeAllowedImports"]
    s=row["source"];need(G["exact"](s,"sourceCompile actualTestExe sourceImports listing sourceCapture sourceTests d3d nativeCandidateDllUsedBySourceTests"+(" sourceRuntimeObservation" if row["schema"]==3 else "")) and M["exact_meta"](s["actualTestExe"]) and type(s["sourceImports"]) is list and s["sourceImports"]==sorted(set(s["sourceImports"])) and set(s["sourceImports"])<=set(allowed) and s["nativeCandidateDllUsedBySourceTests"] is False,"actual source-only test executable")
    if row["schema"] in (2,3):
        D=runpy.run_path(str(HERE/"windows-0111-source-compile-diagnostic.py"));D["validate_source_first_receipt"](s["sourceCompile"],plan)
        need(s["sourceCompile"]["compile"]["actualTestExe"]==s["actualTestExe"] and s["sourceCompile"]["postCompileProgress"]["peImports"]=={"count":len(s["sourceImports"]),"canonicalSha256":sha(M["canonical"](s["sourceImports"]))},"same-job exact source-first test executable and imports")
    else:E["source_capture"](s["sourceCompile"],False)
    E["source_capture"](s["listing"]);E["source_capture"](s["sourceCapture"]);E["test_result"](s["sourceTests"],M["CASES"],s["sourceCapture"])
    d=s["d3d"];need(G["exact"](d,"status driverKind hardwareAcceptance capability capabilityCapture capture result") and d["status"]=="ACTUAL_SOURCE_D3D_FIXTURE_PENDING_CALLER" and d["driverKind"]=="unknown" and d["hardwareAcceptance"] is False,"actual D3D source fixture")
    c=d["capability"];need(G["exact"](c,"status featureLevel windowStationObserved hardwareAcceptance") and c["status"]=="ACTUAL_HOSTED_WARP_CAPABILITY" and type(c["featureLevel"]) is int and c["featureLevel"]>0 and c["windowStationObserved"] is True and c["hardwareAcceptance"] is False,"actual WARP capability")
    E["source_capture"](d["capabilityCapture"]);need(sha(M["canonical"](c))==d["capabilityCapture"]["stdoutSha256"],"actual capability stdout digest")
    E["source_capture"](d["capture"]);E["test_result"](d["result"],[M["D3D"]],d["capture"])
    if row["schema"]==3:
        need(s["sourceCompile"]["schema"]==2 and G["exact"](s["sourceRuntimeObservation"],"source27 warp"),"exact current source runtime proof")
        F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"));pins=plan["currentSameRun"]["sourceRuntimePins"]
        for role,capture in (("source27",s["sourceCapture"]),("warp",d["capture"])):
            observed=F["validate_source_runtime"](s["sourceRuntimeObservation"][role],sha(G["canonical"]([capture["rootPid"],capture["rootCreation"]])))
            need({r["relative"]:{k:r[k] for k in ("sha256","size","identitySha256")} for r in observed["rows"]}==pins,"same current source layout backing")
    return row
def require_native_admission(*_args,**_kwargs):
    # No environment flag, historical pass, caller boolean or plan can activate.
    raise ValueError("STANDARD_USER_NATIVE_BACKEND_NOT_ADMITTED")
