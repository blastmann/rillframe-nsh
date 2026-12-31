"""Dormant candidate-only Python layout and typed stage/loader contract.
No actual native mode is admitted. Existing harmless CPWL layout unchanged.
"""
import ctypes as C,hashlib,io,json,os,runpy
from contextlib import ExitStack,contextmanager,redirect_stdout,redirect_stderr
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
PE=runpy.run_path(str(HERE/"windows-0111-pe-review.py"))
POLICY_SHA256="3a1e69b9567fb506d14d31c1fe9eb2f141b097653871de2a482c1c5d828c44e9"
LOCAL_VC={"base":"python","relative":"vcruntime140.dll","sha256":"052ad6a20d375957e82aa6a3c441ea548d89be0981516ca7eb306e063d5027f4","signatureSha256":"b3415b5e8dea93dcd44279cc1355c92d84003aab1946a26054e9720cb0eff5a3","size":120400}
SYSTEM_VC={"base":"system32","relative":"vcruntime140.dll","sha256":"eb1ee979bf02324712346e5bdbfc59c785388bc50d18cc2688aae4b0734915a0","signatureSha256":"0e4b50dba65222f4505da487fecfa4412df72567665c88ef2281aa6688e10eb8","size":176488}
SYSTEM_FH4={"base":"system32","relative":"vcruntime140_1.dll","sha256":"a14b4a42a2c6df04d6d53a8340816023d953406f7f3d94996c7cab30c414ff63","signatureSha256":"41fdfd6dd9f8d841330e6521dfdbf3c213d129ac6c2d5fe15ecbd076de115174","size":50544}
DIRECT=tuple(sorted(set(PE["IMPORTS"])|{"vcruntime140_1.dll"}))
CASES=U["CASES"];MARKERS=U["MARKERS"]
EXTRA_SOURCE_NAMES=("windows-0111-map-member-proof.py","windows-0111-standard-user-native-runtime.py","windows-0111-standard-user-native-child.py","windows-0111-standard-user-native-caller.py","windows-0111-standard-user-native-policy.json","windows-0111-pe-review.py",*CASES)
MAX_CAPTURE=4096
SELF_FOREIGN_RESULT_CAP=8192
SELF_FOREIGN_POLICY_SHA256="eba51b320dfa6a5672f3c5e5f5c734a3d341025705b3511f7620fa936af54878" # reviewed source only; no current foreign self-primary execution admitted
def need(ok):G["need"](ok,"STANDARD_USER_NATIVE_LAYOUT_NONPASS")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def runtime():
    return runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
def require_admission(env=None):
    # Separate candidate-only gate; no old CPWL flag or harmless receipt
    # substitutes for a future independently pinned native policy.
    G["need"](POLICY_SHA256 is not None,"STANDARD_USER_NATIVE_BACKEND_NOT_ADMITTED")
    env=os.environ if env is None else env;G["require_context"](env)
    need(env.get("RF_STANDARD_USER_NATIVE_0111")=="true" and env.get("RF_STANDARD_USER_CPWL_0111")=="false" and env.get("RF_STANDARD_USER_PREFLIGHT_0111")=="false")
    if env.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111")=="true":
        runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))["require_admission"](env,internal=True)
        if env.get("RF_EXACT_SOURCE_FIRST_LAYOUT_0111")=="true":runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))["require"](env,internal=True)
    else:runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))["require"](env)
    raw=(HERE/"windows-0111-standard-user-native-policy.json").read_bytes();need(sha(raw)==POLICY_SHA256 and raw==G["canonical"](native_policy()))
    return json.loads(raw)
def self_foreign_policy():
    return {"schema":1,"scope":"EXACT_SAME_CHILD_FOREIGN_PRIMARY_STAGE_ONLY","nativePolicySha256":POLICY_SHA256,"parentQueryOnly":True,"childOwnPrimaryAccessCheckOnly":True,"threadImpersonation":False,"oldSuspendedProofIsHistorical":True,"fixedThreeCases":list(CASES),"claimSchema":3,"resultSchema":3,"ownedReceiptSchema":9,"retentionAuthorized":False,"releaseAuthorized":False}

def require_self_foreign():
    need(SELF_FOREIGN_POLICY_SHA256 is not None and sha(G["canonical"](self_foreign_policy()))==SELF_FOREIGN_POLICY_SHA256)
    need(os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="false" and os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="false" and os.environ.get("RF_EXACT_SOURCE_FIRST_LAYOUT_0111","false")=="false")
    require_admission()

def native_policy():
    # Public exact actual tool and module observations only; no helper trust
    # inferred from unsigned build-only Cargo/Rustc observations.
    old=json.loads((HERE/"windows-0111-native-owner-policy-proposal.json").read_bytes());pins=layout_pins()
    return {"schema":1,"scope":"CURRENT_HOSTED_STANDARD_USER_NATIVE_ONLY","source":G["SOURCE"],"tree":G["SOURCE_TREE"],"lockSha256":G["LOCK"],"historicalRestrictedStatus":"NOT_PASS","historicalHarmlessRunId":52759534341,"currentLayoutRequiredBeforeCargo":True,"modulePinsSha256":sha(G["canonical"](pins)),"removedAppLocalVc":LOCAL_VC,"systemVc":SYSTEM_VC,"systemFh4":SYSTEM_FH4,"tools":old["tools"],"stableToolchain":old["stableToolchain"],"sourceExeAllowedImports":sorted({r["relative"] for r in pins if r["base"]=="system32"}|{n for n in DIRECT if n.startswith("api-ms-")}),"currentMapProof":{"scope":"EXACT_HELD_GUARD_AND_FH4_MAP_MEMBERS","historicalFixtureSha256":"8a0dfc04db938eb3507e0338acc396d53fc352f53021eb0a9a14cb733effea11","currentExactHeldVcArchiveSha256":"54707f836c459a6bab635ca0f91f46f25bab88559b40c6d69ed36c7a1563481b","onlyTwoLegacyLinkBlockers":True,"completeLinkedClosureVerified":False},"ordinaryStageProof":{"scope":"FRESH_ACTUAL_ORDINARY_CPWL_TOKEN_HELD_STAGE_ONLY","currentSuspendedTokenRequired":True,"oldRestrictedPlanImmutable":True},"sourceFixtureRequired":True,"foreignCases":list(CASES),"releaseAuthorized":False,"retentionAuthorized":False,"hardwareAcceptance":False}

def layout_pins():
    old=runtime()["cpwl_module_pins"]()
    need(len(old)==79 and old.count(LOCAL_VC)==old.count(SYSTEM_VC)==old.count(SYSTEM_FH4)==1)
    pins=[r for r in old if r!=LOCAL_VC]
    need(len(pins)==78 and sum(r["base"]=="python" for r in pins)==10 and len({(r["base"],r["relative"]) for r in pins})==78 and all(not(r["base"]=="python" and Path(r["relative"]).name.casefold() in ("vcruntime140.dll","vcruntime140_1.dll")) for r in pins))
    return pins
def layout_extra_source_names():
    locale=os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111")=="true"
    composite=os.environ.get("RF_STANDARD_USER_NATIVE_0111")=="true" and (not locale or os.environ.get("RF_EXACT_SOURCE_FIRST_LAYOUT_0111")=="true")
    return EXTRA_SOURCE_NAMES+(("windows-0111-source-locale-loader-probe.py",) if locale or composite else ())+(("windows-0111-source-first-composite.py","windows-0111-locale-loader-actual-pass-52885954049.json","windows-0111-locale-loader-official-witness-52885954049.json","windows-0111-composite-layout-actual-nonpass-52892490624.json","windows-0111-composite-layout-probe-actual-nonpass-52898163801.json","windows-0111-self-primary-preread-actual-nonpass-52902317030.json","windows-0111-self-primary-preread-no-result-actual-nonpass-52907851854.json","windows-0111-composite-locale-boundaries.py","windows-0111-composite-locale-boundary-actual-nonpass-52912299902.json","windows-0111-composite-locale-inventory-actual-nonpass-52915834110.json","windows-0111-composite-locale-phase-bound-timeout-actual-nonpass-52920243842.json") if composite else ())
def layout_source_names():
    old=runtime()["source_inventory_names"]();extra=layout_extra_source_names()
    need(not set(old)&set(extra))
    names=sorted(old+list(extra))
    need(len(names)<=128 and len(set(names))==len(names))
    return names
def selected_rows(pins,subset):
    need(pins==layout_pins() and G["exact"](subset,"indexes count sha256") and type(subset["indexes"]) is list and type(subset["count"]) is int and 0<subset["count"]==len(subset["indexes"]) and G["digest"](subset["sha256"]))
    ix=subset["indexes"];need(all(type(i) is int and 0<=i<len(pins) for i in ix) and ix==sorted(set(ix)))
    rows=[pins[i] for i in ix];need(subset["sha256"]==sha(G["canonical"](rows)))
    return rows
def validate_collision_free_baseline(pins,subset):
    selected=selected_rows(pins,subset)
    keys={(x["base"],x["relative"]) for x in selected}
    need({("python","python.exe"),("python","python312.dll"),("system32","userenv.dll"),("system32","vcruntime140.dll")}<=keys)
    direct={x for x in DIRECT if not x.startswith("api-ms-")}
    need(all(row["base"]=="system32" for row in selected if Path(row["relative"]).name.casefold() in direct))
    need(not any(row["relative"]==U["DLL"] for row in selected))
    # FH4 might not yet be mapped before candidate load; it is exact
    # held material regardless, and required in actual post-load proof.
    return {"status":"CURRENT_CANDIDATE_LAYOUT_NO_COLLISION_OBSERVED_PENDING_EXTERNAL","pinCount":78,"mappedCount":len(selected),"mappedSubsetSha256":subset["sha256"],"systemVcSha256":SYSTEM_VC["sha256"],"candidateLoaded":False,"nativeLoadAuthorized":False,"releaseAuthorized":False}
def validate_foreign_claim(row,expected,plan):
    # Public-data recipe/run identity + private nonce and stage identity
    # evidence. No arbitrary executable/command/fixture paths.
    need(type(row) is dict and type(row.get("schema")) is int and row["schema"] in (2,3))
    stage_key="ordinaryStageAccessSha256" if row["schema"]==2 else "stageParentSha256"
    need(G["exact"](row,"schema recipeHead recipeTree runId nonce case candidateSha256 candidateSize bundleSha256 bundleSize manifestSha256 sourceMaterialSha256 modulePolicySha256 profileIdentitySha256 stationIdentitySha256 desktopIdentitySha256 childToken childRootIdentitySha256 currentHarmlessReceiptSha256 currentLayoutReceiptSha256 currentProducerReceiptSha256 nativePlanSha256 sourceObservationSha256 "+stage_key))
    need(G["exact"](expected,"recipeHead recipeTree runId nonce") and G["commit"](expected["recipeHead"]) and G["commit"](expected["recipeTree"]) and G["uint"](expected["runId"],10**19-1) and expected["runId"]>0 and G["nonce"](expected["nonce"]) and all(type(row[k]) is type(v) and row[k]==v for k,v in expected.items()))
    need(row["case"] in CASES and all(G["digest"](v) for k,v in row.items() if k.endswith("Sha256")) and G["uint"](row["candidateSize"],128<<20) and row["candidateSize"]>0 and G["uint"](row["bundleSize"],16<<20) and row["bundleSize"]>0)
    current=plan["currentSameRun"];candidate=current["candidatePlan"];need(current.get("preflightReceiptVerified") is True and current.get("currentLayoutReceiptSha256")==row["currentLayoutReceiptSha256"]==row["currentHarmlessReceiptSha256"] and plan["status"]=="NOT_ADMITTED" and row["recipeHead"]==candidate["recipeHead"] and row["recipeTree"]==candidate["recipeTree"] and row["runId"]==candidate["runId"] and row["candidateSha256"]==candidate["dll"]["sha256"] and row["candidateSize"]==candidate["dll"]["bytes"] and row["bundleSha256"]==candidate["fixtures"]["generic"]["sha256"] and row["bundleSize"]==candidate["fixtures"]["generic"]["bytes"] and row["currentProducerReceiptSha256"]==plan["currentSameRun"]["originalProducerReceiptSha256"] and row["nativePlanSha256"]==sha(G["canonical"](plan)))
    require_current_map(candidate);need(ordinary_stage_gate(plan)["remainingNonstageBlockers"]==[])
    G["validate_token"](row["childToken"],row["childToken"]["userSidSha256"])
    return row
def foreign_result(raw,claim):
    need(type(raw) is bytes and 0<len(raw)<=(SELF_FOREIGN_RESULT_CAP if claim["schema"]==3 else MAX_CAPTURE))
    row=json.loads(raw)
    need(type(row) is dict and type(row.get("schema")) is int and row["schema"]==claim["schema"] and row["schema"] in (2,3))
    stage_key="ordinaryStageAccessSha256" if row["schema"]==2 else "stageParentSha256"
    need(raw==G["canonical"](row) and G["exact"](row,"schema baselineProof nonce case marker token childRootIdentitySha256 candidateSha256 bundleSha256 mappedBeforeSha256 mappedAfterSha256 mappedFinalSha256 runtimeSha256 runtimeVcSha256 actualHiddenD3dReadback foreignAbiPass hardwareAcceptance actualProductUiAcceptance releaseAuthorized "+stage_key+(" selfStageAccess" if row["schema"]==3 else "")))
    if row["schema"]==3:validate_self_stage_access(row["selfStageAccess"],claim)
    need(all(row[k]==claim[k] for k in ("nonce","case","childRootIdentitySha256","candidateSha256","bundleSha256",stage_key)) and row["token"]==claim["childToken"] and row["case"] in CASES and row["marker"]==MARKERS[row["case"]])
    proof=row["baselineProof"];need(G["exact"](proof,"marker nonce token stationIdentitySha256 desktopIdentitySha256 stationDescriptorSha256 desktopDescriptorSha256 profileIdentitySha256 profileEnvironmentMatched runtimeManifestSha256 stdlibSubset moduleSubset sourceMaterialSha256") and proof["marker"]=="STANDARD_USER_PREFLIGHT_CHILD" and proof["nonce"]==claim["nonce"] and proof["token"]==claim["childToken"] and proof["profileEnvironmentMatched"] is True and proof["runtimeManifestSha256"]==claim["manifestSha256"] and all(proof[k]==claim[k] for k in ("stationIdentitySha256","desktopIdentitySha256","profileIdentitySha256","sourceMaterialSha256")))
    need(all(G["digest"](row[k]) for k in ("mappedBeforeSha256","mappedAfterSha256","mappedFinalSha256")) and row["runtimeSha256"]==SYSTEM_FH4["sha256"] and row["runtimeVcSha256"]==SYSTEM_VC["sha256"] and row["actualHiddenD3dReadback"] is (row["case"]=="test-desktop-host-r3.py") and row["foreignAbiPass"] is True and all(row[k] is False for k in ("hardwareAcceptance","actualProductUiAcceptance","releaseAuthorized")))
    return row
def preload_fixture_source():
    # Exact three known source modules, no main/fixture/Win32 call. Populate
    # their deterministic imports before the baseline captures its closure.
    for name in CASES:
        entry=runpy.run_path(str(HERE/name));need(callable(entry.get("main")))
    import argparse
    parser=argparse.ArgumentParser(add_help=False);parser.add_argument("fixture");need(parser.parse_args(["generic"]).fixture=="generic")
def execute_foreign_fixture(case,candidate,bundle,module,expected_handle,claim,*,plan=None):
    # Compatibility denial for old direct-entry negative tests. No actual
    # launcher or caller-supplied module can enter the held current route.
    G["need"](False,"FOREIGN_DIRECT_FIXTURE_NOT_ADMITTED")


def module_table_row(path,role,digest,identity):
    need(role in ("runtime","approved-system-module","approved-host-module","candidate") and G["digest"](digest) and G["digest"](identity))
    return {"path":str(path),"role":role,"sha256":digest,"identitySha256":identity}
def module_table_sha(rows):
    need(len(rows)==79 and len({r["path"].casefold() for r in rows})==79)
    return sha(G["canonical"](sorted(rows,key=lambda r:r["path"].casefold())))
def source_module_role(row):
    return "runtime" if row==SYSTEM_FH4 else ("approved-system-module" if row["base"]=="system32" else "approved-host-module")
ORDINARY_STAGE_ROLES=("work","native","native-source","candidate-dir","bundle-dir","candidate-file","bundle-file","plan-file","source-observation-file")
OWNED_FILES=frozenset(ORDINARY_STAGE_ROLES[5:])
def standard_nonstage_blockers(common):
    old=common["nativeAdmissionBlockers"]
    need(type(old) is list and len(old)==len(set(old)) and all(x in ("DIRECT_FH4_CAUSAL_PROOF","LINKED_MATERIAL_OBSERVATION","SAME_RUN_READONLY_STAGE","HELD_RUNTIME_SIGNATURE","RUNTIME_HELD_BYTES") for x in old))
    # Existing restricted plan remains immutable, only source-only or new
    # ordinary token lane uses its own separately observed stage proof.
    evidence=common.get("currentMapEvidence")
    resolved=[] if evidence is None else runpy.run_path(str(HERE/"windows-0111-map-member-proof.py"))["resolved_blockers"](common,evidence)
    # Old blockers immutable. The source-only preliminary plan may still
    # omit current proof, but no standard native source/foreign admission
    # may pass without the current bound evidence.
    return [x for x in old if x!="SAME_RUN_READONLY_STAGE" and x not in resolved]
def ordinary_stage_gate_record(common):
    return {"scope":"SEPARATE_ACTUAL_STANDARD_TOKEN_STAGE_REQUIRED","historicalRestrictedStageNonpass":"SAME_RUN_READONLY_STAGE" in common["nativeAdmissionBlockers"],"historicalRestrictedPlanBlockers":common["nativeAdmissionBlockers"],"remainingNonstageBlockers":standard_nonstage_blockers(common),"currentOrdinaryStageVerified":False,"requiresFreshSuspendedTokenStageProof":True,"releaseAuthorized":False}
def ordinary_stage_gate(plan):
    common=plan["currentSameRun"]["candidatePlan"];expected=ordinary_stage_gate_record(common)
    need(plan["currentSameRun"]["ordinaryStageGate"]==expected)
    return expected
def require_current_map(common):
    need("currentMapEvidence" in common)
    return runpy.run_path(str(HERE/"windows-0111-map-member-proof.py"))["resolved_blockers"](common,common["currentMapEvidence"])
def bind_current_map(plan,evidence):
    common=plan["currentSameRun"]["candidatePlan"]
    need("currentMapEvidence" not in common and plan["status"]=="NOT_ADMITTED")
    new={**common,"currentMapEvidence":evidence};require_current_map(new)
    return {**plan,"currentSameRun":{**plan["currentSameRun"],"candidatePlan":new,"ordinaryStageGate":ordinary_stage_gate_record(new)}}
def stage_access_mask(mask,owned):
    need(type(owned) is bool and G["uint"](mask))
    # External ancestors are not our stage. Allow only mapped filesystem
    # rights that permit traversal but no deletion, ACL/owner changes or
    # privilege rights. Record actual mask, including create bits, honestly.
    if owned:return mask==0x1200a9
    return bool(mask&0x20) and not mask&(0x40|0x10000|0x40000|0x80000) and mask&~0x1f01ff==0

def stage_file_paths(work):
    source=work/"native"/"source";return {"work":work,"native":work/"native","native-source":source,"candidate-dir":source/"candidate","bundle-dir":source/"payload","candidate-file":source/"candidate"/U["DLL"],"bundle-file":source/"payload"/"generic.nshc","plan-file":source/"native-plan.json","source-observation-file":source/"source-observation.json"}
def validate_ordinary_stage_proof(row):
    need(G["exact"](row,"schema scope tokenEffectiveStateSha256 rows allOwnedReadOnly externalAncestorsTraversableNoDeleteOrAclChange sameTokenNonmutatingOpenVerified normalizedAfterRestoreVerified") and type(row["schema"]) is int and row["schema"]==1 and row["scope"]=="FRESH_ACTUAL_ORDINARY_CPWL_TOKEN_HELD_STAGE_ONLY" and G["digest"](row["tokenEffectiveStateSha256"]) and all(row[k] is True for k in ("allOwnedReadOnly","externalAncestorsTraversableNoDeleteOrAclChange","sameTokenNonmutatingOpenVerified","normalizedAfterRestoreVerified")))
    rows=row["rows"];need(type(rows) is list and len(ORDINARY_STAGE_ROLES)<len(rows)<=len(ORDINARY_STAGE_ROLES)+16)
    roles=list(ORDINARY_STAGE_ROLES)+["external-parent-"+str(i) for i in range(len(rows)-len(ORDINARY_STAGE_ROLES))]
    need([r["role"] for r in rows]==roles and len({r["physicalIdentitySha256"] for r in rows})==len(rows))
    for r in rows:
        need(G["exact"](r,"role owned directory physicalIdentitySha256 maximumAllowedMappedAccess readOnlyObserved sha256 size") and type(r["owned"]) is bool and r["owned"] is (r["role"] in ORDINARY_STAGE_ROLES) and type(r["directory"]) is bool and r["directory"] is (r["role"] not in OWNED_FILES) and G["digest"](r["physicalIdentitySha256"]) and stage_access_mask(r["maximumAllowedMappedAccess"],r["owned"]))
        mask=r["maximumAllowedMappedAccess"];minimum=0x120089|(0x20 if r["directory"] else 0);readonly=mask&minimum==minimum and mask&~0x1200a9==0
        need(r["readOnlyObserved"] is readonly and (not r["owned"] or readonly))
        need((r["sha256"] is None and r["size"] is None) if r["directory"] else G["digest"](r["sha256"]) and G["uint"](r["size"],128<<20) and r["size"]>0)
    return row

def actual_ordinary_stage_access(api,token,work,expected_files,stack):
    need(os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="false" and os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="false")
    require_admission();rt=runtime();R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));probe=U["StartupAPIs"](api,R)
    paths=stage_file_paths(U["canonical"](work));need(set(expected_files)==OWNED_FILES and 0<len(work.parents)<=16)
    paths.update({"external-parent-"+str(i):p for i,p in enumerate(work.parents)})
    held={};imp=W.HANDLE();need(api.duplicate(token,0x8|0x4,None,2,2,C.byref(imp)) and imp.value);stack.callback(lambda:need(api.close(imp)))
    with api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
        ah=api.sid_hash(admin);uh=api.sid_hash(users);dangerous=api.dangerous_ids();state=api.token_state(token,ah,uh,dangerous);istate=api.token_state(imp,ah,uh,dangerous)
    need(state["tokenType"]==1 and istate["tokenType"]==2 and state["restricted"] is False and istate["restricted"] is False and state["adminEnabled"] is False and istate["adminEnabled"] is False and state["effectiveStateSha256"]==istate["effectiveStateSha256"])
    for role,path in paths.items():
        directory=role not in OWNED_FILES;p=U["canonical"](path);h=stack.enter_context(api.held(p,directory));held[role]=(p,h,directory)
        if not directory:
            S=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));info=S["bound_file_id"](api.ident);need(api.ident(h[0],C.byref(info)) and info.links==1 and not info.attributes&(0x10|0x400))
            need(h[2]==expected_files[role] and 0<api.file_identity(h[0],False)[3]<=(128<<20 if role=="candidate-file" else 16<<20 if role=="bundle-file" else 128<<10))
    def observation():
        with api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
            need(api.token_state(token,api.sid_hash(admin),api.sid_hash(users),api.dangerous_ids())==state and api.token_state(imp,api.sid_hash(admin),api.sid_hash(users),api.dangerous_ids())==istate)
        rows=[];opened=[];thread_trace=U["empty_token_trace"]()
        for role,(p,h,directory) in held.items():
            owned=role in ORDINARY_STAGE_ROLES;access=api.effective_access(h[0],imp);mask=access["maximumAllowedMappedAccess"]
            need(access["accessCheckApiSuccess"] is True and access["accessStatus"] is True and stage_access_mask(mask,owned));identity=api.file_identity(h[0],directory)
            need(R["canonical_hash"](identity)==h[1]);rows.append({"role":role,"owned":owned,"directory":directory,"physicalIdentitySha256":sha(G["canonical"](list(identity[:3]))),"maximumAllowedMappedAccess":mask,"readOnlyObserved":rt["read_only_mask"](access,directory),"sha256":None if directory else h[2],"size":None if directory else identity[3]})
        try:
            with probe.same_impersonation(imp,istate,thread_trace):
                for role,(p,h,directory) in held.items():
                    actual=probe.restricted_file_open(p,directory,0x1000a0 if directory else 0x80000000);opened.append((p,h,directory,actual))
                    if not directory:probe.restricted_file_read(actual)
                    probe.restricted_file_identity(actual,h,directory)
            need(thread_trace["verified"] is True and thread_trace["restoreStage"]=="restored")
            for p,h,directory,actual in opened:probe.normalized_file_after_restore(actual,p,h,directory)
        finally:
            for _,_,_,actual in reversed(opened):probe.close_restricted_file(actual)
        return validate_ordinary_stage_proof({"schema":1,"scope":"FRESH_ACTUAL_ORDINARY_CPWL_TOKEN_HELD_STAGE_ONLY","tokenEffectiveStateSha256":state["effectiveStateSha256"],"rows":rows,"allOwnedReadOnly":True,"externalAncestorsTraversableNoDeleteOrAclChange":True,"sameTokenNonmutatingOpenVerified":True,"normalizedAfterRestoreVerified":True})
    before=observation()
    return before,observation

# New current proof: parent read/no-delete holds exact physical and byte rows.
# Compact child receipt carries the ordered masks + exact parent-row digest;
# no expansion of the historical 4096-byte owned capture envelope.
def stage_roles(count):
    need(type(count) is int and len(ORDINARY_STAGE_ROLES)<count<=len(ORDINARY_STAGE_ROLES)+16)
    return list(ORDINARY_STAGE_ROLES)+["external-parent-"+str(i) for i in range(count-len(ORDINARY_STAGE_ROLES))]

def validate_stage_parent(row):
    need(G["exact"](row,"schema scope rootIdentitySha256 rows") and type(row["schema"]) is int and row["schema"]==2 and row["scope"]=="EXACT_FOREIGN_PARENT_HELD_STAGE_ONLY" and G["digest"](row["rootIdentitySha256"]))
    rows=row["rows"];need(type(rows) is list and [r["role"] for r in rows]==stage_roles(len(rows)) and len({r["physicalIdentitySha256"] for r in rows})==len(rows))
    for r in rows:
        need(G["exact"](r,"role owned directory physicalIdentitySha256 heldIdentitySha256 sha256 size") and type(r["owned"]) is bool and r["owned"] is (r["role"] in ORDINARY_STAGE_ROLES) and type(r["directory"]) is bool and r["directory"] is (r["role"] not in OWNED_FILES) and all(G["digest"](r[k]) for k in ("physicalIdentitySha256","heldIdentitySha256")))
        need((r["sha256"] is None and r["size"] is None) if r["directory"] else G["digest"](r["sha256"]) and G["uint"](r["size"],128<<20) and r["size"]>0)
    return row

def validate_self_stage_access(row,claim,parent=None):
    need(claim["schema"]==3 and G["exact"](row,"schema scope stageParentSha256 rootIdentitySha256 nonce tokenSha256 tokenEffectiveStateSha256 masks currentPrimaryBeforeAfter noThreadImpersonation accessCheckOnly readAndTraverseBeforeAfter normalizedBeforeAfter") and type(row["schema"]) is int and row["schema"]==2 and row["scope"]=="EXACT_FOREIGN_CHILD_SELF_PRIMARY_STAGE_ONLY")
    need(row["stageParentSha256"]==claim["stageParentSha256"] and row["rootIdentitySha256"]==claim["childRootIdentitySha256"] and G["nonce"](row["nonce"]) and row["nonce"]==claim["nonce"] and row["tokenSha256"]==sha(G["canonical"](claim["childToken"])) and G["digest"](row["tokenEffectiveStateSha256"]) and all(row[k] is True for k in ("currentPrimaryBeforeAfter","noThreadImpersonation","accessCheckOnly","readAndTraverseBeforeAfter","normalizedBeforeAfter")))
    masks=row["masks"];need(type(masks) is list)
    roles=stage_roles(len(masks));need(all(type(v) is int and stage_access_mask(v,role in ORDINARY_STAGE_ROLES) for role,v in zip(roles,masks)))
    if parent is not None:
        validate_stage_parent(parent);need(sha(G["canonical"](parent))==row["stageParentSha256"] and parent["rootIdentitySha256"]==row["rootIdentitySha256"] and len(parent["rows"])==len(masks))
        files={r["role"]:r for r in parent["rows"] if not r["directory"]}
        need({k:v["sha256"] for k,v in files.items()}=={"candidate-file":claim["candidateSha256"],"bundle-file":claim["bundleSha256"],"plan-file":claim["nativePlanSha256"],"source-observation-file":claim["sourceObservationSha256"]} and files["candidate-file"]["size"]==claim["candidateSize"] and files["bundle-file"]["size"]==claim["bundleSize"])
    return row

def hold_stage_parent(api,work,expected_files,stack,root_identity):
    require_self_foreign()
    R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));S=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));U["StartupAPIs"](api,R).no_thread_token()
    paths=stage_file_paths(U["canonical"](work));need(set(expected_files)==OWNED_FILES and 0<len(work.parents)<=16)
    paths.update({"external-parent-"+str(i):p for i,p in enumerate(work.parents)})
    held={}
    for role,path in paths.items():
        directory=role not in OWNED_FILES;p=U["canonical"](path);h=stack.enter_context(api.held(p,directory));held[role]=(p,h,directory)
        if not directory:
            info=S["bound_file_id"](api.ident);need(api.ident(h[0],C.byref(info)) and info.links==1 and not info.attributes&(0x10|0x400))
            need(h[2]==expected_files[role] and 0<api.file_identity(h[0],False)[3]<=(128<<20 if role=="candidate-file" else 16<<20 if role=="bundle-file" else 128<<10))
    def observe():
        rows=[]
        for role,(p,h,directory) in held.items():
            identity=api.file_identity(h[0],directory);need(R["canonical_hash"](identity)==h[1])
            if not directory:need(api.file_hash(h[0],identity[3])==h[2])
            rows.append({"role":role,"owned":role in ORDINARY_STAGE_ROLES,"directory":directory,"physicalIdentitySha256":sha(G["canonical"](list(identity[:3]))),"heldIdentitySha256":h[1],"sha256":None if directory else h[2],"size":None if directory else identity[3]})
        return validate_stage_parent({"schema":2,"scope":"EXACT_FOREIGN_PARENT_HELD_STAGE_ONLY","rootIdentitySha256":root_identity,"rows":rows})
    return observe(),observe,held

def observe_self_stage(api,work,claim,stack,token,imp,state,istate,live_token):
    require_self_foreign()
    R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));probe=U["StartupAPIs"](api,R);live_token();probe.no_thread_token()
    files={"candidate-file":claim["candidateSha256"],"bundle-file":claim["bundleSha256"],"plan-file":claim["nativePlanSha256"],"source-observation-file":claim["sourceObservationSha256"]}
    parent,recheck,held=hold_stage_parent(api,work,files,stack,claim["childRootIdentitySha256"])
    need(sha(G["canonical"](parent))==claim["stageParentSha256"])
    def observe():
        live_token();probe.no_thread_token();need(recheck()==parent)
        with api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
            ah=api.sid_hash(admin);uh=api.sid_hash(users);dangerous=api.dangerous_ids()
            need(api.token_state(token,ah,uh,dangerous)==state and api.token_state(imp,ah,uh,dangerous)==istate)
        masks=[]
        for role,(p,h,directory) in held.items():
            access=api.effective_access(h[0],imp);mask=access["maximumAllowedMappedAccess"]
            need(access["accessCheckApiSuccess"] is True and access["accessStatus"] is True and stage_access_mask(mask,role in ORDINARY_STAGE_ROLES))
            # Still on own primary, never SetThreadToken. Fixed read/traverse
            # no-follow reopen, exact identity + normalized handle; close all.
            opened=probe.restricted_file_open(p,directory,0x1000a0 if directory else 0x80000000)
            try:
                if not directory:probe.restricted_file_read(opened)
                probe.restricted_file_identity(opened,h,directory);probe.normalized_file_after_restore(opened,p,h,directory)
            finally:probe.close_restricted_file(opened)
            masks.append(mask)
        live_token();probe.no_thread_token();need(recheck()==parent);return masks
    first=observe()
    def after():
        need(observe()==first)
        return validate_self_stage_access({"schema":2,"scope":"EXACT_FOREIGN_CHILD_SELF_PRIMARY_STAGE_ONLY","stageParentSha256":claim["stageParentSha256"],"rootIdentitySha256":claim["childRootIdentitySha256"],"nonce":claim["nonce"],"tokenSha256":sha(G["canonical"](claim["childToken"])),"tokenEffectiveStateSha256":state["effectiveStateSha256"],"masks":first,"currentPrimaryBeforeAfter":True,"noThreadImpersonation":True,"accessCheckOnly":True,"readAndTraverseBeforeAfter":True,"normalizedBeforeAfter":True},claim,parent)
    return after

def foreign_intent(plan,expected,case,work,source_observation_sha):
    need(os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="false" and os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="false")
    need(G["exact"](expected,"recipeHead recipeTree runId nonce policySha256") and case in CASES and plan["status"]=="NOT_ADMITTED" and G["digest"](source_observation_sha))
    current=plan["currentSameRun"];candidate=current["candidatePlan"]
    require_current_map(candidate)
    need(current["preflightReceiptVerified"] is True and G["digest"](current["currentLayoutReceiptSha256"]) and ordinary_stage_gate(plan)["remainingNonstageBlockers"]==[] and all(expected[k]==candidate[k] for k in ("recipeHead","recipeTree","runId")))
    need(work.is_absolute() and work==work.resolve(strict=True))
    return {"case":case,"plan":plan,"planPath":work/"standard-user-native-plan.json","sourceObservationPath":work/"standard-user-source-evidence.json","sourceObservationSha256":source_observation_sha,"candidatePath":work/"cargo"/"x86_64-pc-windows-msvc"/"release"/U["DLL"],"bundlePath":work/"generic"/"bundle.nshc"}
def bind_foreign_claim(intent,expected,harmless,manifest,root_identity,module_sha,ordinary_stage_sha,*,self_primary=False):
    plan=intent["plan"];current=plan["currentSameRun"];candidate=current["candidatePlan"]
    need(type(self_primary) is bool)
    body={"schema":3 if self_primary else 2,("stageParentSha256" if self_primary else "ordinaryStageAccessSha256"):ordinary_stage_sha,**{k:expected[k] for k in ("recipeHead","recipeTree","runId","nonce")},"case":intent["case"],"candidateSha256":candidate["dll"]["sha256"],"candidateSize":candidate["dll"]["bytes"],"bundleSha256":candidate["fixtures"]["generic"]["sha256"],"bundleSize":candidate["fixtures"]["generic"]["bytes"],"manifestSha256":harmless["runtimeManifestSha256"],"sourceMaterialSha256":sha(G["canonical"](manifest["sources"])),"modulePolicySha256":module_sha,**{k:harmless[k] for k in ("profileIdentitySha256","stationIdentitySha256","desktopIdentitySha256")},"childToken":harmless["token"],"childRootIdentitySha256":root_identity,"currentHarmlessReceiptSha256":current["currentLayoutReceiptSha256"],"currentLayoutReceiptSha256":current["currentLayoutReceiptSha256"],"currentProducerReceiptSha256":current["originalProducerReceiptSha256"],"nativePlanSha256":sha(G["canonical"](plan)),"sourceObservationSha256":intent["sourceObservationSha256"]}
    validate_foreign_claim(body,{k:expected[k] for k in ("recipeHead","recipeTree","runId","nonce")},plan)
    return {"harmlessClaim":harmless,"nativeClaim":body}
@contextmanager
def held_foreign_stage(api,probe,resources,work,parent,user,token,intent,manifest):
    require_self_foreign()
    need(os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="false" and os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="false")
    require_admission()
    # Exact independent new stage, no mutation of toolcache, source build or
    # standard harmless runtime. Every byte comes from a held source file.
    ST=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));rt=runtime();trace=ST["LifecycleTrace"]()
    candidate=intent["plan"]["currentSameRun"]["candidatePlan"];raw=G["canonical"](intent["plan"])
    src=U["canonical"](intent["sourceObservationPath"]);source_size=src.stat().st_size;need(0<source_size<=128<<10)
    inputs=(("candidate/"+U["DLL"],intent["candidatePath"],candidate["dll"]["bytes"],candidate["dll"]["sha256"]),("payload/generic.nshc",intent["bundlePath"],candidate["fixtures"]["generic"]["bytes"],candidate["fixtures"]["generic"]["sha256"]),("native-plan.json",intent["planPath"],len(raw),sha(raw)),("source-observation.json",src,source_size,intent["sourceObservationSha256"]))
    root=work/"native";need(not root.exists() and not root.is_symlink())
    with ExitStack() as sources,ExitStack() as destination:
        stage=ST["RuntimeStage"](api,probe,root,parent,user,destination,trace)
        try:
            stage.directories(root)
            rows=[];system=U["canonical"](api.system_root())
            for row in manifest["modules"]:
                path=U["canonical"]((work/"runtime"/"python" if row["base"]=="python" else system)/Path(row["relative"]))
                h=sources.enter_context(api.held(path,False));need(h[2]==row["sha256"] and api.file_identity(h[0],False)[3]==row["size"])
                rows.append(module_table_row(path,source_module_role(row),h[2],h[1]))
            for name,original,size,digest in inputs:
                p=U["canonical"](original);h=sources.enter_context(api.held(p,False));need(h[2]==digest and api.file_identity(h[0],False)[3]==size)
                dest,held=stage.copy("source",name,h[0],size,digest)
                if name.startswith("candidate/"):rows.append(module_table_row(dest,"candidate",held[2],held[1]))
            # Same actual ordinary token access; strict as in existing runtime.
            imp=W.HANDLE();need(api.duplicate(token,0x8|0x4,None,2,2,C.byref(imp)) and imp.value)
            try:
                for p,directory,identity,digest,descriptor in stage.owned:
                    held=sources.enter_context(stage.held_directory(p,descriptor) if directory else api.held(U["canonical"](p),False))
                    observed=stage.identity(held[0],p,directory,descriptor)
                    need(observed[:3]==identity[:3] and (directory or observed==identity and held[2]==digest) and rt["read_only_mask"](api.effective_access(held[0],imp),directory))
            finally:need(api.close(imp))
            yield module_table_sha(rows)
        finally:
            resources.no_launch_if_fresh();resources.child_closed()
            sources.close();destination.close();stage.clean()
def actual_foreign_case(claim,expected,plan,work,baseline_proof,manifest,api):
    need(os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="false" and os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="false")
    """Future exact standard-user child. Admission hardfalse before APIs.
    No restricted-generation policy or caller-supplied module handle.
    """
    require_admission()
    require_self_foreign();claim=validate_foreign_claim(claim,expected,plan);need(claim["schema"]==3)
    rt=runtime();rt["validate_manifest"](manifest,cpwl=True,native_layout=True)
    need(sha(G["canonical"](manifest))==claim["manifestSha256"] and sha(G["canonical"](manifest["sources"]))==claim["sourceMaterialSha256"])
    need(baseline_proof["nonce"]==claim["nonce"] and baseline_proof["token"]==claim["childToken"] and baseline_proof["runtimeManifestSha256"]==claim["manifestSha256"] and baseline_proof["sourceMaterialSha256"]==claim["sourceMaterialSha256"] and all(baseline_proof[k]==claim[k] for k in ("profileIdentitySha256","stationIdentitySha256","desktopIdentitySha256")))
    validate_collision_free_baseline(manifest["modules"],baseline_proof["moduleSubset"])
    work=U["canonical"](work);pyroot=work/"runtime"/"python";system=U["canonical"](api.system_root())
    candidate=U["canonical"](work/"native"/"source"/"candidate"/U["DLL"]);bundle=U["canonical"](work/"native"/"source"/"payload"/"generic.nshc")
    need({f.name.casefold() for f in candidate.parent.iterdir()}=={U["DLL"]} and {f.name.casefold() for f in bundle.parent.iterdir()}=={"generic.nshc"})
    need(not (pyroot/"vcruntime140.dll").exists() and not (pyroot/"vcruntime140.dll").is_symlink() and not (pyroot/"vcruntime140_1.dll").exists() and not (pyroot/"vcruntime140_1.dll").is_symlink())
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);bind=U["api_fn"];H=W.HANDLE;D=W.DWORD;B=W.BOOL;P=C.c_void_p
    set_default=bind(k,"SetDefaultDllDirectories",B,[D]);find=bind(k,"FindActCtxSectionStringW",B,[D,P,W.ULONG,W.LPCWSTR,C.POINTER(U["ACTCTX_DATA"])])
    enum=bind(k,"K32EnumProcessModules",B,[H,C.POINTER(H),D,C.POINTER(D)]);file=bind(k,"GetModuleFileNameW",D,[H,W.LPWSTR,D]);mapped=bind(k,"K32GetMappedFileNameW",D,[H,P,W.LPWSTR,D]);getmod=bind(k,"GetModuleHandleW",H,[W.LPCWSTR]);load=bind(k,"LoadLibraryExW",H,[W.LPCWSTR,H,D])
    times=bind(k,"GetProcessTimes",B,[H,*([C.POINTER(W.FILETIME)]*4)])
    ft=[W.FILETIME() for _ in range(4)];need(times(api.process(),*[C.byref(x) for x in ft]));birth=int(ft[0].dwHighDateTime)<<32|int(ft[0].dwLowDateTime)
    need(sha(G["canonical"]([os.getpid(),str(birth)]))==claim["childRootIdentitySha256"])
    with ExitStack() as stack:
        # Current actual normal-token file access, not the historical
        # restricted AccessCheck result. No write/delete access accepted.
        token=H();need(api.openToken(api.process(),0x8|0x2,C.byref(token)) and token.value);stack.callback(lambda:need(api.close(token)));imp=H()
        need(api.duplicate(token,0x8,None,2,2,C.byref(imp)) and imp.value)
        stack.callback(lambda:need(api.close(imp)))
        with api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
            state=api.token_state(token,api.sid_hash(admin),api.sid_hash(users),api.dangerous_ids());impstate=api.token_state(imp,api.sid_hash(admin),api.sid_hash(users),api.dangerous_ids())
        need(state["restricted"] is impstate["restricted"] is False and state["adminEnabled"] is impstate["adminEnabled"] is False and state["tokenType"]==1 and impstate["tokenType"]==2 and state["effectiveStateSha256"]==impstate["effectiveStateSha256"])
        account=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"));R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
        adv=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True)
        ss=bind(adv,"ConvertSidToStringSidW",B,[P,C.POINTER(P)])
        lookup=bind(adv,"LookupPrivilegeValueW",B,[W.LPCWSTR,W.LPCWSTR,C.POINTER(R["LUID"])]);lookup_name=bind(adv,"LookupPrivilegeNameW",B,[W.LPCWSTR,C.POINTER(R["LUID"]),W.LPWSTR,C.POINTER(D)])
        def sid_text(sid):
            p=P();need(api.validsid(sid) and ss(sid,C.byref(p)) and p.value)
            try:return C.wstring_at(p),api.sid_hash(sid)
            finally:need(api.free(p) is None)
        def live_token():
            raw=api.token_info(token,1);need(len(raw)>=C.sizeof(R["SID_ATTR"]));own=sid_text(R["SID_ATTR"].from_buffer(raw).sid)
            need(own[1]==claim["childToken"]["userSidSha256"] and account["read_token_row"](api,R,lookup,lookup_name,sid_text,token,own,tuple(account["PRIVILEGE_NAMES"]),claim["childToken"]["sessionId"])==claim["childToken"])
        live_token()
        stage_recheck=observe_self_stage(api,work,claim,stack,token,imp,state,impstate,live_token)
        table={};held={}
        def pin(p,role,digest,size):
            p=U["canonical"](p);key=str(p).casefold();need(key not in held)
            h=stack.enter_context(api.held(p,False));need(h[2]==digest and api.file_identity(h[0],False)[3]==size and rt["read_only_mask"](api.effective_access(h[0],imp),False))
            held[key]=h;table[key]=module_table_row(p,role,digest,h[1]);return h
        for row in manifest["modules"]:
            path=(pyroot if row["base"]=="python" else system)/Path(row["relative"])
            role=source_module_role(row)
            pin(path,role,row["sha256"],row["size"])
        ch=pin(candidate,"candidate",claim["candidateSha256"],claim["candidateSize"]);bh=stack.enter_context(api.held(bundle,False))
        need(bh[2]==claim["bundleSha256"] and api.file_identity(bh[0],False)[3]==claim["bundleSize"] and rt["read_only_mask"](api.effective_access(bh[0],imp),False))
        for directory in (work,work/"native",work/"native"/"source",candidate.parent,bundle.parent):
            held_dir=stack.enter_context(api.held(U["canonical"](directory),True));need(rt["read_only_mask"](api.effective_access(held_dir[0],imp),True))
        for row in manifest["sources"]:
            h=stack.enter_context(api.held(U["canonical"](HERE/row["relative"]),False));need(h[2]==row["sha256"] and api.file_identity(h[0],False)[3]==row["size"] and rt["read_only_mask"](api.effective_access(h[0],imp),False))
        need(claim["modulePolicySha256"]==module_table_sha(list(table.values())))
        with candidate.open("rb") as f:raw=f.read((128<<20)+1)
        need(len(raw)==claim["candidateSize"] and sha(raw)==claim["candidateSha256"])
        pe=PE["inspect"](raw,expected_exports=U["EXPECTED_EXPORTS"],observe_imports=True,observe_runtime_symbols=True)
        U["check_import_observation"](pe,claim["candidateSha256"],PE["IMPORTS"])
        need(tuple(sorted(pe["imports"]))==DIRECT and set_default(0x800));U["check_actctx_absent"](find,[U["DLL"],*DIRECT])
        need(not getmod(U["DLL"]))
        def census(complete):
            handles=(H*256)();n=D();need(enum(api.process(),handles,C.sizeof(handles),C.byref(n)) and 0<n.value<=C.sizeof(handles) and n.value%C.sizeof(H)==0)
            rows={}
            for handle in handles[:n.value//C.sizeof(H)]:
                p=C.create_unicode_buffer(32768);nt=C.create_unicode_buffer(32768);f=C.create_unicode_buffer(32768)
                need(0<file(handle,p,len(p))<len(p)-1 and 0<mapped(api.process(),P(handle),nt,len(nt))<len(nt)-1)
                absolute=U["canonical"](Path(p.value));key=str(absolute).casefold();need(key in held and key not in rows)
                hh=held[key];need(hh[1]==table[key]["identitySha256"] and hh[2]==table[key]["sha256"] and 0<api.final(hh[0],f,len(f),2)<len(f)-1 and f.value.casefold()==nt.value.casefold())
                rows[key]=int(handle)
            U["check_direct_import_paths"](DIRECT,rows,table,system,complete=complete)
            need(str(system/"vcruntime140.dll").casefold() in rows)
            return rows
        def projection(rows):return sha(G["canonical"](sorted([sha(p.encode("utf8")),table[p]["sha256"],table[p]["identitySha256"]] for p in rows)))
        before=census(False);candidate_key=str(candidate).casefold();fh4_key=str(system/"vcruntime140_1.dll").casefold();need(candidate_key not in before)
        handle=load(str(candidate),None,0x900);need(bool(handle))
        after=census(True);rh=getmod("vcruntime140_1.dll");need(bool(rh) and after.get(candidate_key)==int(handle) and after.get(fh4_key)==int(rh) and all(after.get(k)==v for k,v in before.items()))
        module=C.CDLL(str(candidate),handle=handle)
        # Only this exact current owner context reaches the fixture. The
        # claim/plan, ordinary primary stage and source bytes, candidate/bundle
        # and module inventory are independently checked and remain held in
        # this live ExitStack; no externally supplied fixture module/launcher.
        case=claim["case"];need(case in CASES and int(handle)>0 and module._handle==int(handle) and Path(module._name)==candidate)
        output=U["BoundedFixtureText"]();err=U["BoundedFixtureText"]()
        with redirect_stdout(output),redirect_stderr(err):
            entry=runpy.run_path(str(HERE/case))["main"]
            entry(verified_module=module,argv=[str(candidate),str(bundle),*CASES[case]])
        need(output.getvalue().strip()==MARKERS[case] and err.getvalue()=="")
        marker=MARKERS[case]
        live_token();self_access=stage_recheck()
        U["check_actctx_absent"](find,[U["DLL"],*DIRECT]);final=census(True);need(final.get(candidate_key)==int(handle) and final.get(fh4_key)==int(rh) and all(final.get(k)==v for k,v in before.items()))
        result={"schema":3,"stageParentSha256":claim["stageParentSha256"],"selfStageAccess":self_access,"baselineProof":baseline_proof,"nonce":claim["nonce"],"case":claim["case"],"marker":marker,"token":claim["childToken"],"childRootIdentitySha256":claim["childRootIdentitySha256"],"candidateSha256":claim["candidateSha256"],"bundleSha256":claim["bundleSha256"],"mappedBeforeSha256":projection(before),"mappedAfterSha256":projection(after),"mappedFinalSha256":projection(final),"runtimeSha256":SYSTEM_FH4["sha256"],"runtimeVcSha256":SYSTEM_VC["sha256"],"actualHiddenD3dReadback":claim["case"]=="test-desktop-host-r3.py","foreignAbiPass":True,"hardwareAcceptance":False,"actualProductUiAcceptance":False,"releaseAuthorized":False}
        return foreign_result(G["canonical"](result),claim)
