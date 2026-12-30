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
POLICY_SHA256="ea34b033d6f696b84141442cd260a1c9525fbc4f573aeeeb68c699509346aa67"
LOCAL_VC={"base":"python","relative":"vcruntime140.dll","sha256":"052ad6a20d375957e82aa6a3c441ea548d89be0981516ca7eb306e063d5027f4","signatureSha256":"b3415b5e8dea93dcd44279cc1355c92d84003aab1946a26054e9720cb0eff5a3","size":120400}
SYSTEM_VC={"base":"system32","relative":"vcruntime140.dll","sha256":"eb1ee979bf02324712346e5bdbfc59c785388bc50d18cc2688aae4b0734915a0","signatureSha256":"0e4b50dba65222f4505da487fecfa4412df72567665c88ef2281aa6688e10eb8","size":176488}
SYSTEM_FH4={"base":"system32","relative":"vcruntime140_1.dll","sha256":"a14b4a42a2c6df04d6d53a8340816023d953406f7f3d94996c7cab30c414ff63","signatureSha256":"41fdfd6dd9f8d841330e6521dfdbf3c213d129ac6c2d5fe15ecbd076de115174","size":50544}
DIRECT=tuple(sorted(set(PE["IMPORTS"])|{"vcruntime140_1.dll"}))
CASES=U["CASES"];MARKERS=U["MARKERS"]
EXTRA_SOURCE_NAMES=("windows-0111-standard-user-native-runtime.py","windows-0111-standard-user-native-child.py","windows-0111-standard-user-native-caller.py","windows-0111-standard-user-native-policy.json","windows-0111-pe-review.py",*CASES)
MAX_CAPTURE=4096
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
    raw=(HERE/"windows-0111-standard-user-native-policy.json").read_bytes();need(sha(raw)==POLICY_SHA256 and raw==G["canonical"](native_policy()))
    return json.loads(raw)
def native_policy():
    # Public exact actual tool and module observations only; no helper trust
    # inferred from unsigned build-only Cargo/Rustc observations.
    old=json.loads((HERE/"windows-0111-native-owner-policy-proposal.json").read_bytes());pins=layout_pins()
    return {"schema":1,"scope":"CURRENT_HOSTED_STANDARD_USER_NATIVE_ONLY","source":G["SOURCE"],"tree":G["SOURCE_TREE"],"lockSha256":G["LOCK"],"historicalRestrictedStatus":"NOT_PASS","historicalHarmlessRunId":52759534341,"currentLayoutRequiredBeforeCargo":True,"modulePinsSha256":sha(G["canonical"](pins)),"removedAppLocalVc":LOCAL_VC,"systemVc":SYSTEM_VC,"systemFh4":SYSTEM_FH4,"tools":old["tools"],"stableToolchain":old["stableToolchain"],"sourceExeAllowedImports":sorted({r["relative"] for r in pins if r["base"]=="system32"}|{n for n in DIRECT if n.startswith("api-ms-")}),"sourceFixtureRequired":True,"foreignCases":list(CASES),"releaseAuthorized":False,"retentionAuthorized":False,"hardwareAcceptance":False}

def layout_pins():
    old=runtime()["cpwl_module_pins"]()
    need(len(old)==79 and old.count(LOCAL_VC)==old.count(SYSTEM_VC)==old.count(SYSTEM_FH4)==1)
    pins=[r for r in old if r!=LOCAL_VC]
    need(len(pins)==78 and sum(r["base"]=="python" for r in pins)==10 and len({(r["base"],r["relative"]) for r in pins})==78 and all(not(r["base"]=="python" and Path(r["relative"]).name.casefold() in ("vcruntime140.dll","vcruntime140_1.dll")) for r in pins))
    return pins
def layout_source_names():
    old=runtime()["source_inventory_names"]()
    need(not set(old)&set(EXTRA_SOURCE_NAMES))
    names=sorted(old+list(EXTRA_SOURCE_NAMES))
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
    need(G["exact"](row,"schema recipeHead recipeTree runId nonce case candidateSha256 candidateSize bundleSha256 bundleSize manifestSha256 sourceMaterialSha256 modulePolicySha256 profileIdentitySha256 stationIdentitySha256 desktopIdentitySha256 childToken childRootIdentitySha256 currentHarmlessReceiptSha256 currentLayoutReceiptSha256 currentProducerReceiptSha256 nativePlanSha256 sourceObservationSha256") and type(row["schema"]) is int and row["schema"]==1)
    need(G["exact"](expected,"recipeHead recipeTree runId nonce") and G["commit"](expected["recipeHead"]) and G["commit"](expected["recipeTree"]) and G["uint"](expected["runId"],10**19-1) and expected["runId"]>0 and G["nonce"](expected["nonce"]) and all(type(row[k]) is type(v) and row[k]==v for k,v in expected.items()))
    need(row["case"] in CASES and all(G["digest"](v) for k,v in row.items() if k.endswith("Sha256")) and G["uint"](row["candidateSize"],128<<20) and row["candidateSize"]>0 and G["uint"](row["bundleSize"],16<<20) and row["bundleSize"]>0)
    current=plan["currentSameRun"];candidate=current["candidatePlan"];need(current.get("preflightReceiptVerified") is True and current.get("currentLayoutReceiptSha256")==row["currentLayoutReceiptSha256"]==row["currentHarmlessReceiptSha256"] and plan["status"]=="NOT_ADMITTED" and row["recipeHead"]==candidate["recipeHead"] and row["recipeTree"]==candidate["recipeTree"] and row["runId"]==candidate["runId"] and row["candidateSha256"]==candidate["dll"]["sha256"] and row["candidateSize"]==candidate["dll"]["bytes"] and row["bundleSha256"]==candidate["fixtures"]["generic"]["sha256"] and row["bundleSize"]==candidate["fixtures"]["generic"]["bytes"] and row["currentProducerReceiptSha256"]==plan["currentSameRun"]["originalProducerReceiptSha256"] and row["nativePlanSha256"]==sha(G["canonical"](plan)))
    G["validate_token"](row["childToken"],row["childToken"]["userSidSha256"])
    return row
def foreign_result(raw,claim):
    need(type(raw) is bytes and 0<len(raw)<=MAX_CAPTURE)
    row=json.loads(raw)
    need(raw==G["canonical"](row) and G["exact"](row,"schema baselineProof nonce case marker token childRootIdentitySha256 candidateSha256 bundleSha256 mappedBeforeSha256 mappedAfterSha256 mappedFinalSha256 runtimeSha256 runtimeVcSha256 actualHiddenD3dReadback foreignAbiPass hardwareAcceptance actualProductUiAcceptance releaseAuthorized") and type(row["schema"]) is int and row["schema"]==1)
    need(all(row[k]==claim[k] for k in ("nonce","case","childRootIdentitySha256","candidateSha256","bundleSha256")) and row["token"]==claim["childToken"] and row["case"] in CASES and row["marker"]==MARKERS[row["case"]])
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
def execute_foreign_fixture(case,candidate,bundle,module,expected_handle,claim):
    require_admission()
    need(case==claim["case"] and case in CASES and type(expected_handle) is int and expected_handle>0 and module._handle==expected_handle and Path(module._name)==candidate)
    output=U["BoundedFixtureText"]();err=U["BoundedFixtureText"]()
    with redirect_stdout(output),redirect_stderr(err):
        entry=runpy.run_path(str(HERE/case))["main"]
        entry(verified_module=module,argv=[str(candidate),str(bundle),*CASES[case]])
    need(output.getvalue().strip()==MARKERS[case] and err.getvalue()=="")
    return MARKERS[case]


def module_table_row(path,role,digest,identity):
    need(role in ("runtime","approved-system-module","approved-host-module","candidate") and G["digest"](digest) and G["digest"](identity))
    return {"path":str(path),"role":role,"sha256":digest,"identitySha256":identity}
def module_table_sha(rows):
    need(len(rows)==79 and len({r["path"].casefold() for r in rows})==79)
    return sha(G["canonical"](sorted(rows,key=lambda r:r["path"].casefold())))
def source_module_role(row):
    return "runtime" if row==SYSTEM_FH4 else ("approved-system-module" if row["base"]=="system32" else "approved-host-module")
def foreign_intent(plan,expected,case,work,source_observation_sha):
    need(G["exact"](expected,"recipeHead recipeTree runId nonce policySha256") and case in CASES and plan["status"]=="NOT_ADMITTED" and G["digest"](source_observation_sha))
    current=plan["currentSameRun"];candidate=current["candidatePlan"]
    need(current["preflightReceiptVerified"] is True and G["digest"](current["currentLayoutReceiptSha256"]) and candidate["nativeAdmissionBlockers"]==[] and all(expected[k]==candidate[k] for k in ("recipeHead","recipeTree","runId")))
    need(work.is_absolute() and work==work.resolve(strict=True))
    return {"case":case,"plan":plan,"planPath":work/"standard-user-native-plan.json","sourceObservationPath":work/"standard-user-source-evidence.json","sourceObservationSha256":source_observation_sha,"candidatePath":work/"cargo"/"x86_64-pc-windows-msvc"/"release"/U["DLL"],"bundlePath":work/"generic"/"bundle.nshc"}
def bind_foreign_claim(intent,expected,harmless,manifest,root_identity,module_sha):
    plan=intent["plan"];current=plan["currentSameRun"];candidate=current["candidatePlan"]
    body={"schema":1,**{k:expected[k] for k in ("recipeHead","recipeTree","runId","nonce")},"case":intent["case"],"candidateSha256":candidate["dll"]["sha256"],"candidateSize":candidate["dll"]["bytes"],"bundleSha256":candidate["fixtures"]["generic"]["sha256"],"bundleSize":candidate["fixtures"]["generic"]["bytes"],"manifestSha256":harmless["runtimeManifestSha256"],"sourceMaterialSha256":sha(G["canonical"](manifest["sources"])),"modulePolicySha256":module_sha,**{k:harmless[k] for k in ("profileIdentitySha256","stationIdentitySha256","desktopIdentitySha256")},"childToken":harmless["token"],"childRootIdentitySha256":root_identity,"currentHarmlessReceiptSha256":current["currentLayoutReceiptSha256"],"currentLayoutReceiptSha256":current["currentLayoutReceiptSha256"],"currentProducerReceiptSha256":current["originalProducerReceiptSha256"],"nativePlanSha256":sha(G["canonical"](plan)),"sourceObservationSha256":intent["sourceObservationSha256"]}
    validate_foreign_claim(body,{k:expected[k] for k in ("recipeHead","recipeTree","runId","nonce")},plan)
    return {"harmlessClaim":harmless,"nativeClaim":body}
@contextmanager
def held_foreign_stage(api,probe,resources,work,parent,user,token,intent,manifest):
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
    """Future exact standard-user child. Admission hardfalse before APIs.
    No restricted-generation policy or caller-supplied module handle.
    """
    require_admission()
    claim=validate_foreign_claim(claim,expected,plan)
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
        need(api.duplicate(token,0x8|0x4,None,2,2,C.byref(imp)) and imp.value)
        stack.callback(lambda:need(api.close(imp)))
        with api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
            state=api.token_state(token,api.sid_hash(admin),api.sid_hash(users),api.dangerous_ids());impstate=api.token_state(imp,api.sid_hash(admin),api.sid_hash(users),api.dangerous_ids())
        need(state["restricted"] is False and state["adminEnabled"] is False and state["tokenType"]==1 and impstate["tokenType"]==2 and state["effectiveStateSha256"]==impstate["effectiveStateSha256"])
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
        marker=execute_foreign_fixture(claim["case"],candidate,bundle,module,int(handle),claim)
        live_token()
        U["check_actctx_absent"](find,[U["DLL"],*DIRECT]);final=census(True);need(final.get(candidate_key)==int(handle) and final.get(fh4_key)==int(rh) and all(final.get(k)==v for k,v in before.items()))
        result={"schema":1,"baselineProof":baseline_proof,"nonce":claim["nonce"],"case":claim["case"],"marker":marker,"token":claim["childToken"],"childRootIdentitySha256":claim["childRootIdentitySha256"],"candidateSha256":claim["candidateSha256"],"bundleSha256":claim["bundleSha256"],"mappedBeforeSha256":projection(before),"mappedAfterSha256":projection(after),"mappedFinalSha256":projection(final),"runtimeSha256":SYSTEM_FH4["sha256"],"runtimeVcSha256":SYSTEM_VC["sha256"],"actualHiddenD3dReadback":claim["case"]=="test-desktop-host-r3.py","foreignAbiPass":True,"hardwareAcceptance":False,"actualProductUiAcceptance":False,"releaseAuthorized":False}
        return foreign_result(G["canonical"](result),claim)
