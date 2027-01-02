"""Pure candidate-layout and typed fixture tests. No hosted launch or native load."""
import copy,ctypes,json,os,runpy,subprocess,unittest
from contextlib import ExitStack,contextmanager
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
R=N["runtime"]();G=N["G"];P=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl.py"))
HIST=json.loads((HERE/"producer-evidence-history/52759534341/standard-user-cpwl-preflight.json").read_bytes())
def digest(s):return N["sha"](s.encode("ascii"))
def subset(pins,rows):
    ix=sorted(pins.index(r) for r in rows);return {"indexes":ix,"count":len(ix),"sha256":N["sha"](G["canonical"]([pins[i] for i in ix]))}
def attach_ordinary_gate(plan):
    common=plan["currentSameRun"]["candidatePlan"];common.setdefault("nativeAdmissionBlockers",[])
    plan["currentSameRun"]["ordinaryStageGate"]=N["ordinary_stage_gate_record"](common)
    return plan
def add_synthetic_current_map(plan):
    # Pure test fixture; never persisted or used by actual runtime.
    M=runpy.run_path(str(HERE/"windows-0111-map-member-proof.py"));c=plan["currentSameRun"]["candidatePlan"]
    c["producerReceiptSha256"]=digest("canonical-producer");c["proofDigests"]={"directLink":digest("direct"),"linkedObservation":digest("linked")}
    x={"sha256":digest("archive"),"bytes":100}
    critical={"nsh_cxx_guard":{"stem":M["GUARD"],"member":"0123456789abcdef-cxx_guard.o","rowSha256":digest("guard-row"),"rvaPlusBase":0x180001010},M["SYMBOL"]:{"stem":"vcruntime","member":M["DLL"],"rowSha256":digest("fh4-row"),"rvaPlusBase":0x180001020},M["IMPORT"]:{"stem":"vcruntime","member":M["DLL"],"rowSha256":digest("iat-row"),"rvaPlusBase":0x180001080}}
    row={"schema":"windows-0111-current-map-member-v1","scope":"EXACT_HELD_GUARD_AND_FH4_MAP_MEMBERS","historicalFixtureSha256":M["TINY_SHA"],"map":x,"addressRows":3,"unparsedRows":0,"archiveOriginRows":3,"otherRows":0,"uniqueArchiveMemberOrigins":2,"critical":critical,"guardArchive":x,"guardMember":x,"vcArchive":{"sha256":M["VC_SHA"],"bytes":M["VC_SIZE"]},"fh4Member":{"sha256":digest("member"),"bytes":58,"memberOffset":100},"rootDll":c["dll"],"peInt":{"preferredBase":0x180000000,"iatRva":0x1080,"module":M["DLL"],"symbol":M["SYMBOL"]},"linkerDiagnostic":x,"expandedArgumentSha256":digest("args"),"otherArchiveMemberOriginsUnresolved":0,"completeLinkedClosureVerified":False,"nativeLoadAuthorized":False,"rightsApproved":False}
    e={"schema":1,"status":"CURRENT_HELD_MAP_MEMBERS_AND_PE_INT_DUMPBIN","recipeHead":c["recipeHead"],"recipeTree":c["recipeTree"],"runId":c["runId"],"producerReceiptSha256":c["producerReceiptSha256"],"directLinkSha256":c["proofDigests"]["directLink"],"linkedObservationSha256":c["proofDigests"]["linkedObservation"],"legacyLoadedRows":0,"legacyUnparsedLoadedRows":0,"legacyTruncated":False,"legacyVerboseCausalRows":0,"mapMemberProof":row,"dumpbinImportsSha256":digest("dump"),"peIntModule":M["DLL"],"peIntSymbol":M["SYMBOL"],"completeLinkedClosureVerified":False,"nativeLoadAuthorized":False,"rightsApproved":False}
    return N["bind_current_map"](plan,e)
def fake_stage(files):
    roles=[*N["ORDINARY_STAGE_ROLES"],"external-parent-0","external-parent-1"]
    rows=[]
    for role in roles:
        owned=role in N["ORDINARY_STAGE_ROLES"];directory=role not in N["OWNED_FILES"]
        rows.append({"role":role,"owned":owned,"directory":directory,"physicalIdentitySha256":digest(role),"maximumAllowedMappedAccess":0x1200a9 if owned else 0x1200af,"readOnlyObserved":owned,"sha256":None if directory else files[role],"size":None if directory else 100})
    return {"schema":1,"scope":"FRESH_ACTUAL_ORDINARY_CPWL_TOKEN_HELD_STAGE_ONLY","tokenEffectiveStateSha256":digest("token"),"rows":rows,"allOwnedReadOnly":True,"externalAncestorsTraversableNoDeleteOrAclChange":True,"sameTokenNonmutatingOpenVerified":True,"normalizedAfterRestoreVerified":True}
REAL_RUN_PATH=runpy.run_path
def unadmitted_run_path(path,*args,**kwargs):
    # Narrow deterministic test-only refusal: only this exact module is
    # substituted, all other code paths use the actual source reader.
    if Path(path).resolve()==HERE/"windows-0111-standard-user-native-runtime.py":return N
    return REAL_RUN_PATH(path,*args,**kwargs)
class Tests(unittest.TestCase):
    def setUp(self):
        # These are old native pure fixtures, not the exclusive locale mode.
        mode=patch.dict(os.environ,{"RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"false"});mode.start();self.addCleanup(mode.stop)
        self.pins=N["layout_pins"]();old=HIST["runtimeManifest"]["modules"];self.actual=[old[i] for i in HIST["childProof"]["moduleSubset"]["indexes"]]
        self.mapped=[r for r in self.actual if r!=N["LOCAL_VC"]]+[N["SYSTEM_VC"]]
    def test_exact_actual_collision_no_general_waiver(self):
        old=R["cpwl_module_pins"]();self.assertEqual(len(old),79);self.assertEqual(self.pins,[x for x in old if x!=N["LOCAL_VC"]]);self.assertEqual(len(self.pins),78)
        self.assertIn(N["LOCAL_VC"],self.actual);self.assertNotIn(N["SYSTEM_VC"],self.actual);self.assertNotEqual(N["LOCAL_VC"]["sha256"],N["SYSTEM_VC"]["sha256"])
        self.assertEqual(set(N["DIRECT"])-{x["relative"] for x in self.pins if x["base"]=="system32"}-{x for x in N["DIRECT"] if x.startswith("api-ms-")},set())
        with self.assertRaises(ValueError):N["validate_collision_free_baseline"](old,HIST["childProof"]["moduleSubset"])
        with self.assertRaises(ValueError):N["validate_collision_free_baseline"](self.pins,subset(self.pins,[r for r in self.mapped if r!=N["SYSTEM_VC"]]))
        projected=N["validate_collision_free_baseline"](self.pins,subset(self.pins,self.mapped))
        self.assertFalse(projected["candidateLoaded"]);self.assertFalse(projected["nativeLoadAuthorized"])
        for bad in (self.pins+[N["LOCAL_VC"]],self.pins[:-1],[{**self.pins[0],"sha256":digest("bad")},*self.pins[1:]]):
            with self.assertRaises(ValueError):N["validate_collision_free_baseline"](bad,subset(self.pins,self.mapped))
        proof=subset(self.pins,self.mapped)
        for bad in ({**proof,"count":1},{**proof,"indexes":proof["indexes"]+[proof["indexes"][-1]]},{**proof,"sha256":digest("bad")}):
            with self.assertRaises(ValueError):N["validate_collision_free_baseline"](self.pins,bad)
    def test_manifest_schema_distinct_no_layout_fallback(self):
        row=copy.deepcopy(HIST["runtimeManifest"]);row.update(schema=4,modules=self.pins,sources=[{"relative":n,"sha256":N["sha"]((HERE/n).read_bytes()),"size":(HERE/n).stat().st_size} for n in N["layout_source_names"]()])
        self.assertEqual(R["validate_manifest"](row,cpwl=True,native_layout=True),row)
        with self.assertRaises(ValueError):R["validate_manifest"](row,cpwl=True)
        with self.assertRaises(ValueError):R["validate_manifest"]({**row,"modules":R["cpwl_module_pins"]()},cpwl=True,native_layout=True)
        with self.assertRaises(ValueError):R["validate_manifest"]({**row,"sources":row["sources"][:-1]},cpwl=True,native_layout=True)
    def test_typed_foreign_current_plan_and_result(self):
        plan={"status":"NOT_ADMITTED","currentSameRun":{"preflightReceiptVerified":True,"currentLayoutReceiptSha256":digest("layout"),"originalProducerReceiptSha256":digest("producer"),"candidatePlan":{"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":1,"dll":{"sha256":digest("dll"),"bytes":100},"fixtures":{"generic":{"sha256":digest("bundle"),"bytes":100}}}}}
        attach_ordinary_gate(plan);plan=add_synthetic_current_map(plan)
        expected={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":1,"nonce":"c"*32}
        claim={"schema":2,"ordinaryStageAccessSha256":digest("ordinary-stage"),**expected,"case":"test-desktop-host-r3.py","candidateSha256":digest("dll"),"candidateSize":100,"bundleSha256":digest("bundle"),"bundleSize":100,"manifestSha256":digest("manifest"),"sourceMaterialSha256":digest("source"),"modulePolicySha256":digest("modules"),"profileIdentitySha256":digest("profile"),"stationIdentitySha256":digest("station"),"desktopIdentitySha256":digest("desktop"),"childToken":HIST["actualChildToken"],"childRootIdentitySha256":digest("root"),"currentHarmlessReceiptSha256":digest("layout"),"currentLayoutReceiptSha256":digest("layout"),"currentProducerReceiptSha256":digest("producer"),"nativePlanSha256":N["sha"](G["canonical"](plan)),"sourceObservationSha256":digest("source-observation")}
        self.assertEqual(N["validate_foreign_claim"](claim,expected,plan),claim)
        for key,value in (("case","arbitrary.py"),("candidateSha256",digest("wrong")),("candidateSize",101),("bundleSha256",digest("wrong")),("currentLayoutReceiptSha256",digest("old")),("nativePlanSha256",digest("forged")),("nonce","d"*32),("childToken",{**claim["childToken"],"adminEnabled":True})):
            with self.assertRaises(ValueError):N["validate_foreign_claim"]({**claim,key:value},expected,plan)
        bp=copy.deepcopy(HIST["childProof"]);bp.update(nonce=claim["nonce"],token=claim["childToken"],runtimeManifestSha256=claim["manifestSha256"],sourceMaterialSha256=claim["sourceMaterialSha256"],profileIdentitySha256=claim["profileIdentitySha256"],stationIdentitySha256=claim["stationIdentitySha256"],desktopIdentitySha256=claim["desktopIdentitySha256"])
        result={"schema":2,"ordinaryStageAccessSha256":claim["ordinaryStageAccessSha256"],"baselineProof":bp,"nonce":claim["nonce"],"case":claim["case"],"marker":N["MARKERS"][claim["case"]],"token":claim["childToken"],"childRootIdentitySha256":claim["childRootIdentitySha256"],"candidateSha256":claim["candidateSha256"],"bundleSha256":claim["bundleSha256"],"mappedBeforeSha256":digest("before"),"mappedAfterSha256":digest("after"),"mappedFinalSha256":digest("final"),"runtimeSha256":N["SYSTEM_FH4"]["sha256"],"runtimeVcSha256":N["SYSTEM_VC"]["sha256"],"actualHiddenD3dReadback":True,"foreignAbiPass":True,"hardwareAcceptance":False,"actualProductUiAcceptance":False,"releaseAuthorized":False}
        self.assertEqual(N["foreign_result"](G["canonical"](result),claim),result)
        for key,value in (("marker","fake"),("runtimeVcSha256",N["LOCAL_VC"]["sha256"]),("foreignAbiPass",False),("actualHiddenD3dReadback",False),("actualProductUiAcceptance",True),("baselineProof",{**bp,"nonce":"f"*32})):
            with self.assertRaises(ValueError):N["foreign_result"](G["canonical"]({**result,key:value}),claim)
    @patch.dict(os.environ,{"RF_COMPOSITE_LAYOUT_PROBE_0111":"false","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"false"})
    def test_exact_parent_claim_and_result_capture(self):
        candidate={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":1,"nativeAdmissionBlockers":[],"dll":{"sha256":digest("dll"),"bytes":100},"fixtures":{"generic":{"sha256":digest("bundle"),"bytes":100}}}
        plan={"status":"NOT_ADMITTED","currentSameRun":{"preflightReceiptVerified":True,"currentLayoutReceiptSha256":digest("layout"),"originalProducerReceiptSha256":digest("producer"),"candidatePlan":candidate}}
        attach_ordinary_gate(plan);plan=add_synthetic_current_map(plan)
        expected={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":1,"nonce":"c"*32,"policySha256":digest("policy")}
        intent=N["foreign_intent"](plan,expected,"test-desktop-host-r3.py",HERE,digest("source-observation"))
        self.assertEqual(intent["candidatePath"],HERE/"cargo/x86_64-pc-windows-msvc/release/nsh_platform_windows.dll")
        row=copy.deepcopy(HIST);row.update(expected);row.update(schema=6,status="STANDARD_USER_NATIVE_FOREIGN_PENDING_EXTERNAL_CALLER",candidateLoaded=True)
        manifest=row["runtimeManifest"];manifest.update(schema=4,modules=self.pins,sources=[{"relative":n,"sha256":N["sha"]((HERE/n).read_bytes()),"size":(HERE/n).stat().st_size} for n in N["layout_source_names"]()])
        proof=row["childProof"];proof.update(nonce=expected["nonce"],runtimeManifestSha256=N["sha"](G["canonical"](manifest)),sourceMaterialSha256=N["sha"](G["canonical"](manifest["sources"])),moduleSubset=subset(self.pins,self.mapped))
        harmless={"nonce":row["nonce"],"token":row["actualChildToken"],"privilegeNames":list(P["A"]["PRIVILEGE_NAMES"]),"runtimeManifestSha256":proof["runtimeManifestSha256"],"profileIdentitySha256":row["profileIdentitySha256"],**{k:row["ownedUI"][k] for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256")}}
        files={"candidate-file":candidate["dll"]["sha256"],"bundle-file":candidate["fixtures"]["generic"]["sha256"],"plan-file":N["sha"](G["canonical"](plan)),"source-observation-file":intent["sourceObservationSha256"]};access=fake_stage(files);access["tokenEffectiveStateSha256"]=next(r["tokenStateSha256"] for r in row["memberDiagnostic"]["members"] if r["role"]=="ROOT")
        next(r for r in access["rows"] if r["role"]=="plan-file")["size"]=len(G["canonical"](plan))
        bound=N["bind_foreign_claim"](intent,expected,harmless,manifest,row["job"]["rootIdentitySha256"],digest("module-table"),N["sha"](G["canonical"](access)));claim=bound["nativeClaim"]
        result={"schema":2,"ordinaryStageAccessSha256":claim["ordinaryStageAccessSha256"],"baselineProof":proof,"nonce":claim["nonce"],"case":claim["case"],"marker":N["MARKERS"][claim["case"]],"token":claim["childToken"],"childRootIdentitySha256":claim["childRootIdentitySha256"],"candidateSha256":claim["candidateSha256"],"bundleSha256":claim["bundleSha256"],"mappedBeforeSha256":digest("before"),"mappedAfterSha256":digest("after"),"mappedFinalSha256":digest("final"),"runtimeSha256":N["SYSTEM_FH4"]["sha256"],"runtimeVcSha256":N["SYSTEM_VC"]["sha256"],"actualHiddenD3dReadback":True,"foreignAbiPass":True,"hardwareAcceptance":False,"actualProductUiAcceptance":False,"releaseAuthorized":False}
        cap=row["fileCapture"];env={"schema":1,"claim":bound,"claimIdentitySha256":cap["claimIdentitySha256"],"resultIdentitySha256":cap["resultIdentitySha256"]};a,b=G["canonical"](result),G["canonical"](env)
        self.assertLessEqual(max(len(a),len(b)),4096);cap.update(claimSize=len(b),claimSha256=N["sha"](b),resultSize=len(a),resultSha256=N["sha"](a));row["typedForeign"]={"claim":claim,"result":result,"ordinaryStageAccess":access,"ordinaryStagePostDrainVerified":True}
        self.assertEqual(P["validate_typed_foreign_pending"](row,expected,intent),row)
        with self.assertRaises(ValueError):P["validate_pending"](row,expected,native_layout=True)
        for key,value in (("externalCallerVerified",True),("candidateLoaded",False),("cleanup",{**row["cleanup"],"accountAbsent":False}),("fileCapture",{**cap,"resultSha256":digest("forged")})):
            with self.assertRaises(ValueError):P["validate_typed_foreign_pending"]({**row,key:value},expected,intent)
        with self.assertRaises(ValueError):N["foreign_intent"](plan,expected,"arbitrary.py",HERE,digest("source-observation"))
        bad=copy.deepcopy(plan);bad["currentSameRun"]["candidatePlan"]["nativeAdmissionBlockers"]=["HELD_RUNTIME_SIGNATURE"];attach_ordinary_gate(bad)
        with self.assertRaises(ValueError):N["foreign_intent"](bad,expected,"test-desktop-host-r3.py",HERE,digest("source-observation"))
        exact=copy.deepcopy(plan);common=exact["currentSameRun"]["candidatePlan"];old=["DIRECT_FH4_CAUSAL_PROOF","LINKED_MATERIAL_OBSERVATION","SAME_RUN_READONLY_STAGE"]
        common["nativeAdmissionBlockers"]=old;attach_ordinary_gate(exact);self.assertEqual(N["ordinary_stage_gate"](exact)["remainingNonstageBlockers"],[]);self.assertEqual(common["nativeAdmissionBlockers"],old)
        self.assertFalse(N["ordinary_stage_gate"](exact)["currentOrdinaryStageVerified"])
        missing=copy.deepcopy(exact);del missing["currentSameRun"]["candidatePlan"]["currentMapEvidence"];attach_ordinary_gate(missing)
        with self.assertRaises(ValueError):N["foreign_intent"](missing,expected,"test-desktop-host-r3.py",HERE,digest("source-observation"))
        for key,val in (("runId",2),("directLinkSha256",digest("wrong")),("nativeLoadAuthorized",True)):
            forged=copy.deepcopy(exact);forged["currentSameRun"]["candidatePlan"]["currentMapEvidence"][key]=val
            with self.assertRaises(ValueError):N["foreign_intent"](forged,expected,"test-desktop-host-r3.py",HERE,digest("source-observation"))
    def test_actual_ordinary_stage_distinct_from_old_restricted_failure(self):
        files={r:digest(r) for r in N["OWNED_FILES"]};row=fake_stage(files);self.assertEqual(N["validate_ordinary_stage_proof"](row),row)
        self.assertTrue(N["stage_access_mask"](0x1200af,False));self.assertFalse(N["stage_access_mask"](0x1200af,True))
        for mask in (0x120089,0x1200e9,0x1300a9,0x1600a9,0x1a00a9,True):self.assertFalse(N["stage_access_mask"](mask,False)) if type(mask) is int else self.assertRaises(ValueError,N["stage_access_mask"],mask,False)
        for key,value in (("maximumAllowedMappedAccess",0x1200af),("readOnlyObserved",False),("owned",False),("physicalIdentitySha256",row["rows"][1]["physicalIdentitySha256"])):
            bad=copy.deepcopy(row);bad["rows"][0][key]=value
            with self.assertRaises(ValueError):N["validate_ordinary_stage_proof"](bad)
        bad=copy.deepcopy(row);bad["rows"][-1]["maximumAllowedMappedAccess"]=0x1200e9
        with self.assertRaises(ValueError):N["validate_ordinary_stage_proof"](bad)
        bad=copy.deepcopy(row);bad["rows"][-1]["readOnlyObserved"]=True
        with self.assertRaises(ValueError):N["validate_ordinary_stage_proof"](bad)
        old={"currentSameRun":{"candidatePlan":{"nativeAdmissionBlockers":["SAME_RUN_READONLY_STAGE"]}}};attach_ordinary_gate(old)
        gate=N["ordinary_stage_gate"](old);self.assertEqual(gate["historicalRestrictedPlanBlockers"],["SAME_RUN_READONLY_STAGE"]);self.assertTrue(gate["historicalRestrictedStageNonpass"]);self.assertFalse(gate["currentOrdinaryStageVerified"]);self.assertEqual(gate["remainingNonstageBlockers"],[])
        old["currentSameRun"]["ordinaryStageGate"]["currentOrdinaryStageVerified"]=True
        with self.assertRaises(ValueError):N["ordinary_stage_gate"](old)
    @patch.dict(os.environ,{"RF_COMPOSITE_LAYOUT_PROBE_0111":"false","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"false"})
    def test_actual_stage_probe_identity_and_masks_same_suspended_token(self):
        # Exact real owner function, mocked OS only. No local actual Win32.
        RNS=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));ST=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));work=HERE
        paths=N["stage_file_paths"](work);paths.update({"external-parent-"+str(i):p for i,p in enumerate(work.parents)})
        roles={p:r for r,p in paths.items()};identities={p:(1,2,i+1,0 if r not in N["OWNED_FILES"] else 100,4,5) for i,(r,p) in enumerate(paths.items())}
        files={r:digest(r) for r in N["OWNED_FILES"]};events=[];state={"tokenType":1,"restricted":False,"adminEnabled":False,"effectiveStateSha256":digest("actual-suspended-token")}
        class FakeApi:
            def __init__(self):self.masks={p:0x1200a9 if r in N["ORDINARY_STAGE_ROLES"] else 0x1200af for p,r in roles.items()};self.imp=False
            def duplicate(self,token,access,attrs,level,typ,out):
                self_test.assertEqual((token,access,level,typ),(123,0xc,2,2));ctypes.cast(out,ctypes.POINTER(ctypes.wintypes.HANDLE)).contents.value=456;return True
            def close(self,h):events.append("close");return True
            @contextmanager
            def known_sid(self,s):yield s
            def sid_hash(self,s):return digest(s)
            def dangerous_ids(self):return {}
            def token_state(self,h,*args):return {**state,"tokenType":1 if h==123 else 2}
            def effective_access(self,h,imp):return {"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":self.masks[h]}
            def file_identity(self,h,directory):return identities[h]
            @contextmanager
            def held(self,p,directory):yield p,RNS["canonical_hash"](identities[p]),files.get(roles[p])
            def ident(self,h,info):info._obj.links=1;info._obj.attributes=0;return True
        class FakeInfo(ctypes.Structure):_fields_=[("links",ctypes.c_uint), ("attributes",ctypes.c_uint)]
        class FakeProbe:
            def __init__(self,api,ns):self.api=api
            @contextmanager
            def same_impersonation(self,imp,expected,trace):
                self.api.imp=True;events.append("impersonate");yield;self.api.imp=False;trace.update(verified=True,restoreStage="restored");events.append("restore")
            def restricted_file_open(self,p,directory,mask):self_test.assertTrue(self.api.imp);events.append("open");return p
            def restricted_file_read(self,h):self_test.assertTrue(self.api.imp);events.append("read")
            def restricted_file_identity(self,h,held,directory):self_test.assertEqual(h,held[0]);events.append("identity")
            def normalized_file_after_restore(self,h,p,held,directory):self_test.assertFalse(self.api.imp);self_test.assertEqual(h,held[0]);events.append("normalized")
            def close_restricted_file(self,h):events.append("probe-close")
        self_test=self;api=FakeApi();glob=N["actual_ordinary_stage_access"].__globals__
        def sr(p,*a,**kw):
            if Path(p).name=="windows-0111-standard-user-stage.py":return {**ST,"bound_file_id":lambda _f:FakeInfo()}
            return REAL_RUN_PATH(p,*a,**kw)
        with patch.dict(glob,{"require_admission":lambda *_:None}),patch.dict(N["U"],{"canonical":lambda p:p,"StartupAPIs":FakeProbe}),patch.object(runpy,"run_path",side_effect=sr),ExitStack() as held:
            before,recheck=N["actual_ordinary_stage_access"](api,123,work,files,held);self.assertEqual(N["validate_ordinary_stage_proof"](before),before);self.assertEqual(recheck(),before);self.assertEqual(events.count("open"),2*len(paths));self.assertEqual(events.count("normalized"),2*len(paths))
            api.masks[paths["candidate-file"]]=0x1200af
            with self.assertRaises(ValueError):recheck()
            api.masks[paths["candidate-file"]]=0x1200a9;api.masks[paths["external-parent-0"]]=0x1200e9
            with self.assertRaises(ValueError):recheck()
    def test_native_policy_exclusive_and_gate_before_actual(self):
        policy_raw=(HERE/"windows-0111-standard-user-native-policy.json").read_bytes();self.assertEqual(policy_raw,G["canonical"](N["native_policy"]()));self.assertEqual(N["POLICY_SHA256"],N["sha"](policy_raw))
        base={"RF_NATIVE_HOST_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_BASELINE_0111":"false","RF_STANDARD_USER_CPWL_0111":"false","RF_STANDARD_USER_PREFLIGHT_0111":"false","RF_STANDARD_USER_NATIVE_0111":"true","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"1"}
        G["require_context"](base)
        with patch.object(ctypes,"WinDLL",side_effect=AssertionError("no actual API"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no actual spawn")) as spawn:
            F=REAL_RUN_PATH(str(HERE/"windows-0111-source-first-composite.py"))
            def current_composite(path,*args,**kwargs):
                return F if Path(path).name=="windows-0111-source-first-composite.py" else REAL_RUN_PATH(path,*args,**kwargs)
            with patch.dict(F["require"].__globals__,{"POLICY_SHA256":None}),patch.object(runpy,"run_path",side_effect=current_composite):
                with self.assertRaises(ValueError):N["require_admission"](base)
            with patch.dict(F["require"].__globals__,{"POLICY_SHA256":F["sha"](F["canonical"](F["policy"]()))}),patch.object(runpy,"run_path",side_effect=current_composite):
                self.assertEqual(N["require_admission"](base),N["native_policy"]())
                with self.assertRaises(ValueError):N["require_admission"]({**base,"RF_EXACT_SOURCE_FIRST_LAYOUT_0111":"true"})
            # Current exact ordinary metadata gate; explicit parked negative kept.
            self.assertEqual(F["POLICY_SHA256"],F["sha"](F["canonical"](F["policy"]())));self.assertIsNone(F["PROBE_POLICY_SHA256"])
            with patch.dict(os.environ,base,clear=True),patch.dict(F["require"].__globals__,{"POLICY_SHA256":None}),patch.object(runpy,"run_path",side_effect=current_composite):
                with self.assertRaises(ValueError):G["require_native_admission"](base)
            with patch.dict(os.environ,base,clear=True),patch.dict(F["require"].__globals__,{"POLICY_SHA256":F["sha"](F["canonical"](F["policy"]()))}),patch.object(runpy,"run_path",side_effect=current_composite):
                actual=G["require_native_admission"](base)
                self.assertFalse(actual["cargoAuthorized"]);self.assertFalse(actual["nativeLoadAuthorized"]);self.assertFalse(actual["releaseAuthorized"])
            api.assert_not_called();spawn.assert_not_called()
        self.assertEqual(N["SELF_FOREIGN_POLICY_SHA256"],N["sha"](N["G"]["canonical"](N["self_foreign_policy"]())))
        with patch.dict(os.environ,base,clear=True),patch.object(ctypes,"WinDLL",side_effect=AssertionError("no actual API"),create=True),patch.object(subprocess,"Popen",side_effect=AssertionError("no actual spawn")):
            N["require_self_foreign"]()
            with patch.dict(os.environ,{"RF_EXACT_SOURCE_FIRST_LAYOUT_0111":"true"}),self.assertRaises(ValueError):N["require_self_foreign"]()
        for k in ("RF_NATIVE_0111","RF_NATIVE_BASELINE_0111","RF_NATIVE_HOST_0111","RF_STANDARD_USER_CPWL_0111","RF_STANDARD_USER_PREFLIGHT_0111"):
            with self.assertRaises(ValueError):G["require_context"]({**base,k:"true"})
        # Actual mode-specific helper policy gate is pure; exact profile
        # flag and native-layout selection must agree with the admitted mode.
        old={**base,"RF_STANDARD_USER_NATIVE_0111":"false","RF_STANDARD_USER_CPWL_0111":"true"}
        retired={**base,"RF_STANDARD_USER_NATIVE_0111":"false","RF_STANDARD_USER_PREFLIGHT_0111":"true"}
        default={**base,"RF_STANDARD_USER_NATIVE_0111":"false"}
        for env,profile,layout in ((base,True,True),(old,True,False),(retired,False,False)):
            G["validate_child_profile_mode"](env,profile,layout)
            for a,b in ((not profile,layout),(profile,not layout),(1,layout),(profile,1)):
                with self.assertRaises(ValueError):G["validate_child_profile_mode"](env,a,b)
        with self.assertRaises(ValueError):G["validate_child_profile_mode"](default,False,False)
        with patch.object(ctypes,"WinDLL",side_effect=AssertionError("no actual API"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no actual spawn")) as spawn:
            # Explicit parked negative and actual ordinary metadata gate; old CPWL closed.
            with patch.dict(os.environ,base,clear=True),patch.dict(F["require"].__globals__,{"POLICY_SHA256":None}),patch.object(runpy,"run_path",side_effect=current_composite):
                with self.assertRaises(ValueError):G["require_cpwl_compatible_admission"](base)
            with patch.dict(os.environ,base,clear=True),patch.dict(F["require"].__globals__,{"POLICY_SHA256":F["sha"](F["canonical"](F["policy"]()))}),patch.object(runpy,"run_path",side_effect=current_composite):
                actual=G["require_cpwl_compatible_admission"](base);self.assertFalse(actual["cargoAuthorized"]);self.assertFalse(actual["nativeLoadAuthorized"]);self.assertFalse(actual["releaseAuthorized"])
            with patch.dict(os.environ,old,clear=True):
                with self.assertRaises(ValueError):G["require_cpwl_compatible_admission"](old)
            for env in (retired,default,{**base,"RF_STANDARD_USER_CPWL_0111":"true"}):
                with self.assertRaises(ValueError):G["require_cpwl_compatible_admission"](env)
            # Direct helper call sites fail before any Win32 call if no exact
            # current helper admission is available; do not fake actual proof.
            userenv=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-userenv.py"));observer=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))
            for env in (retired,default):
                with patch.dict(os.environ,env,clear=True):
                    with self.assertRaises(ValueError):userenv["observe"](None,None)
                    with self.assertRaises(ValueError):observer["Observer"](*([None]*6))
            api.assert_not_called();spawn.assert_not_called()
        with patch.dict(os.environ,base,clear=True),patch.dict(N["require_admission"].__globals__,{"POLICY_SHA256":None}),patch.object(runpy,"run_path",side_effect=unadmitted_run_path),patch.object(ctypes,"WinDLL",side_effect=AssertionError("no actual API"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no actual spawn")) as spawn:
            caller=runpy.run_path(str(HERE/"windows-0111-standard-user-native-caller.py"));M=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
            for fn,args in ((caller["baseline"],()),(M["require_standard_source_policy"],(None,None)),(P["run_preflight"],(None,None))):
                with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):fn(*args)
            # Foreign source pin is exact; parked negative still precedes
            # the historic native gate, even for a foreign-only route.
            with patch.dict(N["require_self_foreign"].__globals__,{"SELF_FOREIGN_POLICY_SHA256":None}):
                with self.assertRaisesRegex(ValueError,"^STANDARD_USER_NATIVE_LAYOUT_NONPASS$"):N["require_self_foreign"]()
                with self.assertRaisesRegex(ValueError,"^STANDARD_USER_NATIVE_LAYOUT_NONPASS$"):caller["foreign_series"]()
                with self.assertRaisesRegex(ValueError,"^STANDARD_USER_NATIVE_LAYOUT_NONPASS$"):
                    with N["held_foreign_stage"](*([None]*9)):self.fail()
            with self.assertRaisesRegex(ValueError,"^STANDARD_USER_NATIVE_LAYOUT_NONPASS$"):N["require_self_foreign"]()
            api.assert_not_called();spawn.assert_not_called()
    @patch.dict(os.environ,{"RF_COMPOSITE_LAYOUT_PROBE_0111":"false","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"false"})
    def test_all_new_actual_entries_hardfalse(self):
        with patch.dict(N["require_admission"].__globals__,{"POLICY_SHA256":None}),patch.object(runpy,"run_path",side_effect=unadmitted_run_path),patch.object(ctypes,"WinDLL",side_effect=AssertionError("no actual API"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no process")) as spawn:
            for fn,args,kw in ((N["actual_ordinary_stage_access"],(None,)*5,{}),(N["actual_foreign_case"],(None,)*7,{}),(N["execute_foreign_fixture"],(None,)*6,{}),(R["held_runtime"],(None,)*5,{"cpwl":True,"native_layout":True}),(R["module_subset"],(None,)*4,{"native_layout":True}),(P["run_preflight"],(None,None),{"native_layout":True}),(P["run_cpwl"],(None,)*16,{"native_layout":True})):
                with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
                    if fn is R["held_runtime"]:
                        with fn(*args,**kw):self.fail()
                    else:fn(*args,**kw)
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):runpy.run_path(str(HERE/"windows-0111-standard-user-native-child.py"))["main"]()
            api.assert_not_called();spawn.assert_not_called()
if __name__=="__main__":unittest.main()
