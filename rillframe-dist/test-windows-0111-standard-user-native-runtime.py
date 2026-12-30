"""Pure candidate-layout and typed fixture tests. No hosted launch or native load."""
import copy,ctypes,json,os,runpy,subprocess,unittest
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
R=N["runtime"]();G=N["G"];P=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl.py"))
HIST=json.loads((HERE/"producer-evidence-history/52759534341/standard-user-cpwl-preflight.json").read_bytes())
def digest(s):return N["sha"](s.encode("ascii"))
def subset(pins,rows):
    ix=sorted(pins.index(r) for r in rows);return {"indexes":ix,"count":len(ix),"sha256":N["sha"](G["canonical"]([pins[i] for i in ix]))}
REAL_RUN_PATH=runpy.run_path
def unadmitted_run_path(path,*args,**kwargs):
    # Narrow deterministic test-only refusal: only this exact module is
    # substituted, all other code paths use the actual source reader.
    if Path(path).resolve()==HERE/"windows-0111-standard-user-native-runtime.py":return N
    return REAL_RUN_PATH(path,*args,**kwargs)
class Tests(unittest.TestCase):
    def setUp(self):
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
        expected={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":1,"nonce":"c"*32}
        claim={"schema":1,**expected,"case":"test-desktop-host-r3.py","candidateSha256":digest("dll"),"candidateSize":100,"bundleSha256":digest("bundle"),"bundleSize":100,"manifestSha256":digest("manifest"),"sourceMaterialSha256":digest("source"),"modulePolicySha256":digest("modules"),"profileIdentitySha256":digest("profile"),"stationIdentitySha256":digest("station"),"desktopIdentitySha256":digest("desktop"),"childToken":HIST["actualChildToken"],"childRootIdentitySha256":digest("root"),"currentHarmlessReceiptSha256":digest("layout"),"currentLayoutReceiptSha256":digest("layout"),"currentProducerReceiptSha256":digest("producer"),"nativePlanSha256":N["sha"](G["canonical"](plan)),"sourceObservationSha256":digest("source-observation")}
        self.assertEqual(N["validate_foreign_claim"](claim,expected,plan),claim)
        for key,value in (("case","arbitrary.py"),("candidateSha256",digest("wrong")),("candidateSize",101),("bundleSha256",digest("wrong")),("currentLayoutReceiptSha256",digest("old")),("nativePlanSha256",digest("forged")),("nonce","d"*32),("childToken",{**claim["childToken"],"adminEnabled":True})):
            with self.assertRaises(ValueError):N["validate_foreign_claim"]({**claim,key:value},expected,plan)
        bp=copy.deepcopy(HIST["childProof"]);bp.update(nonce=claim["nonce"],token=claim["childToken"],runtimeManifestSha256=claim["manifestSha256"],sourceMaterialSha256=claim["sourceMaterialSha256"],profileIdentitySha256=claim["profileIdentitySha256"],stationIdentitySha256=claim["stationIdentitySha256"],desktopIdentitySha256=claim["desktopIdentitySha256"])
        result={"schema":1,"baselineProof":bp,"nonce":claim["nonce"],"case":claim["case"],"marker":N["MARKERS"][claim["case"]],"token":claim["childToken"],"childRootIdentitySha256":claim["childRootIdentitySha256"],"candidateSha256":claim["candidateSha256"],"bundleSha256":claim["bundleSha256"],"mappedBeforeSha256":digest("before"),"mappedAfterSha256":digest("after"),"mappedFinalSha256":digest("final"),"runtimeSha256":N["SYSTEM_FH4"]["sha256"],"runtimeVcSha256":N["SYSTEM_VC"]["sha256"],"actualHiddenD3dReadback":True,"foreignAbiPass":True,"hardwareAcceptance":False,"actualProductUiAcceptance":False,"releaseAuthorized":False}
        self.assertEqual(N["foreign_result"](G["canonical"](result),claim),result)
        for key,value in (("marker","fake"),("runtimeVcSha256",N["LOCAL_VC"]["sha256"]),("foreignAbiPass",False),("actualHiddenD3dReadback",False),("actualProductUiAcceptance",True),("baselineProof",{**bp,"nonce":"f"*32})):
            with self.assertRaises(ValueError):N["foreign_result"](G["canonical"]({**result,key:value}),claim)
    def test_exact_parent_claim_and_result_capture(self):
        candidate={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":1,"nativeAdmissionBlockers":[],"dll":{"sha256":digest("dll"),"bytes":100},"fixtures":{"generic":{"sha256":digest("bundle"),"bytes":100}}}
        plan={"status":"NOT_ADMITTED","currentSameRun":{"preflightReceiptVerified":True,"currentLayoutReceiptSha256":digest("layout"),"originalProducerReceiptSha256":digest("producer"),"candidatePlan":candidate}}
        expected={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":1,"nonce":"c"*32,"policySha256":digest("policy")}
        intent=N["foreign_intent"](plan,expected,"test-desktop-host-r3.py",HERE,digest("source-observation"))
        self.assertEqual(intent["candidatePath"],HERE/"cargo/x86_64-pc-windows-msvc/release/nsh_platform_windows.dll")
        row=copy.deepcopy(HIST);row.update(expected);row.update(schema=5,status="STANDARD_USER_NATIVE_FOREIGN_PENDING_EXTERNAL_CALLER",candidateLoaded=True)
        manifest=row["runtimeManifest"];manifest.update(schema=4,modules=self.pins,sources=[{"relative":n,"sha256":N["sha"]((HERE/n).read_bytes()),"size":(HERE/n).stat().st_size} for n in N["layout_source_names"]()])
        proof=row["childProof"];proof.update(nonce=expected["nonce"],runtimeManifestSha256=N["sha"](G["canonical"](manifest)),sourceMaterialSha256=N["sha"](G["canonical"](manifest["sources"])),moduleSubset=subset(self.pins,self.mapped))
        harmless={"nonce":row["nonce"],"token":row["actualChildToken"],"privilegeNames":list(P["A"]["PRIVILEGE_NAMES"]),"runtimeManifestSha256":proof["runtimeManifestSha256"],"profileIdentitySha256":row["profileIdentitySha256"],**{k:row["ownedUI"][k] for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256")}}
        bound=N["bind_foreign_claim"](intent,expected,harmless,manifest,row["job"]["rootIdentitySha256"],digest("module-table"));claim=bound["nativeClaim"]
        result={"schema":1,"baselineProof":proof,"nonce":claim["nonce"],"case":claim["case"],"marker":N["MARKERS"][claim["case"]],"token":claim["childToken"],"childRootIdentitySha256":claim["childRootIdentitySha256"],"candidateSha256":claim["candidateSha256"],"bundleSha256":claim["bundleSha256"],"mappedBeforeSha256":digest("before"),"mappedAfterSha256":digest("after"),"mappedFinalSha256":digest("final"),"runtimeSha256":N["SYSTEM_FH4"]["sha256"],"runtimeVcSha256":N["SYSTEM_VC"]["sha256"],"actualHiddenD3dReadback":True,"foreignAbiPass":True,"hardwareAcceptance":False,"actualProductUiAcceptance":False,"releaseAuthorized":False}
        cap=row["fileCapture"];env={"schema":1,"claim":bound,"claimIdentitySha256":cap["claimIdentitySha256"],"resultIdentitySha256":cap["resultIdentitySha256"]};a,b=G["canonical"](result),G["canonical"](env)
        self.assertLessEqual(max(len(a),len(b)),4096);cap.update(claimSize=len(b),claimSha256=N["sha"](b),resultSize=len(a),resultSha256=N["sha"](a));row["typedForeign"]={"claim":claim,"result":result}
        self.assertEqual(P["validate_typed_foreign_pending"](row,expected,intent),row)
        with self.assertRaises(ValueError):P["validate_pending"](row,expected,native_layout=True)
        for key,value in (("externalCallerVerified",True),("candidateLoaded",False),("cleanup",{**row["cleanup"],"accountAbsent":False}),("fileCapture",{**cap,"resultSha256":digest("forged")})):
            with self.assertRaises(ValueError):P["validate_typed_foreign_pending"]({**row,key:value},expected,intent)
        with self.assertRaises(ValueError):N["foreign_intent"](plan,expected,"arbitrary.py",HERE,digest("source-observation"))
        bad=copy.deepcopy(plan);bad["currentSameRun"]["candidatePlan"]["nativeAdmissionBlockers"]=["DIRECT_FH4_CAUSAL_PROOF"]
        with self.assertRaises(ValueError):N["foreign_intent"](bad,expected,"test-desktop-host-r3.py",HERE,digest("source-observation"))
    def test_native_policy_exclusive_and_gate_before_actual(self):
        policy_raw=(HERE/"windows-0111-standard-user-native-policy.json").read_bytes();self.assertEqual(policy_raw,G["canonical"](N["native_policy"]()));self.assertEqual(N["POLICY_SHA256"],N["sha"](policy_raw))
        base={"RF_NATIVE_HOST_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_BASELINE_0111":"false","RF_STANDARD_USER_CPWL_0111":"false","RF_STANDARD_USER_PREFLIGHT_0111":"false","RF_STANDARD_USER_NATIVE_0111":"true","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"1"}
        G["require_context"](base)
        with patch.object(ctypes,"WinDLL",side_effect=AssertionError("no actual API"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no actual spawn")) as spawn:
            self.assertEqual(N["require_admission"](base),N["native_policy"]())
            self.assertEqual(G["require_native_admission"](base)["scope"],"windows-0111-hosted-standard-user-cpwl-harmless-preflight-only")
            api.assert_not_called();spawn.assert_not_called()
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
            self.assertEqual(G["require_cpwl_compatible_admission"](base),G["require_native_admission"](base))
            self.assertEqual(G["require_cpwl_compatible_admission"](old),G["require_cpwl_admission"](old))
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
            for fn,args in ((caller["baseline"],()),(caller["foreign_series"],()),(M["require_standard_source_policy"],(None,None)),(P["run_preflight"],(None,None))):
                with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):fn(*args)
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
                with N["held_foreign_stage"](*([None]*9)):self.fail()
            api.assert_not_called();spawn.assert_not_called()
    def test_all_new_actual_entries_hardfalse(self):
        with patch.dict(N["require_admission"].__globals__,{"POLICY_SHA256":None}),patch.object(runpy,"run_path",side_effect=unadmitted_run_path),patch.object(ctypes,"WinDLL",side_effect=AssertionError("no actual API"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no process")) as spawn:
            for fn,args,kw in ((N["actual_foreign_case"],(None,)*7,{}),(N["execute_foreign_fixture"],(None,)*6,{}),(R["held_runtime"],(None,)*5,{"cpwl":True,"native_layout":True}),(R["module_subset"],(None,)*4,{"native_layout":True}),(P["run_preflight"],(None,None),{"native_layout":True}),(P["run_cpwl"],(None,)*16,{"native_layout":True})):
                with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
                    if fn is R["held_runtime"]:
                        with fn(*args,**kw):self.fail()
                    else:fn(*args,**kw)
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):runpy.run_path(str(HERE/"windows-0111-standard-user-native-child.py"))["main"]()
            api.assert_not_called();spawn.assert_not_called()
if __name__=="__main__":unittest.main()
