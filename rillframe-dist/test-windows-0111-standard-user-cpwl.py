import ctypes as C,hashlib,os,runpy,unittest,copy,json
from ctypes import wintypes as W
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
P=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl.py"));G=P["G"]
H=lambda s:hashlib.sha256(s.encode()).hexdigest()
class Tests(unittest.TestCase):
    def setUp(self):
        self.token={"userSidSha256":H("user"),"logonSidSha256":H("old"),"sessionId":2,"tokenType":1,"integrityRid":8192,"elevationType":1,"elevated":False,"administratorsPresent":False,"administratorsEnabled":False,"administratorsDenyOnly":False,"builtinUsersEnabled":True,"restrictingSidCount":0,"privilegeRowsSha256":hashlib.sha256(G["canonical"](G["PRIVILEGE_ROWS"])).hexdigest(),"privilegePolicyVerified":True}
        self.actual=dict(self.token,logonSidSha256=H("new"))
        self.claim={"nonce":"a"*32,"token":self.actual,"privilegeNames":list(P["A"]["PRIVILEGE_NAMES"]),"profileIdentitySha256":H("profile"),"stationIdentitySha256":H("st"),"desktopIdentitySha256":H("de"),"stationDescriptorSha256":H("std"),"desktopDescriptorSha256":H("ded"),"runtimeManifestSha256":H("manifest")}
        self.proof={k:v for k,v in self.claim.items() if k!="privilegeNames"};self.proof.update(marker="STANDARD_USER_PREFLIGHT_CHILD",sourceMaterialSha256=H("sources"),profileEnvironmentMatched=True,stdlibSubset={"indexes":[0],"count":1,"sha256":H("stdlib")},moduleSubset={"indexes":[0],"count":1,"sha256":H("module")})
    def test_hardfalse_before_any_api_or_account(self):
        with patch.dict(os.environ,{"RF_STANDARD_USER_CPWL_0111":"false","RF_STANDARD_USER_PREFLIGHT_0111":"false","RF_STANDARD_USER_NATIVE_0111":"false","RF_COMPOSITE_LAYOUT_PROBE_0111":"false"}),patch.object(C,"WinDLL",side_effect=AssertionError("no actual APIs"),create=True) as w:
            for f,args in ((P["run_preflight"],(None,None)),(P["run_cpwl"],(None,)*16)):
                with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):f(*args)
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
                with P["owned_account"](None,None,None):self.fail()
            child=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-child.py"))
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):child["main"]()
            w.assert_not_called()
    def test_explicit_cpwl_shared_gate_no_retired_route(self):
        e={"RF_STANDARD_USER_PREFLIGHT_0111":"false","RF_STANDARD_USER_CPWL_0111":"true","RF_NATIVE_HOST_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_BASELINE_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"RF_EXPECTED_RECIPE_SHA":"d"*40,"GITHUB_SHA":"d"*40,"RF_EXPECTED_RECIPE_TREE":"e"*40,"GITHUB_RUN_ID":"123"}
        with patch.dict(os.environ,e,clear=True),patch.object(C,"WinDLL",side_effect=AssertionError("no actual APIs"),create=True) as w:
            with self.assertRaises(ValueError):G["require_preflight_admission"](e)
            with self.assertRaises(ValueError):P["require_admission"]()
            for key,val in (("RF_STANDARD_USER_PREFLIGHT_0111","true"),("RF_STANDARD_USER_CPWL_0111","false"),("RF_NATIVE_HOST_0111","true"),("RF_NATIVE_0111","true"),("RF_NATIVE_BASELINE_0111","true"),("GITHUB_RUN_ATTEMPT","2"),("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_REF","refs/heads/main"),("GITHUB_SHA","a"*40)):
                with self.assertRaises(ValueError):G["require_cpwl_admission"]({**e,key:val})
            for helper in ("windows-0111-standard-user-caller.py","windows-0111-standard-user-owner.py","windows-0111-standard-user-child.py"):
                mod=runpy.run_path(str(HERE/helper));f=mod.get("main") or mod["run_preflight"];args=(None,None) if "owner.py" in helper else ()
                with self.assertRaisesRegex(ValueError,"CPAS_RETIRED_NOT_ADMITTED"):f(*args)
            with self.assertRaisesRegex(ValueError,"CPAS_RETIRED_NOT_ADMITTED"):P["J"]["run_harmless"](*((None,)*12))
            obs=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
            with self.assertRaises(ValueError):obs["standard_preflight"]()
            # The new explicit userenv review gate blocks direct launch and
            # child entry even with actual CPWL admission, before any API.
            with self.assertRaises(ValueError):P["run_cpwl"](*((None,)*16))
            child=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-child.py"))
            with self.assertRaises(ValueError):child["main"]()
            with self.assertRaises(ValueError):obs["dispatch_options"](e)
            w.assert_not_called()
    @unittest.skipUnless(os.name=="nt","exact Windows isolated source layout fixture")
    def test_exact_staged_admission_transitive_source_closure(self):
        import sys,subprocess,tempfile
        runtime=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
        names=runtime["source_inventory_names"]();helper="windows-0111-toolchain-observation.py"
        self.assertIn(helper,names);self.assertEqual(P["sha"]((HERE/helper).read_bytes()),"556164bd1f8a67ab925ed4f0ad30c5c522d607aff9b00f75cd6d554b48530b4e")
        host={"RF_STANDARD_USER_PREFLIGHT_0111":"false","RF_STANDARD_USER_CPWL_0111":"true","RF_NATIVE_BASELINE_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_HOST_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"RF_EXPECTED_RECIPE_SHA":"d"*40,"GITHUB_SHA":"d"*40,"RF_EXPECTED_RECIPE_TREE":"e"*40,"GITHUB_RUN_ID":"123"}
        probe='import runpy,os,sys,ctypes,subprocess; from unittest.mock import patch; from contextlib import ExitStack; stack=ExitStack(); w=stack.enter_context(patch.object(ctypes,"WinDLL",side_effect=AssertionError("no Win32"),create=True)); s=stack.enter_context(patch.object(subprocess,"Popen",side_effect=AssertionError("no subprocess"))); p=runpy.run_path(sys.argv[1]); out=p["require_admission"](); assert len(out["modulePins"])==79 and not out["cargoAuthorized"] and not out["nativeLoadAuthorized"] and not out["releaseAuthorized"]; w.assert_not_called(); s.assert_not_called(); stack.close()'
        with tempfile.TemporaryDirectory(prefix="rf-cpwl-source-only-test-") as tmp:
            root=Path(tmp).resolve(strict=True);source=root/"runtime"/"source";source.mkdir(parents=True)
            for name in names:
                if name==helper:continue
                path=source/name;path.parent.mkdir(parents=True,exist_ok=True)
                data=(HERE/name).read_bytes()
                if name in ("windows-0111-standard-user-cpwl.py","windows-0111-standard-user-cpwl-child.py"):
                    data=subprocess.check_output(["git","show","2e1a36d8538dce8b5451cbc1f7727131c1341bb1:rillframe-dist/"+name],cwd=HERE.parent,timeout=30)
                    historical=json.loads((HERE/"windows-0111-standard-user-policy-proposal.json").read_bytes());self.assertEqual(hashlib.sha256(data).hexdigest(),historical["sourcePins"][name])
                path.write_bytes(data)
            env=P["J"]["child_environment"](host,Path(os.environ["SystemRoot"]),root/"profile",root/"temp")
            cmd=[sys.executable,"-I","-S","-B","-c",probe,str(source/"windows-0111-standard-user-cpwl.py")]
            bad=subprocess.run(cmd,cwd=root,env=env,capture_output=True,timeout=60)
            self.assertNotEqual(bad.returncode,0);self.assertIn(b"FileNotFoundError",bad.stderr);self.assertIn(helper.encode("ascii"),bad.stderr)
            (source/helper).write_bytes((HERE/helper).read_bytes())
            good=subprocess.run(cmd,cwd=root,env=env,capture_output=True,timeout=60)
            self.assertEqual(good.returncode,0);self.assertEqual(good.stdout,b"");self.assertEqual(good.stderr,b"")
    def test_prospective_locale_staged_source_closure_no_actual_api(self):
        import subprocess,tempfile,sys
        L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"));N=L["N"]
        host={"RF_STANDARD_USER_PREFLIGHT_0111":"false","RF_STANDARD_USER_CPWL_0111":"false","RF_STANDARD_USER_NATIVE_0111":"true","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"true","RF_NATIVE_HOST_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_BASELINE_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"RF_EXPECTED_RECIPE_SHA":"d"*40,"GITHUB_SHA":"d"*40,"RF_EXPECTED_RECIPE_TREE":"e"*40,"GITHUB_RUN_ID":"123"}
        with patch.dict(os.environ,host,clear=False):names=N["layout_source_names"]()
        self.assertIn("windows-0111-source-locale-loader-probe.py",names)
        hypothetical=L["sha"](L["canonical"](L["policy"]()))
        probe='import ctypes as C,runpy,sys,subprocess,json; from unittest.mock import patch; from contextlib import ExitStack; stack=ExitStack(); w=stack.enter_context(patch.object(C,"WinDLL",side_effect=AssertionError("no Win32"),create=True)); s=stack.enter_context(patch.object(subprocess,"Popen",side_effect=AssertionError("no subprocess"))); p=runpy.run_path(sys.argv[1]); out=p["require_admission"](); assert len(out["modulePins"])==79 and not out["cargoAuthorized"] and not out["nativeLoadAuthorized"] and not out["releaseAuthorized"]; w.assert_not_called(); s.assert_not_called(); stack.close()'
        with tempfile.TemporaryDirectory(prefix="rf-locale-source-only-test-") as tmp:
            root=Path(tmp).resolve(strict=True);source=root/"runtime"/"source";source.mkdir(parents=True)
            for n in names:
                p=source/n;p.parent.mkdir(parents=True,exist_ok=True);raw=(HERE/n).read_bytes()
                if n=="windows-0111-source-locale-loader-probe.py":
                    self.assertEqual(L["POLICY_SHA256"],hypothetical);self.assertIn(("POLICY_SHA256=\""+hypothetical+"\"").encode("ascii"),raw)
                p.write_bytes(raw)
            env={**host,"SystemRoot":os.environ["SystemRoot"],"WINDIR":os.environ["SystemRoot"],"PATH":"","USERPROFILE":str(root/"profile"),"TEMP":str(root/"temp"),"TMP":str(root/"temp")}
            cmd=[sys.executable,"-I","-S","-B","-c",probe,str(source/"windows-0111-standard-user-cpwl.py")]
            old_current=subprocess.run(cmd,cwd=root,env=env,capture_output=True,timeout=60)
            self.assertNotEqual(old_current.returncode,0);self.assertIn(b"EXACT_LOCALE_LOADER_ONLY_NONPASS",old_current.stderr)
            # Exact isolated locale policy remains historical; the new shared
            # CPWL child is intentionally current-only in the composite route.
            proposal=json.loads((HERE/"windows-0111-standard-user-policy-proposal.json").read_bytes())
            for name in ("windows-0111-standard-user-cpwl.py","windows-0111-standard-user-cpwl-child.py"):
                historical=subprocess.check_output(["git","show","926909185a62ca2c8d08a7cb80581806840a2490:rillframe-dist/"+name],cwd=HERE.parent,timeout=30)
                self.assertEqual(hashlib.sha256(historical).hexdigest(),L["SHARED_PINS"].get(name,proposal["sourcePins"][name]));(source/name).write_bytes(historical)
            good=subprocess.run(cmd,cwd=root,env=env,capture_output=True,timeout=60)
            self.assertEqual(good.returncode,0,good.stderr.decode("utf8",errors="replace"));self.assertEqual(good.stdout,b"");self.assertEqual(good.stderr,b"")
            (source/"windows-0111-source-locale-loader-probe.py").unlink()
            bad=subprocess.run(cmd,cwd=root,env=env,capture_output=True,timeout=60);self.assertNotEqual(bad.returncode,0);self.assertIn(b"windows-0111-source-locale-loader-probe.py",bad.stderr)
    def test_composite_staged_source_closure_no_actual_api(self):
        import subprocess,tempfile,sys
        F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"));N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
        host={"RF_STANDARD_USER_PREFLIGHT_0111":"false","RF_STANDARD_USER_CPWL_0111":"false","RF_STANDARD_USER_NATIVE_0111":"true","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"true","RF_EXACT_SOURCE_FIRST_LAYOUT_0111":"true","RF_COMPOSITE_LAYOUT_PROBE_0111":"true","RF_NATIVE_HOST_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_BASELINE_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"RF_EXPECTED_RECIPE_SHA":"d"*40,"GITHUB_SHA":"d"*40,"RF_EXPECTED_RECIPE_TREE":"e"*40,"GITHUB_RUN_ID":"123"}
        with patch.dict(os.environ,host,clear=False):names=N["layout_source_names"]()
        self.assertTrue({"windows-0111-source-first-composite.py",F["LOCALE_PRIOR"],F["OFFICIAL_WITNESS"]}<=set(names))
        hypothetical=F["sha"](F["canonical"](F["probe_policy"]()));ordinary=F["sha"](F["canonical"](F["policy"]()))
        probe='import ctypes as C,runpy,sys,subprocess; from unittest.mock import patch; from contextlib import ExitStack; stack=ExitStack(); w=stack.enter_context(patch.object(C,"WinDLL",side_effect=AssertionError("no Win32"),create=True)); s=stack.enter_context(patch.object(subprocess,"Popen",side_effect=AssertionError("no subprocess"))); p=runpy.run_path(sys.argv[1]); out=p["require_admission"](); assert len(out["modulePins"])==79 and not out["cargoAuthorized"] and not out["nativeLoadAuthorized"] and not out["releaseAuthorized"]; w.assert_not_called(); s.assert_not_called(); stack.close()'
        with tempfile.TemporaryDirectory(prefix="rf-composite-source-only-test-") as tmp:
            root=Path(tmp).resolve(strict=True);source=root/"runtime"/"source";source.mkdir(parents=True)
            for n in names:
                p=source/n;p.parent.mkdir(parents=True,exist_ok=True);raw=(HERE/n).read_bytes()
                if n=="windows-0111-source-first-composite.py":
                    self.assertEqual(F["POLICY_SHA256"],F["sha"](F["canonical"](F["policy"]())));self.assertIsNone(F["PROBE_POLICY_SHA256"])
                p.write_bytes(raw)
            env={**host,"SystemRoot":os.environ["SystemRoot"],"WINDIR":os.environ["SystemRoot"],"PATH":"","USERPROFILE":str(root/"profile"),"TEMP":str(root/"temp"),"TMP":str(root/"temp")}
            cmd=[sys.executable,"-I","-S","-B","-c",probe,str(source/"windows-0111-standard-user-cpwl.py")]
            # Current source admits only ordinary metadata; parked copy denies both.
            actual={**env,"RF_COMPOSITE_LAYOUT_PROBE_0111":"false"}
            live=subprocess.run(cmd,cwd=root,env=actual,capture_output=True,timeout=60);self.assertEqual(live.returncode,0,live.stderr.decode("utf8",errors="replace"))
            p=source/"windows-0111-source-first-composite.py";live_raw=p.read_bytes();raw=live_raw.replace(('POLICY_SHA256="'+ordinary+'"').encode("ascii"),b"POLICY_SHA256=None",1);self.assertNotEqual(raw,live_raw);p.write_bytes(raw)
            bad=subprocess.run(cmd,cwd=root,env=actual,capture_output=True,timeout=60);self.assertNotEqual(bad.returncode,0);self.assertIn(b"EXACT_COMPOSITE_SOURCE_FIRST_NONPASS",bad.stderr)
            # Exact ordinary pin admits ordinary only; never product/native/Cargo.
            p.write_bytes(live_raw)
            good=subprocess.run(cmd,cwd=root,env=actual,capture_output=True,timeout=60);self.assertEqual(good.returncode,0,good.stderr.decode("utf8",errors="replace"));p.write_bytes(raw)
            bad=subprocess.run(cmd,cwd=root,env=env,capture_output=True,timeout=60);self.assertNotEqual(bad.returncode,0);self.assertIn(b"EXACT_COMPOSITE_SOURCE_FIRST_NONPASS",bad.stderr)
            # Existing old per-role structural checks remain synthetic-only; opposite selector must deny.
            p=source/"windows-0111-source-first-composite.py";raw=p.read_bytes()
            for probe_flag in ("true","false"):
                pin=hypothetical if probe_flag=="true" else ordinary
                key=b"PROBE_POLICY_SHA256" if probe_flag=="true" else b"POLICY_SHA256"
                p.write_bytes(raw.replace(key+b"=None",key+b"=\""+pin.encode("ascii")+b"\"",1))
                wrong={**env,"RF_COMPOSITE_LAYOUT_PROBE_0111":"false" if probe_flag=="true" else "true"}
                bad=subprocess.run(cmd,cwd=root,env=wrong,capture_output=True,timeout=60);self.assertNotEqual(bad.returncode,0);self.assertIn(b"EXACT_COMPOSITE_SOURCE_FIRST_NONPASS",bad.stderr)
                for_internal={**env,"RF_COMPOSITE_LAYOUT_PROBE_0111":probe_flag}
                for mode in (for_internal,{**for_internal,"RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"false","RF_EXACT_SOURCE_FIRST_LAYOUT_0111":"false"}):
                    good=subprocess.run(cmd,cwd=root,env=mode,capture_output=True,timeout=60)
                    self.assertEqual(good.returncode,0,good.stderr.decode("utf8",errors="replace"));self.assertEqual(good.stdout,b"");self.assertEqual(good.stderr,b"")
            # Exact probe hypothetical pin, and mutate witness to prove source-only negative.
            p.write_bytes(raw.replace(b"PROBE_POLICY_SHA256=None",('PROBE_POLICY_SHA256="'+hypothetical+'"').encode("ascii"),1))
            witness=source/F["OFFICIAL_WITNESS"];raw=witness.read_bytes();witness.write_bytes(raw+b" ")
            bad=subprocess.run(cmd,cwd=root,env=env,capture_output=True,timeout=60);self.assertNotEqual(bad.returncode,0);self.assertIn(b"EXACT_COMPOSITE_SOURCE_FIRST_NONPASS",bad.stderr)
    def test_failure_receipt_closed_authority_privacy(self):
        expected={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":52746097448,"nonce":"c"*32,"policySha256":"d"*64}
        t=P["Trace"]();t.begin("process-create");t.error(1314);t.capture(ValueError("private logon password"))
        row=P["failure"](expected,P["PreflightFailure"](t.report()))
        self.assertEqual(P["validate_failure"](row,expected),row);self.assertNotIn("private",str(row));self.assertFalse(row["accountCleanupVerified"])
        for k,v in (("accountCleanupVerified",True),("releaseAuthorized",True),("previousCpasNonpass",{}),("nonce","e"*32)):
            with self.assertRaises(ValueError):P["validate_failure"]({**row,k:v},expected)
    def test_exact_main_source_inventory(self):
        R=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"));root=Path("C:/Python312")
        for name in ("windows-0111-standard-user-caller.py","windows-0111-standard-user-child.py","windows-0111-standard-user-cpwl-caller.py","windows-0111-standard-user-cpwl-child.py"):
            module=SimpleNamespace(__file__=str(HERE/name))
            self.assertEqual(set(R["imported_stdlib"](root,{"__main__":module})),set(R["REQUIRED_STARTUP"]))
            with self.assertRaises(ValueError):R["imported_stdlib"](root,{"impostor":module})
        for path in (HERE/"unreviewed.py",HERE.parent/"windows-0111-standard-user-cpwl-caller.py"):
            with self.assertRaises((ValueError,OSError)):R["imported_stdlib"](root,{"__main__":SimpleNamespace(__file__=str(path))})
    def test_composite_absolute_capture_budget_and_forced_diagnostic(self):
        from types import SimpleNamespace
        deadline=P["capture_deadline"]
        self.assertEqual(deadline(10),40)
        self.assertEqual(deadline(10,composite=True,loader_seconds=30),70)
        for x in (None,29,31,True):
            with self.assertRaises(ValueError):deadline(10,composite=True,loader_seconds=x)
        with self.assertRaises(ValueError):deadline(10,loader_seconds=30)
        # A fake monotonic clock demonstrates 5s upper bound and that
        # missing completion events remain explicitly unproven.
        for events in (False,True):
            ticks=[0.0]
            class Observer:
                def __init__(self): self.entries={1:None,2:None};self.new={1,2};self.exits=set();self.finishes=0
                def poll(self):
                    if events and ticks[0]>=.04:self.exits={1,2}
                def finish(self,total,active):
                    self.finishes+=1
                    return {"coverageComplete":True,"reasons":[]}
            o=Observer()
            result=P["forced_drain_diagnostic"](o,lambda:0,lambda:125,lambda:SimpleNamespace(total=2,active=0),lambda:ticks[0],lambda step:ticks.__setitem__(0,ticks[0]+step))
            self.assertEqual(result[:2],(True,125));self.assertLessEqual(ticks[0],5.000001)
            self.assertEqual(result[2]["coverageComplete"],events)
            self.assertEqual(result[2]["reasons"],[] if events else ["DRAIN_UNPROVEN"])
            self.assertLessEqual(o.finishes,2)
        ticks=[0.0]
        result=P["forced_drain_diagnostic"](None,lambda:258,lambda:self.fail("unsignaled exit query"),lambda:SimpleNamespace(total=2,active=2),lambda:ticks[0],lambda step:ticks.__setitem__(0,ticks[0]+step))
        self.assertEqual(result,(False,None,None));self.assertLessEqual(ticks[0],5.000001)
        raw=(HERE/"windows-0111-standard-user-cpwl.py").read_text()
        self.assertIn("need(not (forced and composite))",raw)
        F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))
        old=(HERE/F["LOCALE_TIMEOUT_PRIOR"]).read_bytes();self.assertEqual((len(old),F["sha"](old)),(8134,F["LOCALE_TIMEOUT_PRIOR_SHA"]))
        prior=json.loads(old);self.assertEqual(prior["status"],"NONPASS");self.assertFalse(prior["owned"]["accountCleanupVerified"]);self.assertIsNone(prior["localeCaptureDiagnostic"]["childPhase"])
        policy=F["policy"]();self.assertEqual(policy["compositeCaptureBudget"]["absoluteSecondsFromResume"],60);self.assertTrue(policy["forcedDrainEvidenceDiagnosticOnly"])
        scope={**prior["recipe"],"nonce":prior["owned"]["nonce"],"policySha256":prior["owned"]["policySha256"]}
        with patch.dict(F["validate_layout_report"].__globals__,{"PROBE_POLICY_SHA256":prior["probePolicySha256"]}):self.assertEqual(F["validate_layout_report"](prior,scope),prior)

    def test_prior_material_failure_propagation_and_cleanup(self):
        O=runpy.run_path(str(HERE/"windows-0111-standard-user-owner.py"));R=O["RUNTIME"];S=O["STAGE"];trace=S["LifecycleTrace"]();trace.accountReady=True;trace.begin("material")
        material=R["MaterialDiagnosticFailure"](R["material_trace"]("stdlib-inventory"));trace.capture(material)
        resources=O["OwnerResources"]();resources.no_launch_if_fresh()
        trace.knownFiles=trace.removedFiles=19;trace.knownDirectories=trace.removedDirectories=2;trace.knownWork=trace.removedWork=2
        d=P["failure_detail"]({"lifecycle":trace,"resources":resources},ValueError("private cleanup exception"))
        self.assertEqual(d["materialDiagnostic"],material.materialDiagnostic);self.assertEqual(d["ownerDiagnostic"]["firstFailure"]["phase"],"material");self.assertEqual(d["ownerDiagnostic"]["cleanupFailure"]["phase"],"account-dependent-close");self.assertFalse(d["ownerDiagnostic"]["resourcesComplete"])
        self.assertNotIn("private",str(d))
        t=P["Trace"]();t.begin("material");t.capture(ValueError("hidden"));e={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":52749966159,"nonce":"c"*32,"policySha256":"d"*64}
        row=P["failure"](e,P["PreflightFailure"](t.report(),d));self.assertEqual(P["validate_failure"](row,e),row);self.assertEqual(row["schema"],2);self.assertFalse(row["accountCleanupVerified"])
        with self.assertRaises(ValueError):P["validate_failure"]({**row,"cleanupDetail":{**d,"materialDiagnostic":None}},e)
    def test_userenv_complete_observation_is_not_pin(self):
        M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-userenv.py"))
        c={"derSha256":[H("leaf")],"trustedRoot":True,"chainErrorStatus":0,"policyError":0,"providerError":0,"policyApiSuccess":True,"elementErrors":[[0,0,0]]}
        sig={"status":"OBSERVED","winVerifyTrustStatus":0,"subjectMode":"embedded","wholeChainRevocationRequested":True,"noUI":True,"signer":c,"timestamps":[],"catalog":None}
        row={"schema":1,"relative":"userenv.dll","status":"CANDIDATE_REVIEW_REQUIRED","stage":"complete","size":100,"sha256":H("userenv"),"identitySha256":H("id"),"mappedBackingVerified":True,"amd64":True,"signature":sig,"signatureSha256":P["sha"](G["canonical"](sig)),"signatureCoherent":True,"access":{"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":0x1200a9},"authority":False}
        self.assertEqual(M["validate"](row),row)
        actual=json.loads((HERE/"producer-evidence-history/52751914911/standard-user-cpwl-preflight.json").read_bytes())["cleanupDetail"]["userenvObservation"]
        self.assertEqual(M["REVIEWED_USERENV_PIN"],{k:actual[k] for k in ("relative","sha256","size","signatureSha256")})
        M["require_reviewed"](actual)
        for k,v in (("size",actual["size"]+1),("sha256",H("bad")),("access",{"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":0x1301bf})):
            with self.assertRaises(ValueError):M["require_reviewed"]({**actual,k:v})
        with self.assertRaises(ValueError):M["require_reviewed"](row)
        for k,v in (("relative","other.dll"),("signatureSha256",H("wrong")),("mappedBackingVerified",False),("authority",True),("access",None)):
            with self.assertRaises(ValueError):M["validate"]({**row,k:v})
    def test_child_diagnostic_is_finite_and_non_authoritative(self):
        M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))
        diag=M["child_failure"]("a"*32,"profile-api",ValueError("PRIVATE path/password"))
        self.assertEqual(diag["phase"],"profile-api");self.assertNotIn("PRIVATE",str(diag));self.assertIsNone(diag["win32Error"])
        for alter in ({"phase":"PRIVATE"},{"nonce":"bad"},{"win32Error":0},{"authority":True},{"ctypesArgumentError":True,"win32Error":5}):
            with self.assertRaises(ValueError):M["validate_child"]({**diag,**alter})
        trace=P["Trace"]();trace.row.update(ledgerStarted=True,jobCreated=True,processCreated=True,processHandlePresent=True,threadHandlePresent=True,processHandles=True,assigned=True,resumed=True,rootSignaled=True,rootExit=2,totalProcesses=2,activeProcesses=0)
        trace.begin("capture");trace.capture(ValueError("private"));raw=G["canonical"](diag)
        trace.childDiagnostic={"proof":diag,"size":len(raw),"sha256":P["sha"](raw)};trace.childCapture={"status":"VALID","size":len(raw)}
        t=trace.report();self.assertEqual(t["childDiagnostic"]["proof"],diag)
        for alter in ({"rootExit":0},{"activeProcesses":1},{"childDiagnostic":{**trace.childDiagnostic,"sha256":H("wrong")}},{"cleanupDrainVerified":True}):
            with self.assertRaises(ValueError):P["validate_trace"]({**t,**alter})
    def test_child_collect_bound_requires_exact_claim_before_diagnostic(self):
        child=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-child.py"));seen=[]
        def failing(raw,nonce,verify_profile,diagnostic):
            seen.append((raw,nonce,verify_profile));diagnostic("profile-api");raise ValueError("secret")
        for q in ({**self.claim,"nonce":"b"*32},{**self.claim,"privilegeNames":[]},{**self.claim,"extra":"secret"}):
            with self.assertRaises(ValueError):child["collect_bound"]({"claim":q},self.claim["nonce"],failing)
        self.assertEqual(seen,[])
        raw,failed=child["collect_bound"]({"claim":self.claim},self.claim["nonce"],failing)
        self.assertTrue(failed);self.assertEqual(len(seen),1);self.assertEqual(json.loads(raw)["phase"],"profile-api");self.assertNotIn(b"secret",raw)
    def test_reserved_entry_codes_held_root_only(self):
        M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"));self.assertIsNone(M["entry_diagnostic"](2))
        for phase in M["ENTRY_PHASES"]:
            code=M["entry_error"](phase);self.assertEqual(M["entry_diagnostic"](code),{"exitCode":code,"phase":phase})
        with self.assertRaises(ValueError):M["entry_error"]("arbitrary path")
        t=P["Trace"]();t.row.update(ledgerStarted=True,jobCreated=True,processCreated=True,processHandlePresent=True,threadHandlePresent=True,processHandles=True,assigned=True,resumed=True,rootSignaled=True,rootExit=M["entry_error"]("claim-read"),totalProcesses=2,activeProcesses=0)
        t.entryDiagnostic=M["entry_diagnostic"](t.row["rootExit"])
        root={"identitySha256":H("root"),"role":"ROOT","executableSha256":"4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a","size":104952,"ownerTokenMatched":True,"tokenSession":2,"tokenType":1,"tokenStateSha256":H("token"),"adminEnabled":False,"restricted":False,"exitCode":t.row["rootExit"],"newObserved":True}
        t.memberDiagnostic={"schema":1,"total":2,"active":0,"members":[root],"reasons":["INCOMPLETE_COVERAGE"],"coverageComplete":False,"authority":False}
        t.begin("capture");t.capture(ValueError("private"));row=t.report()
        for alter in ({"rootExit":2},{"entryDiagnostic":{"exitCode":2,"phase":"claim-read"}},{"entryDiagnostic":{"exitCode":row["rootExit"],"phase":"profile-api"}},{"rootSignaled":False},{"memberDiagnostic":None}):
            with self.assertRaises(ValueError):P["validate_trace"]({**row,**alter})
    def test_job_observer_holds_only_notified_and_no_role_authority(self):
        M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"));o=object.__new__(M["Observer"])
        def row(role,pid):
            return {"identitySha256":H(str(pid)),"role":role,"executableSha256":H(role),"size":100,"ownerTokenMatched":True,"tokenSession":2,"tokenType":1,"tokenStateSha256":H("token"),"adminEnabled":False,"restricted":False,"exitCode":None,"newObserved":False}
        o.root=10;o.entries={10:(100,False,row("ROOT",10))};o.new=set();o.exits=set();o.reasons=set();o.count=0;o.port=1
        events=iter([(6,10),(6,20),(7,10),(7,20),(4,0)]);opened=[];closed=[]
        def pop(port,msg,key,raw,ms):
            e=next(events,None)
            if e is None:C.set_last_error(258);return False
            msg._obj.value=e[0];key._obj.value=M["KEY"];raw._obj.value=e[1];return True
        o.pop=pop
        def op(a,b,pid):opened.append(pid);return 200
        o.open=op;o.observe=lambda h,pid,root:row("SYSTEM32_CONHOST",pid);o.wait=lambda h,ms:0;o.exit=lambda h,ec:setattr(ec._obj,"value",2 if h==100 else 0) or True;o.close_handle=lambda h:closed.append(h) or True
        from contextlib import ExitStack
        o.stack=ExitStack()
        result=o.finish(2,0);self.assertEqual(opened,[20]);self.assertTrue(result["coverageComplete"]);self.assertFalse(result["authority"]);self.assertEqual(result["members"][0]["exitCode"],2)
        o.close();self.assertEqual(closed,[200,1])
        for alter in ({"authority":True},{"total":1},{"active":1},{"members":result["members"][:1]},{"reasons":["PORT_ERROR"]}):
            with self.assertRaises(ValueError):M["validate_job"]({**result,**alter})
        bad={**result,"members":[{**result["members"][0],"newObserved":False},result["members"][1]]}
        with self.assertRaises(ValueError):M["validate_job"](bad)
    def test_exact_reviewed_conhost_two_roles_failure_cleanup_only(self):
        M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))
        raw=json.loads((HERE/"producer-evidence-history/52755226390/standard-user-cpwl-preflight.json").read_bytes());old=raw["jobDiagnostic"]
        row=old["memberDiagnostic"];self.assertEqual(M["exact_two_drained"](row,2,2),row)
        with self.assertRaises(ValueError):M["exact_two_drained"](row,0,2)
        t={**old,"schema":4,"entryDiagnostic":None,"cleanupDrainVerified":True}
        self.assertEqual(P["validate_trace"](t),t)
        with self.assertRaises(ValueError):P["validate_trace"]({**t,"schema":2})
        for role,key,value in (("SYSTEM32_CONHOST","executableSha256",H("different")),("SYSTEM32_CONHOST","size",1015809),("SYSTEM32_CONHOST","exitCode",2),("SYSTEM32_CONHOST","ownerTokenMatched",False),("SYSTEM32_CONHOST","tokenSession",3),("SYSTEM32_CONHOST","tokenStateSha256",H("other-token")),("SYSTEM32_CONHOST","adminEnabled",True),("SYSTEM32_CONHOST","restricted",True),("SYSTEM32_CONHOST","newObserved",False),("ROOT","exitCode",0)):
            q=copy.deepcopy(row);next(m for m in q["members"] if m["role"]==role)[key]=value
            with self.subTest(key=key):
                with self.assertRaises(ValueError):M["exact_two_drained"](q,2,2)
                with self.assertRaises(ValueError):P["validate_trace"]({**t,"memberDiagnostic":q})
        for change in ({"active":1},{"total":3},{"coverageComplete":False},{"reasons":["PORT_ERROR"]},{"members":row["members"][:1]}):
            with self.assertRaises(ValueError):M["exact_two_drained"]({**row,**change},2,2)
        # Prior actual remains NOT_PASS with unknown cleanup; new policy only future.
        self.assertFalse(old["cleanupDrainVerified"]);self.assertFalse(raw["accountCleanupVerified"])
        fake=copy.deepcopy(raw);fake["jobDiagnostic"]=t;fake["accountCleanupVerified"]=True
        contract=runpy.run_path(str(HERE/"test-windows-0111-standard-user-contract.py"))["Contract"]();contract.setUp()
        fake["cleanupDetail"]["membershipProvisioning"]=contract.row["membershipProvisioning"]
        expected={k:raw[k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")}
        with self.assertRaises(ValueError):P["validate_failure"](fake,expected)
    def test_deferred_failed_root_requires_exact_closed_cap_and_normal_outer_unwind(self):
        from contextlib import contextmanager
        O=runpy.run_path(str(HERE/"windows-0111-standard-user-owner.py"));stage=O["STAGE"]
        actual=json.loads((HERE/"producer-evidence-history/52755226390/standard-user-cpwl-preflight.json").read_bytes())["jobDiagnostic"]
        def inputs():
            t=P["Trace"]();t.row.update({k:actual[k] for k in P["FLAGS"]});t.row.update(rootExit=2,totalProcesses=2,activeProcesses=0,cleanupDrainVerified=True,ledgerClosed=True,captureRemoved=True);t.memberDiagnostic=copy.deepcopy(actual["memberDiagnostic"])
            t.begin("capture");err=ValueError("private original root failure");t.capture(err)
            class Resources:
                def __init__(self):self._ledger=P["J"]["JobLedger"](P["J"]["_MINT"]);self._ledger._start();self._ledger._close();self._complete=False
                def child_closed(self):self._ledger.require_closed()
                def complete_resources(self):self.child_closed();self._complete=True
            resources=Resources();life=stage["LifecycleTrace"]();life.accountReady=True;life.jobCalled=True;life.begin("job-call")
            buf=C.create_unicode_buffer("a"*48);credential=P["OneShotCredential"]("rfstd"+"a"*15,buf);credential._used=True;credential._accepted=True;credential.wipe()
            return t,err,resources,life,credential
        for fail in (None,"profile"):
            t,err,resources,life,credential=inputs();events=[]
            @contextmanager
            def enclosing(name):
                events.append(("enter",name))
                try:yield
                finally:
                    events.append(("close",name));resources.child_closed()
                    if name==fail:raise ValueError("dependent cleanup refusal")
            def run():
                deferred=None
                with enclosing("account"):
                    with enclosing("stage"),enclosing("runtime"),enclosing("profile"),enclosing("ui"),enclosing("manifest"):
                        try:raise err
                        except Exception as problem:deferred=P["defer_exact_failed_root"](problem,t,resources,life,credential)
                    resources.complete_resources();events.append(("complete","resources"))
                if deferred is not None:raise deferred
            with self.assertRaises(ValueError) as got:run()
            if fail is None:
                self.assertIs(got.exception,err);self.assertTrue(resources._complete);self.assertEqual(events[-2:],[("complete","resources"),("close","account")]);self.assertEqual(life.first["phase"],"job-call")
            else:self.assertIsNot(got.exception,err);self.assertFalse(resources._complete)
        for key in ("cleanupDrainVerified","ledgerClosed","captureRemoved","resumed","rootSignaled"):
            t,err,resources,life,credential=inputs();t.row[key]=False
            with self.assertRaises(ValueError):P["defer_exact_failed_root"](err,t,resources,life,credential)
        t,err,resources,life,credential=inputs();t.rollback={"phase":"cleanup","errorCode":None,"ctypesArgumentError":False}
        with self.assertRaises(ValueError):P["defer_exact_failed_root"](err,t,resources,life,credential)
    def test_actual_owner_structure_defers_root_until_all_dependencies_and_account(self):
        from contextlib import contextmanager
        O=runpy.run_path(str(HERE/"windows-0111-standard-user-owner.py"))
        prior=json.loads((HERE/"producer-evidence-history/52755226390/standard-user-cpwl-preflight.json").read_bytes())["jobDiagnostic"]
        scopes=P["S"];owner_sid="S-1-5-21-1-2-3-4";user_sid="S-1-5-21-1-2-3-5";work=Path("C:/owned-proof")
        for fail in (None,"profile"):
            calls=[];t=P["Trace"]();details={};err=ValueError("private retained root")
            @contextmanager
            def cm(name,value,check=lambda:None):
                calls.append("enter-"+name)
                try:yield value
                finally:
                    calls.append("close-"+name);check()
                    if name==fail:raise ValueError("dependent failure")
            class Account:
                def __init__(self):self.a=SimpleNamespace(current_token=lambda **_:cm("parent-token",1),system_root=lambda:Path("C:/Windows/System32"));self.deleted=False
                def provisioning_receipt(self):return {"accountDeletedAbsent":self.deleted}
            class Scope:
                def __init__(self,api):self.ui=SimpleNamespace(no_thread_token=lambda:None)
            class Resources:
                def child_closed(self):self._ledger.require_closed()
                def no_launch_if_fresh(self):
                    if self._ledger._state=="fresh":self._ledger._no_launch()
                def complete_resources(self):self.child_closed();self._complete=True;calls.append("resources-complete")
                def account_closed_ready(self):self.child_closed();P["need"](self._complete)
            @contextmanager
            def account(api,nonce,priv):
                buf=C.create_unicode_buffer("a"*48);credential=P["OneShotCredential"]("rfstd"+"a"*15,buf);credential._used=True;credential._accepted=True;credential.wipe()
                try:yield credential.name,(user_sid,H("account")),1,self.token,credential
                finally:api.require_dependents_closed();api.deleted=True;calls.append("account-deleted")
            stage={**O["STAGE"],"runtime_stage":lambda a,ui,res,*args:cm("runtime",SimpleNamespace(root=work/"runtime"),res.child_closed)}
            runtime={"held_runtime":lambda *args,**kw:cm("material",([],[]))}
            fake_o={**O,"OwnerResources":Resources,"STAGE":stage,"RUNTIME":runtime,"owned_stage":lambda a,scope,res,*args:cm("stage",(work,work/"temp"),res.child_closed),"hold_dir":lambda *args:cm("profile-hold",(1,2,3)),"held_manifest":lambda a,res,*args,**kw:cm("manifest",H("manifest"),res.child_closed)}
            ui={k:{"identitySha256":H(k),"descriptorSha256":H(k+"d")} for k in ("window-station","desktop")}
            fake_s={**scopes,"ScopeAPIs":Scope,"isolated_profile":lambda scope,*args:cm("profile",(work/"profile",(1,2,3)),scope.require_dependents_closed),"isolated_ui":lambda scope,*args:cm("ui",("desk",ui),scope.require_dependents_closed)}
            def launch(ledger,*args):
                ledger._start();ledger._close();t.row.update({k:prior[k] for k in P["FLAGS"]});t.row.update(rootExit=2,totalProcesses=2,activeProcesses=0,cleanupDrainVerified=True,ledgerClosed=True,captureRemoved=True);t.memberDiagnostic=copy.deepcopy(prior["memberDiagnostic"]);t.begin("capture");t.capture(err);raise err
            def fake_run(path):return fake_o if Path(path).name=="windows-0111-standard-user-owner.py" else {"observe":lambda *args:None,"require_reviewed":lambda row:None}
            p={"privilegeNames":list(P["A"]["PRIVILEGE_NAMES"]),"admissionSha256":H("policy"),"pythonPath":str(work/"python.exe"),"modulePins":[],"pythonSha256":H("exe"),"sourcePins":{}}
            expected={"nonce":"a"*32,"policySha256":H("policy")}
            glob=P["_run_preflight"].__globals__
            with patch.dict(glob,{"A":{**P["A"],"AccountAPIs":Account},"S":fake_s,"U":{**P["U"],"canonical":lambda x:x,"token_user":lambda *args:(owner_sid,)},"runpy":SimpleNamespace(run_path=fake_run),"owned_account":account,"run_cpwl":launch}),patch.dict(os.environ,{"RUNNER_TEMP":str(work)}):
                # defer helper itself needs its exact diagnostic verifier, not fake module.
                orig=P["defer_exact_failed_root"]
                def defer(*args):
                    with patch.dict(glob,{"runpy":runpy}):return orig(*args)
                with patch.dict(glob,{"defer_exact_failed_root":defer}):
                    with self.assertRaises(ValueError) as got:P["_run_preflight"](p,expected,t,details)
            if fail is None:
                self.assertIs(got.exception,err);self.assertTrue(details["account"].deleted);self.assertTrue(details["resources"]._complete)
                self.assertEqual(calls[-2:],["resources-complete","account-deleted"]);self.assertEqual(details["lifecycle"].first["phase"],"job-call")
            else:self.assertIsNot(got.exception,err);self.assertFalse(details["account"].deleted);self.assertFalse(details["resources"]._complete)
    def test_job_unknown_member_no_coverage(self):
        M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"));o=object.__new__(M["Observer"])
        o.root=None;o.entries={};o.new=set();o.exits=set();o.reasons=set();o.count=0;o.port=1
        events=iter([(6,42),(7,42)])
        def pop(port,msg,key,raw,ms):
            e=next(events,None)
            if e is None:C.set_last_error(258);return False
            msg._obj.value=e[0];key._obj.value=M["KEY"];raw._obj.value=e[1];return True
        o.pop=pop;o.open=lambda a,b,pid:None
        result=o.finish(1,0);self.assertFalse(result["coverageComplete"]);self.assertEqual(result["members"],[]);self.assertIn("UNRESOLVED_MEMBER",result["reasons"])
        with self.assertRaises(ValueError):M["validate_job"]({**result,"coverageComplete":True})
    def test_actual_new_logon_token_exact(self):
        self.assertEqual(P["child_token"](self.token,self.actual),self.actual)
        for change in ({"logonSidSha256":self.token["logonSidSha256"]},{"userSidSha256":H("other")},{"sessionId":3},{"administratorsPresent":True},{"elevated":True},{"privilegeRowsSha256":H("other")}):
            with self.assertRaises(ValueError):P["child_token"](self.token,{**self.actual,**change})
    def test_exact_account_dacl_masks(self):
        a="S-1-5-21-1-2-3-4";b="S-1-5-21-1-2-3-5"
        self.assertEqual(P["account_ui_sddl"](a,b,"desktop"),f"D:P(A;;0x201ff;;;{a})(A;;0x201ff;;;{b})")
        self.assertEqual(P["file_sddl"](a,b,"claim"),f"O:{a}D:P(A;;FA;;;{a})(A;;0x1200a9;;;{b})")
        self.assertEqual(P["file_sddl"](a,b,"result"),f"O:{a}D:P(A;;FA;;;{a})(A;;0x120082;;;{b})")
        self.assertFalse(P["RESULT_MASK"]&0x10000);self.assertTrue(P["RESULT_MASK"]&2);self.assertFalse(P["RESULT_MASK"]&1)
        for bad in ("S-1-5-32-545","S-1-5-5-1-2",a):
            with self.assertRaises(ValueError):P["account_ui_sddl"](a,bad,"desktop")
            with self.assertRaises(ValueError):P["file_sddl"](a,bad,"result")
    def test_actual_ctypes_cpwl_shape_and_one_shot_wipe(self):
        seen=[]
        def callback(name,domain,pw,logon,exe,cmd,flags,env,work,si,pi):
            self.assertEqual((name,domain,logon,flags),("rfstd"+"a"*15,".",0,0x08000404));self.assertEqual(C.wstring_at(pw),"X"*48)
            self.assertEqual(si.contents.cb,104);self.assertEqual(si.contents.flags,0);self.assertFalse(si.contents.stdin);self.assertFalse(si.contents.stdout);self.assertFalse(si.contents.stderr)
            seen.append(True);C.set_last_error(1314);return 0
        fn=C.CFUNCTYPE(W.BOOL,*P["CPWL_ARGS"],use_last_error=True)(callback)
        buf=C.create_unicode_buffer("X"*48);lease=P["OneShotCredential"]("rfstd"+"a"*15,buf)
        si=P["U"]["SI"]();si.cb=C.sizeof(si);si.desktop="RFStd_"+"a"*32+"\\Desk_"+"a"*32;pi=P["U"]["PI"]()
        args=(fn,lease.name,Path("C:/scope/python.exe"),C.create_unicode_buffer("python.exe -I -S -B"),C.create_unicode_buffer("X=Y\0\0"),Path("C:/scope"),si,pi)
        self.assertEqual(lease.invoke(*args),(False,1314));self.assertEqual(seen,[True]);self.assertEqual(buf[:],"\0"*49)
        with self.assertRaises(ValueError):lease.invoke(*args)
        self.assertEqual(seen,[True])
    def test_actual_success_postcondition_uses_wiped_property(self):
        name="rfstd"+"a"*15;buf=C.create_unicode_buffer("X"*48)
        lease=P["OneShotCredential"](name,buf)
        with self.assertRaises(ValueError):P["require_credential_completion"](lease,True)
        lease.wipe();self.assertFalse(lease.wiped)
        with self.assertRaises(ValueError):P["require_credential_completion"](lease,True)
        si=P["U"]["SI"]();si.cb=C.sizeof(si);si.desktop="RFStd_"+"a"*32+"\\Desk_"+"a"*32;pi=P["U"]["PI"]()
        def invoke(value):
            b=C.create_unicode_buffer("X"*48);c=P["OneShotCredential"](name,b)
            fn=C.CFUNCTYPE(W.BOOL,*P["CPWL_ARGS"],use_last_error=True)(lambda *_:value)
            self.assertEqual(c.invoke(fn,name,Path("C:/scope/python.exe"),C.create_unicode_buffer("python.exe"),C.create_unicode_buffer("X=Y\0\0"),Path("C:/scope"),si,pi),(bool(value),None))
            self.assertTrue(c.wiped);self.assertEqual(b[:],"\0"*49)
            return c
        failed=invoke(0)
        with self.assertRaises(ValueError):P["require_credential_completion"](failed,True)
        accepted=invoke(1)
        P["require_credential_completion"](accepted,True)
        with self.assertRaises(ValueError):P["require_credential_completion"](accepted,False)
        with self.assertRaises(AttributeError):accepted.wiped=False
    def test_bad_credential_shape_and_rejection_wipe(self):
        with self.assertRaises(ValueError):P["OneShotCredential"]("rfstd"+"a"*15,C.create_unicode_buffer("x"))
        buf=C.create_unicode_buffer("X"*48);lease=P["OneShotCredential"]("rfstd"+"a"*15,buf)
        with self.assertRaises(ValueError):lease.invoke(None,"other",None,None,None,None,None,None)
        self.assertEqual(buf[:],"\0"*49)
    def test_file_capture_receipt_exact(self):
        raw=G["canonical"](self.proof);e={"schema":1,"claim":self.claim,"claimIdentitySha256":H("claim"),"resultIdentitySha256":H("result")};claim_raw=G["canonical"](e)
        r={"schema":1,"mode":"OWNED_FILE_CAPTURE","claimSize":len(claim_raw),"claimSha256":P["sha"](claim_raw),"resultSize":len(raw),"resultSha256":P["sha"](raw),"claimIdentitySha256":e["claimIdentitySha256"],"resultIdentitySha256":e["resultIdentitySha256"],"noDeleteHold":True,"noWriteFinalHold":True,"naturalDrain":True}
        self.assertEqual(P["validate_capture_receipt"](r,raw,claim_raw),r)
        for change in ({"resultSize":len(raw)+1},{"claimIdentitySha256":H("other")},{"naturalDrain":False},{"noWriteFinalHold":False},{"resultIdentitySha256":r["claimIdentitySha256"]},{"stdoutEof":True}):
            with self.assertRaises(ValueError):P["validate_capture_receipt"]({**r,**change},raw,claim_raw)
        with self.assertRaises(ValueError):P["validate_capture_receipt"](r,b"X"*4097,claim_raw)
    def test_complete_pending_receipt_distinct_from_stdio(self):
        base=runpy.run_path(str(HERE/"test-windows-0111-standard-user-contract.py"))["Contract"]();base.setUp();r=base.row;expected=base.scope
        rt=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
        mods=rt["cpwl_module_pins"]();self.assertEqual(len(mods),79);self.assertEqual([x for x in mods if x["relative"]!="userenv.dll"],rt["historical_module_pins"]())
        r["runtimeManifest"].update(schema=3,modules=mods)
        ix=[i for i,p in enumerate(mods) if p["relative"] in ("python.exe","python312.dll","userenv.dll")]
        r["childProof"].update(runtimeManifestSha256=P["sha"](G["canonical"](r["runtimeManifest"])),moduleSubset={"indexes":ix,"count":len(ix),"sha256":P["sha"](G["canonical"]([mods[i] for i in ix]))})
        self.assertEqual(rt["validate_manifest"](r["runtimeManifest"],cpwl=True),r["runtimeManifest"])
        with self.assertRaises(ValueError):rt["validate_manifest"](r["runtimeManifest"])
        with self.assertRaises(ValueError):rt["validate_manifest"]({**r["runtimeManifest"],"modules":rt["historical_module_pins"]()},cpwl=True)
        lesser=[i for i in ix if mods[i]["relative"]!="userenv.dll"]
        with self.assertRaises(ValueError):rt["verify_subset"](mods,{"indexes":lesser,"count":len(lesser),"sha256":P["sha"](G["canonical"]([mods[i] for i in lesser]))})
        r["userenvObservation"]=json.loads((HERE/"producer-evidence-history/52751914911/standard-user-cpwl-preflight.json").read_bytes())["cleanupDetail"]["userenvObservation"]
        r["schema"]=3;r["status"]="STANDARD_USER_CPWL_PENDING_EXTERNAL_CALLER"
        actual_roles=json.loads((HERE/"producer-evidence-history/52755226390/standard-user-cpwl-preflight.json").read_bytes())["jobDiagnostic"]["memberDiagnostic"]
        r["memberDiagnostic"]=copy.deepcopy(actual_roles);r["job"]["totalProcesses"]=2
        for m in r["memberDiagnostic"]["members"]:
            if m["role"]=="ROOT":m["exitCode"]=0;r["job"]["rootIdentitySha256"]=m["identitySha256"];r["job"]["executableSha256"]=m["executableSha256"];r["previousCpasNonpass"]={"runId":52746097448,"status":"NOT_PASS","win32Error":1314,"receiptSha256":"1771d3ba6592c088359985a3837c89c2e0be3230b93ced9b2877bda25d38fde6"}
        r["actualChildToken"]["logonSidSha256"]=H("new-logon");r["childProof"]["token"]=copy.deepcopy(r["actualChildToken"])
        for k in ("childStationIdentitySha256","childDesktopIdentitySha256"):del r["ownedUI"][k]
        for k in ("stdoutEof","stderrEof"):del r["job"][k]
        del r["outputs"];r["cleanup"].update(captureRemoved=True,credentialWiped=True)
        proof=r["childProof"];claim={"nonce":expected["nonce"],"token":r["actualChildToken"],"privilegeNames":list(P["A"]["PRIVILEGE_NAMES"]),"profileIdentitySha256":r["profileIdentitySha256"],"runtimeManifestSha256":proof["runtimeManifestSha256"],**{k:r["ownedUI"][k] for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256")}}
        e={"schema":1,"claim":claim,"claimIdentitySha256":H("claim"),"resultIdentitySha256":H("result")};raw,claimraw=G["canonical"](proof),G["canonical"](e)
        r["fileCapture"]={"schema":1,"mode":"OWNED_FILE_CAPTURE","claimSize":len(claimraw),"claimSha256":P["sha"](claimraw),"resultSize":len(raw),"resultSha256":P["sha"](raw),"claimIdentitySha256":e["claimIdentitySha256"],"resultIdentitySha256":e["resultIdentitySha256"],"noDeleteHold":True,"noWriteFinalHold":True,"naturalDrain":True}
        self.assertEqual(P["validate_pending"](r,expected),r)
        for path,value in ((("schema",),2),(("job","totalProcesses"),1),(("job","rootIdentitySha256"),H("forged")),(("job","executableSha256"),H("forged")),(("memberDiagnostic","authority"),True),(("userenvObservation","sha256"),H("wrong")),(("actualChildToken","logonSidSha256"),r["token"]["logonSidSha256"]),(("job","activeProcesses"),1),(("fileCapture","resultSha256"),H("wrong")),(("cleanup","credentialWiped"),False),(("cleanup","captureRemoved"),False),(("releaseAuthorized",),True),(("previousCpasNonpass","status"),"PASS"),(("job","stdoutEof"),True)):
            q=copy.deepcopy(r);parent=q
            for k in path[:-1]:parent=parent[k]
            parent[path[-1]]=value
            with self.assertRaises(ValueError):P["validate_pending"](q,expected)
    def test_owned_capture_physical_identity_and_size(self):
        cap=object.__new__(P["OwnedCapture"]);p=Path("C:/scope/cpwl-result.json");cap.rows={"result":(p,(1,2,3),b"dacl")}
        cap.stage=SimpleNamespace(identity=lambda h,p,d,e:(1,2,3,4096,5,6))
        with patch.dict(P["U"],{"canonical":lambda x:x}):
            self.assertEqual(cap.check("result",1)[:3],(1,2,3))
            for row in ((1,2,4,1,5,6),(1,2,3,4097,5,6)):
                cap.stage.identity=lambda *_,r=row:r
                with self.assertRaises(ValueError):cap.check("result",1)
    def test_trace_missing_process_and_counts(self):
        t=P["Trace"]();t.row.update(ledgerStarted=True,jobCreated=True,processCreated=True,threadHandlePresent=True);t.begin("process-create");t.capture(ValueError("private"))
        r=t.report();self.assertNotIn("private",str(r))
        for change in ({"cleanupDrainVerified":True},{"rootSignaled":True},{"processHandles":True},{"ledgerClosed":True}):
            with self.assertRaises(ValueError):P["validate_trace"]({**r,**change})
        t.row.update(processHandlePresent=True,processHandles=True,assigned=True,rootSignaled=True,cleanupDrainVerified=True,ledgerClosed=True,totalProcesses=1,activeProcesses=0,captureRemoved=True);r=t.report()
        with self.assertRaises(ValueError):P["validate_trace"]({**r,"activeProcesses":1})
        with self.assertRaises(ValueError):P["validate_trace"]({**r,"totalProcesses":None,"activeProcesses":None})
if __name__=="__main__":unittest.main()
