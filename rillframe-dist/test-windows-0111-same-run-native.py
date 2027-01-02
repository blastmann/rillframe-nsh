"""Source/mock tests only. Historical v5 is not a current v6 proof."""
import os,copy,hashlib,json,runpy,struct,tempfile,unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
V6=runpy.run_path(str(HERE/"test-windows-0111-v6-validation.py"))
HIST=HERE/"producer-evidence-history/52686722349"
GRAPH=(HIST/"cargo-review.json").read_bytes()

class SourceFixturePlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.P=runpy.run_path(str(HERE/"windows-0111-source-fixture-plan.py"))

    def test_plan_is_not_a_grant(self):
        p=self.P["plan"]()
        self.assertEqual(p["status"],"NOT_ADMITTED")
        self.assertTrue(all(p[k] is False for k in ("testExecutionAuthorized","externalCallerVerified",
                        "productBuildAuthorized","nativeLoadAuthorized","foreignAuthorized","releaseAuthorized")))
        self.assertEqual([r["arguments"] for r in p["commands"]],[a[1:] for a in M["commands_for"]("x")])
        raw=("".join(n+": test\n" for n in sorted([*M["CASES"],M["D3D"]]))+"\n28 tests, 0 benchmarks\n").encode()
        self.assertEqual((len(raw),M["sha"](raw)),(2177,p["historicalListing"]["stdoutSha256"]))
        for key,n in (("check_bundle",481),("check_history",14054)):
            for size in (0,n,n+1):
                with self.assertRaises(ValueError):self.P[key](bytes(size))

    def test_case_outcomes_never_export_unreviewed_text(self):
        project=self.P["case_diagnostic"]
        a,b,c=M["CASES"][:3]
        raw=f"test {a} ... FAILED\ntest {b} ... ignored\nsensitive\n".encode()
        row=project("source27",raw)
        self.assertNotIn("sensitive",json.dumps(row))
        self.assertEqual([row["cases"][k] for k in (a,b,c)],["FAILED_ROW","IGNORED_ROW","NOT_OBSERVED"])
        for bad in (raw+raw,b"test other ... ok",b"x"*65537,b"test malformed",b"test a ... ok\r"):
            with self.assertRaises(ValueError):project("source27",bad)
        with self.assertRaises(ValueError):project("d3d",raw)
        with self.assertRaises(ValueError):project("foreign",raw)

    def test_pending_roots_require_exact_runtime_job_and_results(self):
        F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))
        L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))
        expected={**F["DIRECT_PINS"],"ucrtbase.dll":L["policy"]()["expectedExistingSystemHost"]}
        pins={n:dict(size=p["size"],sha256=p["sha256"],identitySha256="a"*64) for n,p in expected.items()}
        runtime=dict(schema=1,scope="OWNED_SOURCE_ROOT_RELEVANT_SYSTEM_MODULES_ONLY",
                     rootIdentitySha256=M["sha"](M["canonical"]([123,"123456"])),
                     rows=[dict(relative=n,**pins[n]) for n in sorted(pins)],completeRelevantSubsetObserved=True,
                     completeModuleInventoryClaimed=False,candidateLoaded=False,runtimeTrustAuthorized=False)
        check=self.P["check_observed_root"]
        for role,names in self.P["BODIES"].items():
            text="".join(f"test {n} ... ok\n" for n in names)
            text+=f"test result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.1s\n"
            obs=dict(stdout=text,stdoutSha256=M["sha"](text.encode()),stdoutBytes=len(text.encode()),
                     stderrSha256=M["sha"](b""),stderrBytes=0,rootPid=123,rootCreation="123456",rootExitCode=0,
                     jobTotalProcesses=1,jobActiveProcesses=0,stdoutEof=True,stderrEof=True,
                     naturalDrain=True,forcedTermination=False)
            row=check(role,obs,runtime,pins)
            self.assertIs(row["externalCallerVerified"],False)
            self.assertEqual(row["diagnostic"]["cases"],dict.fromkeys(names,"OK_ROW"))
            for key,value in dict(rootExitCode=False,jobTotalProcesses=2,jobActiveProcesses=1,stdoutEof=False,
                                  stderrEof=False,naturalDrain=False,forcedTermination=True,stderrBytes=1,
                                  stdoutSha256="b"*64,rootPid=124).items():
                with self.assertRaises(ValueError):check(role,{**obs,key:value},runtime,pins)
            for bad in (text.replace(" ... ok"," ... FAILED",1),text.split("\n",1)[1],text.replace("\n","\r")):
                with self.assertRaises(ValueError):
                    check(role,dict(obs,stdout=bad,stdoutBytes=len(bad),stdoutSha256=M["sha"](bad.encode())),runtime,pins)
            with self.assertRaises(ValueError):check(role,obs,runtime,{})
            with self.assertRaises(ValueError):check(role,obs,dict(runtime,candidateLoaded=True),pins)

class ListingOnlyTests(unittest.TestCase):
    def setUp(self):
        self.L=runpy.run_path(str(HERE/"windows-0111-listing-only.py"))
        self.env={k:"false" for k in self.L["OTHERS"]}
        self.env.update(RF_SOURCE_LISTING_ONLY_0111="true",RF_STANDARD_USER_NATIVE_0111="true",
                        RF_PRODUCT_MANAGED_LINK_PROBE_0111="off")

    def test_exclusive_dispatch_and_early_return(self):
        selected=self.L["selected"]
        self.assertFalse(selected({}))
        self.assertTrue(selected(self.env))
        for key in self.L["OTHERS"]:
            with self.assertRaises(ValueError):selected({**self.env,key:"true"})
            with self.assertRaises(ValueError):selected({k:v for k,v in self.env.items() if k!=key})
        for change in ({"RF_STANDARD_USER_NATIVE_0111":"false"},{"RF_PRODUCT_MANAGED_LINK_PROBE_0111":"fixture"},
                       {"RF_PRODUCT_LINK_JOB_POLICY_JSON":"{}"},{"RF_SOURCE_LISTING_ONLY_0111":"1"}):
            with self.assertRaises(ValueError):selected({**self.env,**change})
        code=(HERE/"observe-windows-0111-producer.py").read_text(encoding="utf8")
        start=code.index('source_first_lease=source_first["run_source_first"]')
        stop=code.index('return inventory["observe"]',start)
        self.assertLess(stop,code.index('stage = "same-source-cli"',start))
        w=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("default: false",w.split("      observe_0111_source_listing_only:",1)[1].split("      observe_0111_standard_user_native:",1)[0])
        self.assertEqual(w.count("/source-listing-only.json"),1)
        self.assertIn("inputs.observe_0111_source_listing_only && steps.observe.outputs.listing_evidence_ready == 'true'",w)
        self.assertIn("Listing only excludes full native and product replay",w)

    def test_no_other_command_or_stale_lease(self):
        from unittest.mock import Mock,patch
        work=Path("C:/work");exe=work/"source-native-tests/test.exe"
        listing,source,warp=M["commands_for"](exe)
        D={"M":M,"validate_source_first_receipt":Mock()}
        receipt={"schema":2};lease=Mock();lease.verify.return_value=(work/"cargo/test.exe",receipt,[])
        context=(lease,{"currentSameRun":{}})
        with patch.dict(os.environ,self.env):
            call=self.L["check_route"]
            call(D,listing,exe,work,receipt,90,None,context)
            for cmd,t,observer,c in ((source,180,lambda:None,context),(warp,120,lambda:None,context),
                                    (source,90,None,context),(warp,90,None,context),(listing[:-1],90,None,context),
                                    (listing+["other"],90,None,context),(listing,90,None,None),(listing,91,None,context)):
                with self.assertRaises(ValueError):call(D,cmd,exe,work,receipt,t,observer,c)
            with self.assertRaises(ValueError):call(D,listing,exe,work,{},90,None,context)

    def test_mapping_never_grants_execution(self):
        from unittest.mock import patch,Mock
        Q=self.L["load"]("source-listing-mapping")
        imports,pins,direct=Q["inventory"]()
        self.assertEqual((len(imports),len(pins),len(direct)),(47,70,36))
        env=dict(self.env,RF_SOURCE_MAPPING_ONLY_0111="true")
        self.assertFalse(Q["selected"](self.env))
        self.assertTrue(Q["selected"](env))
        for bad in ({"RF_SOURCE_MAPPING_ONLY_0111":"1"},{"RF_SOURCE_LISTING_ONLY_0111":"false"},
                    {"RF_FULL_NATIVE_REQUEST_0111":"true"},{"RF_SOURCE_COMPILE_DIAGNOSTIC_0111":"true"}):
            with self.assertRaises(ValueError):Q["selected"]({**env,**bad})
        exe=Path("work/source-native-tests/test.exe")
        listing,body,warp=M["commands_for"](exe)
        lease=Mock();lease.verify.return_value=(Path("work/cargo/test.exe"),{},imports)
        context=(lease,{},{});D=dict(M=M,validate_source_first_receipt=Mock())
        with patch.dict(os.environ,env):
            for cmd in (body,warp,listing[:-1],listing+["--ignored"]):
                with self.assertRaises(ValueError):self.L["check_route"](D,cmd,exe,Path("work"),{},90,None,context)
            self.L["check_route"](D,listing,exe,Path("work"),{},90,None,context)
        workflow=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("default: false",workflow.split("      observe_0111_source_mapping_only:",1)[1].split("      observe_0111_source_listing_only:",1)[0])
        self.assertIn("Mapping requires listing only",workflow)

    def test_mapping_projection(self):
        Q=self.L["load"]("source-listing-mapping")
        known={"system/a.dll":1,"system/b.dll":2}
        ix,unknown=Q["project"](["exe","system/b.dll","private/a.dll"],"exe",known)
        self.assertEqual(ix,[2])
        self.assertEqual(unknown,[Q["digest"]("private/a.dll")])
        for paths in ([],["system/a.dll"],["exe","exe"],["exe","a","a"],["exe"]+list(range(256))):
            with self.assertRaises(ValueError):Q["project"](paths,"exe",known)

    @unittest.skipUnless(os.name=="nt","Windows process APIs")
    def test_current_python_mapping_api_only(self):
        Q=self.L["load"]("source-listing-mapping")
        R=Q["load"]("restricted-access-observation")
        api=R["APIs"]()
        self.assertEqual(set(Q["token"](api,api.process())),{"identitySha256","adminEnabled","elevated"})
        with api.held(api.system_root()/"kernel32.dll",False) as held:
            self.assertIn(Q["final"](api,held[0]),Q["sampler"](R["api"])(api.process()))

    def test_bounded_receipt_only(self):
        identity={"runId":123,"runAttempt":1}
        row={"schema":1,"scope":self.L["SCOPE"],**identity,"status":"NONPASS","failedStage":"listing",
             "testBodiesExecuted":False,"productBuildAuthorized":False,"candidateDllLoaded":False,
             "foreignExecuted":False,"releaseAuthorized":False,"externalCallerVerified":False,
             "testExe":{"bytes":8,"sha256":"b"*64},"sourceFirstSha256":"a"*64,
             "listingDiagnostic":{"checkpoint":"capture","reason":"stdout-limit","capture":{}}}
        validate=self.L["validate"]
        validate(row,identity,M)
        for change in ({"runAttempt":True},{"foreignExecuted":True},{"releaseAuthorized":True},
                       {"path":"private"},{"listingDiagnostic":{"reason":"private"}},{"testExe":{"bytes":1}}):
            with self.assertRaises((ValueError,KeyError)):validate({**row,**change},identity,M)
        row.pop("listingDiagnostic")
        capture={"stdoutSha256":"a"*64,"stdoutBytes":2177,"stderrSha256":M["sha"](b""),"stderrBytes":0,
                 "rootPid":1,"rootCreation":"1","rootExitCode":0,"jobTotalProcesses":1,"jobActiveProcesses":0,
                 "stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False,
                 "status":"SOURCE_OWNED_CAPTURE_PENDING_EXTERNAL_CALLER"}
        row.update(status="ACTUAL_SOURCE_LISTING_ONLY_REVIEW_REQUIRED",failedStage=None,listing=capture,
                   reviewedCount=28,inventorySha256=M["sha"](M["canonical"]([*M["CASES"],M["D3D"]])))
        validate(row,identity,M)
        for change in ({"jobTotalProcesses":2},{"stdoutBytes":65537},{"stdout":"private"},{"naturalDrain":False}):
            with self.assertRaises(ValueError):validate({**row,"listing":{**capture,**change}},identity,M)

        from unittest.mock import patch
        Q=self.L["load"]("source-listing-mapping")
        probe=Q["Probe"].__new__(Q["Probe"])
        probe.required=set(range(70));probe.image="exe";probe.known={str(i):i for i in range(70)}
        probe.subject=Q["digest"]([1,"1"]);probe.samples=0;probe.best=[];probe.unknown=set()
        probe.ids=[Q["digest"](i) for i in range(70)]
        probe.token=dict(identitySha256="a"*64,elevated=True,adminEnabled=True)
        probe.read=lambda process:["exe",*probe.known]
        probe.sample(None,1,"1")
        detail=probe.finish(capture)
        with self.assertRaises(ValueError):validate(dict(row,mapping=detail),identity,M)
        with patch.dict(os.environ,dict(self.env,RF_SOURCE_MAPPING_ONLY_0111="true")):
            validate(dict(row,mapping=detail),identity,M)
            with self.assertRaises(ValueError):validate(row,identity,M)
            for bad in (dict(standardUserVerified=True),dict(testExecutionAuthorized=True),dict(runtimeTrustAuthorized=True),
                        dict(mappedIndexes=[True]),dict(rootIdentitySha256="b"*64),dict(attempts=513),
                        dict(unknownPathDigests=["private"]),dict(unknownPathDigests=["a"*64]),dict(extra="private")):
                with self.assertRaises(ValueError):validate(dict(row,mapping={**detail,**bad}),identity,M)
            probe.read=lambda process:["exe","transient"]
            probe.sample(None,1,"1")
            probe.read=lambda process:["exe",*probe.known]
            probe.sample(None,1,"1")
            self.assertEqual(probe.finish(capture)["unknownPathDigests"],[Q["digest"]("transient")])
            probe.best=[];probe.unknown=set()
            failed=probe.finish(capture)
            _,pins,direct=Q["inventory"]()
            failed["missingRequiredIndexes"]=[i for i,n in enumerate(sorted(pins)) if n in direct|{"ucrtbase.dll"}]
            with self.assertRaises(ValueError):validate(dict(row,mapping=failed),identity,M)
            partial=dict(row,mapping=failed,status="NONPASS",failedStage="mapping")
            partial.pop("reviewedCount");partial.pop("inventorySha256")
            validate(partial,identity,M)

class SameRunTests(unittest.TestCase):
    def test_source_test_environment_uses_producer_snapshot(self):
        from unittest.mock import patch
        root=Path("C:/Windows");work=Path("C:/job/source-native-tests")
        with patch.dict(os.environ,SYSTEMROOT=str(root)):
            env=dict(os.environ,CARGO_HOME="unused")
            self.assertEqual(M["source_test_environment"](env,work),
                {"SystemRoot":str(root),"WINDIR":str(root),"PATH":str(root/"System32"),
                 "USERPROFILE":str(work/"profile"),"TEMP":str(work/"temp"),"TMP":str(work/"temp")})
            for bad in ({},{"SystemRoot":str(root)},dict(env,SystemRoot=str(root)),
                        dict(env,SYSTEMROOT=""),dict(env,SYSTEMROOT="C:/other")):
                with self.assertRaises(ValueError):M["source_test_environment"](bad,work)

    @unittest.skipUnless(os.name=="nt" and os.getenv("NSH_REPLAY_53133961151"),"requires retained Windows ZIPs")
    def test_retained_admission_to_listing_boundary(self):
        # Offline replay only. The original handles and raw executable were not retained.
        import sys,zipfile
        from unittest.mock import Mock,patch
        def artifact(name,digest):
            path=Path(os.environ["NSH_REPLAY_53133961151"])/(name+".zip")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),digest)
            return zipfile.ZipFile(path)
        with artifact("18402419263","3657c3b68b3a07d172120e427bad773cb7a869fbdf2e977da7b32f663cf5fbb3") as z:
            receipt=json.loads(z.read("standard-source-first.json"))
        with artifact("18403158203","febe1cb549bcc5d0580ed63ff6df965aa48cac9e810dfaf664c817d4635c9539") as z:
            plan=json.loads(z.read("standard-user-native-plan.json"))
            failure=json.loads(z.read("standard-user-source-evidence.json"))
        self.assertEqual(failure["failedStage"],"source-test-executable-admission")
        self.assertEqual(failure["planSha256"],M["sha"](M["canonical"](plan)))
        D=runpy.run_path(str(HERE/"windows-0111-source-compile-diagnostic.py"))
        D["validate_source_first_receipt"](receipt,plan)
        A=runpy.run_path(str(HERE/"windows-0111-source-import-exact-acceptance.py"))
        r=receipt["postCompileProgress"]
        imports=A["validate_current"](r["peDescriptorDiagnostic"],r["peThunkProof"],r["exactImportObservation"],receipt["compile"]["actualTestExe"]["sha256"])
        policy=runpy.run_path(str(HERE/"windows-0111-standard-user-native-plan.py"))["standard_source_policy"]()
        self.assertEqual((len(imports),len(policy["sourceExeAllowedImports"])),(47,81))
        real_run=runpy.run_path
        capture=Mock(side_effect=ValueError("stop before launch"))
        def modules(path):
            if path.endswith("windows-0111-owned-source-runtime.py"):return {"capture_source_runtime_proof":capture}
            if path.endswith("windows-0111-source-import-exact-acceptance.py"):
                return dict(A,current_details=lambda *args:(None,None,None,imports))
            if path.endswith("windows-0111-standard-user-native-runtime.py"):
                return dict(real_run(path),require_admission=lambda:None)
            return real_run(path)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();target=root/"cargo";target.mkdir()
            exe=target/"fixture.exe";exe.write_bytes(b"inert fixture")
            lease=Mock();sample=copy.deepcopy(receipt)
            sample["compile"]["actualTestExe"]=M["file_meta"](exe)
            lease.verify.return_value=(exe,sample,imports)
            tool=M["file_meta"](Path(sys.executable))["sha256"]
            policy.update(cargoSha256=tool,pythonSha256=tool,linkerSha256=tool)
            # Substitute only the synthetic receipt at the entry point after
            # independently validating the original receipt and projection.
            def replay(path):
                if path.endswith("windows-0111-source-compile-diagnostic.py"):
                    return {"validate_source_first_receipt":lambda row,p:D["validate_source_first_receipt"](receipt,p)}
                return modules(path)
            call=M["source_capture_commands"]
            with patch.dict(call.__globals__,require_standard_source_policy=lambda *a:None),patch("shutil.which",return_value=sys.executable),patch("runpy.run_path",side_effect=replay):
                for label,env,stage,checkpoint in (
                    ("missing",{"PATH":""},"source-test-executable-admission","environment"),
                    ("snapshot",dict(os.environ),"source-test-listing",None)):
                    work=root/label;work.mkdir()
                    with self.assertRaises(M["SourceStageFailure"]) as caught:
                        call(policy,plan["currentSameRun"]["candidatePlan"],root,target,work,env,{"link.exe":sys.executable},standard=True,precompiled=lease,full_plan=plan)
                    self.assertEqual((caught.exception.stage,caught.exception.checkpoint),(stage,checkpoint))
            capture.assert_called_once()
            argv,cwd,child=capture.call_args.args
            self.assertEqual(argv,[str(cwd/exe.name),"--list","--exact",*M["CASES"],M["D3D"]])
            self.assertEqual(child,M["source_test_environment"](dict(os.environ),cwd))

    def test_exact_filtered_listing(self):
        names=(*M["CASES"],M["D3D"])
        listing,source,warp=M["commands_for"]("fixture.exe")
        self.assertEqual(listing,["fixture.exe","--list","--exact",*names])
        self.assertEqual(source,["fixture.exe","--exact","--test-threads=1",*M["CASES"]])
        self.assertEqual(warp,["fixture.exe",M["D3D"],"--exact","--ignored","--test-threads=1"])
        rows=[name+": test\n" for name in names]
        text="".join(rows)+"\n28 tests, 0 benchmarks\n"
        for ending,style in (("\n","lf"),("\r\n","crlf")):
            detail={}
            M["verify_listing"](text.replace("\n",ending),detail)
            self.assertEqual(detail,{"missing":[],"lineEndings":style})
        for bad,reason in ((text.replace("\n","\r\n",1),"line endings"),(text.replace("\n","\r",1),"line endings"),
                           (rows[0]+text,"duplicate"),("other: test\n"+text,"unknown"),("invalid!\n"+text,"malformed"),
                           (text.replace("28 tests","29 tests"),"count"),(text+"noise","summary")):
            with self.assertRaisesRegex(ValueError,"listing "+reason):M["verify_listing"](bad)
        for name,row in zip(names,rows):
            detail={}
            with self.assertRaisesRegex(ValueError,"listing missing"):M["verify_listing"](text.replace(row,""),detail)
            self.assertEqual(detail["missing"],[name])

    def test_listing_failure_scope_and_raw_digest(self):
        from unittest.mock import patch
        text="".join(n+": test\r\n" for n in (*M["CASES"],M["D3D"]))+"\r\n28 tests, 0 benchmarks\r\n"
        obs={"stdout":text,"stdoutSha256":M["sha"](text.encode()),"stdoutBytes":len(text.encode()),"stderrSha256":M["sha"](b""),"stderrBytes":0,"rootPid":123,"rootCreation":"123456","rootExitCode":0,"jobTotalProcesses":1,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False}
        def invoke(result,progress):
            def capture(*args,**kw):
                if isinstance(result,Exception):raise result
                return result
            with patch.object(runpy,"run_path",return_value={"capture_source_runtime_proof":capture}):
                return M["capture_listing"]([],None,{},None,progress)
        progress={}
        receipt=invoke(obs,progress)
        self.assertEqual(progress,{})
        self.assertEqual(receipt["stdoutSha256"],obs["stdoutSha256"])
        self.assertNotIn("stdout",receipt)
        bad="private: test\r\n"+text
        for result,checkpoint,reason in (
            (ValueError("native regression stdout oversized"),"capture","stdout-limit"),
            (OSError("private"),"capture","os-error"),
            (dict(obs,jobTotalProcesses=2),"ownership","process-count"),
            (dict(obs,stdoutSha256="0"*64),"ownership","stdout-identity"),
            (dict(obs,stdout=bad,stdoutBytes=len(bad),stdoutSha256=M["sha"](bad.encode())),"inventory","unknown")):
            progress={}
            with self.assertRaises((OSError,ValueError)):invoke(result,progress)
            d=progress["listingDiagnostic"]
            self.assertEqual((d["checkpoint"],d["reason"]),(checkpoint,reason))
            self.assertNotIn("private",json.dumps(M["listing_failure"](d)))
            for change in ({"reason":"private"},{"missing":["private"]},{"capture":{"stdout":"private"}}):
                with self.assertRaises(ValueError):M["listing_failure"]({**d,**change})

    def synthetic(self):
        r=V6["synthetic_v6"]();r["schema"]="nsh-windows-0111-producer-observation-v6"
        access=r["restrictedAccessObservation"]["receipt"]
        r["restrictedAccessObservation"]["receipt"]={"access":access,"stageParents":V6["synthetic_parents"](access)}
        return r
    def test_historical_graph_synthetic_v6_stays_blocked(self):
        r=self.synthetic();plan=M["build_same_run_plan"](r,GRAPH)
        self.assertEqual(plan["status"],"PLAN_ONLY_NOT_ADMITTED")
        self.assertEqual(plan["graph"]["registryArchiveCount"],431);self.assertEqual(plan["graph"]["workspaceCount"],10)
        self.assertFalse(plan["nativeLoadAuthorized"]);self.assertFalse(plan["releaseAuthorized"]);self.assertFalse(plan["retentionAuthorized"])
        self.assertEqual(plan["sourceTestCount"],27);self.assertEqual(plan["d3dFixtureCount"],1);self.assertEqual(plan["foreignCount"],3)
        self.assertIn("DIRECT_FH4_CAUSAL_PROOF",plan["nativeAdmissionBlockers"])
        self.assertIn("LINKED_MATERIAL_OBSERVATION",plan["nativeAdmissionBlockers"])
        self.assertIn("SAME_RUN_READONLY_STAGE",plan["nativeAdmissionBlockers"])
        self.assertEqual(plan["dll"]["sha256"],r["dllSha256"])
    def test_same_run_crossproof_negatives(self):
        for mut in (lambda r:r.update(dllSha256="0"*64),lambda r:r["stagedCandidate"].update(sha256="0"*64),lambda r:r["cli"].update(version="nsh 0.11.1 (0000000)"),lambda r:r["foreignAbi"].update({"test-desktop-embed.py":"PASS"}),lambda r:r.update(releaseAuthorized=True),lambda r:r.update(cargoReviewSha256="0"*64),lambda r:r["fixtureBundles"].pop("d3d11")):
            r=self.synthetic();mut(r)
            with self.assertRaises((ValueError,KeyError)):M["build_same_run_plan"](r,GRAPH)
        with self.assertRaises(ValueError):M["build_same_run_plan"](self.synthetic(),GRAPH+b" ")
    def test_actual_signer_chain_is_exact_policy_observation_not_approval(self):
        r=self.synthetic();h=r["heldSignatureObservation"]["receipt"];s=h["signature"]
        trust={"runtimeSha256":h["runtimeSha256"],"runtimeSize":h["runtimeSize"],"signerDerSha256":[x["derSha256"] for x in s["signer"]["certs"]],"timestampDerSha256":[[x["derSha256"] for x in y["certs"]] for y in s["counterSigners"]],"subjectMode":s["subjectMode"]}
        self.assertEqual(M["validate_runtime_owner_policy"]({"runtimeTrust":trust},r),trust)
        bad=copy.deepcopy(trust);bad["signerDerSha256"][-1]="0"*64
        with self.assertRaises(ValueError):M["validate_runtime_owner_policy"]({"runtimeTrust":bad},r)
        bad=copy.deepcopy(r);bad["heldSignatureObservation"]["receipt"]["signature"]["signer"]["policyError"]=1
        with self.assertRaises(ValueError):M["validate_runtime_owner_policy"]({"runtimeTrust":trust},bad)
    def artifact(self,root,target):
        exe=target/M["TARGET"]/"release/deps/nsh_platform_windows-0123456789abcdef.exe"
        row={"reason":"compiler-artifact","manifest_path":str(root/"crates/nsh-platform-windows/Cargo.toml"),"executable":str(exe),"package_id":"path+"+(root/"crates/nsh-platform-windows").as_uri()+"#nsh-platform-windows@0.11.1","target":{"name":"nsh_platform_windows","kind":["lib"],"src_path":str(root/"crates/nsh-platform-windows/src/lib.rs")},"profile":{"test":True}}
        return row,exe
    def test_compile_artifact_only_exact_unique_source_exe(self):
        root=Path(r"C:\source");target=Path(r"C:\work\cargo");row,exe=self.artifact(root,target);end={"reason":"build-finished","success":True}
        raw=lambda rows:b"".join(M["canonical"](r) for r in rows)
        self.assertEqual(M["parse_cargo_test_artifact"](raw([row,end]),root,target),exe)
        short={**row,"package_id":"path+"+(root/"crates/nsh-platform-windows").as_uri()+"#0.11.1"}
        self.assertEqual(M["parse_cargo_test_artifact"](raw([short,end]),root,target),exe)
        for bad in ("path+file:///foreign#nsh-platform-windows@0.11.1",short["package_id"].replace("#0.11.1","#0.11.2"),short["package_id"].replace("#0.11.1","#other@0.11.1")):
            with self.assertRaises(ValueError):M["parse_cargo_test_artifact"](raw([{**row,"package_id":bad},end]),root,target)
        for rows in ([row,row,end],[row,dict(end,success=False)],[dict(row,executable=r"C:\outside.exe"),end],[dict(row,profile={"test":False}),end],[row]):
            with self.assertRaises(ValueError):M["parse_cargo_test_artifact"](raw(rows),root,target)
    def test_source_exe_import_not_candidate(self):
        def make(name,delay=False,dll=False):
            raw=bytearray(1024);raw[:2]=b"MZ";struct.pack_into("<I",raw,0x3c,0x80);raw[0x80:0x84]=b"PE\0\0"
            struct.pack_into("<HHIIIHH",raw,0x84,0x8664,1,0,0,0,240,0x2000 if dll else 2)
            opt=0x98;struct.pack_into("<H",raw,opt,0x20b);struct.pack_into("<I",raw,opt+108,16);struct.pack_into("<II",raw,opt+120,0x1000,40)
            if delay:struct.pack_into("<II",raw,opt+112+13*8,0x1000,32)
            struct.pack_into("<IIII",raw,opt+240+8,0x200,0x1000,0x200,0x200)
            struct.pack_into("<IIIII",raw,0x200,0,0,0,0x1080,0)
            raw[0x280:0x280+len(name)+1]=name+b"\0";return bytes(raw)
        self.assertEqual(M["source_exe_imports"](make(b"KERNEL32.dll")),["kernel32.dll"])
        for b in (make(b"nsh_platform_windows.dll"),make(b"kernel32.dll",delay=True),make(b"kernel32.dll",dll=True)):
            with self.assertRaises(ValueError):M["source_exe_imports"](b)
    def test_exact_source_and_job_result(self):
        cases=M["CASES"];text="\n".join(f"test {n} ... ok" for n in cases)+"\ntest result: ok. 27 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 1.00s\n"
        self.assertEqual(M["verify_source_results"](text,cases)["passed"],27)
        with self.assertRaises(ValueError):M["verify_source_results"](text.replace("27 passed","26 passed"),cases)
        with self.assertRaises(ValueError):M["verify_source_results"](text+"test unexpected ... ok\n",cases)
        obs={"stdout":text,"stdoutSha256":M["sha"](text.encode()),"stdoutBytes":len(text.encode()),"stderrSha256":M["sha"](b""),"stderrBytes":0,"rootPid":123,"rootCreation":"123456","rootExitCode":0,"jobTotalProcesses":1,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False}
        self.assertNotIn("stdout",M["validate_owned_capture"](obs,single=True))
        for k,v in (("jobTotalProcesses",2),("jobActiveProcesses",1),("stderrBytes",1),("forcedTermination",True),("rootExitCode",1)):
            with self.assertRaises(ValueError):M["validate_owned_capture"](dict(obs,**{k:v}),single=True)
    def test_all_actual_entries_hardblocked_before_input_callbacks(self):
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["require_native_admission"](None,None)
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["require_retention_admission"](None,None)
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["compile_source_child"](*(None,)*6)
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["hosted_d3d_capability_child"](None,None)
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["make_foreign_stage"](None,None,None)
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["run_same_run_native"](None,None,None,root=None,work=None,target=None,dll=None,staged=None,cli=None,bundles=None,env=None,tool_paths=None)
if __name__=="__main__":unittest.main()
