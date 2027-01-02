from pathlib import Path
import ast,contextlib,hashlib,inspect,json,runpy,struct,tempfile,unittest,copy
from unittest.mock import patch
H=Path(__file__).resolve().parent
D=runpy.run_path(str(H/"windows-0111-source-compile-diagnostic.py"))
M=D["M"];O=D["O"]
class Tests(unittest.TestCase):
    def test_inactive_and_exclusive(self):
        p=D["policy"]();env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":O["REPO"],"GITHUB_REF":O["COMBINED_REF"],"GITHUB_WORKFLOW_REF":O["REPO"]+"/"+O["WORKFLOW"]+"@"+O["COMBINED_REF"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"123",D["MODE"]:"true"}
        with patch.dict(D["require_admission"].__globals__,{"POLICY_SHA256":None}):
            with self.assertRaises(ValueError):D["require_admission"](env)
        with patch.dict(D["require_admission"].__globals__,{"POLICY_SHA256":D["sha"](D["canonical"](p))}):
            self.assertEqual(D["require_admission"](env),p)
            for k in D["OTHERS"]:
                for v in ("true","invalid"):
                    with self.assertRaises(ValueError):D["require_admission"](env|{k:v})
            for k in ("GITHUB_REF","GITHUB_EVENT_NAME","GITHUB_RUN_ATTEMPT","GITHUB_SHA","RUNNER_ENVIRONMENT"):
                with self.assertRaises(ValueError):D["require_admission"](env|{k:"invalid"})
        with self.assertRaises(ValueError):O["dispatch_options"]({D["MODE"]:"true"})
    def test_descriptor_activation_exact_isolated_only(self):
        self.assertEqual(D["POLICY_SHA256"],D["sha"](D["canonical"](D["policy"]())))
        D["require_source_first_pins"](D["source_first_policy"]())
        with patch.dict(D["require_source_first_pins"].__globals__,{"SOURCE_FIRST_POLICY_SHA256":None}),self.assertRaises(ValueError):D["require_source_first_pins"](D["source_first_policy"]())
        with self.assertRaises(ValueError):D["require_source_first_admission"]({"RF_STANDARD_USER_NATIVE_0111":"true"})
    def test_command_scope(self):
        p=D["policy"]()
        self.assertEqual(p["command"],["test","--locked","--offline","--release","--target","x86_64-pc-windows-msvc","-p","nsh-platform-windows","--lib","--no-default-features","--features",M["FEATURES"],"--no-run","--message-format=json"])
        self.assertEqual((p["coldOwnedJobSeconds"],p["cargoChildSeconds"]),(3600,3500))
        self.assertEqual(set(p["toolPins"]),{"cargoActual","cargoProxy","python","rustc","cl.exe","dumpbin.exe","link.exe"})
        self.assertTrue(all(p[k] is False for k in ("productBuildAuthorized","nativeLoadAuthorized","testExecutionAuthorized","releaseAuthorized")))
        self.assertEqual(p["peDescriptorDiagnostic"],{"schema":1,"maxDescriptors":512,"maxNameBytes":250,"knownVocabularySha256":D["sha"](D["canonical"](D["N"]["native_policy"]()["sourceExeAllowedImports"])),"invalidCandidateDuplicateRemainNonpass":True,"rawUnknownNamesExported":False})
    def test_message_redaction(self):
        secret=r"C:\Users\Secret\private-token"
        raw=D["canonical"]({"reason":"compiler-message","message":{"level":"error","code":{"code":"E0599"},"message":secret,"rendered":secret}})+D["canonical"]({"reason":"build-finished","success":False})+b"bad\n"
        a=D["cargo_messages"](raw,True)
        self.assertEqual(a["errorRows"],[{"level":"error","rustCode":"E0599","messageSha256":D["sha"](secret.encode()),"messageBytes":len(secret.encode())}]);self.assertEqual(a["buildFinished"],[False]);self.assertEqual(a["malformedLines"],1)
        self.assertNotIn(b"Secret",D["canonical"](a));self.assertEqual(D["finite_stderr"]((secret+" LNK1120 C1234 E0599").encode()),{"codes":["C1234","E0599","LNK1120"],"truncated":False})
    def test_stream_bound(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td).resolve()/"log"
            a,b=D["file_summary"](path,3);D["validate_stream"](a,3);self.assertEqual(b,b"")
            path.write_bytes(b"abcdef");a,b=D["file_summary"](path,3);D["validate_stream"](a,3);self.assertEqual(b,b"abc");self.assertFalse(a["full"])
            with self.assertRaises(ValueError):D["validate_stream"](a|{"full":True},3)
    def test_child_receipt(self):
        def stream(raw):return {"present":True,"full":True,"bytes":len(raw),"capturedBytes":len(raw),"sha256":D["sha"](raw)}
        raw=D["canonical"]({"reason":"build-finished","success":True})
        row={"cargoExit":0,"childBoundary":"test-executable-observed","actualTestExe":{"sha256":"a"*64,"bytes":500},"cargoJson":stream(raw),"cargoStderr":stream(b""),"cargoMessages":D["cargo_messages"](raw,True),"stderrDiagnostic":D["finite_stderr"](b"")}
        self.assertEqual(D["validate_child"](row),row)
        for update in ({"cargoExit":False},{"cargoExit":101},{"actualTestExe":None},{"untrustedPath":"C:\\Private"}):
            with self.assertRaises(ValueError):D["validate_child"](row|update)
        bad=copy.deepcopy(row);bad["cargoMessages"]["buildFinished"]=[False]
        with self.assertRaises(ValueError):D["validate_child"](bad)
    def test_capture(self):
        body=b"{}\n";row={"rootExitCode":2,"rootIdentitySha256":"b"*64,"jobAssigned":True,"jobTotalProcesses":5,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False,"postCleanupActiveProcesses":None,"postCleanupTotalProcesses":None,"failedStage":None,"stdoutBytes":len(body),"stdoutSha256":D["sha"](body),"stderrBytes":0,"stderrSha256":D["sha"](b"")}
        self.assertEqual(D["validate_capture"](row,body),row)
        for update in ({"rootExitCode":None},{"jobActiveProcesses":1},{"forcedTermination":True},{"stdoutSha256":"a"*64},{"stderrEof":False}):
            with self.assertRaises(ValueError):D["validate_capture"](row|update,body)
    def test_post_job_readback_absent_or_invalid(self):
        raw=D["canonical"]({"reason":"compiler-message","message":{"level":"error","code":{"code":"E0599"},"message":"private path"}})
        with tempfile.TemporaryDirectory() as td:
            work=Path(td).resolve(); stage=work/"source-native-compile";stage.mkdir();(stage/"cargo-json.log").write_bytes(raw);(stage/"cargo-stderr.log").write_bytes(b"LNK1120")
            for body in (b"",b"not-json"):
                row={"rootExitCode":2,"rootIdentitySha256":"b"*64,"jobAssigned":True,"jobTotalProcesses":5,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False,"postCleanupActiveProcesses":None,"postCleanupTotalProcesses":None,"failedStage":None,"stdoutBytes":len(body),"stdoutSha256":D["sha"](body),"stderrBytes":0,"stderrSha256":D["sha"](b"")}
                result,compile=D["post_job_readback"](row,body,work)
                self.assertIsNone(compile);self.assertEqual(result["drain"],"NATURAL");self.assertEqual(result["childResultStatus"],"INVALID" if body else "ABSENT")
                self.assertEqual(result["streams"]["cargoMessages"]["errorRows"][0]["rustCode"],"E0599");self.assertNotIn(b"private path",D["canonical"](result))
                failed=row|{"naturalDrain":False,"jobActiveProcesses":1,"failedStage":"deadline"}
                with patch.dict(D["post_job_readback"].__globals__,{"file_summary":lambda *a: self.fail("live readback")}):
                    result,compile=D["post_job_readback"](failed,body,work);self.assertIsNone(result["streams"]);self.assertIsNone(compile)
                result,compile=D["post_job_readback"](failed|{"forcedTermination":True,"postCleanupActiveProcesses":0,"postCleanupTotalProcesses":5},body,work)
                self.assertEqual(result["drain"],"CONTROLLED_FAILURE_CLEANUP");self.assertIsNone(compile);self.assertEqual(result["streams"]["cargoStderr"]["sha256"],D["sha"](b"LNK1120"))
    def test_variant_cargo_canonical_basename(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();lower=root/"cargo.exe";lower.write_bytes(b"not executable; path fixture only")
            pin=M["file_meta"](lower)
            if D["os"].name=="nt":
                with patch.dict(D["os"].environ,{"PATHEXT":".COM;.EXE","NoDefaultCurrentDirectoryInExePath":"1"}):
                    found=Path(D["shutil"].which("cargo",path=str(root)))
                self.assertEqual(found.name,"cargo.EXE")
                self.assertTrue(found.samefile(lower))
            else:found=lower
            actual=D["canonical_variant_cargo"](found,pin)
            self.assertEqual(actual.name,"cargo.exe");self.assertTrue(actual.samefile(found));self.assertEqual(M["file_meta"](actual),pin)
            for other in (root/"Cargo.exe",root/"cargo.ExE",root/"other.exe"):
                with self.assertRaises(ValueError):D["canonical_variant_cargo"](other,pin)
            with self.assertRaises(ValueError):D["canonical_variant_cargo"](found,pin|{"sha256":"0"*64})
    def test_variant_cargo_canonical_identity_negatives(self):
        # Explicit fake identity failures exercise impossible same-directory
        # spelling races without creating an alias or invoking any executable.
        from unittest.mock import Mock
        original=Mock(name="original");original.name="cargo.EXE"
        canonical_path=Mock(name="canonical");canonical_path.name="cargo.exe"
        original.with_name.return_value=canonical_path;original.resolve.return_value=canonical_path
        original.samefile.return_value=True;canonical_path.samefile.return_value=True
        pin={"sha256":"a"*64,"bytes":7}
        g=D["canonical_variant_cargo"].__globals__
        fake=dict(M,recipe_file=lambda p:p,file_meta=lambda p:pin)
        with patch.dict(g,{"M":fake}):
            self.assertIs(D["canonical_variant_cargo"](original,pin),canonical_path)
            for actor,member,value in ((original,"samefile",False),(canonical_path,"samefile",False),(original,"resolve",Mock(name="foreign"))):
                method=getattr(actor,member);saved=method.return_value;method.return_value=value
                try:
                    with self.assertRaises(ValueError):D["canonical_variant_cargo"](original,pin)
                finally:method.return_value=saved
            fake["file_meta"]=lambda p:pin if p is original else pin|{"bytes":8}
            with self.assertRaises(ValueError):D["canonical_variant_cargo"](original,pin)
    def test_variant_child_finite_failure_only(self):
        g=D["variant_child_entry"].__globals__
        for phase in D["VARIANT_CHILD_FAILURE_STAGES"]:
            def fail(*args,standard,mark):
                self.assertTrue(standard);mark(phase);raise OSError("private path")
            with patch.dict(g,{"child":fail}):
                row,code=D["variant_child_entry"](["r","w","cargo"])
            self.assertEqual(code,2);self.assertEqual(row,D["child_failure_receipt"](phase))
            self.assertNotIn(b"private path",D["canonical"](row))
        good=({"unchanged":"normal child"},0)
        with patch.dict(g,{"child":lambda *a,**k:good}):
            self.assertIs(D["variant_child_entry"]([]),good)
        for bad in ("UNKNOWN",None,1):
            with self.assertRaises(ValueError):D["child_failure_receipt"](bad)
    def test_variant_child_failure_readback_is_not_compile(self):
        good=D["child_failure_receipt"]("VARIANT_LINEAGE")
        def observe(body,**kw):
            return {"rootExitCode":2,"rootIdentitySha256":"b"*64,"jobAssigned":True,"jobTotalProcesses":4340,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False,"postCleanupActiveProcesses":None,"postCleanupTotalProcesses":None,"failedStage":None,"stdoutBytes":len(body),"stdoutSha256":D["sha"](body),"stderrBytes":0,"stderrSha256":D["sha"](b""),**kw}
        with tempfile.TemporaryDirectory() as td:
            work=Path(td);body=D["canonical"](good)
            read,compiled=D["post_job_readback"](observe(body),body,work,variant=True)
            self.assertIsNone(compiled);self.assertEqual(read["childResultStatus"],"VARIANT_CHILD_FAILURE");self.assertEqual(read["childFailureDiagnostic"],good)
            self.assertFalse(read["streams"]["cargoJson"]["present"])
            with self.assertRaises(ValueError):D["qualify_compile"](observe(body),compiled)
            for bad in (good|{"stage":"UNKNOWN"},good|{"qualificationAuthority":0},good|{"raw":"secret"}):
                raw=D["canonical"](bad);r,c=D["post_job_readback"](observe(raw),raw,work,variant=True)
                self.assertEqual(r["childResultStatus"],"INVALID");self.assertNotIn("childFailureDiagnostic",r);self.assertIsNone(c)
            for capture,variant in ((observe(body),False),(observe(body,rootExitCode=0),True),(observe(body,stderrBytes=1,stderrSha256=D["sha"](b"x")),True)):
                r,c=D["post_job_readback"](capture,body,work,variant=variant)
                self.assertEqual(r["childResultStatus"],"INVALID");self.assertIsNone(c)
    def test_actual_historic_compile_not_postflight_pass(self):
        raw=(H/"windows-0111-source-compile-actual-nonpass-52837969183.json").read_bytes()
        self.assertEqual(D["sha"](raw),"06f0a169b691fa546c97998b55c12022ee0426d9f4431d3428ce86850bb1fec0")
        row=M["strict_json"](raw);self.assertEqual(row["status"],"NONPASS");self.assertEqual(row["pkgid"]["form"],"COMPACT_VERSION")
        child=D["validate_child"](row["compile"]);D["validate_capture"](row["capture"],D["canonical"](child));D["qualify_compile"](row["capture"],child)
        self.assertEqual(child["cargoExit"],0);self.assertEqual(row["capture"]["jobTotalProcesses"],848)
    def test_source_first_hardfalse_and_scope(self):
        p=D["source_first_policy"]();self.assertTrue(p["sameTargetOneCompile"] and p["layoutRequired"] and p["heldThroughProduct"])
        self.assertFalse(p["nativeLoadAuthorized"] or p["productBuildAuthorizedByThisGate"] or p["testExecutionAuthorizedByThisGate"])
        g=D["require_source_first_admission"].__globals__
        with patch.dict(g,{"SOURCE_FIRST_POLICY_SHA256":None}):
            with self.assertRaises(ValueError):D["require_source_first_admission"]({"RF_STANDARD_USER_NATIVE_0111":"true"})
        with patch.dict(g,{"SOURCE_FIRST_POLICY_SHA256":D["sha"](D["canonical"](p))}):
            for e in ({},{D["MODE"]:"true","RF_STANDARD_USER_NATIVE_0111":"true"},{"RF_STANDARD_USER_NATIVE_0111":"true","RF_NATIVE_0111":"true"}):
                with self.assertRaises(ValueError):D["require_source_first_admission"](e)
    def test_active_source_first_exact_layout_pure(self):
        p=D["source_first_policy"]();g=D["require_source_first_admission"].__globals__
        with tempfile.TemporaryDirectory() as td:
            env={"RF_STANDARD_USER_NATIVE_0111":"true",D["MODE"]:"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":O["REPO"],"GITHUB_REF":O["COMBINED_REF"],"GITHUB_WORKFLOW_REF":O["REPO"]+"/"+O["WORKFLOW"]+"@"+O["COMBINED_REF"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"123","RUNNER_TEMP":td}
            raw=b"synthetic exact layout bytes";step={"receiptSha256":D["sha"](raw)}
            def layout(scope,runner,current):
                self.assertEqual(scope,{"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":123});self.assertEqual(current,env)
                return raw,step
            native_value=D["N"]["native_policy"]();native=dict(D["N"],native_policy=lambda:native_value,require_admission=lambda current: self.assertEqual(current,env));real_run_path=runpy.run_path
            with patch.dict(g,{"N":native,"SOURCE_FIRST_POLICY_SHA256":D["sha"](D["canonical"](p)),"require_source_first_pins":lambda prospective:self.assertEqual(prospective,p)}),patch.object(runpy,"run_path",side_effect=lambda path:{"layout_step":layout} if str(path).endswith("windows-0111-standard-user-native-caller.py") else real_run_path(path)):
                accepted,identity,actual,external=D["require_source_first_admission"](env)
                self.assertEqual(accepted,p);self.assertEqual(actual,raw);self.assertEqual(external,step);self.assertEqual(identity["runId"],123)
                for name in D["OTHERS"]:
                    if name!="RF_STANDARD_USER_NATIVE_0111":
                        with self.assertRaises(ValueError):D["require_source_first_admission"](env|{name:"true"})
    def test_source_first_reject_ambient_wrapper_or_layout(self):
        D["reject_ambient_source_first"]({"RUSTC":"exact","CARGO_TARGET_DIR":"exact"})
        for name in ("RUSTC_WRAPPER","Rustc_Workspace_Wrapper","__CARGO_DEFAULT_LIB_METADATA","cargo_build_build_dir","CARGO_UNSTABLE_BUILD_DIR_NEW_LAYOUT"):
            with self.assertRaises(ValueError):D["reject_ambient_source_first"]({name:""})
    def test_postflight_finite_failure_stages(self):
        raw=D["canonical"]({"reason":"build-finished","success":True})
        def summary(b):return {"present":True,"full":True,"bytes":len(b),"capturedBytes":len(b),"sha256":D["sha"](b)}
        child={"actualTestExe":{"sha256":D["sha"](b"test"),"bytes":4},"cargoJson":summary(raw),"cargoStderr":summary(b""),"cargoMessages":D["cargo_messages"](raw,True),"stderrDiagnostic":D["finite_stderr"](b"")}
        g=D["final_source_postflight"].__globals__
        cases={"stream":"source-compile-retained-stream-recheck","artifact":"source-compile-artifact-reparse","hold":"source-compile-executable-hold","pe":"source-compile-executable-pe","allow":"source-compile-executable-import-policy","rehash":"source-compile-executable-rehash","release":"source-compile-executable-release","lineage":"source-compile-final-lineage"}
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();exe=root/"test.exe";exe.write_bytes(b"test")
            for key,stage in cases.items():
                def fail():raise ValueError("test PE signature" if key=="pe" else r"private path C:\Users\hidden")
                def stream(path,_cap):
                    if key=="stream":fail()
                    return (summary(raw),raw) if path.name=="cargo-json.log" else (summary(b""),b"")
                @contextlib.contextmanager
                def held(*a,**k):
                    if key=="hold":fail()
                    yield {"meta":child["actualTestExe"],"identity":(1,2,3,4,4,5),"chunks":lambda:iter((b"test",))}
                    if key=="release":fail()
                pm=dict(M,parse_cargo_test_artifact=lambda *a: fail() if key=="artifact" else exe,source_exe_imports=lambda *a,**kw:fail() if key=="pe" else ["kernel32.dll"],file_meta=lambda *a:fail() if key=="rehash" else child["actualTestExe"])
                row={"compile":child,"postCompileProgress":D["progress_template"](),"status":"NONPASS","failedStage":None}
                with patch.dict(g,{"M":pm,"file_summary":stream,"O":dict(O,attest_source_paths=lambda:fail() if key=="lineage" else None)}):
                    with self.assertRaises(ValueError) as caught:D["final_source_postflight"](row,root,root,root,None,{"held_identity":held},allowed_imports=[] if key=="allow" else ["kernel32.dll"])
                self.assertEqual(row["failedStage"],stage);self.assertEqual(row["status"],"NONPASS")
                self.assertNotIn("hidden",D["finite_failure"](caught.exception))
    def test_exact_source_first_receipt_synthetic_scope(self):
        # Actual historic compile/Job result is used only as immutable input;
        # synthetic successful postflight below is a pure validator exercise.
        row=M["strict_json"]((H/"windows-0111-source-compile-actual-nonpass-52837969183.json").read_bytes())
        pin=D["sha"](D["canonical"](D["source_first_policy"]()));progress=D["progress_template"]()
        progress={k:True for k in progress}|{"peImports":{"count":1,"canonicalSha256":D["sha"](D["canonical"](["kernel32.dll"]))},"peDescriptorDiagnostic":{"rows":[{"descriptorIndex":0,"nameBytes":12,"nameSha256":D["sha"](b"kernel32.dll"),"knownAllowedName":"kernel32.dll","classification":"KNOWN_ALLOWED","duplicateOf":None,"lookupRva":4096,"timeDateStamp":0,"forwarderChain":0,"nameRva":4352,"addressRva":4128}],"terminated":True,"firstFailure":None}}
        compile_pin=D["sha"](D["canonical"](D["policy"]()))
        row.update(scope="STANDARD_NATIVE_SOURCE_FIRST_ONLY",status="ACTUAL_SOURCE_COMPILE_ONLY_REVIEW_REQUIRED",failedStage=None,failureReason=None,policySha256=compile_pin,sourceFirstPolicySha256=pin,layoutReceiptSha256="c"*64,layoutStepSha256="d"*64,postCompileProgress=progress,liveHoldEstablishedForProduct=True)
        plan={"currentSameRun":{"exactGraphSha256":row["graphSha256"],"currentLayoutReceiptSha256":row["layoutReceiptSha256"],"currentLayoutExternalStepSha256":row["layoutStepSha256"],"candidatePlan":{"recipeHead":row["recipeHeadSha"],"recipeTree":row["recipeTree"],"runId":row["runId"],"source":M["SOURCE"],"tree":M["TREE"],"lockSha256":M["LOCK"]}}}
        with patch.dict(D["validate_source_first_receipt"].__globals__,{"SOURCE_FIRST_POLICY_SHA256":pin,"POLICY_SHA256":compile_pin}):
            self.assertEqual(D["validate_source_first_receipt"](row,plan),row)
            for change in ({"graphSha256":"e"*64},{"layoutReceiptSha256":"e"*64},{"liveHoldEstablishedForProduct":False},{"nativeLoadAuthorized":True},{"postCompileProgress":progress|{"executableReleased":False}},{"postJobReadback":row["postJobReadback"]|{"childStreamMatch":False}}):
                with self.assertRaises(ValueError):D["validate_source_first_receipt"](row|change,plan)
    def test_live_lease_rejects_stale_identity(self):
        # Pure fake API, real ephemeral bytes only; no Windows handle calls.
        with tempfile.TemporaryDirectory() as td:
            work=Path(td).resolve();target=work/"cargo";target.mkdir();exe=target/"test.exe";exe.write_bytes(b"exact executable")
            physical=(1,2,3,16,4,5);meta=M["file_meta"](exe);imports=["kernel32.dll"]
            identity={"recipeHeadSha":"a"*40,"recipeTree":"b"*40,"runId":12,"runAttempt":1};layout=b"layout";step={"x":"step"}
            row={"schema":2,**identity,"layoutReceiptSha256":D["sha"](layout),"layoutStepSha256":D["sha"](D["canonical"](step)),"compile":{"actualTestExe":meta},"postCompileProgress":{"peImports":{"count":1,"canonicalSha256":D["sha"](D["canonical"](imports))}}};rp=work/"standard-source-first.json";rp.write_bytes(D["canonical"](row))
            hold={"handle":3,"identity":physical,"path":exe,"meta":meta,"chunks":lambda:iter((exe.read_bytes(),))}
            da={"handle":1,"identity":(1,1,1),"path":work};db={"handle":2,"identity":(1,2,2),"path":target}
            class API:
                def file_identity(self,h,directory):return {1:da["identity"],2:db["identity"],3:physical}[h]
            frame=D["HeldSourceFirst"](row,exe,physical,imports,hold,[da,db],API(),{"canonical":lambda p:p},rp)
            g=frame.verify.__globals__
            with patch.dict(g,{"ROOT":work,"require_source_first_admission":lambda env:(None,identity,layout,step),"validate_source_first_receipt":lambda row,plan:row}):
                self.assertEqual(frame.verify(None,work,target,work,{}),(exe,row,imports))
                for changed in (identity|{"runId":13},identity|{"recipeHeadSha":"c"*40}):
                    with patch.dict(g,{"require_source_first_admission":lambda env:(None,changed,layout,step)}):
                        with self.assertRaises(ValueError):frame.verify(None,work,target,work,{})
                with patch.dict(g,{"require_source_first_admission":lambda env:(None,identity,b"other layout",step)}):
                    with self.assertRaises(ValueError):frame.verify(None,work,target,work,{})
                frame.physical=(1,2,4,16,4,5)
                with self.assertRaises(ValueError):frame.verify(None,work,target,work,{})
    def test_retired_standard_direct_compile(self):
        # No prior plan, path or API is accessed before the hard reject.
        with self.assertRaisesRegex(ValueError,"STANDARD_SOURCE_COMPILE_RETIRED_USE_SOURCE_FIRST"):
            M["compile_source_child"](None,None,None,None,None,None,standard=True)
    def test_source_first_order_no_second_compile(self):
        tree=ast.parse((H/"observe-windows-0111-producer.py").read_text());m=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="producer_main")
        call=lambda text:[n.lineno for n in ast.walk(m) if isinstance(n,ast.Call) and text in ast.unparse(n.func)]
        self.assertEqual(len(call("run_source_first")),1);self.assertLess(call("run_source_first")[0],min(n.lineno for n in ast.walk(m) if isinstance(n,ast.Call) and '"nsh-cli"' in ast.unparse(n).replace("'",'"')))
        self.assertLess(call("run_source_first")[0],call("source_capture_commands")[0])
        t=ast.parse(inspect.getsource(M["_source_capture_commands"]));branch=next(n for n in ast.walk(t) if isinstance(n,ast.If) and ast.unparse(n.test)=="standard" and n.orelse)
        self.assertIn("precompiled.verify",ast.unparse(branch));self.assertNotIn("--compile-source",ast.unparse(ast.Module(body=branch.body,type_ignores=[])));self.assertIn("--compile-source",ast.unparse(ast.Module(body=branch.orelse,type_ignores=[])))
        w=(H.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text();self.assertIn("inputs.observe_0111_standard_user_native && 150 || 90",w);self.assertEqual(w.count("/standard-source-first.json"),2)
        legacy=w.split("- name: Upload only sanitized standard source-first compile metadata",1)[1].split("\n      - name:",1)[0]
        product=w.split("- name: Upload separately validated product replay metadata only",1)[1].split("\n      - name:",1)[0]
        self.assertEqual(legacy.count("/standard-source-first.json"),1);self.assertEqual(product.count("/standard-source-first.json"),1)
        self.assertIn("inputs.observe_0111_product_replay && steps.observe.outputs.product_evidence_ready == 'true'",product)
    def test_descriptor_diagnostic_strict_three_cases(self):
        def pe(names):
            raw=bytearray(1536);raw[:2]=b"MZ";struct.pack_into("<I",raw,0x3c,0x80);raw[0x80:0x84]=b"PE\0\0"
            struct.pack_into("<HHIIIHH",raw,0x84,0x8664,1,0,0,0,240,2)
            opt=0x98;struct.pack_into("<H",raw,opt,0x20b);struct.pack_into("<I",raw,opt+108,16);struct.pack_into("<II",raw,opt+120,0x1000,(len(names)+1)*20)
            struct.pack_into("<IIII",raw,opt+240+8,0x400,0x1000,0x400,0x200)
            for i,n in enumerate(names):
                nrva=0x1100+i*64;struct.pack_into("<IIIII",raw,0x200+i*20,0x1180+i*8,0,0,nrva,0x1200+i*8)
                off=0x200+nrva-0x1000;raw[off:off+len(n)+1]=n+b"\0"
            return bytes(raw)
        allowed=["kernel32.dll"];cases=[([b"kernel32.dll",b"Kernel32.DLL"],"DUPLICATE_NAME",1,0),([b"nsh_platform_windows.dll"],"CANDIDATE_IMPORT",0,None),([b"C:\\Users\\private\\evil.dll"],"INVALID_NAME",0,None)]
        for names,classification,index,prior in cases:
            diagnostic={}
            with self.assertRaises(ValueError) as caught:M["source_exe_imports"](pe(names),diagnostic=diagnostic,allowed_imports=allowed)
            self.assertEqual(diagnostic["firstFailure"],{"descriptorIndex":index,"classification":classification});self.assertTrue(diagnostic["terminated"])
            row=diagnostic["rows"][index];self.assertEqual((row["nameBytes"],row["nameSha256"],row["duplicateOf"]),(len(names[index]),D["sha"](names[index]),prior))
            self.assertNotIn(b"private",D["canonical"](diagnostic));self.assertNotIn(b"nsh_platform_windows.dll",D["canonical"](diagnostic))
            self.assertIn(D["finite_failure"](caught.exception),("PE_DUPLICATE_NAME","PE_CANDIDATE_IMPORT","PE_INVALID_NAME"))
            with self.assertRaises(ValueError):M["source_exe_imports"](pe(names))
        diag={};self.assertEqual(M["source_exe_imports"](pe([b"kernel32.dll",b"unreviewed-secret.dll"]),diagnostic=diag,allowed_imports=allowed),["kernel32.dll","unreviewed-secret.dll"])
        self.assertEqual(diag["rows"][1]["classification"],"UNREVIEWED_NAME");self.assertIsNone(diag["rows"][1]["knownAllowedName"]);self.assertNotIn(b"unreviewed-secret.dll",D["canonical"](diag))
    def test_source_first_historical_pe_nonpass(self):
        raw=(H/"windows-0111-source-first-actual-nonpass-52848542609.json").read_bytes();self.assertEqual(D["sha"](raw),"6b36c0fcf13f3d94f98bf69bec28c408576f09ebdfd97bcdda0c3ade4e40af28")
        row=M["strict_json"](raw);self.assertEqual((row["status"],row["failedStage"],row["failureReason"]),("NONPASS","source-compile-executable-pe","PE_DUPLICATE_OR_CANDIDATE_IMPORT"))
        D["qualify_compile"](D["validate_capture"](row["capture"],D["canonical"](row["compile"])),D["validate_child"](row["compile"]))
        self.assertTrue(row["postCompileProgress"]["executableHeld"]);self.assertFalse(row["liveHoldEstablishedForProduct"])
    def test_structural_thunk_exact_alias_pairs(self):
        P=runpy.run_path(str(H/"windows-0111-source-pe-structural-proof.py"))
        names=[b"KERNEL32.dll",b"kernel32.dll",b"advapi32.dll",b"ADVAPI32.dll"]
        def make(ns,*,overlap=False,differ=False,bad_ordinal=False,named=False):
            raw=bytearray(4608);raw[:2]=b"MZ";struct.pack_into("<I",raw,0x3c,0x80);raw[0x80:0x84]=b"PE\0\0"
            struct.pack_into("<HHIIIHH",raw,0x84,0x8664,1,0,0,0,240,2)
            opt=0x98;struct.pack_into("<H",raw,opt,0x20b);struct.pack_into("<I",raw,opt+108,16);struct.pack_into("<II",raw,opt+120,0x1000,(len(ns)+1)*20);struct.pack_into("<II",raw,opt+112+12*8,0x1500,(len(ns)-1)*32+16)
            struct.pack_into("<IIII",raw,opt+240+8,0x1000,0x1000,0x1000,0x200)
            for i,n in enumerate(ns):
                nrva=0x1100+i*64;lrva=0x1300+i*32;arva=0x1500+(0 if overlap and i==1 else i)*32
                struct.pack_into("<IIIII",raw,0x200+i*20,lrva,0,0,nrva,arva)
                off=0x200+nrva-0x1000;raw[off:off+len(n)+1]=n+b"\0"
                val=(1<<63)|1
                if named and i==0:
                    val=0x1700;struct.pack_into("<H",raw,0x900,2);raw[0x902:0x907]=b"Func\0"
                if bad_ordinal and i==0:val=(1<<63)|(1<<16)|1
                struct.pack_into("<QQ",raw,0x200+lrva-0x1000,val,0);struct.pack_into("<QQ",raw,0x200+arva-0x1000,val+1 if differ and i==0 else val,0)
            return bytes(raw)
        def proof(raw):
            diag={}
            with self.assertRaises(ValueError):M["source_exe_imports"](raw,diagnostic=diag,allowed_imports=["advapi32.dll","kernel32.dll"])
            return P["observe"](raw,diag)
        row=proof(make(names,named=True));self.assertEqual(row["status"],"STATIC_EXACT_CASE_ALIAS_THUNKS_REVIEW_REQUIRED");self.assertEqual(row["totalThunks"],4);self.assertTrue(row["tablesDisjoint"] and row["namesDisjointFromTables"]);self.assertFalse(row["duplicateAcceptanceAuthorized"])
        self.assertEqual(row["rows"][0]["namedCount"],1);self.assertEqual(len(row["aliasGroups"]),2)
        self.assertTrue(row["iatDirectory"]["completeZeroOnlyGaps"])
        altered=bytearray(make(names));struct.pack_into("<II",altered,0x98+112+12*8,0,0);self.assertEqual(proof(bytes(altered))["failureReason"],"IAT_DIRECTORY")
        altered=bytearray(make(names));struct.pack_into("<II",altered,0x98+112+12*8,0x1500,16);self.assertEqual(proof(bytes(altered))["failureReason"],"IAT_DIRECTORY")
        altered=bytearray(make(names));altered[0x710]=1;self.assertEqual(proof(bytes(altered))["failureReason"],"IAT_PADDING")

        for kw,reason in (({"overlap":True},"TABLE_OVERLAP"),({"differ":True},"THUNK_DIFFER"),({"bad_ordinal":True},"THUNK_ORDINAL")):
            bad=proof(make(names,**kw));self.assertEqual((bad["status"],bad["failureReason"]),("NONPASS",reason))
        bad=proof(make([b"KERNEL32.DLL",*names[1:]]));self.assertEqual(bad["failureReason"],"ALIAS_GROUP")
    def test_metadata_direct_export_static_no_forwarder(self):
        S=runpy.run_path(str(H/"windows-0111-source-system-module-observation.py"))
        raw=bytearray(1536);raw[:2]=b"MZ";struct.pack_into("<I",raw,0x3c,0x80);raw[0x80:0x84]=b"PE\0\0"
        struct.pack_into("<HHIIIHH",raw,0x84,0x8664,1,0,0,0,240,2);opt=0x98;struct.pack_into("<H",raw,opt,0x20b);struct.pack_into("<I",raw,opt+108,16);struct.pack_into("<II",raw,opt+112,0x1000,0x100)
        section=opt+240;struct.pack_into("<IIII",raw,section+8,0x400,0x1000,0x400,0x200);struct.pack_into("<I",raw,section+36,0x20000000)
        struct.pack_into("<IIHHIIIIIII",raw,0x200,0,0,0,0,0,1,2,2,0x1040,0x1048,0x1050);struct.pack_into("<II",raw,0x240,0x1200,0x1210);struct.pack_into("<II",raw,0x248,0x1060,0x1080);struct.pack_into("<HH",raw,0x250,0,1)
        a=b"IsApiSetImplemented\0";b=b"GetApiSetModuleBaseName\0";raw[0x260:0x260+len(a)]=a;raw[0x280:0x280+len(b)]=b
        self.assertEqual(S["direct_export_rva"](bytes(raw),"IsApiSetImplemented"),0x1200);self.assertEqual(S["direct_export_rva"](bytes(raw),"GetApiSetModuleBaseName"),0x1210)
        for value in (0,0x1070,0x5000):
            altered=bytearray(raw);struct.pack_into("<I",altered,0x240,value)
            with self.assertRaises(ValueError):S["direct_export_rva"](bytes(altered),"IsApiSetImplemented")
        with self.assertRaises(ValueError):S["direct_export_rva"](bytes(raw),"LoadLibraryW")
    def test_actual_descriptor_rows_unchanged(self):
        raw=(H/"windows-0111-source-pe-descriptor-actual-nonpass-52857327226.json").read_bytes();self.assertEqual(D["sha"](raw),"38ff8f38ce1803c79f67bc72bb3f6155cbc80a03a8fe8545d2cfee9c5c3fa6d1")
        r=M["strict_json"](raw);d=r["postCompileProgress"]["peDescriptorDiagnostic"];self.assertTrue(d["terminated"]);self.assertEqual(len(d["rows"]),49)
        aliases=[(row["descriptorIndex"],row["duplicateOf"],row["knownAllowedName"]) for row in d["rows"] if row["classification"]=="DUPLICATE_NAME"]
        self.assertEqual(aliases,[(35,0,"kernel32.dll"),(39,10,"advapi32.dll")])
        names={28:"oleacc.dll",33:"propsys.dll",48:"api-ms-win-crt-locale-l1-1-0.dll"}
        for i,n in names.items():self.assertEqual(d["rows"][i]["nameSha256"],D["sha"](n.encode("ascii")))
        self.assertEqual(r["status"],"NONPASS");self.assertEqual(r["failureReason"],"PE_DUPLICATE_NAME")
    def test_metadata_query_only_exact_helper(self):
        S=runpy.run_path(str(H/"windows-0111-source-system-module-observation.py"))
        class Fake:
            def __init__(self,available=True,mapped=42,host="ucrtbase.dll",release_ok=True):self.available=available;self.mapped=mapped;self.host=host;self.release_ok=release_ok;self.calls=[]
            def verify_backing(self,*args):self.calls.append("backing")
            def implemented(self,*args):self.calls.append("implemented");return self.available
            def load(self,*args):self.calls.append(args);return self.mapped
            def query(self,*args):self.calls.append("query");return 0,len(self.host)+1,self.host
            def release(self,h):self.calls.append(("release",h));return self.release_ok
        with patch.dict(S["query_metadata"].__globals__,{"direct_export_rva":lambda raw,name:123}):
            f=Fake();r=S["query_metadata"](f,42,Path("kernelbase.dll"),{},b"");self.assertEqual(r["stage"],"complete");self.assertEqual(r["observedHost"],"ucrtbase.dll");self.assertIn(("api-ms-win-core-apiquery-l2-1-1.dll",None,0x800),f.calls);self.assertIn(("release",42),f.calls)
            f=Fake(available=False);r=S["query_metadata"](f,42,Path("kernelbase.dll"),{},b"");self.assertEqual(r["stage"],"helper-contract-availability");self.assertEqual(f.calls,["backing","implemented"])
            f=Fake(mapped=43);r=S["query_metadata"](f,42,Path("kernelbase.dll"),{},b"");self.assertFalse(r["helperMappedKnownKernelbase"]);self.assertNotIn("query",f.calls);self.assertIn(("release",43),f.calls)
            f=Fake(host="private.dll");r=S["query_metadata"](f,42,Path("kernelbase.dll"),{},b"");self.assertIsNone(r["observedHost"]);self.assertNotIn(b"private.dll",D["canonical"](r));self.assertEqual(r["unexpectedHostSha256"],D["sha"](b"private.dll"))
            f=Fake(release_ok=False);r=S["query_metadata"](f,42,Path("kernelbase.dll"),{},b"");self.assertEqual(r["stage"],"helper-release");self.assertFalse(r["queryHelperReleased"])
        source=inspect.getsource(D["parent"]);self.assertLess(source.index("source-system-module-observation"),source.index("locked-metadata"))
        self.assertEqual(D["policy"]()["systemModuleObservationPolicy"],S["policy"]())
    def test_exact_historical_notimplemented_static_only(self):
        import copy
        S=runpy.run_path(str(H/"windows-0111-source-system-module-observation.py"))
        raw=(H/S["HISTORICAL_FILE"]).read_bytes();self.assertEqual(D["sha"](raw),S["HISTORICAL_SHA256"])
        previous=json.loads(raw)["sourceSystemModuleObservation"];r=copy.deepcopy(previous)
        r.update(schema=2,status=S["STATIC_STATUS"],stage="complete",queryEvidenceScope="HISTORICAL_NOT_IMPLEMENTED_NO_CURRENT_MAPPING",queryEvidenceSha256=S["HISTORICAL_SHA256"])
        self.assertEqual(S["validate"](r),r);self.assertFalse(r["moduleIdentityCandidate"]);self.assertIsNone(r["query"]["observedHost"])
        for key,value in (("queryHresult",0),("actualNameLength",13),("observedHost","ucrtbase.dll"),("queryHelperReleased",False),("helperMappedKnownKernelbase",False)):
            bad=copy.deepcopy(r);bad["query"][key]=value
            with self.assertRaises(ValueError):S["validate"](bad)
        for key,value in (("nativeLoadAuthorized",True),("runtimeTrustAuthorized",True),("moduleIdentityCandidate",True),("queryEvidenceScope","CURRENT"),("queryEvidenceSha256","0"*64),("status","CANDIDATE_REVIEW_REQUIRED")):
            bad=copy.deepcopy(r);bad[key]=value
            with self.assertRaises(ValueError):S["validate"](bad)
        for i in (2,3):
            bad=copy.deepcopy(r);bad["modules"][i]["sha256"]="0"*64
            with self.assertRaises(ValueError):S["validate"](bad)
        source=inspect.getsource(S["observe"]);self.assertNotIn("query_metadata(",source);self.assertNotIn("Win(api)",source)
        self.assertIn('receipt["sourceSystemModuleObservation"]["status"]==S["STATIC_STATUS"]',inspect.getsource(D["parent"]))
    def test_dormant_exact_source_structure_projection(self):
        import copy
        A=runpy.run_path(str(H/"windows-0111-source-import-exact-acceptance.py"))
        raw=(H/A["PRIOR"]).read_bytes();self.assertEqual(D["sha"](raw),A["PRIOR_SHA256"])
        row=json.loads(raw)["postCompileProgress"];diag=row["peDescriptorDiagnostic"];proof=row["peThunkProof"]
        expected=A["historical_projection"]();self.assertEqual(A["projection"](diag,proof),expected)
        self.assertEqual(len(expected["rows"]),49);self.assertEqual(sum(r["numThunks"] for r in expected["rows"]),612)
        # Exact relocation-independent semantic projection rejects name/order,
        # symbol, alias or extra/unknown differences at current comparison.
        altered=copy.deepcopy(proof);altered["rows"][35]["importSymbolProjectionSha256"]="0"*64
        self.assertNotEqual(A["projection"](diag,altered),expected)
        bad=copy.deepcopy(diag);bad["rows"][28]["classification"]="INVALID_NAME"
        with self.assertRaises(ValueError):A["projection"](bad,proof)
        for key in ("tablesDisjoint","namesDisjointFromTables"):
            altered=copy.deepcopy(proof);altered[key]=False
            with self.assertRaises(ValueError):A["projection"](diag,altered)
        A["require_admission"]()
        with patch.dict(A["require_admission"].__globals__,{"POLICY_SHA256":None}),self.assertRaises(ValueError):A["require_admission"]()
        with self.assertRaises(ValueError):A["current_proof"](b"",[],"0"*64)
    def test_dormant_locale_loader_exact_reference_only(self):
        L=runpy.run_path(str(H/"windows-0111-source-locale-loader-probe.py"))
        calls=[]
        class Fake:
            def __init__(self,returned=42,released=True):self.returned=returned;self.released=released
            def verify_backing(self,h,path,held):calls.append(("backing",h))
            def load(self,name,reserved,flags):calls.append(("load",name,reserved,flags));return self.returned
            def release(self,h):calls.append(("release",h));return self.released
        def run(fake=Fake(),inv=lambda:{"exact":1},token=lambda:True,clock=lambda:0):
            return L["observe_exact"](fake,Path("C:/Windows/System32/ucrtbase.dll"),{},42,inv,token,clock,{})
        self.assertEqual(L["POLICY_SHA256"],L["sha"](L["canonical"](L["policy"]())))
        with self.assertRaises(ValueError):run()
        self.assertEqual(calls,[])
        with patch.dict(L["observe_exact"].__globals__,{"require_admission":lambda env,**kw:None}):
            actual=run();self.assertEqual(actual["observedHost"],"ucrtbase.dll");self.assertFalse(actual["runtimeTrustAuthorized"]);self.assertEqual(calls.count(("load",L["CONTRACT"],None,0x800)),1);self.assertEqual(calls.count(("release",42)),1)
            calls.clear()
            with self.assertRaises(L["ProbeFailure"]) as caught:run(Fake(returned=43))
            self.assertEqual(caught.exception.code,L["EXIT_CODES"]["unexpected-handle"])
            self.assertEqual(calls.count(("release",43)),1)
            calls.clear()
            with self.assertRaises(ValueError):run(token=lambda:False)
            self.assertEqual(calls,[])
            for fake,inv,token,clock in ((Fake(released=False),lambda:{"exact":1},lambda:True,lambda:0),(Fake(),iter((1,2)).__next__,lambda:True,lambda:0),(Fake(),lambda:1,lambda:True,iter((0,31)).__next__)):
                with self.assertRaises(ValueError):run(fake,inv,token,clock)
    def test_locale_mode_excludes_all_product_and_foreign(self):
        import os
        L=runpy.run_path(str(H/"windows-0111-source-locale-loader-probe.py"));env={"RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"true","RF_STANDARD_USER_NATIVE_0111":"false"}
        with self.assertRaises(ValueError):L["require_admission"](env)
        with patch.dict(L["require_admission"].__globals__,{"POLICY_SHA256":L["sha"](L["canonical"](L["policy"]())),"G":{**L["G"],"require_context":lambda env:None}}):
            L["require_admission"](env)
            with self.assertRaises(ValueError):L["require_admission"](env,internal=True)
            for k in (*D["OTHERS"],D["MODE"]):
                if k==L["MODE"]:continue
                with self.assertRaises(ValueError):L["require_admission"]({**env,k:"true"})
            L["require_admission"]({**env,"RF_STANDARD_USER_NATIVE_0111":"true"},internal=True)
        with self.assertRaises(ValueError):O["dispatch_options"](env)
        with patch.dict(os.environ,env,clear=True):
            for fn,args in ((L["N"]["execute_foreign_fixture"],(None,)*6),(L["N"]["actual_ordinary_stage_access"],(None,)*5),(D["M"]["require_standard_source_policy"],(None,None))):
                with self.assertRaises(ValueError):fn(*args)
        workflow=(H.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("observe_0111_locale_loader_probe:",workflow)
        self.assertIn("windows-0111-standard-user-native-caller.py locale",workflow)
        self.assertIn("!inputs.observe_0111_source_compile_diagnostic && !inputs.observe_0111_locale_loader_probe",workflow)
        self.assertIn("!inputs.observe_0111_link_format_fixture && !inputs.observe_0111_locale_loader_probe",workflow)
    def test_locale_owned_typed_result_exact_pin(self):
        L=runpy.run_path(str(H/"windows-0111-source-locale-loader-probe.py"))
        pins=L["N"]["layout_pins"]();subset={"indexes":list(range(len(pins))),"count":len(pins),"sha256":L["sha"](L["canonical"](pins))}
        claim={"nonce":"a"*32};baseline={"nonce":claim["nonce"],"token":{"synthetic":"not actual"},"moduleSubset":subset}
        class Fake:
            def verify_backing(self,*a):pass
            def load(self,*a):return 42
            def release(self,*a):return True
        with patch.dict(L["observe_exact"].__globals__,{"require_admission":lambda env,**kw:None}):
            row=L["observe_exact"](Fake(),Path("C:/Windows/System32/ucrtbase.dll"),{},42,lambda:subset,lambda:True,lambda:0,{})
        row.update(nonce=claim["nonce"],baselineSha256=L["sha"](L["canonical"](baseline)),moduleSubsetSha256=subset["sha256"],tokenSha256=L["sha"](L["canonical"](baseline["token"])),hostIdentitySha256="b"*64)
        self.assertEqual(L["validate_result"](row,claim,baseline),row)
        for k,v in (("observedHost","foreign.dll"),("hostPinSha256","0"*64),("hostIdentitySha256","not digest"),("baselineSha256","0"*64),("targetExportsCalled",True),("candidateLoaded",True),("sameInventory",False),("acquiredReferenceReleased",False)):
            bad={**row,k:v}
            with self.assertRaises(ValueError):L["validate_result"](bad,claim,baseline)
        self.assertIn("locale_result(raw,env",inspect.getsource(runpy.run_path(str(H/"windows-0111-standard-user-cpwl.py"))["validate_capture_receipt"]))
    def test_locale_capture_first_failure_no_cleanup_reclassification(self):
        L=runpy.run_path(str(H/"windows-0111-source-locale-loader-probe.py"))
        oldraw=(H/"windows-0111-locale-loader-actual-nonpass-52881565993.json").read_bytes();self.assertEqual(D["sha"](oldraw),L["PREVIOUS_NONPASS_SHA256"])
        old=json.loads(oldraw)["owned"];j=old["jobDiagnostic"];self.assertEqual(j["firstFailure"]["phase"],"capture");self.assertIsNone(j["rootExit"]);self.assertIsNone(j["memberDiagnostic"]);self.assertFalse(j["cleanupDrainVerified"])
        row=L["capture_start"]("a"*64);L["capture_mark"](row,"deadline",30.01);L["capture_failure"](row,ValueError("private ignored"),30.01,None)
        row["beforeCleanup"]=L["capture_snapshot"](lambda:258,lambda:0,lambda:(2,1),None);row["forcedCleanupAttempted"]=True
        row["afterCleanup"]=L["capture_snapshot"](lambda:0,lambda:141,lambda:(2,0),None);self.assertEqual(L["finish_capture_diagnostic"](row),row)
        self.assertEqual(row["firstFailure"],{"phase":"deadline","kind":"VALIDATION","win32Error":None});self.assertIsNone(row["childPhase"]);self.assertFalse(row["authority"])
        self.assertNotIn(b"private",L["canonical"](row));self.assertEqual(row["elapsedMs"],30010)
        forged={**row,"childPhase":"load-null"}
        with self.assertRaises(ValueError):L["validate_capture_diagnostic"](forged)
        # Actual owned pre-force root exit only may decode the existing finite
        # source stage; it remains a diagnostic, never a cleanup proof.
        row=L["capture_start"]("a"*64);L["capture_mark"](row,"completion-poll",5);L["capture_failure"](row,OSError("unknown"),5,5)
        row["beforeCleanup"]=L["capture_snapshot"](lambda:0,lambda:141,lambda:(2,0),None)
        self.assertEqual(L["finish_capture_diagnostic"](row)["childPhase"],"load-null");self.assertFalse(row["authority"])
        bad={**row,"beforeCleanup":{**row["beforeCleanup"],"rootWait":258}}
        with self.assertRaises(ValueError):L["validate_capture_diagnostic"](bad)
        self.assertFalse(j["cleanupDrainVerified"])
    def test_locale_current_token_exact_baseline_equivalence(self):
        L=runpy.run_path(str(H/"windows-0111-source-locale-loader-probe.py"))
        previous=json.loads((H/"producer-evidence-history/52759534341/standard-user-cpwl-preflight.json").read_bytes())
        token=previous["childProof"]["token"];self.assertTrue(L["exact_token"](token,token))
        self.assertFalse(L["exact_token"](token,{**token,"sessionId":token["sessionId"]+1}))
        for k,v in (("administratorsEnabled",True),("elevated",True),("privilegeRowsSha256","0"*64),("restrictingSidCount",1)):
            with self.assertRaises(ValueError):L["exact_token"](token,{**token,k:v})
        direct=inspect.getsource(L["current_token_matches"]);self.assertIn('A["read_token_row"]',direct);self.assertIn('api.current_token(query_only=True)',direct);self.assertIn('no_thread_token()',direct)
        actual=inspect.getsource(L["actual_child"]);self.assertNotIn("collect(",actual);self.assertIn("current_token_matches(api,claim)",actual)
        pins=L["N"]["layout_pins"]();baseline={"indexes":list(range(len(pins))),"count":len(pins),"sha256":L["sha"](L["canonical"](pins))}
        changed={"indexes":list(range(1,len(pins))),"count":len(pins)-1,"sha256":L["sha"](L["canonical"](pins[1:]))}
        # Both subsets are structurally valid, but an allowed module census
        # changing after initial hold and before observe_exact must refuse.
        self.assertEqual(L["N"]["selected_rows"](pins,changed),pins[1:])
        self.assertEqual(L["exact_inventory"](baseline,baseline),baseline)
        with self.assertRaises(ValueError):L["exact_inventory"](baseline,changed)
        self.assertIn('exact_inventory(baseline["moduleSubset"],runtime["module_subset"]',actual)

    def test_composite_retains_exact_prior_and_exclusive_dormant_gate(self):
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));G=runpy.run_path(str(H/"windows-0111-standard-user-contract.py"))
        self.assertEqual(F["POLICY_SHA256"],F["sha"](F["canonical"](F["policy"]())));self.assertIsNone(F["PROBE_POLICY_SHA256"])
        self.assertEqual(F["policy"]()["historicalLocaleRawSha256"],F["LOCALE_PRIOR_SHA"])
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":O["REPO"],"GITHUB_REF":O["COMBINED_REF"],"GITHUB_WORKFLOW_REF":O["REPO"]+"/"+O["WORKFLOW"]+"@"+O["COMBINED_REF"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"123",F["MODE"]:"true",**{k:"false" for k in F["OTHERS"]}}
        with patch.dict(F["require"].__globals__,{"POLICY_SHA256":None}):
            with self.assertRaises(ValueError):F["require"](env)
        with patch.dict(F["require"].__globals__,{"POLICY_SHA256":F["sha"](F["canonical"](F["policy"]()))}):
            F["require"](env)
            for k in (*F["OTHERS"],F["LOCALE"],F["INTERNAL"]):
                with self.assertRaises(ValueError):F["require"]({**env,k:"true"})
            F["require"]({**env,F["LOCALE"]:"true",F["INTERNAL"]:"true"},internal=True)
            for k in (F["MODE"],F["LOCALE"],F["INTERNAL"]):
                with self.assertRaises(ValueError):F["require"]({**env,F["LOCALE"]:"true",F["INTERNAL"]:"true",k:"false"},internal=True)
            import os
            with patch.dict(os.environ,env,clear=True):
                with F["locale_context"]():
                    self.assertEqual(os.environ[F["LOCALE"]],"true");self.assertEqual(os.environ[F["INTERNAL"]],"true")
                    with self.assertRaises(ValueError):F["require"](os.environ)
                self.assertNotIn(F["LOCALE"],os.environ);self.assertNotIn(F["INTERNAL"],os.environ)
        self.assertFalse(F["policy"]()["nativeLoadAuthorizedByThisGate"])

    def test_composite_exact_static_receipt_and_mutations(self):
        A=runpy.run_path(str(H/"windows-0111-source-import-exact-acceptance.py"));p=json.loads((H/A["PRIOR"]).read_bytes())["postCompileProgress"];diag,proof=p["peDescriptorDiagnostic"],p["peThunkProof"]
        exe="a"*64;ob={"schema":1,"scope":"EXACT_SOURCE_IMPORT_STATIC_ONLY","status":"STATIC_EXACT_STRUCTURE_REVIEW_REQUIRED","exeSha256":exe,"descriptorProjectionSha256":A["sha"](A["canonical"](A["historical_projection"]())),"currentStructuralProofSha256":A["sha"](A["canonical"](proof)),"runtimeTrustAuthorized":False,"nativeLoadAuthorized":False,"testExecutionAuthorized":False,"productBuildAuthorized":False,"releaseAuthorized":False}
        with patch.dict(A["validate_current"].__globals__,{"POLICY_SHA256":A["sha"](A["canonical"](A["policy"]()))}):
            imports=A["validate_current"](diag,proof,ob,exe);self.assertEqual(len(imports),47);self.assertTrue({"oleacc.dll","propsys.dll","api-ms-win-crt-locale-l1-1-0.dll"}<=set(imports))
            for k,v in (("exeSha256","b"*64),("currentStructuralProofSha256","0"*64),("runtimeTrustAuthorized",True)):
                with self.assertRaises(ValueError):A["validate_current"](diag,proof,{**ob,k:v},exe)
            for index,k,v in ((35,"duplicateOf",10),(28,"nameSha256","0"*64),(48,"classification","KNOWN_ALLOWED")):
                bad=copy.deepcopy(diag);bad["rows"][index][k]=v
                with self.assertRaises(ValueError):A["exact_imports"](bad,proof)
            bad=copy.deepcopy(proof);bad["rows"][0]["importSymbolProjectionSha256"]="0"*64
            with self.assertRaises(ValueError):A["exact_imports"](diag,bad)

    def test_composite_direct_and_live_relevant_proof(self):
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));G=runpy.run_path(str(H/"windows-0111-standard-user-contract.py"));prior=json.loads((H/F["LOCALE_PRIOR"]).read_bytes())["owned"]
        actual=prior["actualChildToken"];row={"schema":1,"scope":"EXACT_SUSPENDED_ORDINARY_SOURCE_SYSTEM_FILES_ONLY","tokenSha256":F["sha"](G["canonical"](actual)),"rows":[{**pin,"identitySha256":"a"*64,"maximumAllowedMappedAccess":0x1200a9} for pin in F["DIRECT_PINS"].values()],"sameTokenNonmutatingOpenVerified":True,"normalizedAfterRestoreVerified":True,"postDrainRechecked":True,"targetModuleLoaded":False,"runtimeTrustAuthorized":False}
        self.assertEqual(F["validate_direct"](row,actual),row)
        for k,v in (("postDrainRechecked",False),("targetModuleLoaded",True),("tokenSha256","f"*64)):
            with self.assertRaises(ValueError):F["validate_direct"]({**row,k:v},actual)
        for k,v in (("sha256","b"*64),("signatureSha256","b"*64),("maximumAllowedMappedAccess",0x1301bf)):
            bad=copy.deepcopy(row);bad["rows"][0][k]=v
            with self.assertRaises(ValueError):F["validate_direct"](bad,actual)
        L=runpy.run_path(str(H/"windows-0111-source-locale-loader-probe.py"));pins={**F["DIRECT_PINS"],"ucrtbase.dll":L["policy"]()["expectedExistingSystemHost"]}
        obs={"schema":1,"scope":"OWNED_SOURCE_ROOT_RELEVANT_SYSTEM_MODULES_ONLY","rootIdentitySha256":"c"*64,"rows":[{"relative":n,"sha256":p["sha256"],"size":p["size"],"identitySha256":"a"*64} for n,p in sorted(pins.items())],"completeRelevantSubsetObserved":True,"completeModuleInventoryClaimed":False,"candidateLoaded":False,"runtimeTrustAuthorized":False}
        self.assertEqual(F["validate_source_runtime"](obs,"c"*64),obs)
        for change in ({"rootIdentitySha256":"d"*64},{"rows":obs["rows"][:-1]},{"candidateLoaded":True},{"completeModuleInventoryClaimed":True}):
            with self.assertRaises(ValueError):F["validate_source_runtime"]({**obs,**change},"c"*64)
        self.assertIn("root_observer(process,root_pid,creation)",(H/"windows-0111-owned-source-runtime.py").read_text());self.assertEqual(hashlib.sha256((H/"windows-0111-owned-native.py").read_bytes()).hexdigest(),"0152faed67128554b10931ba092d29071e5ed28541f56e78e76a9336d47237a0")
        self.assertIn("sourceRuntimePins",(H/"windows-0111-standard-user-native-plan.py").read_text())

    def test_source_first_requires_all_three_exact_pins_before_compile(self):
        A=runpy.run_path(str(H/"windows-0111-source-import-exact-acceptance.py"));F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));p=D["source_first_policy"]()
        pins=(D["sha"](D["canonical"](p)),A["sha"](A["canonical"](A["policy"]())),F["sha"](F["canonical"](F["policy"]())))
        real=runpy.run_path
        def scoped(path):
            name=Path(path).name
            if name=="windows-0111-source-import-exact-acceptance.py":return {**A,"POLICY_SHA256":A["require_admission"].__globals__["POLICY_SHA256"]}
            if name=="windows-0111-source-first-composite.py":return {**F,"POLICY_SHA256":F["require"].__globals__["POLICY_SHA256"]}
            return real(path)
        with patch.object(runpy,"run_path",side_effect=scoped):
            for i in range(8):
                current=tuple(pin if i&(1<<j) else None for j,pin in enumerate(pins))
                with patch.dict(D["require_source_first_pins"].__globals__,{"SOURCE_FIRST_POLICY_SHA256":current[0]}),patch.dict(A["require_admission"].__globals__,{"POLICY_SHA256":current[1]}),patch.dict(F["require"].__globals__,{"POLICY_SHA256":current[2]}):
                    if i==7:D["require_source_first_pins"](p)
                    else:
                        with self.assertRaises(ValueError):D["require_source_first_pins"](p)
            for j in range(3):
                current=list(pins);current[j]="0"*64
                with patch.dict(D["require_source_first_pins"].__globals__,{"SOURCE_FIRST_POLICY_SHA256":current[0]}),patch.dict(A["require_admission"].__globals__,{"POLICY_SHA256":current[1]}),patch.dict(F["require"].__globals__,{"POLICY_SHA256":current[2]}):
                    with self.assertRaises(ValueError):D["require_source_first_pins"](p)
        self.assertIn("require_source_first_pins(prospective)",inspect.getsource(D["require_source_first_admission"]))

    def test_composite_exact_failure_preserves_bounded_structural_observations(self):
        A=runpy.run_path(str(H/"windows-0111-source-import-exact-acceptance.py"));p=json.loads((H/A["PRIOR"]).read_bytes())["postCompileProgress"];diag,proof=p["peDescriptorDiagnostic"],p["peThunkProof"]
        raw=b"synthetic";bad=copy.deepcopy(proof);bad["rows"][0]["importSymbolProjectionSha256"]="0"*64
        def strict(_raw,*,diagnostic,allowed_imports):
            diagnostic.update(diag);raise ValueError("test PE duplicate DLL import name")
        with patch.dict(A["current_details"].__globals__,{"POLICY_SHA256":A["sha"](A["canonical"](A["policy"]()))}),patch.dict(A["M"],{"source_exe_imports":strict}),patch.dict(A["S"],{"observe":lambda *_:bad}):
            progress=D["progress_template"]()
            with self.assertRaises(ValueError):A["current_details"](raw,[],A["sha"](raw),progress=progress)
            self.assertEqual(progress["peDescriptorDiagnostic"],diag);self.assertEqual(progress["peThunkProof"],bad)
            self.assertIsNone(progress["peImports"]);self.assertNotIn("exactImportObservation",progress)

    def test_observed_source_supervisor_exact_route_and_closed_direct_entry(self):
        import os,ctypes,subprocess
        V=runpy.run_path(str(H/"windows-0111-owned-source-runtime.py"));self.assertNotIn("_capture_source_runtime_proof",V);self.assertNotIn("capture_held",V)
        with patch.object(ctypes,"WinDLL",side_effect=AssertionError("no actual API"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no actual spawn")) as spawn:
            with self.assertRaises(ValueError):V["capture_source_runtime_proof"]([],None,{},timeout=180,root_observer=lambda *_:None,source_meta={})
            api.assert_not_called();spawn.assert_not_called()
        with tempfile.TemporaryDirectory() as td:
            runner=Path(td).resolve();work=runner/"nsh-0111-producer-123";cwd=work/"source-native-tests";cwd.mkdir(parents=True);exe=cwd/"test.exe";exe.write_bytes(b"exact source test");meta=M["file_meta"](exe)
            identity={"recipeHeadSha":"a"*40,"recipeTree":"b"*40,"runId":123,"runAttempt":1};layout=b"layout";step={"x":"step"}
            receipt={"schema":2,"status":"ACTUAL_SOURCE_COMPILE_ONLY_REVIEW_REQUIRED",**identity,"compile":{"actualTestExe":meta},"layoutReceiptSha256":D["sha"](layout),"layoutStepSha256":D["sha"](D["canonical"](step))}
            (work/"standard-source-first.json").write_bytes(D["canonical"](receipt))
            plan={"currentSameRun":{"candidatePlan":{"synthetic":"pure test"}}};(work/"standard-user-native-plan.json").write_bytes(D["canonical"](plan))
            _,source,warp=M["commands_for"](exe);system=Path("C:/Windows");env={"SystemRoot":str(system),"WINDIR":str(system),"PATH":str(system/"System32"),"USERPROFILE":str(cwd/"profile"),"TEMP":str(cwd/"temp"),"TMP":str(cwd/"temp")}
            denv={**env,"NSH_D3D11_FIXTURE_BUNDLE":str(work/"d3d11"/"bundle.nshc"),"NSH_D3D11_FIXTURE_DATA":str(cwd/"d3d-data")}
            real=runpy.run_path
            def mocked(path):
                name=Path(path).name
                if name=="windows-0111-source-compile-diagnostic.py":return {**D,"M":{**M,"require_standard_source_policy":lambda p,c:self.assertEqual((p,c),("exact synthetic policy",plan["currentSameRun"]["candidatePlan"]))},"require_source_first_admission":lambda _:(None,identity,layout,step),"validate_source_first_receipt":lambda r,q:self.assertEqual((r,q),(receipt,plan))}
                if name=="windows-0111-standard-user-native-plan.py":return {"standard_source_policy":lambda:"exact synthetic policy"}
                return real(path)
            observer=lambda *_:None
            with patch.dict(os.environ,{"RUNNER_TEMP":str(runner),"SystemRoot":str(system)}),patch.object(runpy,"run_path",side_effect=mocked):
                listing=M["commands_for"](exe)[0]
                V["source_route"](listing,cwd,env,90,None,meta)
                for bad in (listing[:-1],listing+["unknown"],[str(exe),"--list"],source,warp):
                    with self.assertRaises(ValueError):V["source_route"](bad,cwd,env,90,None,meta)
                V["source_route"](source,cwd,env,180,observer,meta);V["source_route"](warp,cwd,denv,120,observer,meta)
                for a,c,e,t,o,m in (([str(exe),"--list"],cwd,env,180,observer,meta),(source,cwd,{**env,"PATH":"ambient"},180,observer,meta),(source,cwd,env,120,observer,meta),(source,cwd,env,180,None,meta),(source,cwd,env,180,observer,{"sha256":"0"*64,"bytes":meta["bytes"]}),(warp,cwd,env,120,observer,meta)):
                    with self.assertRaises(ValueError):V["source_route"](a,c,e,t,o,m)

    def test_source_supervisor_enters_hold_before_nested_capture_api(self):
        import ctypes,os,sys,types
        V=runpy.run_path(str(H/"windows-0111-owned-source-runtime.py"));events=[];exe=Path("C:/scratch/source-test.exe");meta={"sha256":"a"*64,"bytes":16}
        class FakeAPI:
            @contextlib.contextmanager
            def held(self,path,directory):
                self_test.assertEqual((path,directory),(exe,False));events.append("held")
                try:yield (1,"identity",meta["sha256"])
                finally:events.append("released")
            def file_identity(self,*_):return (0,0,0,16)
        self_test=self
        def mocked_api(*_,**_kw):events.append("first API");raise AssertionError("intentional API boundary")
        real=runpy.run_path
        def scoped(path):return {"APIs":FakeAPI} if Path(path).name=="windows-0111-restricted-access-observation.py" else real(path)
        # Exercise the ordinary nested capture boundary on any test host.
        # Only this function sees the synthetic platform and explicit nonmapping
        # route; WinDLL is intercepted before the inert imports can be used.
        fake_platform=types.SimpleNamespace(name="nt",environ={"RF_SOURCE_MAPPING_ONLY_0111":"false"})
        inert_imports={} if os.name=="nt" else {n:types.ModuleType(n) for n in ("_winapi","msvcrt")}
        with patch.dict(V["capture_source_runtime_proof"].__globals__,{"source_route":lambda *a:events.append("route") or exe,"os":fake_platform}),patch.dict(sys.modules,inert_imports),patch.object(runpy,"run_path",side_effect=scoped),patch.object(ctypes,"WinDLL",side_effect=mocked_api,create=True):
            with self.assertRaisesRegex(AssertionError,"intentional API boundary"):V["capture_source_runtime_proof"]([str(exe)],exe.parent,{},timeout=180,root_observer=lambda *_:None,source_meta=meta)
        self.assertEqual(events,["route","held","first API","released"])

    def test_current_self_proof_rejects_old_cross_account_semantics(self):
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));raw=(H/F["SELF_NONPASS"]).read_bytes();self.assertEqual(F["sha"](raw),F["SELF_NONPASS_SHA"])
        nonpass=json.loads(raw);self.assertEqual(nonpass["directClaimDiagnostic"]["firstFailure"]["win32Error"],5)
        actual=json.loads((H/F["LOCALE_PRIOR"]).read_bytes())["owned"]["actualChildToken"]
        parent={"schema":2,"rootIdentitySha256":"a"*64,"rows":[{**pin,"identitySha256":str(i+1)*64} for i,pin in enumerate(F["DIRECT_PINS"].values())]}
        child={"schema":2,"rootIdentitySha256":"a"*64,"tokenSha256":F["sha"](F["canonical"](actual)),"rows":[{**p,"maximumAllowedMappedAccess":0x120089} for p in parent["rows"]],"currentPrimaryBeforeAfter":True,"noThreadImpersonation":True,"readBeforeAfter":True,"normalizedBeforeAfter":True,"targetModuleLoaded":False,"runtimeTrustAuthorized":False}
        row={"schema":2,"scope":"EXACT_SELF_PRIMARY_SOURCE_SYSTEM_FILES_ONLY","parentClaim":parent,"childProof":child,"parentPostDrainRechecked":True,"rows":child["rows"]}
        self.assertEqual(F["current_direct"](row,actual,"a"*64),row)
        for k,v in (("rootIdentitySha256","b"*64),("tokenSha256","b"*64),("currentPrimaryBeforeAfter",False),("noThreadImpersonation",False),("normalizedBeforeAfter",False),("runtimeTrustAuthorized",True),("readBeforeAfter",False)):
            with self.assertRaises(ValueError):F["current_direct"]({**row,"childProof":{**child,k:v}},actual,"a"*64)
        for k,v in (("identitySha256","f"*64),("sha256","b"*64),("maximumAllowedMappedAccess",0x1301bf)):
            bad=copy.deepcopy(row);bad["childProof"]["rows"][0][k]=v
            with self.assertRaises(ValueError):F["current_direct"](bad,actual,"a"*64)
        with self.assertRaises(ValueError):F["current_direct"]({**row,"parentPostDrainRechecked":False},actual,"a"*64)
        with self.assertRaises(ValueError):F["current_direct"](row,actual,"c"*64)
        with self.assertRaises(ValueError):F["current_direct"]({"schema":1},actual,"a"*64)
        self.assertNotIn("open_token(proc,0x8|0x2",inspect.getsource(runpy.run_path(str(H/"windows-0111-standard-user-cpwl.py"))["_run_cpwl"]).split("if native_intent is not None:")[0])
    def test_self_token_handles_only_query_duplicate_and_no_thread_assignment(self):
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));events=[]
        class Fake:
            def process(self):return 77
            def openToken(self,proc,mask,out):events.append(("open",proc,mask));out._obj.value=101;return True
            def duplicate(self,token,mask,sa,level,kind,out):events.append(("duplicate",token.value,mask,level,kind));out._obj.value=102;return True
            def close(self,h):events.append(("close",h.value));return True
        with patch.dict(F["_own_read_handles"].__wrapped__.__globals__,{"require":lambda *_a,**_k:None}):
            with F["_own_read_handles"](Fake()) as (p,i,phase):self.assertEqual((p.value,i.value,phase),(101,102,"child-own-state"))
            self.assertEqual(events,[("open",77,0xA),("duplicate",101,0x8,2,2),("close",102),("close",101)])
            class Denied(Fake):
                def duplicate(self,*a):return False
            with self.assertRaises(F["SelfFailure"]) as err:
                with F["_own_read_handles"](Denied()):self.fail("denied duplicate yielded")
            self.assertEqual(err.exception.code,F["SELF_EXIT"]["child-own-duplicate"]);self.assertEqual(events[-1],("close",101))
        with self.assertRaises(ValueError):
            with F["_own_read_handles"](Fake()):self.fail("dormant gate")
    def test_self_direct_actual_sequence_pure(self):
        import ctypes,os
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));G=runpy.run_path(str(H/"windows-0111-standard-user-contract.py"));prior=json.loads((H/F["LOCALE_PRIOR"]).read_bytes())["owned"]
        actual=prior["actualChildToken"];claim={"nonce":prior["nonce"],"token":actual};baseline=prior["childProof"];rid=F["sha"](G["canonical"]([os.getpid(),"7"]));old_no_lf=F["sha"](F["canonical"]([os.getpid(),"7"]));self.assertNotEqual(rid,old_no_lf)
        parent={"schema":2,"rootIdentitySha256":rid,"rows":[{**pin,"identitySha256":str(i+1)*64} for i,pin in enumerate(F["DIRECT_PINS"].values())]}
        byname={p["relative"]:p for p in parent["rows"]};events=[];system=Path("C:/Windows/System32")
        def times(h,*ts):ts[0]._obj.dwLowDateTime=7;return True
        class Probe:
            def __init__(self,*a):pass
            def no_thread_token(self):events.append("no-thread")
        class Fake:
            def process(self):return 77
            def openToken(self,proc,mask,out):self.assert_mask=(proc,mask);out._obj.value=101;return True
            def duplicate(self,token,mask,sa,level,kind,out):out._obj.value=102;return True
            def close(self,h):events.append(("close",h.value));return True
            @contextlib.contextmanager
            def known_sid(self,s):yield s
            def sid_hash(self,s):return s
            def dangerous_ids(self):return {}
            def token_state(self,h,*a):return {"tokenType":1 if h.value==101 else 2,"restricted":False,"adminEnabled":False,"effectiveStateSha256":"x"}
            def system_root(self):return system
            @contextlib.contextmanager
            def held(self,path,d):
                self_test.assertFalse(d);row=byname[path.name];events.append(("hold",path.name));yield path.name,row["identitySha256"],row["sha256"]
            def file_identity(self,key,d):return (0,0,0,byname[key]["size"])
            def file_hash(self,key,size):events.append(("read",key));return byname[key]["sha256"]
            def effective_access(self,key,imp):self_test.assertEqual(imp.value,102);return {"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":0x120089}
        self_test=self
        class LoaderFailure(ValueError):pass
        locale_problem=[None];B=F["locale_boundary_module"]();N=F["locale_boundary_native"]();transition=B["locale_baseline"](N,N["layout_pins"](),baseline,baseline["moduleSubset"])[1]
        def locale(*a):
            events.append("locale")
            if locale_problem[0] is not None:raise locale_problem[0]
            return prior["localeLoader"],transition
        read_only=runpy.run_path(str(H/"windows-0111-standard-user-runtime.py"))["read_only_mask"]
        real=runpy.run_path
        def mocked(path):
            n=Path(path).name
            if n=="windows-0111-source-locale-loader-probe.py":return {"current_token_matches":lambda *_:True,"actual_child":locale,"ProbeFailure":LoaderFailure}
            if n=="windows-0111-composite-locale-boundaries.py":return {"actual_child":locale,"BoundaryFailure":type("FakeBoundary",(ValueError,),{})}
            if n=="windows-0111-restricted-native-candidate.py":return {"canonical":lambda p:p,"StartupAPIs":Probe}
            if n=="windows-0111-restricted-access-observation.py":return {"api":lambda *a:times}
            if n=="windows-0111-standard-user-runtime.py":return {"read_only_mask":read_only}
            return real(path)
        with patch.dict(F["self_child"].__globals__,{"require":lambda *_a,**_k:None}),patch.object(runpy,"run_path",side_effect=mocked),patch.object(ctypes,"WinDLL",return_value=object(),create=True):
            api=Fake();locale_row,proof=F["self_child"](api,claim,parent,baseline)
            self.assertEqual(locale_row,prior["localeLoader"]);self.assertEqual(api.assert_mask,(77,0xA));self.assertEqual(F["validate_self_child"](proof,parent,actual),proof)
            i=events.index("locale");self.assertEqual([x for x in events[:i] if type(x) is tuple and x[0]=="read"],[("read","oleacc.dll"),("read","propsys.dll")]);self.assertEqual([x for x in events[i+1:] if type(x) is tuple and x[0]=="read"],[("read","oleacc.dll"),("read","propsys.dll")]);self.assertEqual(events[-2:],[("close",102),("close",101)])
            for wrong in ("f"*64,old_no_lf):
                with self.assertRaises(F["SelfFailure"]) as e:F["self_child"](api,claim,{**parent,"rootIdentitySha256":wrong},baseline)
                self.assertEqual(e.exception.code,F["SELF_EXIT"]["child-own-root"])
            class Denied(Fake):
                def effective_access(self,*a):return {"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":0x1301bf}
            before=events.count("locale")
            with self.assertRaises(F["SelfFailure"]) as e:F["self_child"](Denied(),claim,parent,baseline)
            self.assertEqual(e.exception.code,F["SELF_EXIT"]["child-own-pre-read"]);self.assertEqual(events.count("locale"),before)
            diagnostic=F["validate_read_failure"](e.exception.diagnostic,F["read_binding"](claim,parent))
            self.assertEqual(diagnostic["firstFailure"]["phase"],"access-mask");self.assertEqual(diagnostic["firstFailure"]["role"],"oleacc.dll")
            self.assertEqual({k:diagnostic["rows"]["oleacc.dll"][k] for k in ("accessCheckApiSuccess","accessStatus","maximumAllowedMappedAccess")},{"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":0x1301bf})
            self.assertFalse(diagnostic["authority"])
            fallback=e.exception
            projection=F["fallback_projection"](diagnostic)
            self.assertEqual(projection,{"phase":"access-mask","role":"oleacc.dll","kind":"VALIDATION","error":"NONE","access":"ALLOWED_MASK_REJECTED"})
            failed=lambda *_:(_ for _ in ()).throw(OSError("private"))
            code=F["emit_read_failure"](fallback,lambda:F["read_binding"](claim,parent),failed)
            self.assertEqual(F["decode_exit_projection"](code),{**projection,"disposition":"WRITER_FAILED"})
            with patch.dict(F["emit_read_failure"].__globals__,{"validate_read_failure":failed}):
                validation=F["emit_read_failure"](fallback,lambda:F["read_binding"](claim,parent),failed)
            self.assertEqual(F["decode_exit_projection"](validation),{**projection,"disposition":"VALIDATION_FAILED"})
            result=[];written=F["emit_read_failure"](fallback,lambda:F["read_binding"](claim,parent),result.append)
            self.assertEqual(F["decode_exit_projection"](written),{**projection,"disposition":"WRITER_RETURNED"})
            self.assertEqual(result,[G["canonical"](diagnostic)])
            locale_problem[0]=ValueError("unexpected private locale")
            with self.assertRaises(F["SelfFailure"]) as x:F["self_child"](Fake(),claim,parent,baseline)
            self.assertEqual(x.exception.code,157);self.assertIsNone(x.exception.diagnostic)
            loader=LoaderFailure("known");loader.code=143;locale_problem[0]=loader
            with self.assertRaises(F["CompositeLocaleFailure"]) as x:F["self_child"](Fake(),claim,parent,baseline)
            self.assertEqual(x.exception.code,143)

        packed=F["canonical"]({"baselineProof":baseline,"localeLoader":locale_row,"directChildProof":proof});self.assertLessEqual(len(packed),4096)
    def test_current_finite_exit_fallback_claim_and_old_receipt(self):
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));G=runpy.run_path(str(H/"windows-0111-standard-user-contract.py"));raw=(H/F["READ_NO_RESULT_PRIOR"]).read_bytes()
        self.assertEqual((len(raw),F["sha"](raw)),(8326,F["READ_NO_RESULT_PRIOR_SHA"]))
        previous=json.loads(raw);old=previous["directClaimDiagnostic"];j=copy.deepcopy(previous["owned"]["jobDiagnostic"]);m=j["memberDiagnostic"]
        self.assertEqual(F["validate_claim_diagnostic"](old),old);self.assertEqual(j["rootExit"],154);self.assertIsNone(old["childReadCapture"])
        claim={"nonce":previous["owned"]["nonce"],"token":{"synthetic":True}}
        parent={"schema":2,"rootIdentitySha256":old["childReadBinding"]["rootIdentitySha256"],"rows":[{**pin,"identitySha256":str(i+1)*64} for i,pin in enumerate(F["DIRECT_PINS"].values())]}
        binding=F["read_binding"](claim,parent);d=F["read_diagnostic"](claim,parent);F["mark_read"](d,"held-open","propsys.dll");F["fail_read"](d,ValueError("private"))
        code=F["encode_exit_projection"](F["fallback_projection"](d),"WRITER_RETURNED");j["rootExit"]=code;next(x for x in m["members"] if x["role"]=="ROOT")["exitCode"]=code
        held=G["canonical"]({"schema":1,"claim":{"harmlessClaim":claim,"directClaim":parent},"claimIdentitySha256":"a"*64,"resultIdentitySha256":"b"*64})
        fb=F["read_exit_fallback"](code,held,held,binding,j,m);capture=F["read_capture"](G["canonical"](d),held,held,binding,j,m,root_exit=code)
        current={**old,"schema":3,"childReadBinding":binding,"childReadExitFallback":fb,"childReadCapture":capture}
        self.assertEqual(F["validate_claim_diagnostic"](current),current);self.assertFalse(fb["authority"])
        for bad in (held[:-1],held+b" "):
            with self.assertRaises(ValueError):F["read_exit_fallback"](code,bad,held,binding,j,m)
        with self.assertRaises(ValueError):F["read_exit_fallback"](code,held,held,binding,{**j,"activeProcesses":1},m)
        with self.assertRaises(ValueError):F["validate_claim_diagnostic"]({**current,"childReadExitFallback":None})
        with self.assertRaises(ValueError):F["validate_claim_diagnostic"]({**current,"childReadExitFallback":{**fb,"claimSha256":"a"*64}})
        self.assertIsNone(F["decode_exit_projection"](154));self.assertIsNone(F["decode_exit_projection"](2**31-1))
        scope={k:previous["owned"][k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")}
        pin=F["sha"](F["canonical"](F["probe_policy"]()));synthetic={**previous,"probePolicySha256":pin,"owned":{**previous["owned"],"jobDiagnostic":j},"directClaimDiagnostic":current}
        with patch.dict(F["validate_layout_report"].__globals__,{"PROBE_POLICY_SHA256":pin}):
            self.assertEqual(F["validate_layout_report"](synthetic,scope),synthetic)
            with self.assertRaises(ValueError):F["validate_layout_report"]({**synthetic,"status":"PENDING_EXTERNAL_CALLER"},scope)
            for key in ("candidateLoaded","nativeProductAuthorized","releaseAuthorized","externalCallerVerified"):
                with self.assertRaises(ValueError):F["validate_layout_report"]({**synthetic,key:True},scope)


    def test_current_locale_boundary_raw_and_parent_schema4(self):
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));G=runpy.run_path(str(H/"windows-0111-standard-user-contract.py"));B=F["locale_boundary_module"]();N=F["locale_boundary_native"]()
        raw=(H/F["LOCALE_BOUNDARY_PRIOR"]).read_bytes();self.assertEqual((len(raw),F["sha"](raw)),(8351,F["LOCALE_BOUNDARY_PRIOR_SHA"]))
        previous=json.loads(raw);historic=previous["directClaimDiagnostic"];self.assertEqual(historic["schema"],3);self.assertEqual(F["validate_claim_diagnostic"](historic),historic);self.assertEqual(previous["owned"]["jobDiagnostic"]["rootExit"],157);self.assertEqual(previous["status"],"NONPASS")
        j=copy.deepcopy(previous["owned"]["jobDiagnostic"]);m=j["memberDiagnostic"];code=B["CODES"]["initial-inventory-mismatch"];j["rootExit"]=code;next(x for x in m["members"] if x["role"]=="ROOT")["exitCode"]=code
        claim={"nonce":previous["owned"]["nonce"],"token":{"synthetic":True}};parent={"schema":2,"rootIdentitySha256":historic["childReadBinding"]["rootIdentitySha256"],"rows":[{**p,"identitySha256":str(i+1)*64} for i,p in enumerate(F["DIRECT_PINS"].values())]};binding=F["read_binding"](claim,parent)
        held=G["canonical"]({"schema":1,"claim":{"harmlessClaim":claim,"directClaim":parent},"claimIdentitySha256":"a"*64,"resultIdentitySha256":"b"*64})
        pins=N["layout_pins"]()
        def subset(ix):return {"indexes":ix,"count":len(ix),"sha256":F["sha"](G["canonical"]([pins[i] for i in ix]))}
        delta=B["subset_delta"](N,pins,subset([0,1]),subset([0,2]));self.assertTrue(delta["childReportedSubsetOnly"]);self.assertFalse(delta["baselineIndependentlyVerified"]);self.assertFalse(delta["observedIndependentlyVerified"])
        problem=B["BoundaryFailure"]("initial-inventory-mismatch",delta);payload=G["canonical"](B["failure_payload"](problem,binding,N,pins))
        code_only=F["read_locale_boundary"](code,None,held,held,binding,j,m);self.assertIsNone(code_only["ownedResult"])
        capture=F["read_locale_boundary"](code,payload,held,held,binding,j,m);self.assertFalse(capture["authority"])
        current={**historic,"schema":4,"childReadBinding":binding,"localeBoundaryCapture":capture};self.assertEqual(F["validate_claim_diagnostic"](current),current)
        pin=F["sha"](F["canonical"](F["probe_policy"]()));scope={k:previous["owned"][k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")};report={**previous,"probePolicySha256":pin,"owned":{**previous["owned"],"jobDiagnostic":j},"directClaimDiagnostic":current}
        with patch.dict(F["validate_layout_report"].__globals__,{"PROBE_POLICY_SHA256":pin}):
            self.assertEqual(F["validate_layout_report"](report,scope),report)
            for bad in ({**capture,"authority":True},{**capture,"rootExit":157},{**capture,"ownedResult":{**capture["ownedResult"],"sha256":"0"*64}}):
                with self.assertRaises(ValueError):F["validate_layout_report"]({**report,"directClaimDiagnostic":{**current,"localeBoundaryCapture":bad}},scope)
            with self.assertRaises(ValueError):F["validate_layout_report"]({**report,"owned":{**report["owned"],"jobDiagnostic":{**j,"cleanupDrainVerified":False}}},scope)
            with self.assertRaises(ValueError):F["validate_layout_report"]({**report,"status":"PENDING_EXTERNAL_CALLER"},scope)
        with self.assertRaises(ValueError):F["read_locale_boundary"](code,payload+b" ",held,held,binding,j,m)
        failure=F["CompositeLocaleBoundaryFailure"](problem)
        def fail(*a):raise ValueError("no diagnostic helper")
        for key in ("locale_boundary_module","locale_boundary_native"):
            with patch.dict(F["emit_locale_boundary"].__globals__,{key:fail}):
                self.assertEqual(F["emit_locale_boundary"](failure,fail,fail),code)
        with patch.dict(F["emit_locale_boundary"].__globals__,{"locale_boundary_module":lambda:{"emit_failure":fail}}):
            self.assertEqual(F["emit_locale_boundary"](failure,fail,fail),code)

    def test_actual_inventory_transition_red_green_and_parent_binding(self):
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));G=runpy.run_path(str(H/"windows-0111-standard-user-contract.py"));L=runpy.run_path(str(H/"windows-0111-source-locale-loader-probe.py"));N=F["locale_boundary_native"]();B=F["locale_boundary_module"]();P=runpy.run_path(str(H/"windows-0111-standard-user-cpwl.py"));pins=N["layout_pins"]()
        raw=(H/F["LOCALE_INVENTORY_PRIOR"]).read_bytes();self.assertEqual((len(raw),F["sha"](raw)),(10381,F["LOCALE_INVENTORY_PRIOR_SHA"]));actual=json.loads(raw);self.assertEqual(actual["status"],"NONPASS");capture=actual["directClaimDiagnostic"]["localeBoundaryCapture"];self.assertEqual(capture["rootExit"],168)
        delta=capture["ownedResult"]["proof"]["inventoryDelta"];self.assertTrue(delta["childReportedSubsetOnly"]);self.assertFalse(delta["baselineIndependentlyVerified"]);self.assertFalse(delta["observedIndependentlyVerified"])
        old,new=delta["expected"],delta["observed"];self.assertEqual((old["count"],new["count"]),(34,35));self.assertEqual(set(new["indexes"])-set(old["indexes"]),{48});self.assertEqual(pins[48],B["ALLOWED_ADDITION_PIN"])
        # Genuine retained subset structures RED under unchanged old strict
        # compare; only new phase-bound derivation accepts. Other fields below
        # are the old standalone fixture, never asserted actual current proof.
        with self.assertRaises(ValueError):L["exact_inventory"](old,new)
        prior=json.loads((H/F["LOCALE_PRIOR"]).read_bytes())["owned"];baseline={**prior["childProof"],"moduleSubset":old};before=G["canonical"](baseline)
        current,proof=B["locale_baseline"](N,pins,baseline,new)
        self.assertEqual(G["canonical"](baseline),before);self.assertEqual(current,{**baseline,"moduleSubset":new});self.assertEqual(proof,48);self.assertEqual(B["validate_locale_baseline"](N,pins,baseline,proof),current)
        current["token"]["userSidSha256"]="0"*64;self.assertEqual(G["canonical"](baseline),before)
        current=B["validate_locale_baseline"](N,pins,baseline,proof)
        def subset(ix):return {"indexes":sorted(ix),"count":len(ix),"sha256":F["sha"](G["canonical"]([pins[i] for i in sorted(ix)]))}
        unknown=next(i for i in range(78) if i not in new["indexes"])
        for bad in (subset(set(old["indexes"])-{old["indexes"][-1]}),subset(set(new["indexes"])|{unknown}),subset(set(old["indexes"])|{unknown}),{**new,"sha256":"0"*64},{**new,"indexes":new["indexes"]+[48]}):
            with self.assertRaises(ValueError):B["locale_baseline"](N,pins,baseline,bad)
        wrong=copy.deepcopy(pins);wrong[48]["sha256"]="0"*64
        with self.assertRaises(ValueError):B["locale_baseline"](N,wrong,baseline,new)
        _,equal=B["locale_baseline"](N,pins,baseline,old);self.assertIsNone(equal)
        for marker in (True,49,"48"):
            with self.assertRaises(ValueError):B["validate_locale_baseline"](N,pins,baseline,marker)
        with self.assertRaises(ValueError):B["validate_locale_baseline"](N,pins,{**baseline,"moduleSubset":new},48)
        # Old actual failure cannot authorize positive current layout even if
        # someone replaces its outer status and prospective source hash.
        prospective=F["sha"](F["canonical"](F["probe_policy"]()));scope={k:actual["owned"][k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")}
        with patch.dict(F["validate_layout_report"].__globals__,{"PROBE_POLICY_SHA256":prospective}):
            with self.assertRaises(ValueError):F["validate_layout_report"]({**actual,"probePolicySha256":prospective,"status":"PENDING_EXTERNAL_CALLER"},scope)
        # Parent raw exact typed proof with same original full baseline and
        # only derived locale hash/subset. No current real PASS fabricated.
        claim={k:baseline[k] for k in ("nonce","token","stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256","profileIdentitySha256","runtimeManifestSha256")}
        parent={"schema":2,"rootIdentitySha256":"a"*64,"rows":[{**p,"identitySha256":str(i+1)*64} for i,p in enumerate(F["DIRECT_PINS"].values())]}
        direct={"schema":3,"localeBaselineAddedIndex":proof,"rootIdentitySha256":parent["rootIdentitySha256"],"tokenSha256":F["sha"](F["canonical"](claim["token"])),"rows":[{**p,"maximumAllowedMappedAccess":0x120089} for p in parent["rows"]],"currentPrimaryBeforeAfter":True,"noThreadImpersonation":True,"readBeforeAfter":True,"normalizedBeforeAfter":True,"targetModuleLoaded":False,"runtimeTrustAuthorized":False}
        locale={**prior["localeLoader"],"baselineSha256":L["sha"](L["canonical"](current)),"moduleSubsetSha256":new["sha256"]};record={"baselineProof":baseline,"localeLoader":locale,"directChildProof":direct};wrapped={"harmlessClaim":claim,"directClaim":parent}
        packed=G["canonical"](record);self.assertLessEqual(len(packed),4096);self.assertEqual(P["locale_result"](packed,wrapped,composite=True),record);print("phase-bound synthetic full owned result bytes",len(packed))
        with self.assertRaises(ValueError):P["locale_result"](packed+b" ",wrapped,composite=True)
        for bad in ({**record,"baselineProof":{**baseline,"sourceMaterialSha256":"0"*64}},{**record,"localeLoader":{**locale,"baselineSha256":L["sha"](L["canonical"](baseline))}},{**record,"directChildProof":{**direct,"rootIdentitySha256":"b"*64}},{**record,"directChildProof":{**direct,"tokenSha256":"b"*64}},{**record,"directChildProof":{**direct,"localeBaselineAddedIndex":True}},{**record,"directChildProof":{k:v for k,v in {**direct,"schema":2}.items() if k!="localeBaselineAddedIndex"}}):
            with self.assertRaises(ValueError):P["locale_result"](G["canonical"](bad),wrapped,composite=True)
    def test_claim_diagnostic_exact_prior_and_first_subphase(self):
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));raw=(H/F["CLAIM_NONPASS"]).read_bytes();self.assertEqual(F["sha"](raw),F["CLAIM_NONPASS_SHA"])
        prior=json.loads(raw);P=runpy.run_path(str(H/"windows-0111-standard-user-cpwl.py"));scope={k:prior[k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")};self.assertEqual(P["validate_failure"](prior,scope),prior)
        self.assertFalse(prior["jobDiagnostic"]["resumed"]);self.assertFalse(prior["accountCleanupVerified"]);self.assertTrue(prior["jobDiagnostic"]["cleanupDrainVerified"])
        d=F["claim_diagnostic"]();F["mark_claim"](d,"primary-open");F["note_claim_error"](d,5);F["fail_claim"](d,ValueError("secret path ignored"))
        first={"phase":"primary-open","role":None,"round":"pre","kind":"VALIDATION","apiStage":None,"win32Error":5}
        self.assertEqual(d["firstFailure"],first)
        F["mark_claim"](d,"file-close","oleacc.dll");F["fail_claim"](d,RuntimeError("cleanup detail ignored"));self.assertEqual(d["firstFailure"],first);self.assertNotIn(b"secret",F["canonical"](d));self.assertEqual(F["validate_claim_diagnostic"](d),d)
        e=F["claim_diagnostic"]();F["mark_claim"](e,"effective-access","propsys.dll");e["rows"]["propsys.dll"].update(accessCheckApiSuccess=True,accessStatus=True,maximumAllowedMappedAccess=0x1301bf);F["fail_claim"](e,ValueError("not readonly"))
        self.assertEqual(F["validate_claim_diagnostic"](e)["firstFailure"]["role"],"propsys.dll")
        for bad in ({**e,"authority":True},{**e,"phase":"private path"},{**e,"firstFailure":{**e["firstFailure"],"role":"arbitrary.dll"}},{**e,"rows":{**e["rows"],"propsys.dll":{**e["rows"]["propsys.dll"],"observedSha256":"arbitrary path"}}}):
            with self.assertRaises(ValueError):F["validate_claim_diagnostic"](bad)
    def test_composite_probe_only_dormant_and_exclusive(self):
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));G=runpy.run_path(str(H/"windows-0111-standard-user-contract.py"))
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":O["REPO"],"GITHUB_REF":O["COMBINED_REF"],"GITHUB_WORKFLOW_REF":O["REPO"]+"/"+O["WORKFLOW"]+"@"+O["COMBINED_REF"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"123",F["MODE"]:"false",F["PROBE_MODE"]:"true",**{k:"false" for k in F["OTHERS"]}}
        self.assertIsNone(F["PROBE_POLICY_SHA256"]);self.assertEqual(F["POLICY_SHA256"],F["sha"](F["canonical"](F["policy"]())))
        for wrong in (None,"0"*64):
            with patch.dict(F["require_probe_external"].__globals__,{"PROBE_POLICY_SHA256":wrong}):
                with self.assertRaises(ValueError):F["require_probe_external"](env)
        with self.assertRaises(ValueError):F["require_probe_external"](env)
        with self.assertRaises(ValueError):F["require_probe_external"]({**env,"RF_LINK_FORMAT_FIXTURE_0111":"true"})
        with patch.dict(F["require_probe_external"].__globals__,{"PROBE_POLICY_SHA256":F["sha"](F["canonical"](F["probe_policy"]())),"POLICY_SHA256":None}):
            self.assertEqual(F["require_probe_external"](env),F["probe_policy"]())
            for k in (*F["OTHERS"],F["MODE"],F["LOCALE"],F["INTERNAL"]):
                with self.assertRaises(ValueError):F["require_probe_external"]({**env,k:"true"})
            internal={**env,F["MODE"]:"true"}
            F["require"](internal);F["require"]({**internal,F["LOCALE"]:"true",F["INTERNAL"]:"true"},internal=True)
            with self.assertRaises(ValueError):F["require"]({**internal,F["PROBE_MODE"]:"false"})
        with self.assertRaises(ValueError):O["dispatch_options"](env)
        self.assertFalse(F["probe_policy"]()["cargoAuthorized"])
        workflow=(H.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("observe_0111_composite_layout_probe:",workflow);self.assertIn("windows-0111-standard-user-native-caller.py composite-probe",workflow)
        self.assertEqual(workflow.count("!inputs.observe_0111_composite_layout_probe"),3)
        self.assertIn("nsh-0111-composite-layout-probe-",workflow)

    def test_composite_outer_finalization_pending_nonpass_only(self):
        C=runpy.run_path(str(H/"windows-0111-standard-user-native-caller.py"));real=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));G=C["G"]
        scope={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":123,"nonce":"c"*32,"policySha256":"d"*64};base={k:scope[k] for k in ("recipeHead","recipeTree","runId")}
        policy=real["probe_policy"]();self.assertEqual(policy["outerSourceFinalization"],{"outerSeconds":1500,"prePostFullAttestation":True,"pendingEvidenceNonpassOnly":True,"priorOuterTimeoutRunId":52924818778,"priorOuterTimeoutLogSha256":"766f2a9ae40d3357a4b81b23a26c329045b51eec3ff3d49036772bbec02bc618"})
        pin=real["sha"](real["canonical"](policy));events=[];candidate={"runtimeManifest":{"modules":["synthetic-only"]},"childProof":{"moduleSubset":{"synthetic":True}}}
        def layout(row,actual_scope):
            self.assertEqual(row,candidate);self.assertEqual(actual_scope,scope);events.append("layout")
        def collision(modules,subset):
            self.assertEqual(modules,candidate["runtimeManifest"]["modules"]);self.assertEqual(subset,candidate["childProof"]["moduleSubset"]);events.append("collision")
        N={**C["N"],"validate_collision_free_baseline":collision}
        F={**real,"PROBE_POLICY_SHA256":pin,"probe_policy":lambda:policy,"validate_layout":layout,"locale_context":contextlib.nullcontext,"validate_layout_report":lambda row,actual_scope:events.append(("final-validated",row["status"]))}
        cg=C["baseline"].__globals__
        with patch.dict(cg,{"N":N}):
            row=C["pending_layout_report"](candidate,scope,F)
            self.assertEqual(row["status"],"NONPASS");self.assertFalse(row["acceptanceAuthorized"])
            self.assertEqual(row["ownedCandidateSha256"],real["sha"](G["canonical"](candidate)))
            self.assertEqual(events,["layout","collision"])
            for bad in ({**row,"status":"PENDING_EXTERNAL_CALLER"},{**row,"scope":"EXACT_COMPOSITE_LAYOUT_PROBE_ONLY"},{**row,"postSourceAttestationVerified":True},{**row,"acceptanceAuthorized":True},{**row,"ownedCandidateSha256":"0"*64},{**row,"recipe":{**base,"runId":124}},{**row,"probePolicySha256":"0"*64},{**row,"ownedCandidate":{**candidate,"extra":True}}):
                with self.assertRaises(ValueError):C["validate_pending_layout_report"](bad,scope,F)
            with self.assertRaises(ValueError):C["validate_pending_layout_report"](row,scope,{**F,"PROBE_POLICY_SHA256":None})
            with self.assertRaises(ValueError):real["validate_layout_report"](row,scope)
        # Execute the real parent control flow with a synthetic fixture only.
        # Pending publication precedes post-source; only exact successful
        # finalization can write the final layout receipt. Interrupted/failed
        # post-source leaves the separate NONPASS pending diagnostic untouched.
        import os
        original_run_path=runpy.run_path
        def paths(path):
            if Path(path).name=="windows-0111-source-first-composite.py":return F
            return original_run_path(path)
        def simulate(problem):
            events.clear()
            with tempfile.TemporaryDirectory(prefix="rf-composite-outer-source-test-") as tmp:
                runner=Path(tmp);obs=lambda:events.append("post-source")
                def attest():
                    obs()
                    if problem is not None:raise problem
                def save(path,data):
                    events.append(("save",path.name,data["status"]))
                    return real["sha"](G["canonical"](data))
                def output(runner,values):events.append(("output",dict(values)))
                P={**C["P"],"run_preflight":lambda *_a,**_k:candidate}
                with patch.dict(cg,{"N":N,"G":{**G,"require_native_admission":lambda _:policy},"P":P,"identity":lambda:({"attest_source_paths":attest},base,runner),"expected":lambda *_:scope,"effective_policy":lambda *_:policy,"save":save,"workflow_output":output}),patch.object(runpy,"run_path",side_effect=paths),patch.dict(os.environ,{"RF_COMPOSITE_LAYOUT_PROBE_0111":"true","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"false"}):
                    if isinstance(problem,KeyboardInterrupt):
                        with self.assertRaises(KeyboardInterrupt):C["baseline"](probe=True)
                    else:self.assertEqual(C["baseline"](probe=True),0 if problem is None else 2)
            p=events.index(("save","layout-probe-pending.json","NONPASS"));s=events.index("post-source")
            self.assertLess(p,s);self.assertEqual(events[p+1][0],"output");self.assertEqual(events[p+1][1]["layout_pending_evidence_ready"],"true")
            final=[v for v in events if type(v) is tuple and v[0]=="save" and v[1]=="layout-probe.json"]
            self.assertEqual(final,[("save","layout-probe.json","PENDING_EXTERNAL_CALLER")] if problem is None else [])
            if final:self.assertLess(s,events.index(final[0]))
            self.assertEqual(any(type(v) is tuple and v[0]=="output" and v[1].get("layout_evidence_ready")=="true" for v in events),problem is None)
        for problem in (None,ValueError("private post-source nonpass"),KeyboardInterrupt()):simulate(problem)

    def test_claim_probe_failure_report_never_relabels_cleanup(self):
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));prior=json.loads((H/F["CLAIM_NONPASS"]).read_bytes());scope={k:prior[k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")}
        # Synthetic finer diagnostic layered onto the historical broad failure
        # only for pure validator test; never a claim of historical cause.
        diag=F["claim_diagnostic"]();F["mark_claim"](diag,"primary-open");F["note_claim_error"](diag,5);F["fail_claim"](diag,ValueError("synthetic"))
        pin=F["sha"](F["canonical"](F["probe_policy"]()))
        row={"schema":1,"scope":"EXACT_COMPOSITE_LAYOUT_PROBE_ONLY","status":"NONPASS","recipe":{k:scope[k] for k in ("recipeHead","recipeTree","runId")},"probePolicySha256":pin,"owned":prior,"directClaimDiagnostic":diag,"localeCaptureDiagnostic":None,"externalCallerVerified":False,"cargoInvoked":False,"candidateLoaded":False,"nativeProductAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False}
        with patch.dict(F["validate_layout_report"].__globals__,{"PROBE_POLICY_SHA256":pin}):
            self.assertEqual(F["validate_layout_report"](row,scope),row);self.assertFalse(row["owned"]["accountCleanupVerified"])
            for bad in ({**row,"candidateLoaded":True},{**row,"externalCallerVerified":True},{**row,"status":"PENDING_EXTERNAL_CALLER"},{**row,"directClaimDiagnostic":{**diag,"authority":True}}):
                with self.assertRaises(ValueError):F["validate_layout_report"](bad,scope)
        self.assertNotIn(b"synthetic",F["canonical"](row))

    def test_claim_impersonation_primary_survives_restore_failure(self):
        F=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));U=runpy.run_path(str(H/"windows-0111-restricted-native-candidate.py"))
        trace={"stage":"actual-thread-token","assigned":True,"verified":False,"errorCode":5,"restoreStage":"revert","restoreErrorCode":87}
        row=F["claim_diagnostic"]();F["mark_claim"](row,"impersonation");F["fail_impersonation"](row,U["StartupProbeFailure"](87),trace)
        self.assertEqual(row["firstFailure"],{"phase":"impersonation","role":None,"round":"pre","kind":"STARTUP_PROBE","apiStage":None,"win32Error":5})
        self.assertEqual(row["restoreFailure"],{"round":"pre","stage":"revert","win32Error":87});self.assertEqual(row["impersonationTrace"],trace);self.assertEqual(F["validate_claim_diagnostic"](row),row)
        bad=copy.deepcopy(row);bad["firstFailure"]["win32Error"]=87
        with self.assertRaises(ValueError):F["validate_claim_diagnostic"](bad)
        # Previously captured body failure may not be overwritten either.
        body=F["claim_diagnostic"]();F["mark_claim"](body,"file-open","oleacc.dll");F["fail_claim"](body,U["StartupProbeFailure"](5));first=body["firstFailure"].copy()
        F["fail_impersonation"](body,U["StartupProbeFailure"](87),{**trace,"stage":"verified","verified":True})
        self.assertEqual(body["firstFailure"],first);self.assertEqual(body["restoreFailure"]["win32Error"],87);F["validate_claim_diagnostic"](body)

    def test_probe_direct_source_foreign_blocks_before_api(self):
        import os,ctypes,subprocess
        N=runpy.run_path(str(H/"windows-0111-standard-user-native-runtime.py"));C=runpy.run_path(str(H/"windows-0111-standard-user-native-caller.py"))
        with patch.dict(os.environ,{"RF_COMPOSITE_LAYOUT_PROBE_0111":"true","RF_STANDARD_USER_NATIVE_0111":"true","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"false"}),patch.object(ctypes,"WinDLL",side_effect=AssertionError("no actual API"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no actual spawn")) as spawn:
            for fn,args in ((N["execute_foreign_fixture"],(None,)*6),(N["actual_ordinary_stage_access"],(None,)*5),(N["foreign_intent"],(None,)*5),(M["require_standard_source_policy"],(None,None)),(C["foreign_series"],())):
                with self.assertRaises(ValueError):fn(*args)
            api.assert_not_called();spawn.assert_not_called()

    def test_workflow(self):
        w=(H.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("observe_0111_source_compile_diagnostic:",w);self.assertIn("!inputs.observe_0111_source_compile_diagnostic",w)
        self.assertIn("['require_admission'](os.environ)",w)
        self.assertEqual(w.count("/source-compile-diagnostic.json"),1)
        self.assertNotIn("source-compile-diagnostic-*.exe",w)
"""Pure exact dormant real source variant tests. No Rust/Cargo/Windows execution."""
import copy, json, pathlib, runpy, struct, subprocess, sys, unittest
from pathlib import PureWindowsPath as W
HERE=pathlib.Path(__file__).resolve().parent
V=runpy.run_path(str(HERE/"windows-0111-source-test-manifest-variant.py"))
REPO=HERE.parent
def git(args):
    return subprocess.check_output(["git","-C",str(REPO),*args],timeout=20)
def env():
    return {**dict.fromkeys(V["ROLE_TRUE"],"true"),**dict.fromkeys(V["ROLE_FALSE"],"false"),"RF_PRODUCT_MANAGED_LINK_PROBE_0111":"off","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_RUN_ATTEMPT":"1","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40}
def recipe_proof(e):
    return {"scope":"SOURCE_TEST_VARIANT_RECIPE_PROJECTION_ONLY","recipeHead":e["GITHUB_SHA"],"recipeTree":e["RF_EXPECTED_RECIPE_TREE"],"variant":V["variant_receipt"](e["GITHUB_SHA"],e["RF_EXPECTED_RECIPE_TREE"]),"qualificationAuthority":False}
def cargo_rows():
    root=W("C:/source");target=W("C:/target");package=root/"crates/nsh-platform-windows";pkg="path+"+package.as_uri()+"#0.11.1"
    out=target/V["TARGET"]/"release/build/nsh-platform-windows-0123456789abcdef/out";exe=target/V["TARGET"]/"release/deps/nsh_platform_windows-0123456789abcdef.exe"
    rows=[{"reason":"build-script-executed","package_id":pkg,"out_dir":str(out)},{"reason":"compiler-artifact","package_id":pkg,"manifest_path":str(package/"Cargo.toml"),"target":{"name":"nsh_platform_windows","kind":["lib"],"src_path":str(package/"src/lib.rs")},"profile":{"test":True},"executable":str(exe)},{"reason":"build-finished","success":True}]
    return str(root),str(target),rows,exe,out/"source-libtest-manifest.res"
def ndjson(rows):return b"".join(V["canonical"](r) for r in rows)
def pe(raw=None,lang=0):
    p=bytearray(4096);p[:2]=b"MZ";struct.pack_into("<I",p,0x3c,0x80);p[0x80:0x84]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",p,0x84,0x8664,1,0,0,0,0xf0,2);opt=0x98
    struct.pack_into("<H",p,opt,0x20b);struct.pack_into("<I",p,opt+108,16)
    struct.pack_into("<IIII",p,opt+0xf0+8,0x800,0x1000,0x800,0x400)
    if raw is not None:
        struct.pack_into("<II",p,opt+112+2*8,0x1000,0x800);base=0x400
        for off in (0,24,48):struct.pack_into("<IIHHHH",p,base+off,0,0,0,0,0,1)
        struct.pack_into("<II",p,base+16,24,0x80000018);struct.pack_into("<II",p,base+40,1,0x80000030);struct.pack_into("<II",p,base+64,lang,72)
        struct.pack_into("<IIII",p,base+72,0x1100,len(raw),0,0);p[base+256:base+256+len(raw)]=raw
    return bytes(p)
class SourceVariantContract(unittest.TestCase):
    def test_variant_diagnostic_selector_needs_exact_source(self):
        e=env();new=(REPO/V["BUILD_PATH"]).read_bytes();old=git(["show",V["BASE"]+":"+V["BUILD_PATH"]])
        self.assertTrue(D["variant_child_requested"](e,new))
        for raw in (old,new+b" ",None):
            self.assertFalse(D["variant_child_requested"](e,raw))
        for name in V["ROLE_TRUE"]:
            self.assertFalse(D["variant_child_requested"](e|{name:"false"},new))
    def test_actual_git_variant_lineage(self):
        raw=(REPO/V["BUILD_PATH"]).read_bytes()
        self.assertEqual(V["projected_tree"](git,raw),V["PROJECTION_TREE"])
        self.assertEqual(V["row"](raw),V["AFTER"])
    def test_old_recipe_refuses_typed_variant(self):
        e=env();e["GITHUB_SHA"]=e["RF_EXPECTED_RECIPE_SHA"]=git(["rev-parse","HEAD"]).decode().strip();e["RF_EXPECTED_RECIPE_TREE"]=git(["rev-parse","HEAD^{tree}"]).decode().strip()
        with self.assertRaises(ValueError):V["verify_recipe_variant"](git,e,git(["show",V["BASE"]+":"+V["BUILD_PATH"]]),git(["show","HEAD:"+V["HOST_MANIFEST"]]))
    def test_typed_variant_recipe_projection_positive_and_drift(self):
        e=env();new=(REPO/V["BUILD_PATH"]).read_bytes();manifest=git(["show",V["BASE"]+":"+V["HOST_MANIFEST"]])
        fake={("rev-parse","HEAD"):(e["GITHUB_SHA"]+"\n").encode(),("rev-parse","HEAD^{tree}"):(e["RF_EXPECTED_RECIPE_TREE"]+"\n").encode(),("rev-list","--parents","-n","1",e["GITHUB_SHA"]):(e["GITHUB_SHA"]+" "+V["RECIPE_PARENT"]+"\n").encode(),("rev-parse",V["RECIPE_PARENT"]+"^{tree}"):(V["RECIPE_PARENT_TREE"]+"\n").encode(),("show",e["GITHUB_SHA"]+":"+V["BUILD_PATH"]):new,("show",e["GITHUB_SHA"]+":"+V["HOST_MANIFEST"]):manifest}
        def read(args):return fake[tuple(args)] if tuple(args) in fake else git(args)
        self.assertEqual(V["verify_recipe_variant"](read,e,new,manifest),recipe_proof(e))
        for a,z in ((new+b" ",manifest),(new,manifest+b" ")):
            with self.assertRaises(ValueError):V["verify_recipe_variant"](read,e,a,z)
    def test_child_only_marker_exact_route(self):
        e=env();orig=e.copy();cargo=r"C:\\tools\\cargo.exe";argv=[cargo,*V["ARGS"]]
        child=V["child_environment"](e,cargo,argv,recipe_proof(e))
        self.assertEqual(e,orig);self.assertEqual(child,{**orig,V["MARKER"]:V["VALUE"]})
        self.assertNotIn(V["MARKER"],e)
        for key in (V["MARKER"],V["MARKER"].lower(),"RustC_Wrapper"):
            with self.assertRaises(ValueError):V["child_environment"]({**e,key:""},cargo,argv,recipe_proof(e))
        for extra in ({**e,"RF_PRODUCT_LINK_JOB_POLICY_JSON":""},{k:v for k,v in e.items() if k!="RF_PRODUCT_MANAGED_LINK_PROBE_0111"}):
            with self.assertRaises(ValueError):V["child_environment"](extra,cargo,argv,recipe_proof(e))
        for key in V["ROLE_TRUE"]+V["ROLE_FALSE"]:
            bad={**e,key:"false" if key in V["ROLE_TRUE"] else "true"}
            with self.assertRaises(ValueError):V["child_environment"](bad,cargo,argv,recipe_proof(e))
        for bad in (argv[:-1],argv+["--all-targets"],[cargo,"build",*argv[2:]]):
            with self.assertRaises(ValueError):V["child_environment"](e,cargo,bad,recipe_proof(e))
        bad=recipe_proof(e);bad["variant"]["variantTree"]="0"*40
        with self.assertRaises(ValueError):V["child_environment"](e,cargo,argv,bad)
    def test_cargo_unique_selected_exe_and_res_outdir(self):
        root,target,rows,exe,res=cargo_rows()
        self.assertEqual(V["select_cargo_output"](ndjson(rows),root,target),(exe,res))
        for change in (lambda a:a[2].update(success=1),lambda a:a[0].update(out_dir=r"C:\\foreign\\out"),lambda a:a[0].update(package_id="path+file:///C:/foreign#0.11.1"),lambda a:a.append(dict(a[0])),lambda a:a.append(dict(a[1])),lambda a:a[1]["profile"].update(test=1),lambda a:a[1]["target"].update(kind=["bin"])):
            bad=copy.deepcopy(rows);change(bad)
            with self.assertRaises(ValueError):V["select_cargo_output"](ndjson(bad),root,target)
    def test_cargo_child_plan_real_source_entry(self):
        e=env();cargo=r"C:\tools\cargo.exe";argv=[cargo,*V["ARGS"]]
        held=recipe_proof(e)
        original=e.copy()
        command,child=D["cargo_child_plan"](e,cargo,argv,held)
        self.assertEqual(command,argv);self.assertEqual(e,original)
        self.assertEqual(child,{**original,V["MARKER"]:V["VALUE"]})
        self.assertEqual(D["cargo_child_plan"](e,cargo,argv,None),(argv,e))
        old=git(["show",V["BASE"]+":"+V["BUILD_PATH"]])
        new=(REPO/V["BUILD_PATH"]).read_bytes()
        self.assertFalse(V["source_mode"](old,{}));self.assertTrue(V["source_mode"](new,e))
        for bad in ({},e|{"RF_PRODUCT_FULLPATH_REPLAY_0111":"true"},e|{V["MARKER"].lower():""},e|{"RF_PRODUCT_LINK_JOB_POLICY_JSON":""}):
            with self.assertRaises(ValueError):V["source_mode"](new,bad)
        with self.assertRaises(ValueError):D["cargo_child_plan"]({V["MARKER"].lower():""},cargo,argv,None)
    def test_typed_source_receipt_rejects_product_and_drift(self):
        e=env();v=V["variant_receipt"](e["GITHUB_SHA"],e["RF_EXPECTED_RECIPE_TREE"])
        manifest=git(["show",V["BASE"]+":"+V["HOST_MANIFEST"]]);parser=(REPO/"rillframe-dist/windows-0111-source-comctl-provenance.py").read_bytes()
        res=struct.pack("<IIHHHH",0,32,0xffff,0,0xffff,0)+bytes(16)+struct.pack("<IIHHHHIHHII",len(manifest),32,0xffff,24,0xffff,1,0,0x0030,0,0,0)+manifest
        image=pe(manifest);meta=V["row"](image);projection=V["static_projection"](image,res,parser,v)
        expected={"recipeHeadSha":e["GITHUB_SHA"],"recipeTree":e["RF_EXPECTED_RECIPE_TREE"]}
        row={"schema":3,"scope":"ORDINARY_SOURCE_TEST_VARIANT_FIRST_ONLY","status":"ACTUAL_SOURCE_TEST_VARIANT_COMPILE_ONLY_REVIEW_REQUIRED","sourceTestVariant":v,"liveHoldEstablishedForSourceListing":True,"liveHoldEstablishedForProduct":False,"failedStage":None,"failureReason":None,"baseCombinedSourceRevision":V["BASE"],"baseCombinedSourceTree":V["BASE_TREE"],"compile":{"actualTestExe":meta},"staticManifestProjection":projection,**dict.fromkeys(("productBuildAuthorized","nativeLoadAuthorized","testExecutionAuthorized","releaseAuthorized"),False)}
        self.assertEqual(V["validate_typed_receipt"](row,expected,meta),row)
        for key,value in (("liveHoldEstablishedForProduct",True),("liveHoldEstablishedForSourceListing",1),("combinedSourceRevision",V["BASE"]),("schema",2),("sourceTestVariant",v|{"schema":True}),("scope","STANDARD_NATIVE_SOURCE_FIRST_ONLY"),("staticManifestProjection",projection|{"qualificationAuthority":True})):
            with self.assertRaises(ValueError):V["validate_typed_receipt"](row|{key:value},expected,meta)
        with self.assertRaises(ValueError):D["validate_source_first_receipt"](row,{})
    def test_exact_actual_host_resource_and_static_pe(self):
        manifest=git(["show",V["BASE"]+":"+V["HOST_MANIFEST"]]);parser=(REPO/"rillframe-dist/windows-0111-source-comctl-provenance.py").read_bytes()
        res=struct.pack("<IIHHHH",0,32,0xffff,0,0xffff,0)+bytes(16)+struct.pack("<IIHHHHIHHII",len(manifest),32,0xffff,24,0xffff,1,0,0x0030,0,0,0)+manifest
        self.assertEqual(V["row"](res),V["RESOURCE"])
        r=V["static_projection"](pe(manifest),res,parser,V["variant_receipt"]("a"*40,"b"*40));self.assertEqual(r["classification"],"v6");self.assertEqual(r["language"],0)
        self.assertEqual(r["embedded"],V["MANIFEST"]);self.assertFalse(r["qualificationAuthority"]);self.assertFalse(r["productBuildAuthorized"])
        for data,resource,source in ((pe(),res,parser),(pe(manifest,1033),res,parser),(pe(manifest.replace(b"6.0.0.0",b"5.0.0.0")),res,parser),(pe(manifest),res+b" ",parser),(pe(manifest),res,parser+b" ")):
            with self.assertRaises(ValueError):V["static_projection"](data,resource,source,V["variant_receipt"]("a"*40,"b"*40))



if __name__=="__main__":unittest.main()
