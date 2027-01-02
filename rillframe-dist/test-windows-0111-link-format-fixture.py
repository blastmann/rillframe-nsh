"""Pure source-only tests, no actual MSVC or API."""
import ctypes,os,runpy,subprocess,unittest
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
F=runpy.run_path(str(HERE/"windows-0111-link-format-fixture.py"))
class Fixture(unittest.TestCase):
    def test_shape_preserves_relevant_grammar_not_private_text(self):
        raw=b'  Searching C:\\Users\\Secret\\fixture_guard.lib:\r\n    Found __CxxFrameHandler4\r\n      Referenced in C:\\Users\\Secret\\0000000000000000-cxx_guard.o\r\n      Loaded C:\\Users\\Secret\\vcruntime.lib(vcruntime140_1.dll)\r\n'
        p=F["projection"](raw);s=F["canonical"](p)
        self.assertNotIn(b'Secret',s);self.assertNotIn(b'Users',s);self.assertNotIn(b'C:',s)
        self.assertIn(b'__CxxFrameHandler4',s);self.assertIn(b'Loaded',s);self.assertIn(b'vcruntime.lib(vcruntime140_1.dll)',s)
        self.assertEqual(p["recognizedVerbCounts"],{"Searching":1,"Loaded":1,"Found":1,"Referenced":1});self.assertEqual(p["rawSha256"],F["sha"](raw));self.assertFalse(p["truncated"])
        self.assertEqual(len(p["lineFormats"]),4);self.assertEqual(F["validate_projection"](p),p)
        with self.assertRaises(ValueError):F["validate_projection"]({**p,"lineFormats":[{**p["lineFormats"][0],"shape":"SecretFile"},*p["lineFormats"][1:]]})
    def test_bounds_and_unknown_shapes(self):
        row=F["projection"](b'Unexpected fixture_guard WeirdName:Thing\n'*129)
        self.assertTrue(row["truncated"]);self.assertEqual(len(row["lineFormats"]),128);self.assertEqual(row["relevantLines"],129)
        self.assertNotIn(b'WeirdName',F["canonical"](row));self.assertNotIn(b'Thing',F["canonical"](row))
        with self.assertRaises(ValueError):F["projection"](b'x'*(F["MAX_TEXT"]+1))
    def test_exact_tiny_commands_no_candidate_or_run(self):
        work=HERE;paths={n:work/n for n in F["T"]["TOOLS"]};cmds=F["commands"](paths,work/"lib.exe",work,work,work/"ucrt.lib")
        self.assertEqual([x[0] for x in cmds],["guard","entry","archive","link","object-symbols","archive-symbols","imports"])
        self.assertTrue(all(a[0].name in ("cl.exe","link.exe","dumpbin.exe","lib.exe") for _,a in cmds))
        link=cmds[3][1];self.assertIn("/NOENTRY",link);self.assertIn("/VERBOSE:LIB",link);self.assertIn("/NODEFAULTLIB",link)
        self.assertTrue(any(str(a).endswith("fixture.map") for a in link));self.assertNotIn("nsh_platform_windows.dll",str(cmds))
        self.assertEqual(F["sha"]((HERE.parent/"crates/nsh-platform-windows/src/cxx_guard.cpp").read_bytes()),F["GUARD_SHA"])
    def test_late_lineage_refusal_keeps_nonpass_before_upload(self):
        row={"status":"NONPASS"};seen=[]
        def refuse():seen.append(row["status"]);raise ValueError("lineage changed")
        with self.assertRaises(ValueError):F["finalize_success"](row,refuse)
        self.assertEqual(row,{"status":"NONPASS"});self.assertEqual(seen,["NONPASS"])
        F["finalize_success"](row,lambda:seen.append(row["status"]));self.assertEqual(seen,["NONPASS","NONPASS"]);self.assertEqual(row["status"],"ACTUAL_FORMAT_OBSERVED_REVIEW_REQUIRED")
        import inspect
        source=inspect.getsource(F["main"]);self.assertLess(source.index('finalize_success(result,O["attest_source_paths"])'),source.index('mark_evidence_ready(runner,identity["runId"])'))
        pending=inspect.getsource(F["finalize_fullpath_evidence"]);self.assertLess(pending.index('pending_raw=evidence_raw(pending)'),pending.index('mark_evidence_ready(runner,run_id,"pending")'));self.assertLess(pending.index('finalize_success(result,O["attest_source_paths"])'),pending.index('mark_evidence_ready(runner,run_id,"final")'));self.assertNotIn("os.replace",pending)
    def test_fullpath_pending_and_final_are_separate_fail_closed_artifacts(self):
        import contextlib,json,tempfile
        identity={"runId":123};base={"scope":"TINY_HOSTED_MSVC_LINK_FORMAT_ONLY","runId":123,"status":"NONPASS","failedStage":None,"candidateLoaded":False,"cargoInvoked":False,"fixtureExecuted":False,"releaseAuthorized":False,"linkedClosureVerified":False,"observations":{"fullpathProbe":{"status":"synthetic"}}}
        real=runpy.run_path
        # Exact workflow predicate and dynamic leaf are mirrored for this
        # truth table; no positive candidate on failure/cancelled outcome.
        def selected(outcome,markers):
            p="pending" in markers;f="final" in markers;l="legacy" in markers
            if outcome=="success" and p and f:return "format-evidence.json"
            if outcome!="success" and p:return "format-evidence-pending.json"
            if l and not p and not f:return "format-evidence.json"
            return None
        workflow=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("steps.link_format_fixture.outcome == 'success' && steps.link_format_fixture.outputs.format_evidence_final_ready == 'true' && steps.link_format_fixture.outputs.format_evidence_pending_ready == 'true'",workflow)
        self.assertIn("steps.link_format_fixture.outcome != 'success' && steps.link_format_fixture.outputs.format_evidence_pending_ready == 'true'",workflow)
        self.assertIn("&& 'format-evidence-pending.json' || 'format-evidence.json'",workflow)
        self.assertEqual(selected("failure",{"legacy"}),"format-evidence.json")
        self.assertIsNone(selected("success",{"pending"}));self.assertIsNone(selected("failure",{"final"}))
        self.assertEqual(selected("cancelled",{"pending","final"}),"format-evidence-pending.json")
        for outcome in ("FAIL","INTERRUPT","SUCCESS","FINAL_CHANGED","OUTER_EXIT_FAILURE","OUTER_EXIT_INTERRUPT","AFTER_FINAL_MARK"):
            with tempfile.TemporaryDirectory(prefix="rf-tiny-pending-pure-") as td:
                runner=Path(td).resolve();work=runner/"nsh-0111-link-format-123";work.mkdir();pending_path=work/"format-evidence-pending.json";final_path=work/"format-evidence.json"
                row={**base,"observations":dict(base["observations"])};readiness={"published":False};events=[];markers=set()
                @contextlib.contextmanager
                def held(api,path,directory=False,limit=None):
                    initial=None if directory else path.read_bytes()
                    yield {"meta":None if directory else {"bytes":len(initial),"sha256":F["sha"](initial)}}
                    if initial is not None:self.assertEqual(path.read_bytes(),initial)
                    if path==final_path and outcome=="FINAL_CHANGED":final_path.write_bytes(b"changed")
                    if directory and outcome=="OUTER_EXIT_FAILURE":raise ValueError("late directory refusal")
                    if directory and outcome=="OUTER_EXIT_INTERRUPT":raise KeyboardInterrupt()
                def mark(r,run_id,kind):
                    self.assertEqual((r,run_id),(runner,123));pending=json.loads(pending_path.read_bytes())
                    self.assertEqual(pending["status"],"NONPASS");self.assertEqual(pending["failedStage"],"post-source");self.assertFalse(pending["fixtureExecuted"])
                    self.assertEqual(pending["observations"]["postSourcePending"],{"status":"POST_SOURCE_PENDING","finalAttestationVerified":False,"authority":False});events.append(kind);markers.add(kind)
                    if kind=="final":
                        self.assertEqual(json.loads(final_path.read_bytes())["status"],"ACTUAL_FORMAT_OBSERVED_REVIEW_REQUIRED")
                        if outcome=="AFTER_FINAL_MARK":raise KeyboardInterrupt()
                def attest():
                    self.assertEqual(events,["pending"]);self.assertEqual(json.loads(pending_path.read_bytes())["status"],"NONPASS");events.append("attest")
                    if outcome=="FAIL":raise ValueError("late source refusal")
                    if outcome=="INTERRUPT":raise KeyboardInterrupt()
                def mocked(path):
                    if Path(path).name=="observe-windows-0111-producer.py":return {"run":lambda args:"a"*40,"hosted_identity":lambda *a:identity,"attest_source_paths":attest}
                    return real(path)
                with patch.dict(os.environ,{"RUNNER_TEMP":str(runner)}),patch.dict(F["finalize_fullpath_evidence"].__globals__,{"require_admission":lambda *_:None,"mark_evidence_ready":mark,"FULLPATH_TINY_POLICY_SHA256":"65b017fe822f9338de6f2469186aae9666cc9a312e9b3f2b554cf3231c89d702"}),patch.dict(F["F"],{"held_identity":held}),patch.object(runpy,"run_path",side_effect=mocked):
                    if outcome=="SUCCESS":
                        F["finalize_fullpath_evidence"](row,work,runner,123,object(),readiness)
                        final=json.loads(final_path.read_bytes());self.assertEqual(final["status"],"ACTUAL_FORMAT_OBSERVED_REVIEW_REQUIRED");self.assertIsNone(final["failedStage"]);self.assertNotIn("postSourcePending",final["observations"]);self.assertFalse(final["fixtureExecuted"])
                        self.assertEqual(selected("success",markers),final_path.name)
                    else:
                        exc=KeyboardInterrupt if outcome in ("INTERRUPT","OUTER_EXIT_INTERRUPT","AFTER_FINAL_MARK") else ValueError
                        with self.assertRaises(exc):F["finalize_fullpath_evidence"](row,work,runner,123,object(),readiness)
                        pending=json.loads(pending_path.read_bytes());self.assertEqual(pending["status"],"NONPASS");self.assertEqual(pending["observations"]["postSourcePending"]["status"],"POST_SOURCE_PENDING")
                        if outcome in ("FINAL_CHANGED","OUTER_EXIT_FAILURE","OUTER_EXIT_INTERRUPT","AFTER_FINAL_MARK"):self.assertTrue(final_path.exists())
                        else:self.assertFalse(final_path.exists())
                        self.assertEqual(selected("failure",markers),pending_path.name);self.assertEqual(selected("cancelled",markers),pending_path.name)
                        if outcome!="AFTER_FINAL_MARK":self.assertNotIn("final",markers)
                    self.assertTrue(readiness["published"])
                    self.assertEqual(json.loads(pending_path.read_bytes())["status"],"NONPASS")
    def test_tool_failure_exact_finite_and_no_raw(self):
        T=F["T"];diag={"stage":"environment","reason":"KEY_MISSING","completed":{"tools":{}}}
        e=T["PreflightFailure"]("environment","KEY_MISSING",{"tools":{}})
        row=F["tool_failure"]("discover",e)
        self.assertEqual(row,{"substage":"discover","reason":"DISCOVERY_NONPASS","discovery":diag})
        self.assertEqual(F["validate_tool_failure"](row),row)
        for stage in F["TOOL_SUBSTAGES"]:
            for err,reason in ((FileNotFoundError("Secret"),"PATH_NOT_FOUND"),(OSError("Secret"),"OS_ERROR"),(ValueError("Secret"),"VALIDATION_FAILED"),(RuntimeError("Secret"),"UNEXPECTED_ERROR")):
                d=F["tool_failure"](stage,err);self.assertEqual(d,{"substage":stage,"reason":reason,"discovery":None});self.assertNotIn(b"Secret",F["canonical"](d))
                self.assertEqual(F["validate_tool_failure"](d),d)
        for bad in ({**row,"substage":"link.exe-hold"},{**row,"discovery":{**diag,"path":"Secret"}},{**row,"reason":"OS_ERROR"},{**row,"substage":"unknown"}):
            with self.assertRaises(ValueError):F["validate_tool_failure"](bad)
    def test_stable_comparison_exact_keeps_strict_gate(self):
        H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
        N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
        expected=N["native_policy"]()["stableToolchain"]
        tc={**expected,"tools":{n:{**v,"bannerSha256":"1"*64} for n,v in expected["tools"].items()}}
        row=F["stable_comparison"](tc,expected,H);self.assertTrue(row["matches"]);self.assertEqual(F["validate_stable_comparison"](row),row)
        tc["tools"]["link.exe"]["sha256"]="2"*64;row=F["stable_comparison"](tc,expected,H);self.assertFalse(row["matches"])
        with self.assertRaises(ValueError):F["validate_stable_comparison"]({**row,"matches":True})
    def test_first_tool_failure_recorded_before_unwind_and_no_bypass(self):
        import inspect
        source=inspect.getsource(F["main"])
        self.assertIn('need(comparison["matches"])',source)
        self.assertLess(source.index('need(comparison["matches"])'),source.index('stage="source"'))
        self.assertLess(source.index('if stage=="tools":result["observations"]["toolFailure"]'),source.index('stage="post-source"'))
        self.assertIn('if stage=="tools" and "toolFailure" not in result["observations"]',source)
    def test_library_manager_observation_differs_without_authority(self):
        H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
        sig={"status":"OBSERVED","winVerifyTrustStatus":0,"subjectMode":"embedded","wholeChainRevocationRequested":True,"noUI":True,"signer":{"derSha256":["1"*64,"2"*64],"trustedRoot":True,"chainErrorStatus":0,"policyError":0,"providerError":0,"policyApiSuccess":True,"elementErrors":[[0,0,0],[0,0,0]]},"timestamps":[],"catalog":None}
        meta={"sha256":"3"*64,"size":100};link=["4"*64,"2"*64]
        row=F["observe_library_manager"](meta,sig,link,H)
        self.assertFalse(row["sameExactHeldLinkSigner"]);self.assertEqual(row["signatureSha256"],F["sha"](F["canonical"](sig)));self.assertEqual(row["role"],"same-toolset-lib.exe")
        self.assertEqual(F["validate_library_manager"](row),row)
        with self.assertRaisesRegex(ValueError,"LIBRARY_MANAGER_NOT_ADMITTED"):F["require_library_manager_pin"](row)
        with self.assertRaisesRegex(ValueError,"LIBRARY_MANAGER_NOT_ADMITTED"):F["require_library_manager_pin"](F["observe_library_manager"](meta,sig,sig["signer"]["derSha256"],H))
        with self.assertRaises(ValueError):F["observe_library_manager"](meta,{**sig,"status":"NONPASS"},link,H)
        with self.assertRaises(ValueError):F["observe_library_manager"](meta,sig,None,H)
        for bad in ({**row,"sameExactHeldLinkSigner":True},{**row,"role":"link.exe"},{**row,"size":True},{**row,"signerDerSha256":[]},{**row,"heldLinkSignerDerSha256":["private"]},{**row,"path":"Secret"}):
            with self.assertRaises(ValueError):F["validate_library_manager"](bad)
        # A self-selected digest, even for a coherent actual-shaped row, cannot replace the reviewed historical observation.
        with patch.dict(F["require_library_manager_pin"].__globals__,{"REVIEWED_LIBRARY_MANAGER_PIN":F["sha"](F["canonical"](row))}):
            with self.assertRaises(ValueError):F["require_library_manager_pin"](row)
    def test_actual_reviewed_library_manager_pin_exact_replay_and_tamper(self):
        import json
        raw=(HERE/"windows-0111-link-format-actual-nonpass-52782743722.json").read_bytes()
        self.assertEqual(F["sha"](raw),F["REVIEWED_LIBRARY_MANAGER_RECEIPT_SHA256"])
        row=F["reviewed_library_manager_observation"](raw)
        self.assertEqual(F["sha"](F["canonical"](row)),F["REVIEWED_LIBRARY_MANAGER_PIN"]);self.assertFalse(row["sameExactHeldLinkSigner"])
        self.assertEqual(F["require_library_manager_pin"](row),row)
        for bad in ({**row,"sha256":"5"*64},{**row,"size":23417},{**row,"signatureSha256":"6"*64},{**row,"signerDerSha256":["7"*64,*row["signerDerSha256"][1:]]},{**row,"heldLinkSignerDerSha256":[*row["heldLinkSignerDerSha256"][:-1],"8"*64]},{**row,"sameExactHeldLinkSigner":True},{**row,"role":"link.exe"}):
            with self.assertRaises(ValueError):F["require_library_manager_pin"](bad)
        with patch.dict(F["require_library_manager_pin"].__globals__,{"REVIEWED_LIBRARY_MANAGER_PIN":None}):
            with self.assertRaisesRegex(ValueError,"LIBRARY_MANAGER_NOT_ADMITTED"):F["require_library_manager_pin"](row)
        r=json.loads(raw)
        for key,value in (("runId",52782743723),("recipeHeadSha","9"*40),("recipeTree","9"*40),("status","ACTUAL_FORMAT_OBSERVED_REVIEW_REQUIRED"),("fixtureExecuted",True)):
            changed=F["canonical"]({**r,key:value})
            with self.assertRaises(ValueError):F["reviewed_library_manager_observation"](changed)
        # Actual pin is independent of mere held-link signer equality.
        self.assertFalse(F["policy"]()["libraryManagerPin"] is None)
    def test_library_manager_observation_stops_before_any_fixture_command(self):
        import inspect
        source=inspect.getsource(F["main"]);self.assertEqual(F["policy"]()["libraryManagerPin"],F["REVIEWED_LIBRARY_MANAGER_PIN"])
        self.assertTrue(F["policy"]()["libraryManagerPinRequired"])
        self.assertLess(source.index('result["observations"]["libraryManager"]=row'),source.index('require_library_manager_pin(row)'))
        self.assertLess(source.index('require_library_manager_pin(row)'),source.index('stage="source"'))
        self.assertLess(source.index('require_library_manager_pin(row)'),source.index('for tag,argv in commands('))
        self.assertIn('if n=="link.exe":',source)
        self.assertIn('need(sha(canonical(sig))==native["tools"][n]["signatureSha256"])',source)
        self.assertIn('with ExitStack() as stack:',source)
        self.assertIn('stack.enter_context(api.held(p,False))',source)
        self.assertIn('stage="post-source"',source);self.assertIn('finalize_success(result,O["attest_source_paths"])',source)
        self.assertLess(source.index('result["observations"]["fh4"]'),source.index('stage="post-source"'))
        self.assertLess(source.index('stage="post-source"'),source.index('mark_evidence_ready(runner,identity["runId"])'))
    def test_fixture_only_capture_entry_and_legacy_no_fixture_argument(self):
        C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"));G=F["G"]
        env={**dict.fromkeys(F["MODES"],"false"),"RF_LINK_FORMAT_FIXTURE_0111":"true","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1"}
        calls=[]
        def mock(*args,**kwargs):calls.append(kwargs);return "mock"
        with patch.dict(C["capture_fixture_proof"].__globals__,{"_capture":mock}):
            for bad in ({**env,"RF_NATIVE_0111":"true"},{**env,"RF_LINK_FORMAT_FIXTURE_0111":"false"},{**env,"GITHUB_RUN_ATTEMPT":"2"}):
                with self.assertRaises(ValueError):C["capture_fixture_proof"]("guard",[str(HERE/"cl.exe")],HERE,bad,None,"a"*64)
            with self.assertRaises(ValueError):C["capture_fixture_proof"]("guard",[str(HERE/"link.exe")],HERE,env,None,"a"*64)
            self.assertEqual(calls,[])
            self.assertEqual(C["capture_fixture_proof"]("guard",[str(HERE/"cl.exe")],HERE,env,None,"a"*64),"mock")
            self.assertEqual(calls[-1],{"fixture_tag":"guard","api":None,"expected_root":"a"*64,"control":None})
            self.assertNotIn("capture_native_proof",C)
        self.assertEqual(F["sha"]((HERE/"windows-0111-owned-native.py").read_bytes()),"0152faed67128554b10931ba092d29071e5ed28541f56e78e76a9336d47237a0")
        with patch.dict(C["capture_fixture_proof"].__globals__,{"_capture":lambda *a,**k:(_ for _ in ()).throw(OSError("private"))}):
            with self.assertRaises(C["FixtureCaptureFailure"]) as failure:C["capture_fixture_proof"]("guard",[str(HERE/"cl.exe")],HERE,env,None,"a"*64)
            self.assertEqual(failure.exception.receipt["substage"],"setup-or-cleanup-unavailable")
            self.assertIsNone(failure.exception.receipt["stdoutBytes"]);self.assertEqual(F["validate_capture_failure"](failure.exception.receipt,"guard",C),failure.exception.receipt)
    def test_capture_failure_finite_hashes_and_quiet_object_gate(self):
        C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"))
        row=C["fixture_failure_receipt"]("guard","deadline",b"private path: fatal error D8003",b"secret: warning C1000",None,None,None,False,False,True,True)
        self.assertEqual(F["validate_capture_failure"](row,"guard",C),row);self.assertNotIn(b"private",F["canonical"](row));self.assertNotIn(b"secret",F["canonical"](row));self.assertEqual(row["diagnosticCodes"],{"codes":["C1000","D8003"],"truncated":False})
        for bad in ({**row,"naturalDrain":True},{**row,"command":"link"},{**row,"rootExitCode":True},{**row,"stderrBytes":65538}):
            with self.assertRaises(ValueError):F["validate_capture_failure"](bad,"guard",C)
        blank=F["sha"](b"")
        root={"identitySha256":C["identity_token"](1,1),"role":"ROOT","imageSha256":"a"*64,"size":100};job={"root":root,"residualMembers":[],"latestActiveIdentitySha256":[],"latestUnknownCount":0,"unavailableIdentityCount":0,"sampleCount":1,"invalidIdentity":False,"allLifetimeMembersObserved":False}
        obs={"stdoutSha256":blank,"stdoutBytes":0,"stderrSha256":blank,"stderrBytes":0,"diagnosticCodes":{"codes":[],"truncated":False},"stderrClass":"EMPTY","jobObservation":job,"rootPid":1,"rootCreation":"1","rootExitCode":0,"jobTotalProcesses":1,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False,"controlledAuxiliaryDrain":False,"controlledAuxiliary":None}
        self.assertTrue(F["qualified_command_capture"]("guard",obs,b"","a"*64))
        for bad in ({**obs,"rootExitCode":2},{**obs,"stderrBytes":1},{**obs,"jobActiveProcesses":1},{**obs,"stdoutEof":False},{**obs,"rootPid":0},{**obs,"forcedTermination":True}):
            with self.assertRaises(ValueError):F["qualified_command_capture"]("guard",bad,b"","a"*64)
        with self.assertRaises(ValueError):F["qualified_command_capture"]("link",obs,b"","a"*64)
        import struct
        obj=bytearray(60);struct.pack_into("<HH",obj,0,0x8664,1)
        self.assertTrue(F["verify_fixture_object"](bytes(obj)))
        for bad in (b"",b"MZ"+b"0"*58,bytes(obj[:59])):
            with self.assertRaises(ValueError):F["verify_fixture_object"](bad)
        dll=bytearray(256);dll[:2]=b"MZ";struct.pack_into("<I",dll,0x3c,64);dll[64:68]=b"PE\0\0";struct.pack_into("<HHIIIHH",dll,68,0x8664,1,0,0,0,112,0x2000);struct.pack_into("<H",dll,88,0x20b)
        self.assertTrue(F["verify_fixture_dll"](bytes(dll)))
        struct.pack_into("<I",dll,104,1)
        with self.assertRaises(ValueError):F["verify_fixture_dll"](bytes(dll))
        source=__import__("inspect").getsource(F["main"])
        self.assertLess(source.index("qualified_command_capture(tag,obs,body,expected_root)"),source.index("verify_fixture_object(data)",source.index("qualified_command_capture(tag,obs,body,expected_root)")))
        self.assertLess(source.index("verify_fixture_object(data)",source.index("qualified_command_capture(tag,obs,body,expected_root)")),source.index('observations[tag]["output"]=meta'))
        self.assertIn('T["verify_coff_archive_member"](file_raw(work/outputs["guard"]',source)
        self.assertIn('verify_fixture_dll(data)',source)
        argv=F["commands"]({n:HERE/n for n in F["T"]["TOOLS"]},HERE/"lib.exe",HERE,HERE,HERE/"ucrt.lib")[0][1]
        self.assertIn("/Fo"+str(HERE/"0000000000000000-cxx_guard.o"),argv)
    def test_residual_observation_unknown_reuse_and_exact_root(self):
        C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"))
        rid=C["identity_token"](1,2);other=C["identity_token"](3,4)
        self.assertTrue(C["same_live_member"](rid,rid))
        with self.assertRaises(ValueError):C["same_live_member"](rid,C["identity_token"](1,3))
        root={"identitySha256":rid,"role":"ROOT","imageSha256":"a"*64,"size":100}
        residual={"identitySha256":other,"role":"OTHER_OWNED_IMAGE","imageSha256":"b"*64,"size":200}
        row={"root":root,"residualMembers":[residual],"latestActiveIdentitySha256":[other],"latestUnknownCount":0,"unavailableIdentityCount":0,"sampleCount":1,"invalidIdentity":False,"allLifetimeMembersObserved":False}
        self.assertEqual(F["validate_job_observation"](row,"a"*64),row)
        for bad in ({**row,"root":{**root,"role":"TOOLSET_SIBLING"}},{**row,"root":{**root,"imageSha256":"c"*64}},{**row,"residualMembers":[residual,residual]},{**row,"latestActiveIdentitySha256":[rid]},{**row,"latestUnknownCount":1},{**row,"sampleCount":513},{**row,"allLifetimeMembersObserved":True}):
            with self.assertRaises(ValueError):F["validate_job_observation"](bad,"a"*64)
        blank=F["sha"](b"")
        obs={"stdoutSha256":blank,"stdoutBytes":0,"stderrSha256":blank,"stderrBytes":0,"diagnosticCodes":{"codes":[],"truncated":False},"stderrClass":"EMPTY","jobObservation":row,"rootPid":1,"rootCreation":"2","rootExitCode":0,"jobTotalProcesses":3,"jobActiveProcesses":1,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False,"controlledAuxiliaryDrain":False,"controlledAuxiliary":None}
        with self.assertRaises(ValueError):F["qualified_command_capture"]("guard",obs,b"","a"*64)
        # Unavailable transient identity is explicit, but natural zero with no
        # remaining unknown never claims all lifetime members observed.
        drained={**row,"latestActiveIdentitySha256":[],"unavailableIdentityCount":1,"sampleCount":2}
        self.assertTrue(F["qualified_command_capture"]("guard",{**obs,"jobActiveProcesses":0,"jobObservation":drained},b"","a"*64))
        with self.assertRaises(ValueError):F["qualified_command_capture"]("guard",{**obs,"jobActiveProcesses":0,"jobObservation":{**drained,"latestUnknownCount":1}},b"","a"*64)
        with self.assertRaises(ValueError):F["validate_command_capture"]({**obs,"jobObservation":{**row,"root":{**root,"identitySha256":"f"*64}}},b"","a"*64)
        self.assertEqual(C["stderr_class"](b"unknown private text"),"UNCLASSIFIED")
        self.assertEqual(C["stderr_class"](b"fatal error C1234"),"MSVC_DIAGNOSTIC_CODE")
        source=__import__("inspect").getsource(C["_capture"]);self.assertIn("root_exit_deadline=deadline",source);self.assertNotIn("now+5",source);self.assertIn("next_sample=now+.1",source)
    def test_actual_residual_sample_transient_missing_and_reused_pid(self):
        C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"))
        class Ids(ctypes.Structure):
            _fields_=[("assigned",ctypes.c_uint32),("listed",ctypes.c_uint32),("pids",ctypes.c_size_t*8)]
        obs=object.__new__(C["ActiveJobObserver"]);obs.IdList=Ids;obs.job=1;obs.root={"identitySha256":"1"*64,"role":"ROOT","imageSha256":"a"*64,"size":100};obs.root_pid=1
        obs.entries={};obs.latest=[];obs.latest_unknown=0;obs.samples=0;obs.failed=False;obs.unavailable=set();obs.previous=set();obs.departed=set();obs.h=[]
        obs.open=lambda *a:None
        members=[[2],[],[2]]
        def query(job,kind,out,size,ret):
            self.assertEqual(kind,3);p=ctypes.cast(out,ctypes.POINTER(Ids)).contents;row=members.pop(0);p.assigned=p.listed=len(row)
            for i,v in enumerate(row):p.pids[i]=v
            return True
        obs.query=query
        obs.sample();self.assertEqual(obs.receipt()["latestUnknownCount"],1);self.assertEqual(obs.receipt()["unavailableIdentityCount"],1)
        obs.sample();self.assertEqual(obs.receipt()["latestUnknownCount"],0);self.assertFalse(obs.receipt()["invalidIdentity"])
        with self.assertRaises(ValueError):obs.sample()
        self.assertTrue(obs.receipt()["invalidIdentity"])
    def test_fresh_deadline_after_held_root_and_residual_observation(self):
        C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"))
        times=iter((44.9,45.0,45.1))
        C["require_before_deadline"](45.0,lambda:next(times))
        for _ in range(2):
            with self.assertRaises(ValueError):C["require_before_deadline"](45.0,lambda:next(times))
        source=__import__("inspect").getsource(C["_capture"])
        root=source.index("observer.bind_root(");resume=source.index("resume(thread)")
        self.assertLess(root,source.index("require_before_deadline(deadline)",root,resume));self.assertLess(root,resume)
        sample=source.index("observer.sample()");ready=source.index("complete=True;return result",sample)
        self.assertLess(sample,source.index("require_before_deadline(deadline)",sample,ready));self.assertLess(sample,ready)
    def test_exact_residual_historical_identity_and_observation_only_stop(self):
        C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"));raw=(HERE/"windows-0111-link-format-actual-nonpass-52790499373.json").read_bytes()
        row=F["reviewed_residual_failure"](raw,C);self.assertEqual(row["imageSha256"],F["RESIDUAL_IMAGE_SHA256"]);self.assertEqual(row["size"],521696)
        with self.assertRaises(ValueError):F["reviewed_residual_failure"](raw+b" ",C)
        H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
        sig={"status":"OBSERVED","winVerifyTrustStatus":0,"subjectMode":"embedded","wholeChainRevocationRequested":True,"noUI":True,"signer":{"derSha256":["1"*64,"2"*64],"trustedRoot":True,"chainErrorStatus":0,"policyError":0,"providerError":0,"policyApiSuccess":True,"elementErrors":[[0,0,0],[0,0,0]]},"timestamps":[],"catalog":None}
        held=(None,"3"*64,F["RESIDUAL_IMAGE_SHA256"]);name=F["RESIDUAL_CANDIDATE_NAMES"][0]
        candidate=F["observe_residual_signature"](name,held,sig,H);self.assertEqual(candidate["basename"],name);self.assertEqual(candidate["signatureSha256"],F["sha"](F["canonical"](sig)))
        for bad in ({**candidate,"basename":"other.exe"},{**candidate,"sha256":"4"*64},{**candidate,"size":521697},{**candidate,"previousReceiptSha256":"5"*64},{**candidate,"path":"secret"}):
            with self.assertRaises(ValueError):F["validate_residual_candidate"](bad)
        with self.assertRaises(ValueError):F["observe_residual_signature"](name,held,{**sig,"status":"NONPASS"},H)
        with self.assertRaisesRegex(ValueError,"TINY_RESIDUAL_CONTROL_NOT_ADMITTED"):F["require_residual_control"](candidate)
        actual_raw=(HERE/"windows-0111-link-format-actual-nonpass-52792781786.json").read_bytes();stable=F["reviewed_residual_control"](actual_raw)
        self.assertEqual(F["sha"](F["canonical"](stable)),F["REVIEWED_RESIDUAL_CONTROL_PIN"])
        import json
        actual=json.loads(actual_raw)["observations"]["residualToolCandidate"]
        self.assertEqual(F["require_residual_control"](actual),actual)
        fresh={**actual,"heldIdentitySha256":"a"*64}
        self.assertEqual(F["require_residual_control"](fresh),fresh)
        with patch.dict(F["require_residual_control"].__globals__,{"REVIEWED_RESIDUAL_CONTROL_PIN":None}):
            with self.assertRaisesRegex(ValueError,"TINY_RESIDUAL_CONTROL_NOT_ADMITTED"):F["require_residual_control"](actual)
        source=__import__("inspect").getsource(F["main"])
        self.assertLess(source.index('require_residual_control(row)'),source.index('stage="source"'))
        self.assertLess(source.index('require_residual_control(row)'),source.index('for tag,argv in commands('))
    def test_exact_residual_fixed_name_and_unique_digest_only(self):
        import tempfile
        from contextlib import contextmanager,ExitStack
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();size=F["RESIDUAL_IMAGE_SIZE"];target=F["RESIDUAL_IMAGE_SHA256"];names=F["RESIDUAL_CANDIDATE_NAMES"]
            class API:
                @contextmanager
                def held(self,p,d):
                    yield (None,"3"*64,target if p.name in (names[0],names[1]) else "4"*64)
            def public(p,limit):return {"size":p.stat().st_size,"sha256":target if p.name in (names[0],names[1]) else "4"*64}
            (root/"not-fixed.exe").write_bytes(b"x"*size)
            (root/names[2]).write_bytes(b"x"*size)
            with patch.dict(F["T"],{"public_file":public}):
                with ExitStack() as stack:
                    with self.assertRaises(ValueError):F["exact_residual_file"](root,API(),stack)
                (root/names[0]).write_bytes(b"x"*size)
                with ExitStack() as stack:
                    self.assertEqual(F["exact_residual_file"](root,API(),stack)[0],names[0])
                (root/names[1]).write_bytes(b"x"*size)
                with ExitStack() as stack:
                    with self.assertRaises(ValueError):F["exact_residual_file"](root,API(),stack)
    def test_controlled_capture_truthful_and_scope_exact(self):
        C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"))
        root={"identitySha256":C["identity_token"](1,2),"role":"ROOT","imageSha256":"a"*64,"size":100}
        residual={"identitySha256":C["identity_token"](3,4),"role":"TOOLSET_SIBLING","imageSha256":C["CONTROL_IMAGE"],"size":C["CONTROL_SIZE"]}
        job={"root":root,"residualMembers":[residual],"latestActiveIdentitySha256":[],"latestUnknownCount":0,"unavailableIdentityCount":0,"sampleCount":2,"invalidIdentity":False,"allLifetimeMembersObserved":False}
        out={"sha256":"e"*64,"size":60}
        aux={"scope":C["CONTROL_ROLE"],"identitySha256":residual["identitySha256"],"imageSha256":C["CONTROL_IMAGE"],"basename":"vctip.exe","size":C["CONTROL_SIZE"],"signatureSha256":C["CONTROL_SIGNATURE"],"exitCode":C["CONTROL_EXIT"],"output":out,"jobTotalProcesses":3,"jobActiveProcesses":0}
        blank=F["sha"](b"")
        obs={"stdoutSha256":blank,"stdoutBytes":0,"stderrSha256":blank,"stderrBytes":0,"diagnosticCodes":{"codes":[],"truncated":False},"stderrClass":"EMPTY","jobObservation":job,"rootPid":1,"rootCreation":"2","rootExitCode":0,"jobTotalProcesses":3,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":False,"forcedTermination":True,"controlledAuxiliaryDrain":True,"controlledAuxiliary":aux}
        self.assertTrue(F["qualified_command_capture"]("guard",obs,b"","a"*64));self.assertTrue(F["qualified_command_capture"]("entry",obs,b"","a"*64))
        for bad in ({**obs,"naturalDrain":True},{**obs,"forcedTermination":False},{**obs,"controlledAuxiliaryDrain":False},{**obs,"jobActiveProcesses":1},{**obs,"controlledAuxiliary":{**aux,"exitCode":0}},{**obs,"controlledAuxiliary":{**aux,"identitySha256":"f"*64}},{**obs,"controlledAuxiliary":{**aux,"signatureSha256":"f"*64}}):
            with self.assertRaises(ValueError):F["qualified_command_capture"]("guard",bad,b"","a"*64)
        for tag in ("archive","link","imports"):
            with self.assertRaises(ValueError):F["qualified_command_capture"](tag,obs,b"","a"*64)
        import types
        o=types.SimpleNamespace(root=root,failed=False,latest_unknown=0,latest=[residual["identitySha256"]])
        self.assertTrue(C["control_eligible"]("guard",0,True,True,b"",3,1,o,object()))
        for args in (("archive",0,True,True,b"",3,1),("guard",1,True,True,b"",3,1),("guard",0,False,True,b"",3,1),("guard",0,True,True,b"x",3,1),("guard",0,True,True,b"",3,2)):
            self.assertFalse(C["control_eligible"](*args,o,object()))
        o.latest_unknown=1;self.assertFalse(C["control_eligible"]("guard",0,True,True,b"",3,1,o,object()))
    def test_controlled_cleanup_mock_exact_before_signal_and_bounded_exit(self):
        import types
        C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"))
        root_path=HERE/"cl.exe";path=HERE/"vctip.exe";row={"identitySha256":C["identity_token"](3,4),"role":"TOOLSET_SIBLING","imageSha256":C["CONTROL_IMAGE"],"size":C["CONTROL_SIZE"]}
        import json
        pin={**json.loads((HERE/"windows-0111-link-format-actual-nonpass-52792781786.json").read_bytes())["observations"]["residualToolCandidate"],"heldIdentitySha256":"d"*64}
        events=[];out={"sha256":"e"*64,"size":60}
        control={"path":path,"row":pin,"recheckSignature":lambda:(events.append("signature") or pin),"verifyOutput":lambda:(events.append("object") or out)}
        obs=object.__new__(C["ActiveJobObserver"]);obs.expected_path=root_path;obs.failed=False;obs.latest_unknown=0;obs.latest=[row["identitySha256"]];obs.entries={3:(90,row)};obs.material={3:(path,(None,"d"*64,C["CONTROL_IMAGE"]))};obs.control_attempt=None
        obs.wait=lambda h,t:0 if "signal" in events else 258;obs.birth=lambda h,pid:4
        obs.sample=lambda:None if "signal" not in events else setattr(obs,"latest",[])
        obs.open=lambda access,inherit,pid:(events.append(("open",access,pid)) or 91)
        obs.observe=lambda h,pid:row
        obs.close_handle=lambda h:True
        obs.terminate_exact=lambda h,code:(events.append("signal") or True)
        obs.w=types.SimpleNamespace(DWORD=ctypes.c_uint32)
        def exit_code(h,p):ctypes.cast(p,ctypes.POINTER(ctypes.c_uint32)).contents.value=C["CONTROL_EXIT"];return True
        obs.exit_code=exit_code
        active=lambda:types.SimpleNamespace(TotalProcesses=3,ActiveProcesses=0 if "signal" in events else 1)
        import time
        self.assertEqual(obs.controlled_cleanup(control,active,lambda:True,time.monotonic()+45)["exitCode"],C["CONTROL_EXIT"])
        self.assertLess(events.index("signature"),events.index(("open",0x1000|0x100000|1,3)))
        self.assertLess(events.index("object"),events.index("signal"))
        self.assertTrue(obs.control_attempt["signalSucceeded"])
        events.clear();obs.latest=[row["identitySha256"]];obs.control_attempt=None
        with self.assertRaises(ValueError):obs.controlled_cleanup({**control,"verifyOutput":lambda:{"sha256":"bad","size":1}},active,lambda:True,time.monotonic()+45)
        self.assertNotIn("signal",events);self.assertFalse(any(isinstance(x,tuple) for x in events))
        events.clear()
        with self.assertRaises(ValueError):obs.controlled_cleanup(control,active,lambda:True,time.monotonic()-1)
        self.assertEqual(events,[])
        with self.assertRaises(ValueError):obs.controlled_cleanup({**control,"row":{**pin,"signerDerSha256":["f"*64]}},active,lambda:True,time.monotonic()+45)
        self.assertEqual(events,[])
    def test_link_control_exact_command_and_historical_residual(self):
        C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"))
        root=HERE/"VC"/"Tools"/"MSVC"/"14.52.37025";bin=root/"bin/Hostx64/x64"
        sdk=HERE/"Windows Kits/10/Lib/10.0.26100.0/ucrt/x64/ucrt.lib"
        argv=F["commands"]({n:bin/n for n in F["T"]["TOOLS"]},bin/"lib.exe",HERE,root/"lib/x64",sdk)[3][1]
        argv=list(map(str,argv));self.assertTrue(C["exact_tiny_link_argv"](argv,HERE))
        for i,v in ((7,"/VERBOSE"),(8,"/MAP:foreign.map"),(9,"/OUT:foreign.dll"),(11,"foreign.lib"),(14,str(sdk.parent/"wrong.lib"))):
            bad=argv.copy();bad[i]=v;self.assertFalse(C["exact_tiny_link_argv"](bad,HERE))
        raw=(HERE/"windows-0111-link-format-actual-nonpass-52800826278.json").read_bytes()
        self.assertTrue(F["reviewed_link_residual"](raw,C))
        with self.assertRaises(ValueError):F["reviewed_link_residual"](raw+b" ",C)
    def test_control_link_pe_map_bound_before_signal(self):
        import struct,types,time,json
        C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"))
        dll=bytearray(1536);dll[:2]=b"MZ";struct.pack_into("<I",dll,60,64);dll[64:68]=b"PE\0\0"
        struct.pack_into("<HHIIIHH",dll,68,0x8664,2,0,0,0,240,0x2000);struct.pack_into("<H",dll,88,0x20b)
        struct.pack_into("<Q",dll,112,0x180000000);struct.pack_into("<I",dll,144,0x3000)
        struct.pack_into("<III",dll,196,16,0x2000,128)
        struct.pack_into("<IIII",dll,336,0x100,0x1000,512,512);struct.pack_into("<I",dll,364,0x60000020)
        struct.pack_into("<IIII",dll,376,0x100,0x2000,512,1024);struct.pack_into("<I",dll,404,0x40000040)
        struct.pack_into("<IIHHIIIIIII",dll,1024,0,0,0,0,0x2050,1,1,1,0x2028,0x202c,0x2030)
        struct.pack_into("<IIH",dll,1064,0x1010,0x2060,0)
        dll[1104:1116]=b"fixture.dll\0";dll[1120:1137]=b"rf_fixture_entry\0"
        dll[528]=0xc3
        mapped=b" fixture\r\n Preferred load address is 0000000180000000\r\n Address Publics by Value Rva+Base Lib:Object\r\n 0001:00000010 rf_fixture_entry 0000000180001010 f fixture_entry.obj\r\n"
        proof=F["verify_fixture_link_outputs"](bytes(dll),mapped);F["validate_control_output"](proof,"link")
        bad_sizes=bytearray(dll);struct.pack_into("<I",bad_sizes,204,32)
        zero_export=bytearray(dll);zero_export[1024:1064]=bytes(40)
        forwarded=bytearray(dll);struct.pack_into("<I",forwarded,1064,0x2060)
        wrong_ordinal=bytearray(dll);struct.pack_into("<H",wrong_ordinal,1072,1)
        wrong_rva=bytearray(dll);struct.pack_into("<I",wrong_rva,1064,0x1011)
        for d,m in ((bytes(bad_sizes),mapped),(bytes(zero_export),mapped),(bytes(forwarded),mapped),(bytes(wrong_ordinal),mapped),(bytes(wrong_rva),mapped),(bytes(dll[:80]),mapped),(bytes(dll),b"arbitrary"),(bytes(dll),mapped.replace(b"rf_fixture_entry",b"other")),(bytes(dll),mapped.replace(b"180000000",b"190000000"))):
            with self.assertRaises(ValueError):F["verify_fixture_link_outputs"](d,m)
        root_path=HERE/"link.exe";path=HERE/"vctip.exe";row={"identitySha256":C["identity_token"](3,4),"role":"TOOLSET_SIBLING","imageSha256":C["CONTROL_IMAGE"],"size":C["CONTROL_SIZE"]}
        pin={**json.loads((HERE/"windows-0111-link-format-actual-nonpass-52792781786.json").read_bytes())["observations"]["residualToolCandidate"],"heldIdentitySha256":"d"*64}
        obs=object.__new__(C["ActiveJobObserver"]);obs.expected_path=root_path;obs.failed=False;obs.latest_unknown=0;obs.latest=[row["identitySha256"]];obs.entries={3:(90,row)};obs.material={3:(path,(None,"d"*64,C["CONTROL_IMAGE"]))};obs.control_attempt=None;obs.root={}
        events=[];obs.wait=lambda h,t:0 if "signal" in events else 258;obs.birth=lambda h,pid:4
        obs.sample=lambda:None if "signal" not in events else setattr(obs,"latest",[])
        obs.open=lambda *a:91;obs.observe=lambda h,pid:row;obs.close_handle=lambda h:True
        obs.terminate_exact=lambda h,code:(events.append("signal") or True);obs.w=types.SimpleNamespace(DWORD=ctypes.c_uint32)
        def exit_code(h,p):ctypes.cast(p,ctypes.POINTER(ctypes.c_uint32)).contents.value=C["CONTROL_EXIT"];return True
        obs.exit_code=exit_code
        active=lambda:types.SimpleNamespace(TotalProcesses=3,ActiveProcesses=0 if "signal" in events else 1)
        ctrl={"path":path,"row":pin,"recheckSignature":lambda:pin,"verifyOutput":lambda:proof}
        self.assertTrue(C["control_eligible"]("link",0,True,True,b"",3,1,obs,ctrl))
        self.assertFalse(C["control_eligible"]("link",1120,True,True,b"",3,1,obs,ctrl))
        self.assertFalse(C["control_eligible"]("link",0,True,True,b"x",3,1,obs,ctrl))
        changed={**proof,"map":{"sha256":"f"*64,"size":proof["map"]["size"]}}
        seq=iter([proof,changed])
        with self.assertRaises(ValueError):obs.controlled_cleanup({**ctrl,"verifyOutput":lambda:next(seq)},active,lambda:True,time.monotonic()+45,"link")
        self.assertEqual(events,[])
        with self.assertRaises(ValueError):obs.controlled_cleanup({**ctrl,"verifyOutput":lambda:F["verify_fixture_link_outputs"](bytes(dll),b"bad map")},active,lambda:True,time.monotonic()+45,"link")
        self.assertEqual(events,[])
        out=obs.controlled_cleanup(ctrl,active,lambda:True,time.monotonic()+45,"link")
        self.assertEqual(out["scope"],"TINY_LINK_EXACT_VCTIP_ONLY");self.assertEqual(out["output"],proof);self.assertEqual(events,["signal"])
        with self.assertRaises(ValueError):F["validate_control_output"]({k:v for k,v in proof.items() if k!="map"},"link")
    def test_failed_link_symbol_reference_and_count_redaction(self):
        raw=(b'C:\\Users\\Secret\\fixture_guard.lib(0000000000000000-cxx_guard.o) : error LNK2019: unresolved external symbol "__declspec(dllimport) int __cdecl __std_terminate(void)" (__imp___std_terminate) referenced in function nsh_cxx_guard\r\n'
             b'C:\\Users\\Secret\\fixture_entry.obj : error LNK2001: unresolved external symbol private_unknown_name\r\n'
             b'fixture.dll : fatal error LNK1120: 2 unresolved externals\r\n')
        row=F["failed_link_diagnostic"](raw,1120);cmd={"rootExitCode":1120,"stdoutSha256":F["sha"](raw),"stdoutBytes":len(raw)}
        self.assertEqual(F["validate_failed_link_diagnostic"](row,cmd),row)
        self.assertEqual(row["totalDiagnosticRows"],3);self.assertEqual(row["unparsedRows"],0);self.assertFalse(row["formatProof"]);self.assertFalse(row["causalProof"])
        first,second,summary=row["rows"];self.assertEqual(first["referencingRole"],"GUARD_ARCHIVE");self.assertEqual(first["symbol"]["known"],["__std_terminate","__imp___std_terminate"]);self.assertEqual(first["function"]["known"],["nsh_cxx_guard"])
        self.assertEqual(second["referencingRole"],"ENTRY_OBJECT");self.assertEqual(second["symbol"]["known"],[]);self.assertEqual(second["symbol"]["opaqueTokens"],[{"sha256":F["sha"](b"private_unknown_name"),"bytes":20}]);self.assertEqual(summary["unresolvedCount"],2)
        encoded=F["canonical"](row);self.assertNotIn(b"Secret",encoded);self.assertNotIn(b"private_unknown_name",encoded);self.assertNotIn(b"__declspec",encoded)
        for bad in ({**row,"formatProof":True},{**row,"causalProof":True},{**row,"rawSha256":"1"*64},{**row,"unparsedRows":4},{**row,"rootExitCode":0},{**row,"rows":[{**first,"symbol":{**first["symbol"],"known":["private_unknown_name"]}},second,summary]}):
            with self.assertRaises(ValueError):F["validate_failed_link_diagnostic"](bad,cmd)
    def test_failed_link_bounded_unknown_parse_and_before_gate(self):
        raw=b'error LNK2019: unexpected localized or altered message private\r\n'*33
        row=F["failed_link_diagnostic"](raw,1120);self.assertTrue(row["truncated"]);self.assertEqual(row["totalDiagnosticRows"],33);self.assertEqual(row["unparsedRows"],33);self.assertEqual(len(row["rows"]),32)
        self.assertNotIn(b"private",F["canonical"](row))
        F["validate_failed_link_diagnostic"](row,{"rootExitCode":1120,"stdoutSha256":F["sha"](raw),"stdoutBytes":len(raw)})
        source=__import__("inspect").getsource(F["main"]);self.assertIn('if tag=="link" and obs["rootExitCode"]!=0 and body:',source)
        self.assertLess(source.index('result["observations"]["failedLinkDiagnostic"]'),source.index('qualified_command_capture(tag,obs,body,expected_root)'))
        self.assertLess(source.index('result["observations"]["failedLinkVerboseShape"]'),source.index('qualified_command_capture(tag,obs,body,expected_root)'))
        with self.assertRaises(ValueError):F["failed_link_diagnostic"](raw,0)
    def test_exact_ucrt_sdk_provenance_and_single_explicit_operand(self):
        root=HERE/"Windows Kits"/"10";env={"ProgramFiles(x86)":str(HERE),"ImageVersion":F["UCRT_POLICY"]["imageVersion"]}
        roots=[(str(root),1),(str(root),1)]
        with patch.dict(F["F"],{"canonical":lambda p:p}):
            p=F["exact_ucrt_sdk_path"](env,roots)
            self.assertEqual(p,root/"Lib"/"10.0.26100.0"/"ucrt"/"x64"/"ucrt.lib")
            for bad in ({**env,"ImageVersion":"wrong"},{**env,"ProgramFiles(x86)":"relative"}):
                with self.assertRaises(ValueError):F["exact_ucrt_sdk_path"](bad,roots)
            for bad in ([(str(root),1)],[(str(root),1),(str(root/"wrong"),1)],[(str(root),2),(str(root),1)]):
                with self.assertRaises(ValueError):F["exact_ucrt_sdk_path"](env,bad)
        args=F["commands"]({n:HERE/n for n in F["T"]["TOOLS"]},HERE/"lib.exe",HERE,HERE,p)[3][1]
        self.assertEqual(args[-3:],[HERE/"vcruntime.lib",HERE/"msvcrt.lib",p]);self.assertEqual(args.count(p),1);self.assertIn("/NODEFAULTLIB",args)
        source=__import__("inspect").getsource(F["main"]);self.assertLess(source.index("verify_ucrt_free(ucrt_raw)"),source.index('stage="source"'))
    def test_ucrt_free_both_indexes_and_exact_short_import(self):
        import struct
        def ar(name,body):
            return name.ljust(16,b" ")+b"0".ljust(12,b" ")+b"0".ljust(6,b" ")+b"0".ljust(6,b" ")+b"0".ljust(8,b" ")+str(len(body)).encode().ljust(10,b" ")+b"`\n"+body+(b"\0" if len(body)%2 else b"")
        names=b"__imp_free\0free\0";payload=b"free\0api-ms-win-crt-heap-l1-1-0.dll\0"
        data=struct.pack("<HHHHIIHH",0,65535,0,0x8664,0,len(payload),24,4)+payload
        a0=struct.pack(">III",2,0,0)+names;b0=struct.pack("<IIIHH",1,0,2,1,1)+names
        off=8+len(ar(b"/",a0))+len(ar(b"/",b0))
        a=struct.pack(">III",2,off,off)+names;b=struct.pack("<IIIHH",1,off,2,1,1)+names
        raw=b"!<arch>\n"+ar(b"/",a)+ar(b"/",b)+ar(b"heap/",data)
        proof=F["verify_ucrt_free"](raw)
        self.assertEqual(proof["symbols"],["free","__imp_free"]);self.assertEqual(proof["memberOffset"],off);self.assertEqual(proof["memberSha256"],F["sha"](data));self.assertTrue(proof["bothIndexesUniqueSameMember"])
        for bad in (raw[:-1],raw.replace(b"__imp_free\0",b"__imp_xxxx\0",1),raw.replace(b"free\0api-ms",b"xxxx\0api-ms"),raw.replace(b"\x64\x86",b"\x4c\x01",1),raw.replace(b"api-ms-win-crt-heap",b"bad-ms-win-crt-heap")):
            with self.assertRaises(ValueError):F["verify_ucrt_free"](bad)
        historical=(HERE/"windows-0111-link-format-actual-nonpass-52797701250.json").read_bytes()
        self.assertEqual(F["reviewed_free_failure"](historical),{"symbol":"free","bytes":4,"sha256":F["sha"](b"free"),"unresolvedCount":1})
        with self.assertRaises(ValueError):F["reviewed_free_failure"](historical+b" ")
    def test_current_map_actual_grammar_and_ambiguous_critical_members(self):
        import tempfile
        M=runpy.run_path(str(HERE/"windows-0111-map-member-proof.py"))
        raw=(HERE/"windows-0111-link-format-actual-success-52803889349.json").read_bytes()
        self.assertTrue(M["historical"](raw))
        with self.assertRaises(ValueError):M["historical"](raw+b" ")
        hdr=b" Address Publics by Value Rva+Base Lib:Object\r\n"
        guard=b" 0001:00000010 nsh_cxx_guard 0000000180001010 f nsh_platform_windows_cxx_guard:0123456789abcdef-cxx_guard.o\r\n"
        fh=b" 0001:00000020 __CxxFrameHandler4 0000000180001020 f vcruntime:VCRUNTIME140_1.dll\r\n"
        imp=b" 0002:00000030 __imp___CxxFrameHandler4 0000000180001080 vcruntime:VCRUNTIME140_1.dll\r\n"
        mapped=hdr+guard+fh+imp+b" 0003:00000040 other 0000000180001040 f other:unknown.obj\r\n"
        row=M["parse_map"](mapped);self.assertEqual(row["archiveOriginRows"],4);self.assertEqual(row["uniqueArchiveMemberOrigins"],3)
        for bad in (hdr+guard+fh, mapped+fh, mapped.replace(b"vcruntime:",b"fake:"),mapped.replace(b"vcruntime:",b"vcruntime.lib:"),mapped.replace(b"0123456789abcdef-cxx_guard.o",b"evil.obj")):
            with self.assertRaises(ValueError):M["parse_map"](bad)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();target=root/"target";target.mkdir();vc=root/"vc";bindir=vc/"bin/Hostx64/x64";bindir.mkdir(parents=True);libs=vc/"lib/x64";libs.mkdir(parents=True)
            g=target/(M["GUARD"]+".lib");g.write_bytes(b"x");v=libs/"vcruntime.lib";v.write_bytes(b"x")
            argv=["/LIBPATH:"+str(target),"/LIBPATH:"+str(libs)]
            self.assertEqual(M["locate_critical"](argv,{},root,target,bindir/"link.exe",lambda p:p.resolve(strict=True)),{g.name:g,v.name:v})
            for token in (r"subdir\nsh_platform_windows_cxx_guard.lib",r"/DEFAULTLIB:subdir\vcruntime.lib",r"/WHOLEARCHIVE:subdir\vcruntime.lib",r"-NODEFAULTLIB:subdir\vcruntime.lib",r".\vcruntime.lib"):
                with self.assertRaises(ValueError):M["locate_critical"](argv+[token],{},root,target,bindir/"link.exe",lambda p:p.resolve(strict=True))
            dot=str(libs)+r"\.\vcruntime.lib"
            for token in (dot,"/DEFAULTLIB:"+dot,"/WHOLEARCHIVE:"+dot,"/LIBPATH:"+str(libs)+r"\."):
                with self.assertRaises(ValueError):M["locate_critical"](argv+[token],{},root,target,bindir/"link.exe",lambda p:p.resolve(strict=True))
            with self.assertRaises(ValueError):M["locate_critical"](argv,{"LIB":str(libs)+r"\..\x64"},root,target,bindir/"link.exe",lambda p:p.resolve(strict=True))
            other=root/"vcruntime.lib";other.write_bytes(b"x")
            with self.assertRaises(ValueError):M["locate_critical"](argv,{},root,target,bindir/"link.exe",lambda p:p.resolve(strict=True))
            other.unlink();v.unlink()
            with self.assertRaises(ValueError):M["locate_critical"](argv,{},root,target,bindir/"link.exe",lambda p:p.resolve(strict=True))
    def test_current_map_exact_archive_indexes_and_pe_iat_crossbind(self):
        import struct,copy
        M=runpy.run_path(str(HERE/"windows-0111-map-member-proof.py"))
        def ar(name,body):
            return name.ljust(16,b" ")+b"0".ljust(12,b" ")+b"0".ljust(6,b" ")+b"0".ljust(6,b" ")+b"0".ljust(8,b" ")+str(len(body)).encode().ljust(10,b" ")+b"`\n"+body+(b"\0" if len(body)%2 else b"")
        names=b"__CxxFrameHandler4\0__imp___CxxFrameHandler4\0";payload=b"__CxxFrameHandler4\0VCRUNTIME140_1.dll\0"
        body=struct.pack("<HHHHIIHH",0,65535,0,0x8664,0,len(payload),24,4)+payload
        a0=struct.pack(">III",2,0,0)+names;b0=struct.pack("<IIIHH",1,0,2,1,1)+names
        off=8+len(ar(b"/",a0))+len(ar(b"/",b0))
        vc=b"!<arch>\n"+ar(b"/",struct.pack(">III",2,off,off)+names)+ar(b"/",struct.pack("<IIIHH",1,off,2,1,1)+names)+ar(b"/0",body)
        # Longname table comes before indexed short import member.
        table=ar(b"//",b"VCRUNTIME140_1.dll\0");off+=len(table)
        vc=b"!<arch>\n"+ar(b"/",struct.pack(">III",2,off,off)+names)+ar(b"/",struct.pack("<IIIHH",1,off,2,1,1)+names)+table+ar(b"/0",body)
        f=M["fh4_member"](vc);self.assertEqual(f["memberOffset"],off);self.assertEqual(f["sha256"],M["sha"](body))
        for bad in (vc[:-1],vc.replace(b"__imp___CxxFrameHandler4",b"__imp___CxxFrameHandler5",1),vc.replace(b"VCRUNTIME140_1.dll",b"VCRUNTIME140_2.dll"),vc.replace(b"\x64\x86",b"\x4c\x01")):
            with self.assertRaises(ValueError):M["fh4_member"](bad)
        n=b"0123456789abcdef-cxx_guard.o";obj=bytearray(60);struct.pack_into("<HH",obj,0,0x8664,1)
        g=b"!<arch>\n"+ar(b"//",n+b"\0")+ar(b"/0",bytes(obj));self.assertEqual(M["guard_member"](g,n.decode()),M["meta"](bytes(obj)))
        with self.assertRaises(ValueError):M["guard_member"](g+ar(b"/0",bytes(obj)),n.decode())
        pe=bytearray(1024);pe[:2]=b"MZ";struct.pack_into("<I",pe,60,64);pe[64:68]=b"PE\0\0";struct.pack_into("<HHIIIHH",pe,68,0x8664,1,0,0,0,240,0x2000)
        struct.pack_into("<H",pe,88,0x20b);struct.pack_into("<Q",pe,112,0x180000000);struct.pack_into("<III",pe,196,16,0,0);struct.pack_into("<II",pe,208,0x1000,40);struct.pack_into("<IIII",pe,336,512,0x1000,512,512)
        struct.pack_into("<IIIII",pe,512,0x1040,0,0,0x1060,0x1080);struct.pack_into("<QQ",pe,576,0x10a0,0);struct.pack_into("<QQ",pe,640,0x10a0,0);pe[608:627]=b"vcruntime140_1.dll\0";pe[674:693]=b"__CxxFrameHandler4\0"
        self.assertEqual(M["pe_fh4"](bytes(pe)),{"preferredBase":0x180000000,"iatRva":0x1080,"module":M["DLL"],"symbol":M["SYMBOL"]})
        for slot,val in ((640,0),(640,0x10a1),(648,0x10a0)):
            wrong=bytearray(pe);struct.pack_into("<Q",wrong,slot,val)
            with self.assertRaises(ValueError):M["pe_fh4"](bytes(wrong))
        hdr=b" Address Publics by Value Rva+Base Lib:Object\n"
        mapped=hdr+b" 0001:00000010 nsh_cxx_guard 0000000180001010 f nsh_platform_windows_cxx_guard:0123456789abcdef-cxx_guard.o\n 0001:00000020 __CxxFrameHandler4 0000000180001020 f vcruntime:VCRUNTIME140_1.dll\n 0002:00000030 __imp___CxxFrameHandler4 0000000180001080 vcruntime:VCRUNTIME140_1.dll\n"
        with patch.dict(M["observe"].__globals__,{"VC_SHA":M["sha"](vc),"VC_SIZE":len(vc)}):
            proof=M["observe"](mapped,g,vc,bytes(pe),M["meta"](b"log"),"a"*64)
            with self.assertRaises(ValueError):M["observe"](mapped.replace(b"180001080",b"180001081"),g,vc,bytes(pe),M["meta"](b"log"),"a"*64)
            dump=b"    VCRUNTIME140_1.dll\r\n      12 __CxxFrameHandler4\r\n"
            receipt={"recipeHeadSha":"a"*40,"recipeTree":"b"*40,"runId":1,"linkedMaterialObservation":{"receipt":{"loadedRows":0,"unparsedLoadedRows":0,"truncated":False}},"directRootLink":{"map":M["meta"](mapped),"rootDll":M["meta"](bytes(pe)),"linkerDiagnostic":M["meta"](b"log"),"expandedArgumentSha256":"a"*64},"dllSha256":M["sha"](bytes(pe)),"runtimeObservation":{"module":M["DLL"],"symbols":[M["SYMBOL"]]},"toolchainObservation":{"guard":{"archiveMemberName":n.decode(),"archive":{"sha256":M["sha"](g),"size":len(g)},"object":{"sha256":M["sha"](bytes(obj)),"size":len(obj)}},"dumpbinImportsSha256":M["sha"](dump),"verboseCausalRows":0,**dict.fromkeys(("actualLinkerInvocationObserved","archiveMemberObserved","objectUndefinedFh4","archiveUndefinedFh4","finalDumpbinFh4","peIntFh4"),True)}}
            bound=M["bind"](proof,receipt,dump,mapped,bytes(pe),vc);self.assertEqual(bound["peIntSymbol"],M["SYMBOL"])
            old=["DIRECT_FH4_CAUSAL_PROOF","LINKED_MATERIAL_OBSERVATION","SAME_RUN_READONLY_STAGE","HELD_RUNTIME_SIGNATURE"]
            common={"recipeHead":bound["recipeHead"],"recipeTree":bound["recipeTree"],"runId":bound["runId"],"producerReceiptSha256":bound["producerReceiptSha256"],"proofDigests":{"directLink":bound["directLinkSha256"],"linkedObservation":bound["linkedObservationSha256"]},"dll":proof["rootDll"],"nativeAdmissionBlockers":old}
            self.assertEqual(M["resolved_blockers"](common,bound),old[:2]);self.assertEqual(common["nativeAdmissionBlockers"],old)
            from contextlib import contextmanager
            work=HERE/"synthetic-work";vs=HERE/"synthetic-vs";version="14.52.37025";link=vs/"VC/Tools/MSVC"/version/"bin/Hostx64/x64/link.exe";vcpath=link.parents[3]/"lib/x64/vcruntime.lib"
            files={work/"vswhere.txt":str(vs).encode()+b"\n",work/"final-link-proxy/map-member-proof.json":M["canonical"](proof),work/"final-dll-imports.txt":dump,work/"desktop-link.map":mapped,work/"cargo/x86_64-pc-windows-msvc/release/nsh_platform_windows.dll":bytes(pe),vcpath:vc,link:b"exact link"}
            receipt["toolchainPreflight"]={"toolsetVersion":version,"tools":{"link.exe":{"sha256":M["sha"](files[link]),"size":len(files[link])}}}
            @contextmanager
            def hold(api,path,limit):
                data=files[path];self.assertLessEqual(len(data),limit);yield {"meta":M["meta"](data),"chunks":lambda:iter((data,))}
            @contextmanager
            def parents(api,paths):yield
            fake={"canonical":lambda p:p,"api_scope":lambda:None,"held_parents":parents,"held_identity":hold}
            with patch.object(runpy,"run_path",return_value=fake):
                self.assertEqual(M["bind_current_work"](work,receipt,expected_link=link),M["bind_current_work"](work,receipt))
                with self.assertRaises(ValueError):M["bind_current_work"](work,receipt,expected_link=link.parent/"foreign.exe")
                files[vcpath]=vc[:-1]
                with self.assertRaises(ValueError):M["bind_current_work"](work,receipt)
                files[vcpath]=vc
            receipt.pop("toolchainPreflight")
            self.assertEqual(M["resolved_blockers"](common,{**bound,"legacyTruncated":True}),old[:1])
            self.assertEqual(M["resolved_blockers"](common,{**bound,"legacyLoadedRows":1,"legacyUnparsedLoadedRows":1}),old[:1])
            for key,v in (("runId",2),("directLinkSha256","f"*64),("producerReceiptSha256","f"*64),("nativeLoadAuthorized",True),("mapMemberProof",{**proof,"rootDll":{"sha256":"f"*64,"bytes":len(pe)}})):
                with self.assertRaises(ValueError):M["resolved_blockers"](common,{**bound,key:v})
            for field in ("map","rootDll","guardMember","peInt"):
                bad=copy.deepcopy(proof);bad[field]={}
                with self.assertRaises(ValueError):M["bind"](bad,receipt,dump,mapped,bytes(pe),vc)
            for key,val in (("sha256","f"*64),("memberOffset",f["memberOffset"]+2)):
                bad=copy.deepcopy(proof);bad["fh4Member"][key]=val
                with self.assertRaises(ValueError):M["bind"](bad,receipt,dump,mapped,bytes(pe),vc)
            with self.assertRaises(ValueError):M["bind"](proof,receipt,dump,mapped,bytes(pe),vc[:-1])
            wrong=dump.replace(b"VCRUNTIME140_1.dll",b"VCRUNTIME140_2.dll");bad=copy.deepcopy(receipt);bad["toolchainObservation"]["dumpbinImportsSha256"]=M["sha"](wrong)
            with self.assertRaises(ValueError):M["bind"](proof,bad,wrong,mapped,bytes(pe),vc)
    def test_hardfalse_no_api_or_process(self):
        self.assertEqual(F["POLICY_SHA256"],F["sha"](F["canonical"](F["policy"]())))
        G=F["G"];env={**dict.fromkeys(F["MODES"],"false"),"RF_LINK_FORMAT_FIXTURE_0111":"true","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1"}
        with patch.object(ctypes,"WinDLL",side_effect=AssertionError("no API"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no process")) as spawn:
            self.assertEqual(F["require_admission"](env),F["policy"]())
            for mode in F["MODES"]:
                with self.assertRaises(ValueError):F["require_admission"]({**env,mode:"true"})
            with self.assertRaises(ValueError):F["require_admission"]({**env,"RF_LINK_FORMAT_FIXTURE_0111":"false"})
            with patch.dict(F["require_admission"].__globals__,{"POLICY_SHA256":None}):
                with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):F["main"]()
            api.assert_not_called();spawn.assert_not_called()
        self.assertFalse(F["policy"]()["candidateLoaded"])
if __name__=="__main__":unittest.main()
