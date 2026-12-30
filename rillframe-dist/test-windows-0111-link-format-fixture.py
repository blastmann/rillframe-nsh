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
        work=HERE;paths={n:work/n for n in F["T"]["TOOLS"]};cmds=F["commands"](paths,work/"lib.exe",work,work)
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
        source=inspect.getsource(F["main"]);self.assertLess(source.index('finalize_success(result,O["attest_source_paths"])'),source.index('format_evidence_ready=true'))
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
        self.assertIn('stage="post-source";finalize_success(result,O["attest_source_paths"])',source)
        self.assertLess(source.index('result["observations"]["fh4"]'),source.index('stage="post-source"'))
        self.assertLess(source.index('stage="post-source"'),source.index('format_evidence_ready=true'))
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
