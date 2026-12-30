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
