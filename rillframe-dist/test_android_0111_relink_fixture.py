import contextlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock,patch
import android_0111_relink_fixture as F
import android_0111_actual_relink_capture as C

class FixtureTests(unittest.TestCase):
    def test_scope_diagnostics_do_not_admit_alias_or_foreign_path(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();d=root/"q";d.mkdir();other=root/"other";other.mkdir()
            alias=str(d/".."/"other");capture=F.DiagnosticCapture.__new__(F.DiagnosticCapture);capture.roots=[("runner-temp",root)];capture.failure=None
            with self.assertRaisesRegex(ValueError,"RELINK_INPUT_SCOPE"):capture.admit(alias,"search-directory")
            row=capture.failure;self.assertEqual(row["reason"],"NONCANONICAL");self.assertEqual(row["role"],"search-directory");self.assertEqual(row["resolvedScopes"],["runner-temp"]);self.assertNotIn(str(root),json.dumps(row))
            capture.roots=[("runner-temp",d)];capture.failure=None
            with self.assertRaisesRegex(ValueError,"RELINK_INPUT_SCOPE"):capture.admit(other,"library-candidate")
            self.assertEqual(capture.failure["reason"],"OUTSIDE_SCOPE")
    def test_ndk_alias_shape_is_diagnostic_never_approval(self):
        raw=F.BIN+"/../sysroot/usr/lib/aarch64-linux-android/28"
        q=F.scope_shape(raw,[],"search-directory");self.assertTrue(q["knownNdkBinParentSysroot"]);self.assertNotIn(raw,json.dumps(q))
        self.assertFalse(F.scope_shape(raw.replace("/../sysroot","/../../sysroot"),[],"search-directory")["knownNdkBinParentSysroot"])
    def test_trace_unknown_shapes_no_raw_or_new_grammar(self):
        rows={11:b'execve("/driver", [], 0x0) = 0\nopenat(AT_FDCWD, "/SECRET", O_RDONLY) = 3<pipe:[42]>\nopenat(AT_FDCWD, "/SECRET2", O_RDONLY <unfinished ...>\n<... openat resumed>) = 3</SECRET3>\n+++ exited with 0 +++\n'}
        q=F.trace_diagnostic(rows,{"/driver":"driver"});self.assertEqual(q["unknownRowCount"],3);self.assertEqual(q["unknownShapeCount"],3);self.assertEqual({x["syscall"] for x in q["examples"]},{"openat","OTHER"});self.assertNotIn("SECRET",json.dumps(q))
        with self.assertRaisesRegex(ValueError,"RELINK_UNKNOWN_ACCESS_OR_EXEC"):C.access_inventory(rows,{"/driver":"driver"},"/driver",{"/lld"})
        self.assertTrue(any(x["fdAnnotation"] and not x["absoluteFdAnnotation"] for x in q["examples"]));self.assertTrue(any(x["unfinished"] for x in q["examples"]));self.assertTrue(any(x["resumed"] for x in q["examples"]))
    def test_actual_product_gate_separate(self):
        with patch.object(C,"gate",return_value="runner") as gate:
            with self.assertRaisesRegex(ValueError,"FIXTURE_MODE"):F.fixture_gate({"ANDROID_RELINK_FIXTURE_ONLY":"false"})
            gate.assert_not_called()
            self.assertEqual(F.fixture_gate({"ANDROID_RELINK_FIXTURE_ONLY":"true","NSH_AUDIT_PART":"android","ImageOS":"ubuntu24","ImageVersion":"20261129.29.1"}),"runner")
    def test_fixture_exec_scope_mock_exactly_one_compile_probe_trace(self):
        # No real compiler, tracer, or OS hold in this source test.
        with tempfile.TemporaryDirectory() as td:
            runner=Path(td).resolve();scope=runner/"nsh-0111-android-relink-fixture-private"
            env={"GITHUB_SHA":"a"*40,"EXPECTED_TREE":"b"*40,"GITHUB_RUN_ID":"1"};calls=[]
            def bounded(cmd,*args,**kwargs):
                calls.append(cmd)
                if "-###" in cmd:return 0,b"",b"fixture-probe"
                return 0,b"",b""
            def fakehold(stack,p,cap):
                return Mock(path=Path(p),size=7,digest=F.sha(F.SOURCE) if Path(p).name=="fixture.c" else "a"*64)
            tools={"lld":(Path("/sdk/ld.lld"),Mock(path=Path("/sdk/lld"))),"tracer":(Path("/usr/bin/strace"),Mock(path=Path("/usr/bin/strace")))}
            trace=Mock(return_value=(1,None,{"status":"NONPASS","reason":"MOCK","returnedExit":1}))
            with patch.object(F,"fixture_gate",return_value=runner),patch.object(C,"read_preflight",return_value=({},"b"*64)),patch.object(C,"tool_holds",return_value=({},tools)),patch.object(C,"check_tools"),patch.object(F,"Held",side_effect=fakehold),patch.object(F,"actual_driver_pin",return_value=F.PINS[F.TARGET]),patch.object(C,"bounded_run",side_effect=bounded),patch.object(F,"effective_linker",return_value=["/sdk/lld"]),patch.object(F,"exactpath",side_effect=lambda p:Path(p)),patch.object(F.DiagnosticCapture,"prehold_candidates",side_effect=ValueError("RELINK_INPUT_SCOPE")),patch.object(C,"trace_run",trace),patch.object(C,"trace_rows",return_value={1:b"+++ exited with 0 +++\n"}):
                row=F.run_fixture(env)
            self.assertEqual(len(calls),2);self.assertIn("-c",calls[0]);self.assertIn("-###",calls[1]);trace.assert_called_once()
            args=trace.call_args.args[0];self.assertIn("-shared",args);self.assertIn("--no-default-config",args)
            self.assertTrue(any(x.startswith("-Wl,--dependency-file=") for x in args));self.assertTrue(all(x in args for x in ("-llog","-ljnigraphics","-landroid","-ldl","-lm","-lc")))
            self.assertFalse(row["productCargoInvoked"]);self.assertFalse(row["secondLinkInvoked"]);self.assertFalse(row["releaseAuthorized"]);self.assertEqual(row["prehold"]["status"],"NONPASS");self.assertEqual(row["firstExit"],1)
    def test_workflow_only_existing_single_exclusive_diagnostic(self):
        root=Path(__file__).resolve().parents[1];s=(root/".github/workflows/rillframe-promote.yml").read_text()
        self.assertEqual(s,(root/"rillframe-dist/android-0111-material-observation.yml.in").read_text())
        old,job=s.split("\n  android_relink_tiny_fixture:\n",1)
        self.assertEqual(old.count("inputs.observe_android_relink_fixture_only == false"),7)
        self.assertIn("inputs.observe_android_relink_fixture_only == true",job);self.assertIn("timeout-minutes: 8",job)
        for forbidden in ("cargo fetch","cargo metadata","cargo build","candidate/android.py","candidate/cli.py","apt-get","sdkmanager","--licenses","setup-rust","setup-java","relink-fixture-private"):
            self.assertNotIn(forbidden,job)
        self.assertEqual(job.count("python3 -B rillframe-dist/android_0111_relink_fixture.py"),1)
        self.assertIn("evidence/android-relink-fixture.json",job);self.assertNotIn("contents: write",job)
if __name__=="__main__":unittest.main()
