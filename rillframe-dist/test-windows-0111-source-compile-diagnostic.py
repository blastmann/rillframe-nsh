from pathlib import Path
import runpy,tempfile,unittest,copy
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
    def test_command_scope(self):
        p=D["policy"]()
        self.assertEqual(p["command"],["test","--locked","--offline","--release","--target","x86_64-pc-windows-msvc","-p","nsh-platform-windows","--lib","--no-default-features","--features",M["FEATURES"],"--no-run","--message-format=json"])
        self.assertEqual((p["coldOwnedJobSeconds"],p["cargoChildSeconds"]),(3600,3500))
        self.assertEqual(set(p["toolPins"]),{"cargoActual","cargoProxy","python","rustc","cl.exe","dumpbin.exe","link.exe"})
        self.assertTrue(all(p[k] is False for k in ("productBuildAuthorized","nativeLoadAuthorized","testExecutionAuthorized","releaseAuthorized")))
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
    def test_workflow(self):
        w=(H.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("observe_0111_source_compile_diagnostic:",w);self.assertIn("!inputs.observe_0111_source_compile_diagnostic",w)
        self.assertIn("['require_admission'](os.environ)",w)
        self.assertEqual(w.count("/source-compile-diagnostic.json"),1)
        self.assertNotIn("source-compile-diagnostic-*.exe",w)
if __name__=="__main__":unittest.main()
