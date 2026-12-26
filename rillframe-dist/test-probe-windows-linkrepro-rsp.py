import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).with_name("probe-windows-linkrepro-rsp.py")
spec = importlib.util.spec_from_file_location("probe", path)
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
FIXED = {"entry_object": r"C:\fixture\entry.obj", "direct_archive": r"C:\fixture\direct.lib",
         "search_archive": r"C:\fixture\searched\search.lib", "default_archive": r"C:\fixture\searched\default.lib"}


def rsp(values):
    return ("\r\n".join('"'+v+'"' for v in values)+"\r\n").encode("ascii")


class Tests(unittest.TestCase):
    def test_exact_grammar(self):
        raw = rsp(FIXED.values())
        for contents, enc in ((raw, "ascii"), (b"\xef\xbb\xbf"+raw, "utf8-bom"),
                              (b"\xff\xfe"+raw.decode().encode("utf-16le"), "utf16le-bom")):
            row = p.parse_response(contents, FIXED)
            self.assertTrue(row["allExactFixtureInputsObserved"])
            self.assertEqual(row["encoding"], enc)
            self.assertEqual(row["recognizedRoles"], list(FIXED))

    def test_wrong_same_basename_unknown_no_leak(self):
        values = list(FIXED.values()); values[2] = r"C:\private-secret\search.lib"
        row = p.parse_response(rsp(values), FIXED)
        self.assertFalse(row["allExactFixtureInputsObserved"])
        self.assertEqual(row["unknownRowCount"], 1)
        self.assertNotIn("private-secret", str(row))
        self.assertNotIn("search_archive", row["recognizedRoles"])

    def test_missing_duplicate_and_malformed(self):
        self.assertFalse(p.parse_response(rsp(list(FIXED.values())[:-1]), FIXED)["allExactFixtureInputsObserved"])
        for raw in (rsp([*FIXED.values(), FIXED["entry_object"]]), b"relative.lib\n",
                    b'"C:\\\\fixture\\\\..\\\\file.lib"\n', b'"\\\\server\\share\\secret.lib"\n',
                    b'"C:\\fixture\\a.lib:stream"\n', b'"C:\\fixture\\a.lib" /LIBPATH:secret\n',
                    b'\xff\xfe\x00', b'x'* (p.CAP+1)):
            with self.assertRaises(ValueError):
                p.parse_response(raw, FIXED)

    def test_request_and_env(self):
        env = {"GITHUB_REPOSITORY":p.REPO,"GITHUB_EVENT_NAME":"workflow_dispatch",
               "GITHUB_REF":"refs/heads/main","GITHUB_RUN_ATTEMPT":"1","GITHUB_ACTIONS":"true",
               "GITHUB_WORKFLOW_REF":p.REPO+"/"+p.WORKFLOW+"@refs/heads/main",
               "GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"42","PROBE_LINKREPRO_RSP":"true"}
        self.assertEqual(p.request(env)["runId"],42)
        for k,v in (("GITHUB_REF","refs/heads/other"),("GITHUB_RUN_ATTEMPT","2"),
                    ("PROBE_LINKREPRO_RSP","false"),("GITHUB_EVENT_NAME","push"),
                    ("GITHUB_ACTIONS","false"),("GITHUB_WORKFLOW_REF","wrong-workflow")):
            with self.assertRaises(ValueError): p.request(dict(env,**{k:v}))
        from unittest.mock import patch
        with patch.dict("os.environ", {"SYSTEMROOT":r"D:\attacker","WINDIR":r"D:\attacker",
                                       "PATH":"untrusted","LINK":"x","LIB":"x","TOKEN":"secret"}, clear=True):
            clean=p.child_env(Path("scratch"),Path("tools"),Path(r"C:\Windows"),Path(r"C:\Windows\System32"))
        self.assertEqual(clean,{"PATH":r"tools;C:\Windows\System32","SYSTEMROOT":r"C:\Windows","WINDIR":r"C:\Windows","TMP":"scratch","TEMP":"scratch"})

    def test_fixed_vs_candidates_and_conflict(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            roots=[Path(td)/"x86",Path(td)/"x64"]
            for root in roots:root.mkdir()
            def make(root,edition):
                path=root/"Microsoft Visual Studio"/"18"/edition/"VC"/"Tools"/"MSVC"/p.VC_VERSION/"bin"/"Hostx64"/"x64"/"link.exe"
                path.parent.mkdir(parents=True)
                path.write_bytes(b"inert test file")
                return path
            W={"path_identity":lambda st:(st.st_dev,st.st_ino),"held_path":lambda root,path:path}
            with self.assertRaises(ValueError):p.candidate_linker(W,roots)
            expected=make(roots[0],"Enterprise")
            self.assertEqual(p.candidate_linker(W,roots),(expected,p.VC_VERSION))
            make(roots[1],"BuildTools")
            with self.assertRaises(ValueError):p.candidate_linker(W,roots)

    def test_environment_path_delimiter_refused(self):
        with self.assertRaises(ValueError):
            p.child_env(Path("scratch"),Path("tools;evil"),Path(r"C:\Windows"),Path(r"C:\Windows\System32"))
    def test_linker_pin_cannot_drift(self):
        A={"bytes":3592544,"sha256":p.LINK_SHA}
        self.assertEqual(p.pinned_link_row(p.VC_VERSION,A,A),A)
        for v,b in ((p.VC_VERSION,dict(A,sha256="b"*64)),
                    (p.VC_VERSION,dict(A,bytes=3592545)),("14.53.1",A)):
            with self.assertRaises(ValueError):p.pinned_link_row(v,A,b)

    def test_failure_diagnostic_closed_fields(self):
        from unittest.mock import patch
        d=p.Diagnostic()
        d.enter("compile_entry");d.job("wait_root")
        d.command_started=10.0;d.active_processes=1
        with patch.object(p.time,"monotonic",return_value=70.0):
            row=d.failure(ValueError("fixture_command_timeout"))
        self.assertEqual(row["phase"],"compile_entry")
        self.assertEqual(row["jobPhase"],"wait_root")
        self.assertEqual(row["reason"],"fixture_command_timeout")
        self.assertEqual(row["commandElapsedMs"],60000)
        self.assertIsNone(row["rootExitCode"])
        self.assertEqual(row["activeProcessCount"],1)
        self.assertFalse(row["releaseAuthorized"])
        d.job("wait_drain");d.root_exit_code=0;d.active_processes=2
        row=d.failure(ValueError("fixture_command_timeout"))
        self.assertEqual(row["jobPhase"],"wait_drain")
        self.assertEqual(row["rootExitCode"],0)
        self.assertEqual(row["activeProcessCount"],2)
        for exc in (ValueError(r"C:\private\token"),OSError(r"secret argv"),RuntimeError("secret payload")):
            raw=p.canonical(d.failure(exc))
            self.assertNotIn(b"private",raw);self.assertNotIn(b"secret",raw)
        d.enter("response_parse");d.response_bytes=123
        row=d.failure(ValueError("rsp_grammar"))
        self.assertEqual(row["responseBytes"],123)
        self.assertIsNone(row["commandElapsedMs"])
        self.assertEqual(row["jobPhase"],"not_started")

    def test_false_flags(self):
        self.assertTrue(all(v is False for v in p.FLAGS.values()))


if __name__ == "__main__":
    unittest.main()
