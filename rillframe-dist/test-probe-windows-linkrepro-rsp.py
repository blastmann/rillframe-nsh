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

    def test_vctip_exception_only_for_exact_compile_root_and_sole_child(self):
        e=p.VCTIP["eligible"]
        self.assertTrue(e("compile_entry",0,1,5))
        for args in (("fixture_link",0,1,60),("archive_direct",0,1,60),("compile_entry",1,1,60),
                     ("compile_entry",0,2,60),("compile_entry",0,0,60),("compile_entry",0,1,4.9),
                     ("compile_entry",False,1,60),("compile_entry",0,True,60)):
            self.assertFalse(e(*args))

    def test_exact_coff_object_validation(self):
        import struct
        header=struct.pack("<HHIIIHH",0x8664,1,0,61,1,0,0)
        section=bytearray(40);struct.pack_into("<II",section,16,1,60)
        raw=header+section+b"x"+bytes(18)+struct.pack("<I",4)
        self.assertTrue(p.VCTIP["coff_object"](raw))
        for bad in (raw[:59],b"ZZ"+raw[2:],raw[:8]+(999).to_bytes(4,"little")+raw[12:],
                    raw[:20+20]+(999).to_bytes(4,"little")+raw[20+24:],raw[:61]):
            with self.assertRaises(ValueError):p.VCTIP["coff_object"](bad)

    def test_helper_sibling_and_signature_gate(self):
        from contextlib import contextmanager
        import tempfile
        from unittest.mock import patch
        f=p.VCTIP["prepare"]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);expected=root/"vctip.exe"
            W={"held_path":lambda r,x:x,"path_identity":lambda s:(s.st_dev,s.st_ino)}
            row={"bytes":4,"sha256":"a"*64};events=[]
            @contextmanager
            def held(path):
                self.assertEqual(path,expected);events.append("image_enter")
                try:yield row
                finally:events.append("image_exit")
            @contextmanager
            def ancestors(W,path):
                self.assertEqual(path,root);events.append("dirs_enter")
                try:yield lambda:events.append("dirs_verify")
                finally:events.append("dirs_exit")
            P={"held_executable":held,"hash_executable":lambda path:row}
            with f(P,W,root) as pair:self.assertEqual(pair,(None,"absent"))
            (root/"other.exe").write_bytes(b"test")
            with f(P,W,root) as pair:self.assertEqual(pair,(None,"absent"))
            expected.write_bytes(b"test")
            with patch.dict(f.__wrapped__.__globals__,{"hold_ancestors":ancestors,"microsoft_signature":lambda _:False}):
                with f(P,W,root) as pair:self.assertEqual(pair,(None,"signature_refused"))
            events.clear()
            with patch.dict(f.__wrapped__.__globals__,{"hold_ancestors":ancestors,"microsoft_signature":lambda _:True}):
                with f(P,W,root) as (selected,status):
                    self.assertEqual(status,"verified")
                    self.assertEqual(selected[:2],(expected,row))
                    self.assertEqual(events[:2],["dirs_enter","image_enter"])
                    selected[2]();events.append("job_drained")
                    self.assertNotIn("image_exit",events);self.assertNotIn("dirs_exit",events)
                self.assertLess(events.index("job_drained"),events.index("image_exit"))
                self.assertLess(events.index("image_exit"),events.index("dirs_exit"))
                with f(dict(P,hash_executable=lambda _:dict(row,sha256="b"*64)),W,root) as pair:
                    self.assertEqual(pair,(None,"identity_refused"))
                # A changed held image after a successful preflight never
                # becomes an unverified success at context exit.
                current=[row]
                with self.assertRaises(ValueError):
                    with f(dict(P,hash_executable=lambda _:current[0]),W,root) as (selected,status):
                        self.assertEqual(status,"verified")
                        current[0]=dict(row,sha256="b"*64)

    def test_late_job_member_refused_even_if_active_count_zero(self):
        stable=p.VCTIP["stable_job_count"]
        self.assertTrue(stable(3,3))
        # Start cleanup with exactly one active helper and 3 total observed;
        # a late member can exit before final active-zero but raises total.
        observed_before={"total":3,"active":1}
        observed_after={"total":4,"active":0}
        self.assertFalse(stable(observed_before["total"],observed_after["total"]))
        for before,after in ((1,0),(3,2),(True,True),(0,0),(3,2**32)):
            self.assertFalse(stable(before,after))

    def test_false_flags(self):
        self.assertTrue(all(v is False for v in p.FLAGS.values()))


if __name__ == "__main__":
    unittest.main()
