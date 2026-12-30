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
    def test_actual_exact_ndk_alias_and_traversal_negatives(self):
        pairs=C.ndk_alias_pairs(F.TARGET,"direct-input");raw=next(x for x in pairs if x.endswith("crtbegin_so.o"))
        self.assertEqual(len(raw),144);self.assertEqual(F.sha(raw.encode()),"a8c6707b33d75c7921b087b3fb7281f46eeff0a0e2787852f98961a684e0fcd6")
        self.assertEqual(pairs[raw],raw.replace("/bin/../","/"))
        for bad in (raw.replace("/28/","/29/"),raw.replace("/bin/../","/bin/../../"),raw.replace("/bin/../","/bin//../"),raw.replace("crtbegin_so.o","libc.so"),raw.replace("aarch64","x86_64")):
            self.assertNotIn(bad,pairs)
        self.assertEqual(C.ndk_alias_pairs(F.TARGET,"library-candidate"),{})
        self.assertNotIn(raw,C.ndk_alias_pairs(F.TARGET,"search-directory"))
    def test_held_alias_exact_destination_and_change_negative(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();ndk=root/"ndk";tool=ndk/"tool";bin_dir=tool/"bin";bin_dir.mkdir(parents=True);dest=tool/"sysroot"/"usr"/"lib"/"aarch64-linux-android"/"28";dest.mkdir(parents=True);file=dest/"crtbegin_so.o";file.write_bytes(b"crt")
            held=[]
            with patch.object(C,"NDK_ROOT",ndk.as_posix()),patch.object(C,"NDK_TOOLCHAIN",tool.as_posix()):
                raw,canonical=next(iter(C.ndk_alias_pairs(F.TARGET,"direct-input").items()))
                self.assertEqual(C.check_ndk_alias(raw,canonical,"direct-input",F.TARGET,held.append),file)
                self.assertIn(bin_dir,held);self.assertIn(dest,held)
                with self.assertRaisesRegex(ValueError,"ALIAS_SCOPE"):C.check_ndk_alias(raw,str(file.with_name("other.o")),"direct-input",F.TARGET,held.append)
                with self.assertRaisesRegex(ValueError,"ALIAS_SCOPE"):C.check_ndk_alias(raw,canonical,"search-directory",F.TARGET,held.append)
                cap=C.RootCapture.__new__(C.RootCapture);cap.target=F.TARGET;cap.effective_aliases={raw:(canonical,"direct-input")};h=Mock();cap.preheld={str(file):h};cap.hold_dir=held.append
                cap.recheck_aliases();h.recheck.assert_called_once()
                h.recheck.side_effect=ValueError("CHANGED_HELD_FILE")
                with self.assertRaisesRegex(ValueError,"CHANGED_HELD_FILE"):cap.recheck_aliases()
                cap.effective_aliases[raw]=(canonical+"/foreign","direct-input")
                with self.assertRaisesRegex(ValueError,"ALIAS_SCOPE"):cap.recheck_aliases()
    def test_entropy_device_identity_and_changed_node_fail_closed(self):
        st=Mock(st_mode=C.stat.S_IFCHR,st_dev=1,st_ino=2,st_rdev=9)
        with patch.object(C.os,"major",return_value=1,create=True),patch.object(C.os,"minor",return_value=9,create=True):
            self.assertEqual(C.EntropyHold.identity(st),(1,2,9))
            q=C.EntropyHold.__new__(C.EntropyHold);q.path=Mock();q.path.resolve.return_value=q.path;q.path.lstat.return_value=st;q.fd=5;q.key=(1,2,9);q.cwd=str(Path.cwd())
            with patch.object(C.os,"fstat",return_value=st),patch.object(C,"exactpath",return_value=Path.cwd()):
                q.recheck();st.st_ino=3
                with self.assertRaisesRegex(ValueError,"ENTROPY_DEVICE_CHANGED"):q.recheck()
            st.st_mode=C.stat.S_IFREG
            with self.assertRaisesRegex(ValueError,"ENTROPY_DEVICE"):C.EntropyHold.identity(st)
    def test_exact_actual_entropy_line_and_mutations(self):
        cwd="/home/runner/work/rillframe-nsh/rillframe-nsh"
        line=('openat(AT_FDCWD<'+cwd+'>, "/dev/urandom", O_RDONLY) = 3</dev/urandom<char 1:9>>').encode()
        self.assertEqual(len(line),117);self.assertEqual(F.sha(line),"0331fee2c00c085da33e583bbfec74e95637677046ab7a3643b1622f34ce2191")
        self.assertEqual(C.entropy_event(line,cwd),3)
        for bad in (line.replace(b"1:9",b"1:8"),line.replace(b"urandom",b"random"),line.replace(b"O_RDONLY",b"O_RDWR"),line.replace(b"/dev/urandom",b"/dev/./urandom"),line.replace(cwd.encode(),b"/foreign"),line+b" junk",line.replace(b"O_RDONLY",b"O_RDONLY|O_CLOEXEC")):
            self.assertIsNone(C.entropy_event(bad,cwd))
        driver=F.SDK+"/"+F.DRIVERS[F.TARGET]["name"];clang=F.SDK+"/"+F.TOOLCHAIN[0]["name"];lld=F.SDK+"/"+F.TOOLCHAIN[1]["name"]
        roles={driver:"driver","/usr/bin/bash":"shell","/usr/bin/dirname":"dirname",clang:"clang",lld:"lld"}
        rows={11:(f'execve("{driver}", [], 0x0) = 0\nexecve("/usr/bin/bash", [], 0x0) = 0\nclone(0) = 12\nclone(0) = 13\n').encode()+line+b"\n+++ exited with 0 +++\n",12:b'execve("/usr/bin/dirname", [], 0x0) = 0\n+++ exited with 0 +++\n',13:(f'execve("{clang}", [], 0x0) = 0\nclone(0) = 14\n+++ exited with 0 +++\n').encode(),14:(f'execve("{lld}", [], 0x0) = 0\nopenat(AT_FDCWD, "/sdk/libc.so", O_RDONLY) = 3</sdk/libc.so>\n+++ exited with 0 +++\n').encode()}
        entropy=Mock();entropy.event.side_effect=lambda x:C.entropy_event(x,cwd);entropy.observation.side_effect=lambda rows:{"events":rows}
        opened,obs=C.access_inventory(rows,roles,driver,{lld},entropy)
        self.assertEqual(opened,{"/sdk/libc.so"});self.assertEqual(obs["entropyDeviceObservation"]["events"][0]["rowSha256"],F.sha(line));self.assertEqual(obs["entropyDeviceObservation"]["events"][0]["fd"],3)
        with self.assertRaisesRegex(ValueError,"RELINK_UNKNOWN_ACCESS_OR_EXEC"):C.access_inventory(rows,roles,driver,{lld})
        q=F.trace_diagnostic(rows,roles,cwd);self.assertEqual(q["unknownRowCount"],0);self.assertEqual(q["knownEntropyEventCount"],1)
    def test_trace_unknown_shapes_no_raw_or_new_grammar(self):
        rows={11:b'execve("/driver", [], 0x0) = 0\nopenat(AT_FDCWD, "/SECRET", O_RDONLY) = 3<pipe:[42]>\nopenat(AT_FDCWD, "/SECRET2", O_RDONLY <unfinished ...>\n<... openat resumed>) = 3</SECRET3>\n+++ exited with 0 +++\n'}
        q=F.trace_diagnostic(rows,{"/driver":"driver"});self.assertEqual(q["unknownRowCount"],3);self.assertEqual(q["unknownShapeCount"],3);self.assertEqual({x["syscall"] for x in q["examples"]},{"openat","OTHER"});self.assertNotIn("SECRET",json.dumps(q))
        with self.assertRaisesRegex(ValueError,"RELINK_UNKNOWN_ACCESS_OR_EXEC"):C.access_inventory(rows,{"/driver":"driver"},"/driver",{"/lld"})
        self.assertTrue(any(x["fdAnnotation"] and not x["absoluteFdAnnotation"] for x in q["examples"]));self.assertTrue(any(x["unfinished"] for x in q["examples"]));self.assertTrue(any(x["resumed"] for x in q["examples"]))
    def test_finite_exec_lineage_diagnostic_does_not_admit_unproven_chain(self):
        driver=F.SDK+"/"+F.DRIVERS[F.TARGET]["name"];clang=F.SDK+"/"+F.TOOLCHAIN[0]["name"];lld=F.SDK+"/"+F.TOOLCHAIN[1]["name"]
        roles={driver:"driver","/usr/bin/bash":"shell","/usr/bin/dirname":"dirname",clang:"clang",lld:"lld","/usr/bin/env":"env"}
        # Source replay of the topology actually witnessed in the signed tiny fixture (synthetic trace bytes).
        rows={1:(f'execve("{driver}", [], 0x0) = 0\nexecve("/usr/bin/bash", [], 0x0) = 0\nclone(0) = 2\nclone(0) = 3\n+++ exited with 0 +++\n').encode(),
              2:b'execve("/usr/bin/dirname", [], 0x0) = 0\n+++ exited with 0 +++\n',
              3:(f'execve("{clang}", [], 0x0) = 0\nclone(0) = 4\n+++ exited with 0 +++\n').encode(),
              4:(f'execve("{lld}", [], 0x0) = 0\n+++ exited with 0 +++\n').encode()}
        diag=F.trace_diagnostic(rows,roles)["execLineageDiagnostic"];self.assertTrue(diag["structuralLineageComplete"]);self.assertFalse(diag["admitted"]);self.assertEqual(diag["rootPids"],[1]);self.assertEqual([q["role"] for q in diag["successfulExecs"]],["driver","shell","dirname","clang","lld"]);self.assertEqual([q["parent"] for q in diag["lineage"]],[None,1,1,3]);self.assertNotIn("/usr/bin/bash",json.dumps(diag));self.assertNotIn("/usr/bin/dirname",json.dumps(diag))
        self.assertEqual(C.access_inventory(rows,roles,driver,{lld})[1]["wrapperLineage"]["scope"],"EXACT_NDK_ENV_BASH_DIRNAME_CLANG_LLD_LINEAGE")
        mutated=dict(rows);mutated[2]=b'execve("/SECRET/foreign", [], 0x0) = 0\n+++ exited with 0 +++\n'
        bad=F.trace_diagnostic(mutated,roles);self.assertEqual(bad["unknownRowCount"],1);self.assertEqual(bad["execLineageDiagnostic"]["successfulExecs"][2]["role"],"UNKNOWN");self.assertNotIn("SECRET",json.dumps(bad))
        missing=dict(rows);missing.pop(4);self.assertFalse(F.trace_diagnostic(missing,roles)["execLineageDiagnostic"]["structuralLineageComplete"])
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
        old,job=s.split("\n  android_relink_tiny_fixture:\n",1);job=job.split("\n  resolve_quickjs_path_lock:\n",1)[0]
        self.assertEqual(old.count("inputs.observe_android_relink_fixture_only == false"),7)
        self.assertIn("inputs.observe_android_relink_fixture_only == true",job);self.assertIn("timeout-minutes: 8",job)
        for forbidden in ("cargo fetch","cargo metadata","cargo build","candidate/android.py","candidate/cli.py","apt-get","sdkmanager","--licenses","setup-rust","setup-java","relink-fixture-private"):
            self.assertNotIn(forbidden,job)
        self.assertEqual(job.count("python3 -B rillframe-dist/android_0111_relink_fixture.py"),1)
        self.assertIn("evidence/android-relink-fixture.json",job);self.assertNotIn("contents: write",job)
if __name__=="__main__":unittest.main()
