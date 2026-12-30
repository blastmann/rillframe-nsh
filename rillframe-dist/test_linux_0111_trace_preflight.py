import unittest
import os
import sys
import tempfile
import subprocess
from unittest.mock import patch
import linux_0111_trace_preflight as T

def fixture():
    return {11:b'execve("/usr/bin/python3", ["python"], 0x1 /* 1 var */) = 0\nclone3({flags=CLONE_VM}, 88) = -1 ENOSYS (Function not implemented)\nvfork() = 12\nwait4(12, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 12\nexit_group(0) = ?\n+++ exited with 0 +++\n',
            12:b'execve("/usr/bin/true", ["true"], 0x1 /* 1 var */) = 0\nexit_group(0) = ?\n+++ exited with 0 +++\n'}
class TraceFixtureTests(unittest.TestCase):
    def test_complete_lineage(self):
        x=T.parse_fixture(fixture(),T.ROOT_PYTHON,T.CHILD_TRUE)
        self.assertEqual((x["rootPid"],x["childPid"]),(11,12))
        self.assertTrue(x["completePidLineage"])
        self.assertFalse(x["actualTracerExitVerified"])
        self.assertFalse(x["heldPreAndPostVerified"])
    def test_wrong_pid(self):
        a=fixture();a[11]=a[11].replace(b"vfork() = 12",b"vfork() = 99")
        with self.assertRaisesRegex(ValueError,"TRACE_COMPLETE_PID_LINEAGE"):T.parse_fixture(a,T.ROOT_PYTHON,T.CHILD_TRUE)
    def test_unknown_exec_and_unfinished(self):
        for b in (b'execve("/unknown", [], []) = 0\n',b'execveat(5, "", [], [], AT_EMPTY_PATH) = 0\n',b'clone3( <unfinished ...>\n'):
            a=fixture();a[12]=b+a[12]
            with self.assertRaises(ValueError):T.parse_fixture(a,T.ROOT_PYTHON,T.CHILD_TRUE)
    def test_missing_final_or_nonzero(self):
        for b in (b"",b"bad\n",b"exit_group(0) = ?\n",fixture()[12].replace(b"exited with 0",b"exited with 1")):
            a=fixture();a[12]=b
            with self.assertRaises(ValueError):T.parse_fixture(a,T.ROOT_PYTHON,T.CHILD_TRUE)
    def test_wrong_wait_or_extra_pid(self):
        a=fixture();a[11]=a[11].replace(b"= 12\nexit_group",b"= 99\nexit_group")
        with self.assertRaises(ValueError):T.parse_fixture(a,T.ROOT_PYTHON,T.CHILD_TRUE)
        a=fixture();a[13]=a[12]
        with self.assertRaises(ValueError):T.parse_fixture(a,T.ROOT_PYTHON,T.CHILD_TRUE)
    def test_no_host_gate_probe(self):
        with patch.object(T.D,"identity") as probe:
            with self.assertRaises(ValueError):T.observe({})
            probe.assert_not_called()
    def test_workflow_isolation(self):
        root=T.Path(T.__file__).resolve().parents[1]
        wf=(root/".github/workflows/rillframe-promote.yml").read_bytes()
        self.assertEqual(wf,(root/"rillframe-dist/android-0111-material-observation.yml.in").read_bytes())
        old,new=wf.decode().split("  linux_effective_audit_preflight:\n",1)
        new=new.split("\n  linux_frozen_cli:\n",1)[0]
        self.assertEqual(old.count("inputs.observe_linux_effective_audit_only == false && inputs.prepare_linux_trace_rust == false"),4)
        self.assertIn("inputs.observe_linux_driver_only == false && inputs.observe_linux_effective_audit_only == true",new)
        self.assertIn("steps.trace_gate.outputs.rust_missing == 'true' && inputs.prepare_linux_trace_rust == true",new)
        self.assertLess(new.index("TRACE_PREINSTALLED_TRACER_ABSENT_OR_MALFORMED"),new.index("setup-rust-toolchain"))
        self.assertIn('[[ -f /usr/bin/strace && -x /usr/bin/strace ]]',new)
        self.assertIn('if [[ -e "$rust_root" || -L "$rust_root" || -e "$rustc" || -L "$rustc" ]]; then',new)
        self.assertIn('&& -f "$rustc" && -x "$rustc" && ! -L "$rustc"',new)
        self.assertLess(new.index("TRACE_EXISTING_RUST_MALFORMED"),new.index("rust_missing=false"))
        self.assertLess(new.index("TRACE_EXACT_RUST_ABSENT_NO_SETUP_AUTHORITY"),new.index("rust_missing=true"))
        self.assertNotIn("apt-get",new);self.assertNotIn("cargo build",new)
        self.assertIn("path: linux-trace-evidence/trace-preflight.json",new)
    def test_linux_frozen_workflow_exclusive(self):
        import itertools,re
        root=T.Path(T.__file__).resolve().parents[1]
        wf=(root/".github/workflows/rillframe-promote.yml").read_text()
        self.assertIn("build_linux_frozen_cli_only:\n        description:",wf)
        self.assertIn("type: boolean\n        default: false",wf.split("build_linux_frozen_cli_only:",1)[1].split("expected_head:",1)[0])
        guards=dict(re.findall(r"^  ([a-z_]+):\n    if: (github\.repository[^\n]+)$",wf,re.M))
        self.assertEqual(len(guards),9)
        # Resolve only the exact boolean guard grammar, with every actual
        # input combination; do not flatten an OR into contradictory flags.
        suffixes={name:guard.split(" && inputs.",1)[1] for name,guard in guards.items()}
        suffixes={name:"inputs."+tail for name,tail in suffixes.items()}
        names=sorted(set().union(*(set(re.findall(r"inputs\.([a-z_]+)",s)) for s in suffixes.values())))
        self.assertEqual(len(names),15)
        admitted=[];android_relink=[];crt=[];fixture=[];quickjs=[]
        for combination in itertools.product(("true","false"),repeat=len(names)):
            values=dict(zip(names,combination));matched=[]
            for name,s in suffixes.items():
                expr=re.sub(r"inputs\.([a-z_]+) == (true|false)",lambda m:str(values[m[1]]==m[2]),s).replace("&&"," and ").replace("||"," or ")
                self.assertRegex(expr,r"^(?:(?:True|False|and|or)|[() ])+$")
                if eval(expr,{"__builtins__":{}},{}):matched.append(name)
            self.assertLessEqual(len(matched),1)
            if values["use_quickjs_path_lock"]=="true":
                self.assertTrue(not matched or matched in (["observe"],["linux_frozen_cli"]))
                if matched==["observe"]:self.assertEqual(values["observe_android_relink"],"true")
            if values["build_linux_frozen_cli_only"]=="true":
                self.assertTrue(not matched or matched==["linux_frozen_cli"])
                if matched:admitted.append(values)
            else:self.assertNotIn("linux_frozen_cli",matched)
            if values["observe_android_relink"]=="true":
                self.assertTrue(not matched or matched==["observe"])
                if matched:android_relink.append(values)
            if values["observe_linux_crt_only"]=="true":
                self.assertTrue(not matched or matched==["linux_crt_package_provenance"])
                if matched:crt.append(values)
            else:self.assertNotIn("linux_crt_package_provenance",matched)
            if values["observe_android_relink_fixture_only"]=="true":
                self.assertTrue(not matched or matched==["android_relink_tiny_fixture"])
                if matched:fixture.append(values)
            else:self.assertNotIn("android_relink_tiny_fixture",matched)
            if values["resolve_quickjs_path_lock_only"]=="true":
                self.assertTrue(not matched or matched==["resolve_quickjs_path_lock"])
                if matched:quickjs.append(values)
            else:self.assertNotIn("resolve_quickjs_path_lock",matched)
        self.assertEqual(len(quickjs),1)
        self.assertEqual({k for k,v in quickjs[0].items() if v=="true"},{"resolve_quickjs_path_lock_only"})
        self.assertEqual(len(fixture),1)
        self.assertEqual({k for k,v in fixture[0].items() if v=="true"},{"candidate","observe_android_relink_fixture_only"})
        self.assertEqual(len(crt),1)
        self.assertEqual({k for k,v in crt[0].items() if v=="true"},{"candidate","observe_linux_crt_only"})
        self.assertEqual(len(admitted),4) # old/new path mode and optional pinned Rust setup
        self.assertEqual(len(android_relink),2)
        base={"candidate","android_only","root_codegen_witness","use_frozen_four_patch_lock","observe_android_relink"}
        self.assertEqual({frozenset(k for k,v in row.items() if v=="true") for row in android_relink},{frozenset(base),frozenset(base|{"use_quickjs_path_lock"})})
        self.assertTrue(all(not ("use_quickjs_path_lock" in {k for k,v in row.items() if v=="true"}) for row in quickjs+crt+fixture))
        section=wf.split("\n  linux_frozen_cli:\n",1)[1].split("\n  linux_crt_package_provenance:\n",1)[0]
        self.assertEqual(section.count("python3 -B candidate/cli.py upstream out/linux --frozen-four-patch-lock"),1)
        self.assertNotIn("candidate/android.py",section);self.assertNotIn("sdkmanager",section);self.assertNotIn("--licenses",section)
        self.assertLess(section.index("require_reviewed_linux_driver(Path.cwd()"),section.index("timeout 600s cargo fetch --locked"))
        self.assertLess(section.index("cargo metadata --locked --offline"),section.index("python3 -B candidate/cli.py"))
        self.assertIn("export CARGO_NET_OFFLINE=true",section)
        self.assertNotIn("contents: write",section);self.assertNotIn("path: out/",section)
        self.assertNotIn("linux-effective-exec-raw",section)

    def test_android_relink_workflow_is_exact_opt_in(self):
        root=T.Path(T.__file__).resolve().parents[1]
        wf=(root/".github/workflows/rillframe-promote.yml").read_text()
        self.assertIn("type: boolean\n        default: false",wf.split("observe_android_relink:",1)[1].split("expected_head:",1)[0])
        observe=wf.split("\n  observe:\n",1)[1].split("\n  resolve_reviewed_candidate_locks:\n",1)[0]
        self.assertEqual(observe.count("python3 -B candidate/android.py upstream out/android"),1)
        self.assertEqual(observe.count("python3 -B rillframe-dist/android_0111_actual_relink_capture.py --preflight"),1)
        self.assertLess(observe.index("python3 -B rillframe-dist/android_0111_actual_relink_capture.py --preflight"),observe.index("timeout 600s cargo fetch --locked"))
        self.assertLess(observe.index("read_preflight(os.environ)"),observe.index("python3 -B candidate/android.py"))
        self.assertIn("unset NSH_AUDIT_ROOT_WITNESS NSH_AUDIT_ROOT_DRIVER_PINS NSH_AUDIT_ROOT_RELINK NSH_RELINK_RUST_SYSROOT",observe)
        self.assertIn("export CARGO_NET_OFFLINE=true",observe)
        self.assertIn("inputs.observe_android_relink == false",observe);self.assertIn("inputs.observe_android_relink == true",observe)
        new=observe.split("Retain exact Android final candidate and sanitized relink evidence",1)[1]
        for name in ("android-relink-preflight.json","aarch64-linux-android.relink-observation.json","armv7-linux-androideabi.relink-observation.json","x86_64-linux-android.relink-observation.json"):
            self.assertIn("evidence/"+name,new)
        self.assertNotIn("path: out/",new);self.assertNotIn("relink-private",new);self.assertNotIn("RUNNER_TEMP",new);self.assertNotIn("contents: write",observe)

    @unittest.skipUnless(sys.platform=="linux","requires POSIX executable/symlink semantics")
    def test_setup_guard_real_harmless_synthetic_paths(self):
        root=T.Path(T.__file__).resolve().parents[1]
        wf=(root/".github/workflows/rillframe-promote.yml").read_text()
        trace_job=wf.split("  linux_effective_audit_preflight:\n",1)[1]
        block=trace_job.split("          rust_root=",1)[1].split("      - if: steps.trace_gate.outputs.rust_missing",1)[0]
        block="rust_root="+block
        block="\n".join(line[10:] if line.startswith("          ") else line for line in block.splitlines())
        with tempfile.TemporaryDirectory() as tmp:
            temp=T.Path(tmp);parents=temp/"toolchains";parents.mkdir()
            rust=parents/"exact";out=temp/"output"
            block=block.replace("/home/runner/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu",str(rust)).replace("/home/runner/.rustup/toolchains",str(parents)).replace("/home/runner/.rustup",str(temp))
            def run(approved):
                if out.exists():out.unlink()
                result=subprocess.run(["/usr/bin/bash","-c","set -eu\n"+block],env={"TRACE_RUST_SETUP":approved,"GITHUB_OUTPUT":str(out)},capture_output=True,text=True)
                return result.returncode,out.read_text() if out.exists() else "",result.stdout
            self.assertEqual(run("true")[:2],(0,"rust_missing=true\n"))
            self.assertNotEqual(run("false")[0],0)
            rust.mkdir()
            self.assertNotEqual(run("true")[0],0)  # incomplete existing root
            (rust/"bin").mkdir();exe=rust/"bin/rustc";exe.mkdir()
            self.assertNotEqual(run("true")[0],0)  # directory, not file
            exe.rmdir();exe.write_text("fixture")
            self.assertNotEqual(run("true")[0],0)  # regular but not executable
            exe.chmod(0o700);self.assertEqual(run("false")[:2],(0,"rust_missing=false\n"))
            exe.unlink();exe.symlink_to(temp/"missing")
            self.assertNotEqual(run("true")[0],0)  # dangling leaf
            exe.unlink();(rust/"bin").rmdir();rust.rmdir();rust.symlink_to(temp/"missing")
            self.assertNotEqual(run("true")[0],0)  # dangling root

if __name__=="__main__":unittest.main()
