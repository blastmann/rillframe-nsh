import unittest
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
        self.assertEqual(old.count("inputs.observe_linux_effective_audit_only == false && inputs.prepare_linux_trace_rust == false"),4)
        self.assertIn("inputs.observe_linux_driver_only == false && inputs.observe_linux_effective_audit_only == true",new)
        self.assertIn("steps.trace_gate.outputs.rust_missing == 'true' && inputs.prepare_linux_trace_rust == true",new)
        self.assertLess(new.index("TRACE_PREINSTALLED_TRACER_ABSENT"),new.index("setup-rust-toolchain"))
        self.assertNotIn("apt-get",new);self.assertNotIn("cargo build",new)
        self.assertIn("path: linux-trace-evidence/trace-preflight.json",new)
if __name__=="__main__":unittest.main()
