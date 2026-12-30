import ast
import re
import unittest
from unittest.mock import patch, MagicMock
from pathlib import Path, PurePosixPath
import linux_0111_driver_discovery as D

def env():
    return {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":"blastmann/rillframe-nsh",
            "GITHUB_REF":"refs/heads/dot/android-0111-release-graph","GITHUB_EVENT_NAME":"workflow_dispatch",
            "GITHUB_RUN_ATTEMPT":"1","EXPECTED_HEAD":"1"*40,"GITHUB_SHA":"1"*40,"EXPECTED_TREE":"2"*40,"GITHUB_RUN_ID":"123",
            "ImageOS":"ubuntu24","ImageVersion":"20261129.29.1","CANDIDATE":"true","ANDROID_ONLY":"false","ROOT_CODEGEN":"false",
            "RESOLVER_ONLY":"false","FROZEN_LOCK":"false","ROOT_SCOPE":"false","LINUX_DRIVER_ONLY":"true"}

class TestDiscovery(unittest.TestCase):
    def test_gate(self):D.gate(env(),"x86_64","Linux")
    def test_exclusivity(self):
        for k in ("ANDROID_ONLY","ROOT_CODEGEN","RESOLVER_ONLY","FROZEN_LOCK","ROOT_SCOPE"):
            e=env();e[k]="true"
            with self.assertRaises(ValueError):D.gate(e,"x86_64","Linux")
    def test_host_identity(self):
        for k,v in (("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_RUN_ATTEMPT","2"),("GITHUB_SHA","3"*40),("ImageOS","ubuntu22"),("GITHUB_REPOSITORY","other/repo")):
            e=env();e[k]=v
            with self.assertRaises(ValueError):D.gate(e,"x86_64","Linux")
    def test_gate_before_probe(self):
        with patch.object(D,"identity") as probe:
            with self.assertRaises(ValueError):D.observe({})
            probe.assert_not_called()
    def test_single(self):
        self.assertEqual(D.single(b"x86_64-linux-gnu\n",r"x86_64-linux-gnu","bad"),"x86_64-linux-gnu")
        for b in (b"x86_64-linux-gnu",b"x86_64-linux-gnu\nother\n",b"aarch64-linux-gnu\n"):
            with self.assertRaises(ValueError):D.single(b,r"x86_64-linux-gnu","bad")
    def test_package_provenance(self):
        calls=[]
        def q(args):
            calls.append(args)
            return ((b"gcc-13: /usr/bin/x86_64-linux-gnu-gcc-13\n" if args[0]=="-S" else b"gcc-13\t13.3.0-1\n"),{"bytes":1,"sha256":"a"*64})
        r=D.source_package(q,"/usr/bin/x86_64-linux-gnu-gcc-13")
        self.assertEqual(r["name"],"gcc-13")
        self.assertEqual(calls[0],["-S","/usr/bin/x86_64-linux-gnu-gcc-13"])
        with self.assertRaises(ValueError):D.source_package(q,"/usr/bin/clang")
    def test_bare_linker_is_candidate_only(self):
        self.assertEqual(D.linker_resolution("ld",Path("unused")),"GNU_DEFAULT_LINKER_CANDIDATE_ONLY")
        with self.assertRaises(ValueError):D.linker_resolution("lld",Path("unused"))
    def test_absolute_linker_mismatch(self):
        with patch.object(D.Path,"resolve",return_value=Path("other")):
            with self.assertRaises(ValueError):D.linker_resolution("/usr/bin/ld",Path("expected"))
    def test_version(self):
        self.assertEqual(D.version(b"cc (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0\nCopyright\n",r"[A-Za-z0-9_+.-]+ \([A-Za-z0-9 .+~:()-]+\) [0-9.]+"),"cc (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0")
        with self.assertRaises(ValueError):D.version(b"unexpected\n",r"GNU ld .*")

    def test_finite_diagnostic_labels(self):
        self.assertEqual(D.failure_label(ValueError("LINUX_DRIVER_ALIAS_MISMATCH"),"cc-gcc-alias"),
                         "LINUX_DRIVER_DISCOVERY_NONPASS stage=cc-gcc-alias reason=LINUX_DRIVER_ALIAS_MISMATCH")
        self.assertEqual(D.failure_label(ValueError("/home/private/token"),"gate"),
                         "LINUX_DRIVER_DISCOVERY_NONPASS stage=gate reason=UNCLASSIFIED")
        self.assertEqual(D.failure_label(ValueError("LINUX_DRIVER_ALIAS_MISMATCH","secret"),"gate"),
                         "LINUX_DRIVER_DISCOVERY_NONPASS stage=gate reason=UNCLASSIFIED")
        with self.assertRaises(ValueError):D.failure_label(ValueError("bad"),"/etc/private")
    def test_errno_is_numeric_only(self):
        self.assertEqual(D.failure_label(OSError(13,"private","/secret/path"),"cc-identity"),
                         "LINUX_DRIVER_DISCOVERY_NONPASS stage=cc-identity reason=OS_ERROR errno=13")
        self.assertEqual(D.failure_label(OSError("secret"),"cc-identity"),
                         "LINUX_DRIVER_DISCOVERY_NONPASS stage=cc-identity reason=OS_ERROR errno=UNKNOWN")
    def test_gate_progress(self):
        progress={}
        with self.assertRaises(ValueError):D.observe({},progress)
        self.assertEqual(progress,{"stage":"gate"})
    def test_query_progress(self):
        progress={}
        with patch.object(D,"gate"), patch.object(D,"identity",side_effect=ValueError("INPUT_FILE")):
            with self.assertRaises(ValueError) as ctx:D.observe(env(),progress)
        self.assertEqual(D.failure_label(ctx.exception,progress["stage"]),
                         "LINUX_DRIVER_DISCOVERY_NONPASS stage=cc-identity reason=INPUT_FILE")

    def test_every_static_rejection_is_diagnostic(self):
        # Mechanical coverage of every literal static need/single rejection label.
        tree=ast.parse(Path(D.__file__).read_bytes())
        labels=set()
        for node in ast.walk(tree):
            if not isinstance(node,ast.Call) or not isinstance(node.func,ast.Name):continue
            pos={"need":1,"single":2}.get(node.func.id)
            if pos is None or len(node.args)<=pos:continue
            arg=node.args[pos]
            if isinstance(arg,ast.Constant) and isinstance(arg.value,str) and re.fullmatch(r"LINUX_DRIVER_[A-Z0-9_]+",arg.value):
                labels.add(arg.value)
        self.assertIn("LINUX_DRIVER_COLLECT2",labels)
        self.assertFalse(labels-D.REASONS)
        for label in labels:
            self.assertEqual(D.failure_label(ValueError(label),"collect2-query"),
                             "LINUX_DRIVER_DISCOVERY_NONPASS stage=collect2-query reason="+label)

    def test_collect2_shape_never_resolves_rejected_paths(self):
        cases=[(b"/usr/lib/gcc/x86_64-linux-gnu/13/collect2\n","ABSOLUTE","GCC_TARGET","INTEGER",False),
               (b"/usr/lib/gcc/x86_64-linux-gnu/13.3.0/collect2\r\n","ABSOLUTE","GCC_TARGET","DOTTED",False),
               (b"/usr/bin/../lib/gcc/x86_64-linux-gnu/13/collect2\n","ABSOLUTE","USR_BIN","NOT_APPLICABLE",True),
               (b"collect2\n","BARE","BARE_COLLECT2","NOT_APPLICABLE",False),
               (b"some/private/collect2\n","RELATIVE","OTHER","NOT_APPLICABLE",False),
               (b"/secret/private-name\x00\n","INVALID","OTHER","NOT_APPLICABLE",False)]
        with patch.object(D.Path,"resolve",side_effect=AssertionError("unexpected path resolution")):
            for raw,form,prefix,ver,dots in cases:
                row=D.collect2_shape(raw)
                self.assertEqual((row["form"],row["prefix"],row["version"],row["dotSegments"]),(form,prefix,ver,dots))
                self.assertEqual((row["bytes"],row["sha256"]),(len(raw),D.sha(raw)))
                text=D.failure_label(ValueError("LINUX_DRIVER_COLLECT2"),"collect2-query",row)
                self.assertIn("shape=",text);self.assertNotIn("/secret",text);self.assertNotIn("private-name",text)
        row=D.collect2_shape(b"collect2\n");row["prefix"]="/secret"
        with self.assertRaises(ValueError):D.failure_label(ValueError("LINUX_DRIVER_COLLECT2"),"collect2-query",row)
    def test_collect2_shape_does_not_relax_admission(self):
        for raw in (b"collect2\n",b"/usr/bin/../lib/gcc/x86_64-linux-gnu/13/collect2\n",b"/usr/lib/gcc/x86_64-linux-gnu/13.3/collect2\n"):
            with self.assertRaises(ValueError):D.single(raw,r"/usr/lib/gcc/x86_64-linux-gnu/[0-9]+/collect2","LINUX_DRIVER_COLLECT2")

    def test_exact_observed_libexec_only_for_gcc13(self):
        raw=(D.OBSERVED_COLLECT2_LIBEXEC+"\n").encode("ascii")
        self.assertEqual((len(raw),D.sha(raw)),(46,D.OBSERVED_COLLECT2_LIBEXEC_SHA))
        allowed=(Path("/usr/bin"),Path("/usr/lib/gcc/x86_64-linux-gnu"))
        p,scope=D.collect2_candidate(raw,"13.3.0",allowed)
        self.assertEqual((p,scope),(Path(D.OBSERVED_COLLECT2_LIBEXEC),(Path(D.OBSERVED_COLLECT2_LIBEXEC),)))
        for ver in ("12.3.0","14.1.0","13","13.3.0-other"):
            with self.assertRaises(ValueError):D.collect2_candidate(raw,ver,allowed)
        for data in (b"/usr/libexec/gcc/x86_64-linux-gnu/14/collect2\n",b"/usr/libexec/gcc/x86_64-linux-gnu/13.3/collect2\n",
                     b"usr/libexec/gcc/x86_64-linux-gnu/13/collect2\n",b"/usr/libexec/gcc/x86_64-linux-gnu/13/../13/collect2\n",
                     b"/usr/libexec/gcc/x86_64-linux-gnu/13/collect2\r\n",b"collect2\n"):
            with self.assertRaises(ValueError):D.collect2_candidate(data,"13.3.0",allowed)
        self.assertEqual(D.collect2_candidate(b"/usr/lib/gcc/x86_64-linux-gnu/14/collect2\n","14.1.0",allowed),
                         (Path("/usr/lib/gcc/x86_64-linux-gnu/14/collect2"),allowed))
    def test_observed_libexec_alias_fails_before_open(self):
        lexical=PurePosixPath(D.OBSERVED_COLLECT2_LIBEXEC)
        p=MagicMock();p.is_absolute.return_value=True;p.__str__.return_value=str(lexical);p.parts=lexical.parts
        p.resolve.return_value=lexical.parent/"foreign"
        with patch.object(D,"Held") as held:
            with self.assertRaisesRegex(ValueError,"LINUX_DRIVER_PATH_SCOPE"):D.identity(None,p,(lexical,))
            p.resolve.assert_called_once_with(strict=True)
            held.assert_not_called()

if __name__=="__main__":unittest.main()
