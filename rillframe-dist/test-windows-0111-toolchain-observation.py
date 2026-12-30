"""Synthetic FH4 provenance parser checks; no toolchain invocation, Cargo or DLL load."""
import pathlib,runpy,unittest,copy
P=pathlib.Path(__file__).resolve().parent;M=runpy.run_path(str(P/"windows-0111-toolchain-observation.py"))
class Observation(unittest.TestCase):
    def test_numeric_banners(self):
        for n,s,v in (("cl.exe","Microsoft (R) C/C++ Optimizing Compiler Version 19.52.37029 for x64","19.52.37029"),("link.exe","Microsoft (R) Incremental Linker Version 14.52.37029.0","14.52.37029.0"),("dumpbin.exe","Microsoft (R) COFF/PE Dumper Version 14.52.37029.0","14.52.37029.0")):
            self.assertEqual(M["version_match"](n,s.encode()),v)
            with self.assertRaises(ValueError):M["version_match"](n,b"unrelated")
    def test_exact_fh4_indicators_and_missing_causality(self):
        obj=b"01 00000000 UNDEF notype () External | __CxxFrameHandler4\n";ar=b"Archive member cxx_guard.obj\n"+obj;imports=b"vcruntime140_1.dll\n  __CxxFrameHandler4\n";link=pathlib.Path("C:/tools/link.exe")
        log=b"INFO rustc_codegen_ssa::back::link running linker C:/tools/link.exe\nFound __CxxFrameHandler4\nReferenced in cxx_guard.obj\nLoaded vcruntime.lib(x.obj)\n"
        row=M["parse_outputs"](obj,ar,imports,log,link);self.assertTrue(all(row.values()))
        bad=M["parse_outputs"](obj,ar,imports,b"mention C:/tools/link.exe\n__CxxFrameHandler4",link);self.assertFalse(bad["actualLinkerInvocationObserved"]);self.assertEqual(bad["verboseCausalRows"],0)
    def test_windows_casefold_and_ambiguity(self):
        self.assertEqual(M["env_exact"]({"PROGRAMFILES(X86)":"fixture"},"ProgramFiles(x86)"),"fixture")
        with self.assertRaises(KeyError):M["env_exact"]({},"ProgramFiles(x86)")
        with self.assertRaises(ValueError):M["env_exact"]({"PROGRAMFILES(X86)":"a","ProgramFiles(x86)":"b"},"ProgramFiles(x86)")
    def test_localized_exact_cl_x64_banner(self):
        s="用于 x64 的 Microsoft (R) C/C++ 优化编译器 19.44.35230 版"
        self.assertEqual(M["version_match"]("cl.exe",s.encode()),"19.44.35230")
        for malformed in (s.replace("x64","x86"),s.replace("Microsoft","Arbitrary"),s.replace("19.44.35230","1")):
            with self.assertRaises(ValueError):M["version_match"]("cl.exe",malformed.encode())
    def test_help_exit_is_probe_scoped(self):
        source=(P/"windows-0111-toolchain-observation.py").read_text(encoding="utf8")
        self.assertIn('allowed=(0,2) if n=="cl.exe" else (0,1100)',source)
        self.assertIn('timeout,allowed=(0,)',source)
    def test_finite_failure_diagnostics(self):
        good={"stage":"environment","reason":"KEY_MISSING","completed":{"tools":{}}};M["validate_failure"](good)
        for bad in ({**good,"stage":"C:/private"},{**good,"reason":"arbitrary"},{**good,"completed":{"tools":{},"locatorSha256":"a"*64}}):
            with self.assertRaises(ValueError):M["validate_failure"](bad)
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            with self.assertRaises(M["PreflightFailure"]) as ctx:M["discover"](pathlib.Path(tmp),{})
            self.assertEqual(ctx.exception.observation,good)
    def test_preflight_never_implies_authority(self):
        x={"observationOnly":True,"toolsetVersion":"14.52.37029","locatorSha256":"a"*64,"toolsetConfigSha256":"b"*64,"tools":{n:{"sha256":"c"*64,"size":100,"version":"14.52.37029","bannerSha256":"d"*64} for n in M["TOOLS"]}}
        M["validate"](x,None)
        y=copy.deepcopy(x);y["observationOnly"]=False
        with self.assertRaises(ValueError):M["validate"](y,None)
        with self.assertRaises(ValueError):M["validate"](None,{"nativeLoadAuthorized":True})
if __name__=="__main__":unittest.main()
