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
    def test_preflight_never_implies_authority(self):
        x={"observationOnly":True,"toolsetVersion":"14.52.37029","locatorSha256":"a"*64,"toolsetConfigSha256":"b"*64,"tools":{n:{"sha256":"c"*64,"size":100,"version":"14.52.37029","bannerSha256":"d"*64} for n in M["TOOLS"]}}
        M["validate"](x,None)
        y=copy.deepcopy(x);y["observationOnly"]=False
        with self.assertRaises(ValueError):M["validate"](y,None)
        with self.assertRaises(ValueError):M["validate"](None,{"nativeLoadAuthorized":True})
if __name__=="__main__":unittest.main()
