import unittest
from pathlib import PurePosixPath as P
from test_android_0111_relink_trusted_caller import Hold,T,S,A,OUT,MAP,ROOTS,SCRIPT,ARGV
from android_0111_lld_dependency_capture import (help_diagnostic,support_candidate,plan_with_depfile,parse_depfile,library_candidates,absolute_script_transitives,held_dependency_inventory,compare_depfiles)
NDK="/sdk/ndk/toolchain/sysroot/usr/lib/aarch64-linux-android/28";LIBC=NDK+"/libc.so";LIBDL=NDK+"/libdl.so";LIBM=NDK+"/libm.a";GROUP=NDK+"/libgroup.so";INCLUDED=NDK+"/group.ld";REL=A+"/"+T+".relink.so";ROOTS_ALLOWED=[S,A,NDK];SCOPES=[('workspace',S),('runner-temp',A),('android-ndk',NDK)]
def output(out,paths):return (out+":"+"".join(" \\\n "+x for x in paths)+"\n"+"".join("\n"+x+":\n" for x in paths)).encode()
class DepTests(unittest.TestCase):
    def test_exact_llvm_help_candidate(self):
        r=support_candidate(b"OVERVIEW: lld\n  --dependency-file=<file>  Write a dependency file\n");self.assertIn("NOT_ACTUAL_LINK",r["status"])
        wrapped=b"OPTIONS:\n  --dependency-file=<file>\n                          Write a dependency file\n  --other option\n"
        self.assertEqual(support_candidate(wrapped)["status"],r["status"])
        self.assertEqual(help_diagnostic(wrapped)["exactWrappedCount"],1)
        for raw in (b"  --dependency-file=<file> unrelated\n",
                    b"  --dependency-file=<file>\n  Write a dependency file\n",
                    b"  --dependency-file=<file>\n\n                          Write a dependency file\n",
                    b"  --dependency-file=<file>\n                          Write a dependency file extra\n",
                    b"  --dependency-file <file>  Write a dependency file\n",
                    b"  --not-dependency-file=<file>  Write a dependency file\n",
                    wrapped+b"  --dependency-file=<file>  Write a dependency file\n",
                    wrapped+b"  --other Alias for --dependency-file\n"):
            with self.subTest(raw=raw),self.assertRaisesRegex(ValueError,"DEPFILE_HELP_UNPROVEN"):support_candidate(raw)
        nonpass=help_diagnostic(b"SECRET_UNEXPECTED_RAW_HELP\n")
        self.assertEqual(set(nonpass),{"helpSha256","helpBytes","optionSubstringCount","exactSingleLineCount","exactWrappedCount"})
        self.assertNotIn("SECRET",str(nonpass));self.assertEqual(nonpass["optionSubstringCount"],0)
    def test_third_output_plan_separate(self):
        arg="-Wl,--dependency-file="+A+"/"+T+".inputs.d";v=ARGV+[arg];expanded=[x for x in v if not x.startswith("@")];rel,rec=plan_with_depfile(v,expanded,S,A,T,OUT,MAP);self.assertEqual(rel[-1],"-Wl,--dependency-file="+A+"/"+T+".relink.inputs.d");self.assertEqual(rec["dependencyArgIndex"],len(v)-1);self.assertFalse(rec["releaseAuthorized"])
        for alias in ("-Wl,--dependency-file,/foreign","--dependency-file=/foreign",arg):
            with self.subTest(alias=alias),self.assertRaises(ValueError):plan_with_depfile(v+[alias],expanded+[alias],S,A,T,OUT,MAP)
    def test_exact_llvm_rule_and_phony_rows(self):
        paths=[*ROOTS,LIBC,LIBDL];b=output(OUT,paths);self.assertEqual(parse_depfile(b,OUT,ROOTS_ALLOWED),[P(x) for x in paths])
        for mut in (b.replace(b"libdl.so:\n",b"other.so:\n"),b.replace(OUT.encode(),REL.encode(),1),output(OUT,[ROOTS[0],ROOTS[0]]),output(OUT,["/foreign/input.o"]),output(OUT,[A+"/../input.o"]),output(OUT,[A+"/space\\ file.o"]),b+b"extra\n"):
            with self.subTest(mut=mut[:40]),self.assertRaises(ValueError):parse_depfile(mut,OUT,ROOTS_ALLOWED)
    def test_normal_dynamic_and_static_library_queries_only(self):
        rows=library_candidates(["/lld","-lc","-l","dl","--push-state","-Bstatic","-lm","--pop-state"],[LIBC,LIBDL,LIBM]);self.assertEqual([(x["name"],x["state"]) for x in rows],[("c","dynamic"),("dl","dynamic"),("m","static")]);self.assertTrue(all("pathTokenSha256" in x for x in rows))
        for paths in ([LIBDL],[LIBC,NDK+"/libc.a"],[LIBC,NDK+"/other/libc.so"]):
            with self.subTest(paths=paths),self.assertRaisesRegex(ValueError,"SELECTION_UNPROVEN"):library_candidates(["/lld","-lc"],paths)
    def test_exact_absolute_script_refs_and_relative_block(self):
        raw=("GROUP ( "+LIBC+" AS_NEEDED ( "+LIBDL+" ) ) INCLUDE "+INCLUDED).encode();self.assertEqual(absolute_script_transitives(raw),[P(LIBC),P(LIBDL),P(INCLUDED)])
        for text in (b"INPUT(-lc)",b"INCLUDE relative.ld",b"SEARCH_DIR(/foreign)",b"GROUP ( /sdk/a",b"/* unknown */ INPUT(/sdk/a)"):
            with self.subTest(text=text),self.assertRaises(ValueError):absolute_script_transitives(text)
    def test_script_transitives_exact_held_depfile(self):
        paths=[*ROOTS,LIBC,LIBDL,GROUP,INCLUDED,SCRIPT];held=[Hold(p) for p in [*ROOTS,LIBC,LIBDL]]+[Hold(GROUP,("GROUP ( "+LIBC+" AS_NEEDED ( "+LIBDL+" ) ) INCLUDE "+INCLUDED).encode()),Hold(INCLUDED,("INPUT ( "+LIBC+" )").encode()),Hold(SCRIPT,b"{ global: JNI_OnLoad; local: *; };")]
        r=held_dependency_inventory(paths,held,SCOPES);self.assertEqual(len(r["inputs"]),7);self.assertEqual(len(r["scriptEdgeTokens"]),2);self.assertFalse(r["rightsApproved"])
        with self.assertRaises(ValueError):held_dependency_inventory([p for p in paths if p!=LIBDL],held,SCOPES)
        h2=[q for q in held if str(q.path)!=INCLUDED]+[Hold(INCLUDED,("INCLUDE "+GROUP).encode())]
        with self.assertRaisesRegex(ValueError,"SCRIPT_CYCLE"):held_dependency_inventory(paths,h2,SCOPES)
        h2=[q for q in held if str(q.path)!=LIBDL]+[Hold(LIBDL,b"!<thin>\nfoo")]
        with self.assertRaisesRegex(ValueError,"TRANSITIVE_UNKNOWN"):held_dependency_inventory(paths,h2,SCOPES)
    def test_equal_dep_sets_different_order_not_approval(self):
        paths=[*ROOTS,LIBC,LIBDL];held=[Hold(x) for x in paths];r=compare_depfiles(output(OUT,paths),output(REL,list(reversed(paths))),OUT,REL,ROOTS_ALLOWED,held,SCOPES);self.assertEqual(r["inputCount"],4);self.assertFalse(r["releaseAuthorized"])
        with self.assertRaisesRegex(ValueError,"INPUT_SET_CHANGED"):compare_depfiles(output(OUT,paths),output(REL,paths[:-1]),OUT,REL,ROOTS_ALLOWED,held,SCOPES)
        held[0].good=False
        with self.assertRaisesRegex(ValueError,"INPUT_CHANGED"):compare_depfiles(output(OUT,paths),output(REL,paths),OUT,REL,ROOTS_ALLOWED,held,SCOPES)
if __name__=="__main__":unittest.main()
