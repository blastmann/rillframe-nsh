"""Source-only diagnostic role tests; no actual Cargo, LINK or product."""
import copy,json,inspect,os,pathlib,runpy,tempfile,unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch
H=pathlib.Path(__file__).resolve().parent
A=runpy.run_path(str(H/"windows-0111-product-argv-diagnostic.py"))
D=runpy.run_path(str(H/"windows-0111-product-debug-plan.py"))
F=runpy.run_path(str(H/"windows-0111-final-link-proof.py"))
S=runpy.run_path(str(H/"windows-0111-product-fullpath-seam.py"))
def env(root):
    e=dict.fromkeys(A["FALSE_ROLES"],"false")
    e.update(GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",RUNNER_OS="Windows",GITHUB_REPOSITORY=A["REPO"],GITHUB_REF=A["REF"],GITHUB_WORKFLOW_REF=f'{A["REPO"]}/{A["WORKFLOW"]}@{A["REF"]}',GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_RUN_ATTEMPT="1",GITHUB_RUN_ID="42",GITHUB_SHA="a"*40,RF_EXPECTED_RECIPE_SHA="a"*40,RF_EXPECTED_RECIPE_TREE="b"*40,RUNNER_TEMP=str(root),**{A["MODE"]:"product-argv"})
    return e
def diagnostics(args):return A["classify"](D,args)
class Cases(unittest.TestCase):
 def test_exclusive_hosted_role(self):
    with tempfile.TemporaryDirectory() as temp:
        root=pathlib.Path(temp).resolve();e=env(root)
        self.assertEqual(A["require"](e),root/"nsh-0111-product-argv-42")
        for key in A["FALSE_ROLES"]:
            with self.assertRaises(ValueError):A["require"]({**e,key:"true"})
        for k,v in ((A["MODE"],"off"),("GITHUB_WORKFLOW_REF","other"),("GITHUB_RUN_ATTEMPT","2"),("GITHUB_SHA","c"*40),("RF_PRODUCT_LINK_JOB_POLICY_JSON","{}"),("RF_PRODUCT_SOURCE_FIRST_SHA256","a"*64)):
            with self.assertRaises(ValueError):A["require"]({**e,k:v})
 def test_exact_root_only_command_and_workflow(self):
    r=A["command"]("cargo","proxy","map")
    self.assertEqual(r,["cargo","rustc","--locked","--offline","--release","--target",A["TARGET"],"-p","nsh-platform-windows","--lib","--no-default-features","--features",A["FEATURES"],"--crate-type","cdylib","--","-C","linker=proxy","-C","link-arg=/MAP:map","-C","link-arg=/VERBOSE:LIB"])
    child=inspect.getsource(A["child"]);main=inspect.getsource(A["main"])
    self.assertNotIn('["invoke"]',child);self.assertNotIn('["bounded_link"]',child);self.assertNotIn("subprocess.",child)
    self.assertIn("return 91",child);self.assertIn('["held_compiled_proxy"]',main);self.assertNotIn('["producer_main"]',main)
    self.assertIn("bootstrapProxyLinked",main);self.assertIn("quiet_diagnostic=True",main)
    wf=(H.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
    self.assertIn("inputs.observe_0111_managed_probe == 'product-argv'",wf)
    self.assertIn("inputs.observe_0111_managed_probe == 'off' }}",wf)
    self.assertIn("/nsh-0111-product-argv-${{ github.run_id }}/probe.json",wf)
 def test_operand_shapes_unchanged_refusal(self):
    samples=[("libcmt","BARE_SIMPLE_NO_SUFFIX","LIBCMT"),("X.a","BARE_SIMPLE_OTHER_SUFFIX","NONE"),("CON.lib","BARE_RESERVED_DEVICE","NONE"),("C:/private/tool.lib","DRIVE_FORWARD_SLASH","NONE"),("C:tool.lib","DRIVE_RELATIVE","NONE"),("C:\\private\\..\\tool.lib","DRIVE_DOT_OR_TRAILING_ALIAS","NONE"),("C:\\private\\CON\\x.lib","DRIVE_LEXICAL_REJECTED","NONE"),("C:\\private\\x.dll","DRIVE_CANONICAL_OTHER_SUFFIX","NONE"),("\\\\?\\C:\\private\\x.lib","UNC_OR_DEVICE","NONE"),("relative\\x.lib","RELATIVE_PATH","NONE"),('"private.lib"',"QUOTED_CONTROL_OR_NONASCII","NONE"),("other leaf","OTHER_LEAF","NONE")]
    for val,shape,crt in samples:
        with self.assertRaises(ValueError):D["P"]["allowed_input_operand"](val)
        p=diagnostics(["/DEFAULTLIB:"+val])["inputOperandProfile"]
        self.assertEqual(p["invalidRows"],[{"ordinal":0,"role":"DEFAULTLIB","shape":shape,"utf8Length":len(val.encode()),"sha256":D["sha"](val.encode()),"crtRole":crt}])
        self.assertTrue(F["valid_input_operand_profile"](p))
        if "private" in val:self.assertNotIn("private",repr(p))
    for name in ("msvcrt.lib","libcmt.lib","foo.rlib","C:\\owned\\arc.lib"):
        self.assertEqual(diagnostics(["/DEFAULTLIB:"+name])["status"],"KNOWN_CURRENT_OPERAND_GRAMMAR_ACCEPTED")
 def test_bounded_counts_and_exact_crt_enum(self):
    args=["/nodefaultlib:LiBcMt","/DEFAULTLIB:MSVCRTD","/WHOLEARCHIVE:relative/a.lib","/DEFAULTLIB:bad.a","/WHOLEARCHIVE:C:/other.lib"]
    p=diagnostics(args)["inputOperandProfile"]
    self.assertEqual(p["invalidCount"],5);self.assertEqual(p["byRole"],{"DEFAULTLIB":2,"NODEFAULTLIB":1,"WHOLEARCHIVE":2});self.assertEqual(len(p["invalidRows"]),4)
    self.assertTrue(F["valid_input_operand_profile"](p))
    for mutate in (lambda q:q["invalidRows"][0].update(sha256="0"*64),lambda q:q["invalidRows"][0].update(crtRole="MSVCRT"),lambda q:q["invalidRows"][0].update(utf8Length=1),lambda q:q["invalidRows"][0].update(shape="OTHER_LEAF"),lambda q:q["invalidRows"][0].update(raw="secret"),lambda q:q["invalidRows"][1].update(ordinal=0),lambda q:q["byRole"].update(DEFAULTLIB=0),lambda q:q.update(invalidCount=True)):
        b=copy.deepcopy(p);mutate(b);self.assertFalse(F["valid_input_operand_profile"](b))
    self.assertEqual(diagnostics(["/WHOLEARCHIVE"])["status"],"KNOWN_OPTION_SHAPE_REFUSED")
    self.assertEqual(diagnostics(["/DEFAULTLIB:"])["status"],"KNOWN_OPTION_SHAPE_REFUSED")
 def test_existing_failure_marker_bound(self):
    e={"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"42","GITHUB_RUN_ATTEMPT":"1"}
    try:D["input_options"](["/DEFAULTLIB:libcmt",*["/WHOLEARCHIVE:C:/private/a.lib"]*5])
    except ValueError as ex:row=F["failure_envelope"](e,ex)
    else:self.fail("old input grammar changed")
    self.assertTrue(F["valid_failure_envelope"](row,e));self.assertLess(len(A["canonical"](row)),2048);self.assertNotIn(b"private",A["canonical"](row))
 def test_result_strict_binding_and_no_authority(self):
    with tempfile.TemporaryDirectory() as temp:
        e=env(pathlib.Path(temp).resolve());e.update({A["GRAPH_SHA"]:"c"*64,A["COMPILER_SHA"]:"d"*64,"NSH_PRELINK_LINKER_SHA":"e"*64})
        args=["/NODEFAULTLIB:libcmt"]
        c={"schema":1,"scope":A["SCOPE"],**A["identity"](e),"graphSha256":e[A["GRAPH_SHA"]],"compilerSha256":e[A["COMPILER_SHA"]],"linkerSha256":e["NSH_PRELINK_LINKER_SHA"],"argvSha256":"f"*64,"expandedArgumentSha256":"0"*64,"argumentCount":1,"responseFileCount":0,**diagnostics(args),**dict.fromkeys(A["FALSE_PROOFS"],False)}
        row={"schema":1,"scope":A["SCOPE"],"child":c,"cargoExit":101,"cargoSeconds":12,"bootstrapProxyLinked":True,"dependencyToolLinksPossible":True,"rootOutputAbsent":True,"proxyScopeRechecked":True,"graphScope":{"normal":418,"normalAndBuild":441,"registry":431,"workspace":10},"toolchainSha256":"1"*64}
        self.assertEqual(A["validate_result"](row,e,F),row)
        for mutate in (lambda r:r.update(cargoExit=0),lambda r:r.update(rootOutputAbsent=False),lambda r:r["child"].update(productRootLinkInvoked=True),lambda r:r["child"].update(graphSha256="9"*64),lambda r:r["child"].update(rawArgumentRetention=True),lambda r:r["child"].update(argumentCount=2),lambda r:r["child"].update(rawOperand="secret"),lambda r:r["graphScope"].update(normal=1)):
            b=copy.deepcopy(row);mutate(b)
            with self.assertRaises(ValueError):A["validate_result"](b,e,F)
 def test_exact_root_output_alternative_import_export_absence(self):
    with tempfile.TemporaryDirectory() as temp:
        work=pathlib.Path(temp).resolve();target=work/"cargo"
        roots=(target/A["TARGET"]/"release",target/A["TARGET"]/"release"/"deps")
        for p in roots:p.mkdir(parents=True,exist_ok=True)
        self.assertTrue(A["root_outputs_absent"](work,target))
        for parent in roots:
            for name in ("nsh_platform_windows.lib","nsh_platform_windows.exp","nsh_platform_windows.dll.lib","nsh_platform_windows.dll.exp"):
                path=parent/name
                self.assertIn(path,A["expected_absent"](work,target))
                path.write_bytes(b"unexpected")
                self.assertFalse(A["root_outputs_absent"](work,target))
                path.unlink()
                self.assertTrue(A["root_outputs_absent"](work,target))
        unrelated=roots[1]/"other-dependency.lib";unrelated.write_bytes(b"ordinary dependency")
        self.assertTrue(A["root_outputs_absent"](work,target))
 def test_selected_root_deliberate_refusal_mocked_live_holds(self):
    with tempfile.TemporaryDirectory() as temp:
        e=env(pathlib.Path(temp).resolve());work=A["require"](e)
        target=work/"cargo";scratch=work/"final-link-scratch";runner=work/"final-link-proxy";out=target/A["TARGET"]/"release"/"deps"/"nsh_platform_windows.dll"
        for q in (scratch,runner,out.parent,work/"evidence",work/"bin"):q.mkdir(parents=True,exist_ok=True)
        graph=work/"evidence"/"cargo-review.json";compiler=work/"bin"/"rustc.exe";linker=work/"bin"/"link.exe";compiler.write_bytes(b"compiler");linker.write_bytes(b"linker")
        graph.write_bytes(A["canonical"]({"sourceRevision":"a"*40,"sourceTree":"b"*40,"cargoLockSha256":A["LOCK"],"packages":[{"name":x[0],"version":x[1],"scope":"normal","source":"registry+https://github.com/rust-lang/crates.io-index","sourceArchiveVerified":True,"sourceArchiveSha256":x[2]} for x in D["DEPENDENCY_VISUALIZERS"]]}))
        e.update({A["CHILD"]:str(work),A["GRAPH_SHA"]:A["sha"](graph.read_bytes()),A["COMPILER_SHA"]:A["sha"](compiler.read_bytes()),"NSH_PRELINK_HELPER":str((H/"windows-0111-product-argv-diagnostic.py").resolve()),"NSH_PRELINK_TARGET":str(target),"NSH_PRELINK_SCRATCH":str(scratch),"NSH_PRELINK_RECEIPT":str(runner/"receipt.json"),"NSH_PRELINK_MAP":str(work/"desktop-link.map"),"CARGO_TARGET_DIR":str(target),"CARGO_HOME":str(pathlib.Path(e["RUNNER_TEMP"])/"nsh-desktop-cargo"),"RUSTUP_TOOLCHAIN":"1.99.1-"+A["TARGET"],"CARGO_INCREMENTAL":"0","NSH_CHANNEL":"stable","TEMP":str(scratch),"TMP":str(scratch),"RUSTC":str(compiler),"NSH_PRELINK_LINKER":str(linker),"NSH_PRELINK_LINKER_SHA":A["sha"](linker.read_bytes())})
        @contextmanager
        def hold(*a,**kw):
            p=pathlib.Path(a[1]);raw=p.read_bytes();yield {"meta":{"bytes":len(raw),"sha256":A["sha"](raw)},"chunks":lambda:iter((raw,))}
        @contextmanager
        def parents(*a):yield
        fake={**F,"api_scope":lambda:None,"held_identity":hold,"held_parents":parents}
        mods={"windows-0111-final-link-proof.py":fake,"windows-0111-product-fullpath-seam.py":S,"windows-0111-product-debug-plan.py":D}
        args=["/DLL","/OUT:"+str(out),"/MAP:"+str(work/"desktop-link.map"),"/VERBOSE:LIB","/NODEFAULTLIB:libcmt"]
        with patch.dict(A["child"].__globals__,{"runpy":SimpleNamespace(run_path=lambda p:mods[pathlib.Path(p).name])}):
            self.assertEqual(A["child"](e,args),91)
            row=json.loads((runner/"argv-diagnostic-child.json").read_bytes())
            self.assertTrue(A["validate_child"](row,e,F));self.assertFalse(out.exists())
            self.assertEqual(row["status"],"KNOWN_OPERAND_GRAMMAR_REFUSED")
            self.assertEqual(A["child"](e,args),91);self.assertTrue((runner/"argv-diagnostic.duplicate").is_file())
if __name__=="__main__":unittest.main()
