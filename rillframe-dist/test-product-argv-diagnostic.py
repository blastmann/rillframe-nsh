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
B=A["search_module"]();O=runpy.run_path(str(H/"windows-0111-product-owned-link.py"));P=D["P"]
ROOTS={"target":r"C:\owned\target","owned-root-scratch":r"C:\owned\scratch","rust-target-lib":r"C:\rust\lib","msvc-lib":r"C:\msvc\lib","sdk-um":r"C:\sdk\um","sdk-ucrt":r"C:\sdk\ucrt"}
CWD=r"C:\repo";HOME=r"C:\owned\cargo-home"
GRAPH={"cargoLockSha256":B["LOCK"],"packages":[{"name":v[1],"version":v[2],"scope":"normal","sourceArchiveVerified":True,"sourceArchiveSha256":v[4],"source":"registry+https://github.com/rust-lang/crates.io-index"} for v in B["REGISTRY"]]}
MATERIAL=B["expected_registry"](HOME,GRAPH);CRT=str(P["path"](ROOTS["msvc-lib"])/"msvcrt.lib")
def search_profile(args,*,hold_refused=(),wrong_files=(),compete=(),probe_error=(),graph=GRAPH,opened=None):
    opened=[] if opened is None else opened
    @contextmanager
    def dirs(names):
        opened.extend(names);yield {n:{"status":"HELD_EXACT","canonical":n} for n in names if n not in hold_refused}
    metas={CRT:D["DEFAULT_CRT_META"],**{v["archive"]:v["archiveMeta"] for v in MATERIAL.values()},**{v["library"]:v["libraryMeta"] for v in MATERIAL.values()}}
    @contextmanager
    def file(n,limit):
        assert n in metas;opened.append(n);m=metas[n] if n not in wrong_files else {"bytes":1,"sha256":"0"*64};yield {"meta":m,"identity":(1,0,int(D["sha"](n.encode())[:8],16),m["bytes"],0,1)}
    def present(n):
        opened.append(n);return None if n in probe_error else n==CRT or n in compete
    return B["observe"](args,ROOTS,CWD,HOME,graph,P["path"],O["search_names"],{},dirs,file,present,D["DEFAULT_CRT_META"],P["LEAF"])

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
 def test_search_v2_both_registry_roles_no_generic_admission(self):
    args=["/DLL",*("/LIBPATH:"+v["root"] for v in MATERIAL.values()),"/LiBpAtH:"+ROOTS["target"]+r"\build\out","/DEFAULTLIB:msvcrt","/DEFAULTLIB:another.lib","/NODEFAULTLIB","/NODEFAULTLIB:libcmt","/NODEFAULTLIB:"+ROOTS["target"]+r"\suppressed.lib","ordinary.lib",ROOTS["target"]+r"\root.rlib",next(iter(MATERIAL.values()))["library"]]
    opened=[];r=search_profile(args,opened=opened)
    self.assertFalse(r["currentSearchPassed"]);self.assertTrue(r["hypotheticalKnownRegistrySearchPassed"]);self.assertTrue(r["physicalCoverageComplete"])
    self.assertEqual([x["role"] for x in r["rows"]],[v[0] for v in B["REGISTRY"]]+["target"])
    self.assertTrue(all(x["sourceArchiveMatched"] and x["extractedLibraryMatched"] for x in r["registryMaterials"]))
    self.assertTrue(r["crt"]["expectedBytesMatched"]);self.assertEqual(r["crt"]["competingObjects"],0)
    self.assertEqual(r["directScope"]["directPathCount"],2);self.assertEqual(r["directScope"]["byRole"]["registry-windows-msvc-052"],1)
    self.assertEqual({k:r["directScope"][k] for k in ("defaultlibBareOperandCount","otherBareOperandCount","nodefaultlibSuppressionCount")},{"defaultlibBareOperandCount":2,"otherBareOperandCount":1,"nodefaultlibSuppressionCount":3})
    self.assertFalse(r["actualProductAdmission"]);self.assertFalse(r["productRootLinkInvoked"]);self.assertNotIn(HOME,repr(r));self.assertNotIn(CRT,repr(r))
    self.assertTrue(B["validate"](r))
    for mutate in (lambda x:x.update(actualProductAdmission=True),lambda x:x["rows"][0].update(currentAccepted=True),lambda x:x["rows"][0].update(rawPath=HOME),lambda x:x["registryMaterials"][0].update(sourceArchiveMatched=False),lambda x:x["crt"].update(leafChecks=0),lambda x:x["directScope"].update(directPathCount=3)):
        bad=copy.deepcopy(r);mutate(bad)
        with self.assertRaises(ValueError):B["validate"](bad)
 def test_search_unknown_alias_wrong_archive_and_crt_conflicts(self):
    first=next(iter(MATERIAL.values()));unknown=HOME+r"\registry\src\unknown\alien\lib";alias=first["root"]+r"\..\lib";foreign=r"C:\foreign\lib"
    args=["/LIBPATH:"+first["root"],"/LIBPATH:"+unknown,"/LIBPATH:"+alias,"/LIBPATH:"+foreign,"/DEFAULTLIB:msvcrt"]
    opened=[];r=search_profile(args,opened=opened,wrong_files=[first["library"]],compete=[CWD+r"\msvcrt.lib"],probe_error=[CWD+r"\msvcrt"])
    self.assertEqual([x["role"] for x in r["rows"]],["registry-windows-msvc-052","REGISTRY_OTHER","MALFORMED","OTHER"])
    self.assertFalse(r["physicalCoverageComplete"]);self.assertFalse(r["hypotheticalKnownRegistrySearchPassed"])
    self.assertFalse(any(n in opened for n in (unknown,alias,foreign)));self.assertFalse(r["registryMaterials"][0]["extractedLibraryMatched"])
    self.assertEqual(r["crt"]["competingObjects"],1);self.assertEqual(r["crt"]["probeErrors"],1);self.assertFalse(r["crt"]["coverageComplete"])
    r=search_profile(["/LIBPATH:"+first["root"]],hold_refused=[first["root"]]);self.assertFalse(r["physicalCoverageComplete"]);self.assertFalse(r["registryMaterials"][0]["sourceArchiveMatched"])
    bad=copy.deepcopy(GRAPH);bad["packages"][0]["sourceArchiveSha256"]="0"*64
    with self.assertRaises(ValueError):search_profile(args,graph=bad)
    with self.assertRaises(ValueError):search_profile(["/LIBPATH:"+first["root"]]*33)
    historical=(H/"windows-0111-product-argv-actual-53073242749.json").read_bytes();row=json.loads(historical);c=row["child"]
    e={"RF_EXPECTED_RECIPE_SHA":c["recipeHead"],"RF_EXPECTED_RECIPE_TREE":c["recipeTree"],"GITHUB_RUN_ID":str(c["runId"]),A["GRAPH_SHA"]:c["graphSha256"],A["COMPILER_SHA"]:c["compilerSha256"],"NSH_PRELINK_LINKER_SHA":c["linkerSha256"]}
    self.assertEqual(A["validate_result"](row,e,F),row);self.assertEqual(row["schema"],1)
 def test_ambient_lib_preanchor_before_native_path_reads(self):
    link=r"C:\VS\VC\Tools\MSVC\14.52\bin\Hostx64\x64\link.exe";vc=r"C:\VS\VC\Tools\MSVC\14.52";sdk=r"C:\Program Files (x86)\Windows Kits\10"
    e={"ProgramFiles(x86)":r"C:\Program Files (x86)","LIB":";".join((vc+r"\lib\x64",vc+r"\atlmfc\lib\x64",sdk+r"\lib\10.0.26100.0\ucrt\x64",sdk+r"\Lib\10.0.26100.0\um\x64",""))}
    self.assertTrue(A["diagnostic_lib_shape"](e,link,P))
    for b in ({**e,"LIB":e["LIB"]+r"C:\unknown\lib"},{**e,"LIB":r"C:\unknown\lib"},{**e,"WindowsSdkDir":r"C:\foreign","WindowsSDKVersion":"10.0.26100.0"}):
        with self.assertRaises(ValueError):A["diagnostic_lib_shape"](b,link,P)
 def test_native_search_adapter_never_opens_unknown_and_fixed_leaves(self):
    first=next(iter(MATERIAL.values()));unknown=r"C:\foreign\lib";opened=[];files={CRT:D["DEFAULT_CRT_META"],**{v["archive"]:v["archiveMeta"] for v in MATERIAL.values()},**{v["library"]:v["libraryMeta"] for v in MATERIAL.values()}}
    @contextmanager
    def parents(api,paths):
        for p in paths:opened.append(str(p))
        yield
    @contextmanager
    def held(api,p,directory=False,limit=1):
        n=str(p);opened.append(n)
        if directory:yield {"identity":(1,0,int(D["sha"](n.casefold().encode())[:8],16))}
        else:yield {"meta":files[n],"identity":(1,0,int(D["sha"](n.encode())[:8],16),files[n]["bytes"],0,1)}
    def held_path(root,p):
        self.assertTrue(p==root or p.is_relative_to(root));opened.append(str(p));return p
    fake={**F,"canonical":lambda p:pathlib.Path(HOME if str(p)==HOME else CWD),"W":{"held_path":held_path},"held_identity":held,"held_parents":parents}
    fake_o={**O,"default_leaf_present":lambda n:(opened.append(n) or n==CRT)}
    mods={"windows-0111-product-root-route.py":{"input_roots":lambda *a:ROOTS},"windows-0111-product-owned-link.py":fake_o}
    with patch.dict(A["native_search"].__globals__,{"runpy":SimpleNamespace(run_path=lambda p:mods[pathlib.Path(p).name]),"search_module":lambda:B,"diagnostic_lib_shape":lambda *a:True}):
        row=A["native_search"]({"CARGO_HOME":HOME},["/LIBPATH:"+first["root"],"/LIBPATH:"+unknown,"/DEFAULTLIB:msvcrt"],GRAPH,None,fake,D,None,None,None)
    self.assertNotIn(unknown,opened);self.assertTrue(row["registryMaterials"][0]["extractedLibraryMatched"]);self.assertFalse(row["physicalCoverageComplete"]);self.assertFalse(row["productRootLinkInvoked"])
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
        with patch.dict(A["child"].__globals__,{"runpy":SimpleNamespace(run_path=lambda p:mods[pathlib.Path(p).name]),"native_search":lambda env,args,*rest:search_profile(args),"search_module":lambda:B}):
            self.assertEqual(A["child"](e,args),91)
            row=json.loads((runner/"argv-diagnostic-child.json").read_bytes())
            self.assertTrue(A["validate_child"](row,e,F));self.assertFalse(out.exists())
            self.assertEqual(row["status"],"KNOWN_OPERAND_GRAMMAR_REFUSED")
            self.assertEqual(A["child"](e,args),91);self.assertTrue((runner/"argv-diagnostic.duplicate").is_file())
if __name__=="__main__":unittest.main()
