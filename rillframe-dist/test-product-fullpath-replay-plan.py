"""Pure source-plan tests only; no real linker, handles, file copies or CI."""
import ast,pathlib,runpy,unittest
from contextlib import contextmanager
H=pathlib.Path(__file__).resolve().parent
M=runpy.run_path(str(H/"windows-0111-product-fullpath-replay-plan.py"));F=M["F"]
WORK=r"C:\owner\work";TARGET=WORK+r"\cargo";OUT=TARGET+r"\x86_64-pc-windows-msvc\release\deps\nsh_platform_windows.dll";MAP=WORK+r"\desktop-link.map"
ENTRY=WORK+r"\final-link-scratch\root.obj";ARCH=TARGET+r"\libdemo.rlib";SDK=r"C:\sdk\ucrt\ucrt.lib";DEF=WORK+r"\final-link-scratch\exports.def"
ROOTS={"target":TARGET,"owned-root-scratch":WORK+r"\final-link-scratch","sdk-ucrt":r"C:\sdk\ucrt"}
ARGS=["/NOLOGO","/DLL","/MACHINE:X64","/INCREMENTAL:NO","/VERBOSE:LIB","/OPT:REF,ICF","/OUT:"+OUT,"/MAP:"+MAP,"/IMPLIB:"+OUT+".lib","/DEF:"+DEF,ENTRY,ARCH,"ucrt.lib"]
NAMES=[ENTRY,ARCH,SDK,DEF,ARCH]
def rsp(names):return ("\r\n".join('"'+n+'"' for n in names)+"\r\n").encode("ascii")
DATA={n:n.encode("ascii") for n in set(NAMES)}
def meta(n):return F["meta"](DATA[n])
DIRECT={n:meta(n) for n in (ENTRY,ARCH,DEF)};EXPLICIT=[DEF,ENTRY,ARCH]
DLL_RAW=b"same exact dll bytes"
DLL={"meta":F["meta"](DLL_RAW),"chunks":lambda:iter((DLL_RAW,))}
class Plan(unittest.TestCase):
 def test_dormant(self):
    with self.assertRaisesRegex(ValueError,"DORMANT"):M["require_admitted"](F["LINKER"],"a"*64)
    M["require_admitted"](F["LINKER"],M["APPROVED_TINY_ACTUAL_SHA256"])
    self.assertEqual(M["APPROVED_POLICY_SHA256"],M["sha"](M["body"](M["policy"](M["APPROVED_TINY_ACTUAL_SHA256"]))));self.assertIsNone(F["APPROVED_POLICY_SHA256"])
 def test_exact_first_second_flags_and_response(self):
    p=M["plan"](ARGS,WORK,TARGET,OUT,MAP,{})
    self.assertEqual(p["explicitInputs"],EXPLICIT)
    self.assertEqual(p["firstExpandedProjection"],ARGS+[p["firstExtraOption"]]);self.assertEqual(p["firstExtraOption"],"/LINKREPROFULLPATHRSP:"+p["firstRsp"])
    self.assertEqual(p["secondArgs"][:6],ARGS[:6]);self.assertEqual(p["secondArgs"][9:-1],ARGS[9:])
    self.assertEqual(p["secondArgs"][6],"/OUT:"+p["secondOutput"]);self.assertEqual(p["secondArgs"][7],"/MAP:"+p["secondMap"])
    self.assertEqual(p["secondArgs"][-1],"/LINKREPROFULLPATHRSP:"+p["secondRsp"])
    # Exact existing parser AST from stable source (no native import or call).
    raw=(H/"observe-windows-desktop-prelink.py").read_bytes()
    self.assertEqual(M["sha"](raw),"cf1c3353b80619d0518ae005333df9ac86a6de1c5d4e2266ecf793bb972f1f1b")
    tree=ast.parse(raw);f=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="response_tokens")
    ns={"CAP":16<<20,"ARG_CAP":16000};exec(compile(ast.Module(body=[f],type_ignores=[]),"reviewed-parser","exec"),ns)
    self.assertEqual(ns["response_tokens"](p["secondResponse"]),p["secondArgs"])
    self.assertTrue(set(p["firstOutputs"]).isdisjoint(p["secondOutputs"]))
 def test_exact_explicit_producer_root_flags(self):
    flags=["/PDBALTPATH:nsh_platform_windows.pdb","/Brepro"]
    plan=M["plan"](ARGS+flags,WORK,TARGET,OUT,MAP,{})
    self.assertEqual(plan["secondArgs"][-3:-1],flags)
    for wrong in ("/PDBALTPATH:C:\\foreign\\x.pdb","/PDBALTPATH:x.pdb","/PDBALTPATH:../nsh_platform_windows.pdb","/PDBALTPATH:NSH_PLATFORM_WINDOWS.PDB"):
        with self.assertRaises(ValueError):M["plan"](ARGS+[wrong],WORK,TARGET,OUT,MAP,{})
 def test_reject_unknown_outputs_and_ambient_options(self):
    for arg in ("/LINKREPRO:"+WORK,"/LINKREPROFULLPATHRSP:"+WORK+r"\x.rsp","/OUT:"+OUT,"/PDB:"+WORK+r"\x.pdb","/INCREMENTAL","/DEBUG","/LTCG","/MANIFESTFILE:x","/PGD:x","/PDBSTRIPPED:x","/UNKNOWN","@foreign.rsp","/MAP","/OUT:"+WORK+r"\other.dll"):
        with self.subTest(arg=arg),self.assertRaises(ValueError):M["plan"](ARGS+[arg],WORK,TARGET,OUT,MAP,{})
    for env in ({"LINK":"/OUT:x"},{"_link_":"/DEBUG"}):
        with self.assertRaises(ValueError):M["plan"](ARGS,WORK,TARGET,OUT,MAP,env)
    for wrong in (OUT.replace("\\deps\\","\\deps\\.\\"),OUT.lower()):
        with self.assertRaises(ValueError):M["plan"](ARGS,WORK,TARGET,wrong,MAP,{})
 def test_hosted_ascii_token_dialect(self):
    ascii_args=[r"C:\Program Files\Rust\foo.obj",r"/LIBPATH:C:\Program Files\SDK\Lib", "normal.lib"]
    raw=M["response_bytes"](ascii_args)
    self.assertEqual(raw[2:].decode("utf-16-le").splitlines(),['"'+arg+'"' for arg in ascii_args])
    for cp in (0,9,10,13,31,127,0x85,0xa0,0x2028,0x2029,0xfeff,0x4e2d):
        with self.subTest(cp=cp),self.assertRaises(ValueError):M["response_bytes"](["file"+chr(cp)+".obj"])
 def test_dos_reserved_bare_stems(self):
    for name in ("CON.lib","prn.RLIB","AUX.foo.lib","NUL.lib","COM1.lib","com9.debug.rlib","LPT1.lib","lpt9.foo.lib"):
        with self.subTest(name=name),self.assertRaises(ValueError):M["plan"](ARGS+[name],WORK,TARGET,OUT,MAP,{})
    for name in ("console.lib","COM10.lib","lpt0.rlib","safe.aux.lib"):
        self.assertIn(name,M["plan"](ARGS+[name],WORK,TARGET,OUT,MAP,{})["firstExpandedProjection"])
 def test_unknown_or_alias_input_role(self):
    for names in (NAMES+[r"C:\unknown\bad.lib"],NAMES+[ARCH.upper()],NAMES[1:]):
        with self.assertRaises(ValueError):M["path_rows"](rsp(names),ROOTS,DIRECT,EXPLICIT)
    for root in (TARGET,WORK):
        with self.assertRaises(ValueError):M["path_rows"](rsp(NAMES),{**ROOTS,"rust-target-lib":root},DIRECT,EXPLICIT)
    with self.assertRaises(ValueError):M["path_rows"](rsp(NAMES),ROOTS,{ENTRY:meta(ENTRY)},EXPLICIT)
 def scope(self,mutate=None):
    self.events=[];self.holds={}
    @contextmanager
    def parents(names):
        self.assertEqual(set(names),set(NAMES));self.events.append("parent-open")
        try:yield
        finally:self.events.append("parent-close")
    @contextmanager
    def held(n,r,maxsize):
        self.events.append(("open",n));h={"path":n,"meta":meta(n),"identity":(1,0,len(self.holds)+1,len(DATA[n]),0,1),"chunks":lambda:iter((DATA[n],))}
        self.holds[n]=h
        try:yield h
        finally:self.events.append(("close",n))
    return M["held_recovered_inputs"](rsp(NAMES),ROOTS,DIRECT,EXPLICIT,{ARCH:"a"*64},parents,held)
 def test_holds_all_first_recovered_through_second_before_compare(self):
    with self.scope() as s:
        self.assertFalse(s["closed"]);self.assertIn(SDK,self.holds);self.assertIn(DEF,self.holds)
        self.events.append("synthetic-second")
        with self.assertRaises(ValueError):M["compare"](rsp(NAMES),rsp(NAMES),ROOTS,DIRECT,EXPLICIT,s,DLL,DLL)
    self.assertTrue(s["closed"]);p=M["compare"](rsp(NAMES),rsp(NAMES),ROOTS,DIRECT,EXPLICIT,s,DLL,DLL)
    self.assertEqual(p["uniqueInputCount"],4);self.assertEqual(len(p["inputRows"]),5)
    self.assertFalse(p["firstImplicitPreheld"]);self.assertTrue(p["strictBinaryBytesEqual"])
    self.assertFalse(any(p[k] for k in ("rawNamesIncluded","completeLinkedClosureVerified","sourceCorrespondenceVerified","cleanRelinkVerified","rightsApproved","retentionAuthorized","releaseAuthorized")))
    self.assertNotIn(WORK,M["body"](p).decode())
    k=self.events.index("synthetic-second");self.assertTrue(all(e[0]=="open" for e in self.events[1:k]));self.assertEqual(self.events[-1],"parent-close")
 def test_wrong_order_and_actual_binary_never_normalized(self):
    with self.scope() as s:pass
    for wrong in (NAMES[::-1],NAMES[:-1],NAMES+[SDK]):
        with self.assertRaises(ValueError):M["compare"](rsp(NAMES),rsp(wrong),ROOTS,DIRECT,EXPLICIT,s,DLL,DLL)
    with self.assertRaisesRegex(ValueError,"binary differs"):M["compare"](rsp(NAMES),rsp(NAMES),ROOTS,DIRECT,EXPLICIT,s,DLL,{"meta":F["meta"](b"same exact dll byteZ"),"chunks":lambda:iter((b"same exact dll byteZ",))})
    with self.assertRaisesRegex(ValueError,"held root binary bytes differ"):M["compare"](rsp(NAMES),rsp(NAMES),ROOTS,DIRECT,EXPLICIT,s,DLL,{"meta":DLL["meta"],"chunks":lambda:iter((b"same exact dll byteZ",))})
 def test_changed_input_and_mutable_projection_rejected(self):
    with self.assertRaises(ValueError):
        with self.scope() as s:self.holds[SDK]["chunks"]=lambda:iter((b"modified",))
    self.assertEqual(self.events[-1],"parent-close")
    with self.assertRaises(ValueError):
        with self.scope() as s:s["rows"][0]["role"]="foreign"
    with self.assertRaises(ValueError):
        with self.scope() as s:self.holds[SDK]["identity"]=(1,0,99,len(DATA[SDK]),0,1)
 def test_map_projection_remains_separate(self):
    with self.scope() as s:pass
    p=M["compare"](rsp(NAMES),rsp(NAMES),ROOTS,DIRECT,EXPLICIT,s,DLL,DLL)
    self.assertNotIn("map",p);self.assertFalse(p["completeLinkedClosureVerified"])
if __name__=="__main__":unittest.main()
