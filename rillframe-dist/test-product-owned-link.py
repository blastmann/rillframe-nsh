"""Pure source/ledger tests, never calls the native product owner."""
import ast,inspect,pathlib,runpy,unittest,unittest.mock
from contextlib import contextmanager
HERE=pathlib.Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-product-owned-link.py"));L=M["Lifetime"];KEY=M["KEY"]
def fixture_core(program=None):
    import os
    H=M["load_exact"]("windows-0111-host-git-core-validation.py",M["HOST_SOURCE_SHA256"])
    F=M["load_exact"]("windows-0111-final-link-proof.py",M["DEPENDENCIES"]["windows-0111-final-link-proof.py"])
    return H["choose_core"](program if program is not None else os.environ["ProgramFiles"],F)

@contextmanager
def synthetic_core(role,exe,pin):
    import os
    env={"ProgramFiles":os.environ["ProgramFiles"]}
    sig={"synthetic":True}
    pin={**pin,"role":role,"signatureSha256":M["sha"](b"synthetic")}
    ident=(1,2,3,pin["bytes"])
    @contextmanager
    def parents(*a):yield
    @contextmanager
    def held(*a,**kw):yield {"path":exe,"meta":{k:pin[k] for k in ("bytes","sha256")},"identity":ident,"handle":1}
    api=unittest.mock.Mock();api.file_identity.return_value=ident
    F={"held_parents":parents,"held_identity":held,"api_scope":lambda:api}
    H={"choose_core":lambda *_:(role,exe),"observe_signature":lambda *_:sig,"canonical":lambda _:b"synthetic"}
    def load(name,_):
        if "host-git-core" in name:return H
        if "final-link-proof" in name:return F
        return {}
    g=M["exact_git"].__globals__
    with unittest.mock.patch.dict(g,{"exact_host_git_pin":lambda x:x,"load_exact":load}):
        yield env,pin
def synthetic_export_dll(names):
    import struct
    raw=bytearray(8192)
    def put(fmt,off,*vals):struct.pack_into(fmt,raw,off,*vals)
    raw[:2]=b"MZ";put("<I",0x3c,0x80);raw[0x80:0x84]=b"PE\0\0"
    put("<HHIIIHH",0x84,0x8664,1,0,0,0,240,0x2000)
    opt=0x98;put("<H",opt,0x20b);put("<I",opt+108,16)
    put("<II",opt+112,0x1000,0x400)
    put("<IIII",opt+240+8,0x1000,0x1000,0x1000,0x400)
    count=len(names);put("<IIHHIIIIIII",0x400,0,0,0,0,0,1,count,count,0x1040,0x1080,0x10c0)
    offset=0x500
    for i,name in enumerate(names):
        value=name.encode("ascii")+b"\0"
        put("<I",0x440+4*i,0x1800+16*i);put("<I",0x480+4*i,0x1000+offset-0x400);put("<H",0x4c0+2*i,i)
        raw[offset:offset+len(value)]=value;offset+=len(value)
    return bytes(raw)
class Owner(unittest.TestCase):
 def test_current_debug_pe_contract_and_finite_inner_role(self):
    import json
    PE=runpy.run_path(str(HERE/"windows-0111-pe-review.py"));F=runpy.run_path(str(HERE/"windows_0111_fullpath_rsp.py"));proof=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"))
    names=M["DEBUG_PRODUCT_NATIVE_EXPORTS"]
    for filename,key in (("observe-windows-0111-producer.py","EXPORTS"),("windows-0111-restricted-native-candidate.py","EXPECTED_EXPORTS")):
        node=next(n for n in ast.parse((HERE/filename).read_bytes()).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==key for t in n.targets))
        self.assertEqual(names,tuple(sorted(ast.literal_eval(node.value.args[0].args[0]))))
    valid=synthetic_export_dll(names);raw_map=b" Address Publics by Value Rva+Base Lib:Object\n 0001:00000001 Export 00001001 Archive.lib:code.obj\n"
    old=PE["EXPORTS"];self.assertEqual(len(old),3);self.assertEqual(len(names),6)
    with self.assertRaisesRegex(ValueError,"Unexpected native export count"):PE["inspect"](valid,observe_imports=True)
    self.assertEqual(PE["inspect"](synthetic_export_dll(old),observe_imports=True)["exports"],list(old))
    M["inspect_debug_product_pe_map"](PE,F,valid,raw_map)
    for bad,mp,role in ((synthetic_export_dll(old),raw_map,"PRODUCT_PE_REVIEW"),(synthetic_export_dll((*names[:-1],"not_a_current_export")),raw_map,"PRODUCT_PE_REVIEW"),(valid,b"arbitrary secret C:\\private\\file","PRODUCT_MAP_REVIEW")):
        with self.subTest(role=role):
            try:M["inspect_debug_product_pe_map"](PE,F,bad,mp)
            except ValueError as e:row=proof["failure_projection"](e)
            else:self.fail("invalid PE/MAP passed")
            self.assertTrue(proof["valid_failure_projection"](row));self.assertEqual(row["frames"][-1]["role"],role);self.assertNotIn("private",json.dumps(row));self.assertNotIn("secret",json.dumps(row))
    try:F["parse_rsp"](b"arbitrary private")
    except ValueError as e:row=proof["failure_projection"](e)
    else:self.fail("malformed response passed")
    self.assertNotIn("PRODUCT_MAP_REVIEW",[x["role"] for x in row["frames"]])
    self.assertFalse(proof["valid_failure_projection"]({"kind":"VALIDATION","frames":[{"role":"ARBITRARY_PRIVATE","line":1}]}))
    owner=inspect.getsource(M["_capture_product_link"]);self.assertIn('inspect_debug_product_pe_map(pe,P["F"],raw["dll"],raw["map"])',owner)
 def test_gate_first_even_direct_entry(self):
    with unittest.mock.patch.dict(M["policy_gate"].__globals__,{"APPROVED_PRODUCT_JOB_SHA256":None}):
        with self.assertRaisesRegex(ValueError,"DORMANT"):M["policy_gate"](None,{})
    self.assertNotIn("_capture_owned",M);self.assertNotIn("_NATIVE_SCOPE_KEY",M);self.assertNotIn("capture_owned",M)
    # Even a mocked future admission cannot reach native launch without the
    # exact route and its validation; no module code object exports launcher.
    g=M["capture_product_link"].__globals__
    with unittest.mock.patch.dict(g,{"policy_gate":lambda *a:None}),unittest.mock.patch.object(M["C"],"WinDLL") as dll:
        with self.assertRaises(ValueError):M["capture_product_link"](*([None,{},None,"bad"]+[None]*16))
        dll.assert_not_called()
    self.assertEqual(M["APPROVED_PRODUCT_JOB_SHA256"],M["sha"]((HERE/"windows-0111-product-controlled-material-proposal.json").read_bytes()[:-1]))
    src=inspect.getsource(M["_capture_product_link"]);self.assertLess(src.index("policy_gate(policy,env)"),src.index("api_scope"))
 def test_current_native_entry_refuses_legacy_missing_or_mismatched_policy(self):
    import json
    from contextlib import ExitStack
    E=runpy.run_path(str(HERE/"windows-0111-product-evidence-transport.py"))
    common={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_WORKFLOW_REF":"blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_RUN_ID":"42","GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"RF_PRODUCT_FULLPATH_REPLAY_0111":"true","RF_STANDARD_USER_NATIVE_0111":"true"}
    old=json.loads(E["_policy_from_tracked"]((HERE/"windows-0111-product-job-material.json").read_bytes(),"a"*40,"b"*40))
    new=json.loads(E["_policy_from_tracked"]((HERE/E["MATERIAL_FILE"]).read_bytes(),"a"*40,"b"*40))
    raw=M["body"](new).decode("ascii")
    ctx={"debuggerHeld":{},"registryHeld":{},"compilerHeld":{},"outputStack":ExitStack(),"outputHandles":{},"firstOutputHandles":{}}
    variants=[(old,{**common,E["POLICY"]:M["body"](old).decode("ascii")},None),(new,common,ctx),(new,{**common,E["POLICY"]:M["body"](old).decode("ascii")},ctx),(new,{**common,E["POLICY"]:raw+" "},ctx),(new,{**common,E["POLICY"]:raw,"GITHUB_WORKFLOW_REF":"other"},ctx),(new,{**common,E["POLICY"]:raw,E["POLICY"].lower():raw},ctx)]
    guard=unittest.mock.Mock(side_effect=AssertionError("native boundary should not be reached"))
    g=M["capture_product_link"].__globals__
    with unittest.mock.patch.dict(g,{"exact_recipe":guard}),unittest.mock.patch.object(M["C"],"WinDLL") as dll:
        for p,e,c in variants:
            with self.subTest(schema=p["schema"],policy=E["POLICY"] in e),self.assertRaisesRegex(ValueError,"exact current debug product entry"):
                M["capture_product_link"](*([p,e,None,"first"]+[None]*16+[c]))
        guard.assert_not_called();dll.assert_not_called()
        missing={k:v for k,v in ctx.items() if k!="registryHeld"}
        with self.assertRaisesRegex(ValueError,"exact product debug owner context"):
            M["capture_product_link"](*([new,{**common,E["POLICY"]:raw},None,"first"]+[None]*16+[missing]))
        guard.assert_not_called();dll.assert_not_called()
        with self.assertRaisesRegex(AssertionError,"native boundary should not be reached"):
            M["capture_product_link"](*([new,{**common,E["POLICY"]:raw},None,"first"]+[None]*16+[ctx]))
        guard.assert_called_once();dll.assert_not_called()
 def test_exact_event_coverage_natural(self):
    l=L(50,4);self.assertFalse(l.event(KEY,6,50));self.assertTrue(l.event(KEY,6,51));l.event(KEY,7,50);l.event(KEY,4,0);l.event(KEY,7,51)
    self.assertTrue(l.finish(2,0,{50:0,51:0}))
    for total,active,rows in ((3,0,{50:0,51:0}),(2,1,{50:0,51:0}),(2,0,{50:0,51:1}),(2,0,{50:0,53:0})):
        with self.assertRaises(ValueError):l.finish(total,active,rows)
 def test_unknown_abnormal_duplicate_and_unobserved(self):
    for msg,pid,key in ((8,50,KEY),(7,9,KEY),(6,50,KEY),(6,51,KEY+1),(99,51,KEY)):
        l=L(50,4);l.event(KEY,6,50)
        with self.subTest(msg=msg,pid=pid,key=key),self.assertRaises(ValueError):l.event(key,msg,pid)
    l=L(50,4);l.event(KEY,6,50);l.event(KEY,6,51);l.event(KEY,7,50);l.event(KEY,4,0)
    with self.assertRaises(ValueError):l.finish(2,0,{50:0,51:0})
 def test_reviewed_low_level_no_controlled_signal(self):
    owner=inspect.getsource(M["_capture_product_link"]);self.assertLess(owner.index("before_after()"),owner.index("result,raw,err,member_rows=capture_owned("));src=inspect.getsource(M["_managed_entry"]);self.assertIn("def capture_owned(",src);self.assertIn("0x2000",src);self.assertLess(src.index("configure(job,7"),src.index("CreateProcess"));self.assertLess(src.index("assign(job,process)"),src.index("resume(thread)"));self.assertIn("life.finish",src);self.assertIn("all(eof)",src);self.assertNotIn("controlled_cleanup",src);self.assertNotIn("terminate_exact",src)
    self.assertIn("assigned and not complete",src);self.assertIn("term(job,1)",src);self.assertIn("accounting()[1]==0",src)
    owner=inspect.getsource(M["_capture_product_link"]);self.assertIn("live_hold",owner);self.assertIn("signature_projection",owner);self.assertIn("coherent_signature",owner);self.assertIn("held_argument_response",owner)
    tree=ast.parse((HERE/"windows-0111-product-owned-link.py").read_bytes());compile(tree,"source-only","exec")
 def test_v2_second_implicit_case_live_owner_gate(self):
    import ctypes,time
    D=runpy.run_path(str(HERE/"windows-0111-product-debug-plan.py"))
    name=r"C:\sdk\UCRT.LIB";canonical=r"C:\sdk\ucrt.lib";blob=b"same held input"
    meta=D["F"]["meta"](blob);identity=(1,2,3,len(blob),4,5)
    h={"path":canonical,"handle":7,"identity":identity,"meta":meta,"chunks":lambda:iter((blob,))}
    F={"canonical":lambda p:pathlib.PureWindowsPath(canonical),"named_id":lambda p:(1,2,3,0)}
    class API:
        def file_identity(self,*_):return identity
        def final(self,handle,buf,*_):buf.value="\\\\?\\"+canonical;return len(buf.value)
        def seek(self,*_):return True
        def read(self,handle,buf,count,got,*_):
            ctypes.memmove(buf,blob,count);got._obj.value=count;return True
    api=API();deadline=time.monotonic()+30
    with self.assertRaisesRegex(ValueError,"exact native held name"):M["live_held_input"](F,api,name,h,deadline)
    M["live_held_input"](F,api,name,h,deadline,implicit_case=D["implicit_recovered_case"])
    row=D["observed_recovered_row"](name,"sdk-ucrt",h,None,deadline,direct_preheld=False)
    self.assertEqual(row["pathSha256"],D["sha"](name.encode("utf-8")));self.assertEqual(h["path"],canonical)
    for bad in (r"C:\sdk\OTHER.LIB",r"C:\SDK~1\UCRT.LIB",r"C:\sdk\..\sdk\UCRT.LIB"):
        with self.assertRaises(ValueError):M["live_held_input"](F,api,bad,h,deadline,implicit_case=D["implicit_recovered_case"])
    with self.assertRaises(ValueError):M["live_held_input"](F,api,name,h,deadline,True,implicit_case=D["implicit_recovered_case"])
    with self.assertRaises(ValueError):M["live_held_input"](F,api,name,{**h,"identity":(1,2,99,len(blob),4,5)},deadline,implicit_case=D["implicit_recovered_case"])
    with self.assertRaises(ValueError):M["live_held_input"](F,api,name,{**h,"meta":D["F"]["meta"](b"fake held input")},deadline,implicit_case=D["implicit_recovered_case"])
    bad_api=API();bad_api.final=lambda handle,buf,*_:1
    with self.assertRaises(ValueError):M["live_held_input"](F,bad_api,name,h,deadline,implicit_case=D["implicit_recovered_case"])
    owner=inspect.getsource(M["_capture_product_link"])
    self.assertIn("implicit_recovered=debug and n not in direct_held",owner)
    self.assertIn('before_after()',owner)
 def test_exact_ordered_search_binding(self):
    f=M["search_binding"];p=pathlib.PureWindowsPath
    cwd=r"C:\work";one=r"C:\SDK\lib";two=r"C:\MSVC\lib";roots={"sdk":one,"msvc":two};holds={n:{"path":n} for n in (cwd,one,two)}
    a=["/LIBPATH:"+one,"/LIBPATH:"+two,"root.obj"];env={"LIB":two+";"+one}
    self.assertEqual(f(a,a,env,cwd,roots,holds,p),f(a,a,env,cwd,roots,holds,p))
    nested=one+r"\build\out";nested_args=a+["/LIBPATH:"+nested]
    with self.assertRaisesRegex(ValueError,"exact search scope"):f(nested_args,nested_args,env,cwd,roots,holds,p)
    self.assertTrue(f(nested_args,nested_args,env,cwd,roots,{**holds,nested:{"path":nested}},p))
    for first,second,e in [(a+[r"/LIBPATH:C:\unheld\outside"],a,env),(a,a,{"LIB":r"C:\unheld\another"}),(a,a,{"LIB":one+";"}),(a,a,{"LIB":"relative"}),(a,a,{"LIB":one.lower()}),(a,list(reversed(a)),env),(a,a,{"LIB":""}),(a,a,{"LIB":one,"lib":two})]:
        with self.subTest(first=first,second=second,environment=e),self.assertRaises(ValueError):f(first,second,e,cwd,roots,holds,p)
 def test_actual_generic_lib_shape_and_strict_physical_rebinding(self):
    import json,hashlib
    raw=(HERE/"windows-0111-root-linker-env-actual-53012053358.json").read_bytes()
    self.assertEqual(hashlib.sha256(raw).hexdigest(),"dd5e7ca22cb006c5c3c5b9490344cc1175fd30f5ae6fad49336c14c8b6458560")
    actual=json.loads(raw);self.assertEqual([x["role"] for x in actual["libRows"]],["MSVC","ATL_MFC","SDK_UCRT","SDK_UM","EMPTY"]);self.assertEqual((actual["sdkDirKeyCount"],actual["sdkVersionKeyCount"]),(0,0));self.assertTrue(actual["pairedSdkRoles"]);self.assertFalse(actual["productBuildAuthorized"])
    route=runpy.run_path(str(HERE/"windows-0111-product-root-route.py"));path=pathlib.Path
    pf=path(r"C:\Program Files (x86)")
    sdk=pf/"Windows Kits"/"10";ver="10.0.26100.0";um=sdk/"Lib"/ver/"um"/"x64";ucrt=sdk/"Lib"/ver/"ucrt"/"x64"
    vc=path(r"C:\VS\VC\Tools\MSVC\14.52.37025");linker=vc/"bin"/"Hostx64"/"x64"/"link.exe";ms=vc/"lib"/"x64";atl=vc/"atlmfc"/"lib"/"x64"
    compiler=path(r"C:\Rust\bin\rustc.exe");rust=compiler.parent.parent/"lib"/"rustlib"/route["TARGET"]/"lib"
    target=path(r"D:\owned\cargo");scratch=path(r"D:\owned\scratch");cwd=r"D:\source"
    # Explicit existing ordinary paths only; any foreign role or non-case alias
    # fails instead of a permissive mocked canonicalizer.
    known={str(x).casefold():x for x in (pf,sdk,um,ucrt,ms,atl,compiler,rust,target,scratch)}
    F={"canonical":lambda p:known[str(p).casefold()]}
    env={"ProgramFiles(x86)":str(pf),"RUSTC":str(compiler),"LIB":";".join((str(ms),str(atl),str(ucrt).lower(),str(um).lower(),""))}
    roots=route["input_roots"](F,env,linker,target,scratch)
    self.assertEqual(roots["sdk-um"],str(um));self.assertEqual(roots["sdk-ucrt"],str(ucrt));self.assertEqual(roots["msvc-atlmfc-lib"],str(atl))
    self.assertNotEqual(str(ucrt),str(ucrt).lower());self.assertEqual(env["LIB"].split(";")[-1],"")
    holds={n:{"path":n} for n in set(roots.values())|{cwd}}
    args=["/LIBPATH:"+str(ms)]
    f=M["search_binding"];pure=pathlib.PureWindowsPath
    binding=f(args,args,env,cwd,roots,holds,pure)
    # Even the same directory order with different SDK literal case or absent
    # terminal empty has a different bound raw LIB input. No data is rewritten.
    for raw_lib in (";".join((str(ms),str(atl),str(ucrt),str(um),"")),env["LIB"][:-1]):
        self.assertNotEqual(binding,f(args,args,{**env,"LIB":raw_lib},cwd,roots,holds,pure))
    present={**env,"WindowsSdkDir":str(sdk)+"\\","WindowsSDKVersion":ver+"\\"}
    self.assertEqual(route["input_roots"](F,present,linker,target,scratch),roots)
    bad=[{**env,"WindowsSdkDir":str(sdk)}, {**env,"WindowsSDKVersion":ver},
         {**present,"WindowsSDKVersion":"10.0.99999.0"}, {**present,"WindowsSdkDir":str(pf)},
         {**env,"LIB":env["LIB"].replace(str(um).lower(),str(ucrt).lower())},
         {**env,"LIB":env["LIB"].replace(str(um).lower(),"")},
         {**env,"LIB":env["LIB"].replace(str(atl),r"C:\Other\atlmfc\lib\x64")},
         {**env,"LIB":env["LIB"].replace(str(atl),str(atl)+r"\..\x64")},
         {**env,"LIB":env["LIB"]+";"}]
    for e in bad:
        with self.subTest(e=e),self.assertRaises((ValueError,KeyError)):route["input_roots"](F,e,linker,target,scratch)
    for raw_lib in (";".join((str(ms),str(atl),str(um).lower(),str(ucrt).lower(),"")),
                    ";".join((str(ms),"",str(atl),str(ucrt).lower(),str(um).lower())),
                    env["LIB"]+";",env["LIB"].replace(str(atl),str(atl).lower())):
        with self.assertRaises(ValueError):f(args,args,{**env,"LIB":raw_lib},cwd,roots,holds,pure)
    self.assertRaises(ValueError,f,args,args,env,cwd,roots,{k:v for k,v in holds.items() if k!=str(atl)},pure)
    # Real owner re-resolves the raw typed role paths under the actual native
    # held directories and at both before/after boundaries.
    src=inspect.getsource(M["_capture_product_link"])
    self.assertGreaterEqual(src.count('route["input_roots"]'),2)
 def test_reviewed_v3_fixture_real_plan_search_gate_both_roles(self):
    # Existing pure V3 fixtures and their real planner; no native dependency
    # access is allowed. A valid search reaches the intentional API sentinel.
    f=runpy.run_path(str(HERE/"test-product-fullpath-seam.py"));seam=f["M"];planner=f["P"]
    a=f["ARGS"];work=f["WORK"];roots=f["ROOTS"];dirs=f["DIRS"];sdk=roots["sdk-ucrt"];scratch=work+r"\final-link-scratch"
    class ApiBoundary(Exception):pass
    def load(name,pin):
        if name=="windows-0111-product-fullpath-seam.py":
            return {**seam,"admit":lambda *_:None}
        raise ApiBoundary()
    g=M["capture_product_link"].__globals__
    import time
    def invoke(role,args,env):
        plan=planner["plan"](args,work,f["TARGET"],f["OUT"],f["MAP"],env)
        bind=seam["expand_held"](args,{},scratch)[1]
        context=seam["execution_binding"](work,env,roots,dirs)
        raw=plan["secondResponse"]
        second={"path":plan["secondResponsePath"],"meta":f["F"]["meta"](raw),"identity":(1,0,99,len(raw),0,1),"chunks":lambda:iter((raw,))} if role=="second" else None
        return M["capture_product_link"]({"linker":f["LINKER"],"maxSeconds":60},env,None,role,args,{},bind,scratch,work,f["TARGET"],f["OUT"],f["MAP"],work,roots,dirs,context,None,None,second,time.monotonic()+30)
    with unittest.mock.patch.dict(g,{"policy_gate":lambda *_:None,"current_product_entry":lambda *_:None,"load_exact":load,"exact_recipe":lambda *_:None}),unittest.mock.patch.object(M["C"],"WinDLL") as dll:
        for role in ("first","second"):
            with self.assertRaises(ApiBoundary):invoke(role,a+["/LIBPATH:"+sdk],{"LIB":sdk})
            for args,env in ((a+[r"/LIBPATH:C:\unheld\outside"],{}),(a,{"LIB":r"C:\unheld\another"})):
                with self.subTest(role=role,env=env),self.assertRaisesRegex(ValueError,"unheld/aliased search"):invoke(role,args,env)
        dll.assert_not_called()
 def test_direct_owner_current_run_source_guard_precedes_api(self):
    f=runpy.run_path(str(HERE/"test-product-fullpath-seam.py"));seam=f["M"];route=runpy.run_path(str(HERE/"windows-0111-product-root-route.py"));args=f["ARGS"];work=f["WORK"];scratch=work+r"\final-link-scratch"
    env={"GITHUB_RUN_ID":"42","RUNNER_TEMP":r"C:\runner","CARGO_TARGET_DIR":f["TARGET"]};binding=seam["expand_held"](args,{},scratch)[1];context=seam["execution_binding"](work,env,f["ROOTS"],f["DIRS"])
    api=unittest.mock.Mock(side_effect=AssertionError("actual API boundary must not be reached"));FF={"canonical":lambda p:p,"api_scope":api}
    def load(name,pin):return {**seam,"admit":lambda *_:None} if name=="windows-0111-product-fullpath-seam.py" else FF
    g=M["capture_product_link"].__globals__;raw=(HERE/"windows-0111-product-root-route.py").read_bytes()
    import time
    import hashlib
    oid=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    def git(*a,**kw):return raw if a[0]=="cat-file" else oid
    with unittest.mock.patch.dict(g,{"policy_gate":lambda *_:None,"current_product_entry":lambda *_:None,"exact_recipe":lambda *_:git,"load_exact":load}),unittest.mock.patch.object(M["runpy"],"run_path",return_value=route):
        with self.assertRaisesRegex(ValueError,"exact current owned product paths"):
            M["capture_product_link"]({"linker":f["LINKER"],"maxSeconds":60,"recipe":"a"*40},env,r"C:\msvc\link.exe","first",args,{},binding,scratch,work,f["TARGET"],f["OUT"],f["MAP"],work,f["ROOTS"],f["DIRS"],context,None,None,None,time.monotonic()+30)
        api.assert_not_called()
 def test_actual_core_git_fixture_redirect_rejected(self):
    # Real read-only Git identity check on two tiny synthetic repos. Never
    # authorize installed local Git as the future hosted product pin.
    import os,tempfile,subprocess,hashlib
    role,exe=fixture_core()
    pin={"bytes":exe.stat().st_size,"sha256":hashlib.sha256(exe.read_bytes()).hexdigest()}
    clean=M["git_env"]({})
    with tempfile.TemporaryDirectory(prefix="rf-product-git-pure-") as tmp:
        root=pathlib.Path(tmp).resolve();one=root/"one";two=root/"two";one.mkdir();two.mkdir()
        for repo in (one,two):
            subprocess.check_output([str(exe),"init","--quiet",str(repo)],env=clean)
            subprocess.check_output([str(exe),"-C",str(repo),"-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","--quiet","--allow-empty","-m",repo.name],env=clean)
        with synthetic_core(role,exe,pin) as (env,pin):
            good=M["exact_git"](one,env,pin);foreign=M["exact_git"](two,env,pin)
            self.assertNotEqual(good("rev-parse","HEAD"),foreign("rev-parse","HEAD"))
            redirects={"GIT_DIR":str(two/".git"),"GIT_WORK_TREE":str(two),"GIT_INDEX_FILE":str(two/".git/index")}
            # Reproduce prior vulnerability using only a read-only Git query.
            self.assertEqual(subprocess.check_output([str(exe),"-C",str(one),"rev-parse","HEAD"],env={**clean,**redirects}).decode().strip(),foreign("rev-parse","HEAD"))
            with self.assertRaisesRegex(ValueError,"ambient Git redirect"):M["exact_git"](one,redirects,pin)
            with unittest.mock.patch.dict(os.environ,redirects):
                with self.assertRaisesRegex(ValueError,"ambient Git redirect"):M["exact_git"](one,env,pin)
            alt=one/".git/objects/info/alternates";alt.write_text(str(two/".git/objects"),encoding="ascii")
            with self.assertRaisesRegex(ValueError,"alternate store"):M["exact_git"](one,env,pin)
            alt.unlink();(one/".git/commondir").write_text(str(two/".git"),encoding="ascii")
            with self.assertRaisesRegex(ValueError,"commondir"):M["exact_git"](one,env,pin)
 def test_actual_tracked_bytes_even_if_index_assume_unchanged(self):
    import os,tempfile,subprocess,hashlib
    role,exe=fixture_core();pin={"bytes":exe.stat().st_size,"sha256":hashlib.sha256(exe.read_bytes()).hexdigest()};clean=M["git_env"]({})
    node=ast.parse(inspect.getsource(M["exact_recipe"]));names=next(tuple(M["HOST_RECEIPT"] if isinstance(y,ast.Name) and y.id=="HOST_RECEIPT" else ast.literal_eval(y) for y in x.value.elts) for x in ast.walk(node) if isinstance(x,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="names" for t in x.targets))
    with tempfile.TemporaryDirectory(prefix="rf-product-tracked-pure-") as tmp:
        root=pathlib.Path(tmp).resolve();here=root/"rillframe-dist";here.mkdir()
        def git(*args):return subprocess.check_output([str(exe),"-C",str(root),*args],env=clean).decode().strip()
        git("init","--quiet")
        for n in names:(here/n).write_bytes(b"synthetic tracked fixture\n")
        git("add","rillframe-dist");git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","--quiet","-m","fixture")
        policy={"recipe":git("rev-parse","HEAD"),"tree":git("rev-parse","HEAD^{tree}"),"gitExecutable":pin}
        with synthetic_core(role,exe,pin) as (env,pin),unittest.mock.patch.dict(M["exact_recipe"].__globals__,{"HERE":here}):
            policy["gitExecutable"]=pin
            M["exact_recipe"](policy,env)
            git("update-index","--assume-unchanged","rillframe-dist/"+names[0]);(here/names[0]).write_bytes(b"changed tracked fixture\n")
            git("diff","--quiet","HEAD","--","rillframe-dist") # prior diff-only gate would accept
            with self.assertRaisesRegex(ValueError,"tracked product source bytes"):M["exact_recipe"](policy,env)
            # The old default object view follows replacement refs even while
            # HEAD/tree stay fixed and the index ignores the changed source.
            legacy={k:v for k,v in clean.items() if k!="GIT_NO_REPLACE_OBJECTS"}
            def old_git(*args):return subprocess.check_output([str(exe),"-C",str(root),*args],env=legacy).decode().strip()
            ref="HEAD:rillframe-dist/"+names[0];original=old_git("rev-parse",ref);changed=old_git("hash-object","-w",str(here/names[0]));old_git("replace",original,changed)
            self.assertEqual(old_git("rev-parse","HEAD"),policy["recipe"]);self.assertEqual(old_git("rev-parse","HEAD^{tree}"),policy["tree"])
            self.assertEqual(old_git("show",ref),"changed tracked fixture")
            with self.assertRaisesRegex(ValueError,"replacement refs"):M["exact_recipe"](policy,env)
            old_git("replace","-d",original)
            with self.assertRaisesRegex(ValueError,"tracked product source bytes"):M["exact_recipe"](policy,env)

 def test_fixture_core_actual_selector_ucrt_only_rejects_ambiguity_and_reparse(self):
    # Reproduce the hosted layout that previously failed the hard-coded test.
    import tempfile,types,stat
    with tempfile.TemporaryDirectory(prefix="rf-fixture-core-role-") as tmp:
        root=pathlib.Path(tmp).resolve();program=root/"Program Files"
        ucrt=program/"Git"/"ucrt64"/"bin"/"git.exe";ucrt.parent.mkdir(parents=True);ucrt.write_bytes(b"pure ucrt fixture")
        mingw=program/"Git"/"mingw64"/"bin"/"git.exe"
        with self.assertRaises(FileNotFoundError):mingw.stat() # RED former fixed path
        self.assertEqual(fixture_core(program),("ucrt64/bin/git.exe",ucrt))
        mingw.parent.mkdir(parents=True);mingw.write_bytes(b"ambiguous fixture")
        with self.assertRaises(ValueError):fixture_core(program)
        mingw.unlink()
        original=pathlib.Path.lstat
        def reparse(path,*args,**kwargs):
            st=original(path,*args,**kwargs)
            if path==ucrt.parent:return types.SimpleNamespace(st_mode=st.st_mode,st_file_attributes=0x400)
            return st
        with unittest.mock.patch.object(pathlib.Path,"lstat",reparse):
            with self.assertRaises(ValueError):fixture_core(program)
        self.assertEqual(fixture_core(program),("ucrt64/bin/git.exe",ucrt))
 def test_actual_host_pin_and_mutations(self):
    pin=M["exact_host_git_pin"]()
    self.assertEqual(pin["role"],"ucrt64/bin/git.exe")
    for k,v in (("role","mingw64/bin/git.exe"),("bytes",1),("sha256","0"*64),("signatureSha256","1"*64)):
        with self.subTest(k=k),self.assertRaises(ValueError):M["exact_host_git_pin"]({**pin,k:v})
    with self.assertRaises(ValueError):M["exact_host_git_pin"]({**pin,"extra":True})
    with self.assertRaises(ValueError):M["exact_host_git_pin"](None)
 def test_immutable_git_raw_object_hash_mismatch(self):
    import hashlib
    original=b"original tracked fixture";changed=b"other bytes";oid=hashlib.sha1(b"blob "+str(len(original)).encode()+b"\0"+original).hexdigest()
    def git(*args,**kw):
        if args[0]=="cat-file":return changed
        raw=kw["input"];return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    with self.assertRaisesRegex(ValueError,"immutable Git object bytes"):M["immutable_git_object"](git,"blob",oid)
 def test_search_guard_precedes_native_scope_both_roles(self):
    src=inspect.getsource(M["_capture_product_link"])
    self.assertLess(src.index("search_binding("),src.index("if role=="));self.assertLess(src.index("search_binding("),src.index("api_scope"));self.assertIn("product search scope changed",src)
    self.assertLess(src.index("exact_product_paths"),src.index("api_scope"));self.assertLess(src.index("held_source_first"),src.index("result,raw,err,member_rows=capture_owned("));self.assertIn("route_path.read_bytes()==route_bytes",src)
if __name__=="__main__":unittest.main()
