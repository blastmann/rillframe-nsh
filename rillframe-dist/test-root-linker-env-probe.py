import os,pathlib,runpy,tempfile,unittest
HERE=pathlib.Path(__file__).resolve().parent
L=runpy.run_path(str(HERE/"windows-0111-root-linker-env-probe.py"))
F=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"))
class TestProbe(unittest.TestCase):
 def test_missing_keys_but_paired_lib(self):
    base=r"C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0"
    a=base+r"\um\x64";b=base+r"\ucrt\x64";m=r"C:\VS\MSVC\14.52\lib\x64";atl=r"C:\VS\MSVC\14.52\atlmfc\lib\x64"
    e={"LIB":";".join((m,a,b,atl,a.lower(),"",r"C:\private\unknown"))}
    q=L["project_env"](e,lambda p:p,lambda p:str(p).casefold())
    self.assertEqual([x["role"] for x in q["libRows"]],["MSVC","SDK_UM","SDK_UCRT","ATL_MFC","SDK_UM","EMPTY","UNKNOWN"])
    self.assertTrue(q["libRows"][4]["casefoldDuplicate"]);self.assertTrue(q["libRows"][4]["physicalDuplicate"])
    self.assertFalse(q["pairedSdkRoles"]);self.assertEqual(q["sdkDirKeyCount"],0);self.assertNotIn("private",L["canonical"](q).decode())
    e["LIB"]=";".join((m,a,b));q=L["project_env"](e,lambda p:p,lambda p:str(p).casefold())
    self.assertTrue(q["pairedSdkRoles"]);self.assertFalse(q["sdkEnvMatchesPair"])
    e.update(WindowsSdkDir="C:\\Program Files (x86)\\Windows Kits\\10\\",WindowsSDKVersion="10.0.26100.0\\")
    self.assertTrue(L["project_env"](e,lambda p:p,lambda p:str(p).casefold())["sdkEnvMatchesPair"])
 def test_failure_projection_no_text(self):
    try:raise ValueError("secret C:\\Users\\someone\\file")
    except ValueError as exc:q=F["failure_projection"](exc)
    self.assertEqual(q,{"kind":"VALIDATION","frames":[]});self.assertTrue(F["valid_failure_projection"](q))
    self.assertFalse(F["valid_failure_projection"]({"kind":"VALIDATION","frames":[{"role":"C:\\private","line":1}]}))
 def test_scope_and_failure_marker(self):
    e={"RF_PRODUCT_MANAGED_LINK_PROBE_0111":"linker-env"}
    with self.assertRaises(ValueError):L["require"](e)
    e.update({k:"false" for k in L["FALSE_ROLES"]})
    e.update(GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",RUNNER_OS="Windows",GITHUB_REPOSITORY="blastmann/rillframe-nsh",GITHUB_REF="refs/heads/dot/windows-0111-notice-candidate-intake",GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_RUN_ATTEMPT="1",GITHUB_RUN_ID="42",RF_EXPECTED_RECIPE_SHA="a"*40,RF_EXPECTED_RECIPE_TREE="b"*40,GITHUB_SHA="a"*40)
    with tempfile.TemporaryDirectory() as tmp:
        # TEMP can be a short-name alias on hosted Windows. Resolve our new
        # synthetic root, not any production path, before constructing the fixture.
        root=pathlib.Path(tmp).resolve(strict=True)
        e["RUNNER_TEMP"]=str(root);L["require"](e);w=root/"nsh-0111-producer-42";p=w/"final-link-proxy";p.mkdir(parents=True)
        e.update(RF_PRODUCT_FULLPATH_REPLAY_0111="true",NSH_PRELINK_RECEIPT=str(p/"receipt.json"))
        with self.assertRaises(ValueError):L["require"](e)
        # The same physical directory through a noncanonical alias must still
        # be refused by the unchanged production marker path guard.
        (root/"alias-negative").mkdir();alias=root/"alias-negative"/".."
        self.assertEqual(alias.resolve(strict=True),root);self.assertNotEqual(alias,root)
        alias_env={**e,"RUNNER_TEMP":str(alias),"NSH_PRELINK_RECEIPT":str(alias/"nsh-0111-producer-42"/"final-link-proxy"/"receipt.json")}
        with self.assertRaisesRegex(ValueError,"noncanonical-path"):F["write_product_failure"](alias_env,ValueError("private"))
        self.assertFalse((p/F["FAILURE_MARKER"]).exists());self.assertIsNone(F["read_product_failure"](alias_env))
        try:raise KeyError("private")
        except KeyError as ex:F["write_product_failure"](e,ex)
        row=F["read_product_failure"](e);self.assertEqual(row["failure"]["kind"],"MISSING_KEY");self.assertNotIn("private",str(row));self.assertFalse(row["releaseAuthorized"])
        self.assertIsNone(F["read_product_failure"]({**e,"RF_EXPECTED_RECIPE_SHA":"c"*40}))
        parent=F["parent_failure_row"](e,"CARGO_ROOT",ValueError("private"),row)
        self.assertEqual(parent["runId"],42);self.assertTrue(F["valid_parent_failure"](parent,e))
        self.assertFalse(F["valid_parent_failure"]({**parent,"runAttempt":2},e))
        self.assertFalse(F["valid_parent_failure"]({**parent,"boundary":"private"},e))
        self.assertFalse(F["valid_parent_failure"]({**parent,"proxy":{**row,"tree":"d"*40}},e))
        self.assertTrue(F["valid_parent_failure"](F["parent_failure_row"](e,"PROXY_HOLD",ValueError("private"),None),e))
        with self.assertRaises(ValueError):F["write_product_failure"](e,ValueError("second"))
        (p/F["FAILURE_MARKER"]).write_bytes(b'{"path":"private"}')
        self.assertIsNone(F["read_product_failure"](e))
 def test_report_unobserved_grammar_cwd_and_authority(self):
    e={"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"42","GITHUB_RUN_ATTEMPT":"1"}
    row=L["project_env"]({},lambda p:p,lambda p:p)
    row.update(responseFileCount=0,expandedArgumentCount=0,unknownOptionCount=0,responseParsed=False,cwdRole="PACKAGE_ROOT",scope="EXACT_ROOT_LINKER_ENV_ONLY",rootLinkIntentionallyRefused=True,probeRootLinkInvoked=False,bootstrapProxyLinked=True,productBuildAuthorized=False,releaseAuthorized=False,recipe="a"*40,tree="b"*40,runId=42,runAttempt=1)
    self.assertEqual(L["validate_row"](row,e),row)
    for delta in ({"expandedArgumentCount":1},{"cwdRole":"PRIVATE"},{"runAttempt":2},{"probeRootLinkInvoked":True},{"bootstrapProxyLinked":False},{"releaseAuthorized":True}):
        with self.assertRaises(ValueError):L["validate_row"]({**row,**delta},e)
 def test_profile_finite_options_and_legacy_receipt(self):
    import json,hashlib
    raw=(HERE/"windows-0111-root-linker-env-actual-53012053358.json").read_bytes()
    self.assertEqual(hashlib.sha256(raw).hexdigest(),"dd5e7ca22cb006c5c3c5b9490344cc1175fd30f5ae6fad49336c14c8b6458560")
    old=json.loads(raw);old_env={"RF_EXPECTED_RECIPE_SHA":old["recipe"],"RF_EXPECTED_RECIPE_TREE":old["tree"],"GITHUB_RUN_ID":str(old["runId"]),"GITHUB_RUN_ATTEMPT":"1"}
    self.assertEqual(L["validate_row"](old,old_env),old)
    meta={"role":"intrinsic.natvis","bytes":3,"sha256":"a"*64,"heldIdentitySha256":"b"*64}
    opts=L["project_options"](["/DEBUG","/NATVIS:C:\\toolchain\\intrinsic.natvis","/NATVIS:C:\\private\\other.natvis","/PDBALTPATH:nsh_platform_windows.pdb","/PDBALTPATH:SECRET","/Brepro","/WHATEVER:SECRET","/MAP:C:\\private\\map"],{"/BREPRO"},lambda raw:meta if raw.endswith("intrinsic.natvis") else None)
    self.assertEqual(opts["optionClasses"],{"DEBUG_BARE":1,"NATVIS_EXACT_TOOLCHAIN":1,"NATVIS_OTHER":1,"OTHER":1})
    self.assertEqual(opts["natvisHeld"],[meta]);self.assertEqual((opts["pdbAltPathProducerCount"],opts["pdbAltPathOtherCount"],opts["breproCount"]),(1,1,1))
    self.assertNotIn("private",str(opts));self.assertNotIn("SECRET",str(opts))
    row={**old,**opts,"scope":L["PROFILE_SCOPE"],"profile":L["PROFILE"],"unknownOptionCount":4,"expandedArgumentCount":8,"rootSearch":L["empty_root_search"]()}
    self.assertEqual(L["validate_row"](row,old_env),row)
    for delta in ({"unknownOptionCount":5},{"natvisHeld":[{**meta,"role":"SECRET"}]},{"responseParsed":False},{"profile":{**L["PROFILE"],"incremental":0}},{"probeRootLinkInvoked":True}):
        with self.assertRaises(ValueError):L["validate_row"]({**row,**delta},old_env)
    self.assertTrue(L["valid_root_search"](L["empty_root_search"]()))
    self.assertFalse(L["valid_root_search"]({**L["empty_root_search"](),"status":"ACTUAL_PROFILE_ROOT_SEARCH_HELD"}))
    self.assertFalse(L["valid_root_search"]({**L["empty_root_search"](),"heldRootRoles":["PRIVATE"]}))
    root={"status":"ACTUAL_PROFILE_ROOT_SEARCH_HELD","exactLinkerBytesMatched":True,"heldRootRoles":sorted(L["ROOT_ROLE_NAMES"]),"heldSearchDirectoryCount":8}
    with self.assertRaises(ValueError):L["validate_row"]({**row,"cwdRole":"OTHER","rootSearch":root},old_env)
    with self.assertRaises(ValueError):L["validate_row"]({**row,"cwdRole":"PACKAGE_ROOT","rootSearch":root},old_env)
    self.assertIn(b'lto="fat"',L["FIXTURE_WORKSPACE"]);self.assertIn(b'codegen-units=1',L["FIXTURE_WORKSPACE"]);self.assertIn(b'name="nsh_platform_windows"',L["FIXTURE_PACKAGE"])
 def test_natvis_only_exact_selected_public_toolchain_roles(self):
    from contextlib import contextmanager,ExitStack
    compiler=pathlib.Path(r"C:\Rust\bin\rustc.exe");base=compiler.parent.parent/"lib"/"rustlib"/"etc";valid=base/"intrinsic.natvis";events=[]
    def canonical(p):events.append(("canonical",p));return p
    @contextmanager
    def parents(api,paths):events.append(("parents",paths));yield
    @contextmanager
    def held(api,path,limit):
        events.append(("hold",path));yield {"meta":{"bytes":3,"sha256":"a"*64},"identity":(1,2,3,4,5,6)}
    fake={"canonical":canonical,"api_scope":lambda:None,"held_parents":parents,"held_identity":held}
    with ExitStack() as stack:
        observe=L["held_natvis_observer"](fake,{"RUSTC":str(compiler)},stack)
        before=list(events)
        for raw in (r"C:\private\intrinsic.natvis",str(base/"unknown.natvis"),str(base/".."/"etc"/"intrinsic.natvis")):
            self.assertIsNone(observe(raw))
        self.assertEqual(events,before)
        row=observe(str(valid));self.assertTrue(L["valid_natvis"](row));self.assertEqual(row["role"],"intrinsic.natvis");self.assertEqual(events[-1],("hold",valid))
 def test_profile_root_search_reuses_exact_role_gate_without_launch(self):
    from contextlib import contextmanager
    import json
    path=pathlib.Path
    pf=path(r"C:\Program Files (x86)");sdk=pf/"Windows Kits"/"10";v="10.0.26100.0"
    ucrt=sdk/"Lib"/v/"ucrt"/"x64";um=sdk/"Lib"/v/"um"/"x64"
    vc=path(r"C:\VS\VC\Tools\MSVC\14.52.37025");linker=vc/"bin"/"Hostx64"/"x64"/"link.exe";ms=vc/"lib"/"x64";atl=vc/"atlmfc"/"lib"/"x64"
    compiler=path(r"C:\Rust\bin\rustc.exe");rust=compiler.parent.parent/"lib"/"rustlib"/L["TARGET"]/"lib"
    work=path(r"D:\owned");target=work/"cargo";scratch=work/"scratch";cwd=str(work/"fixture")
    known={str(x).casefold():x for x in (pf,sdk,ucrt,um,linker,ms,atl,compiler,rust,target,scratch,path(cwd))}
    expected=json.loads((HERE/"windows-0111-product-job-material.json").read_bytes())["linker"];expected={k:expected[k] for k in ("bytes","sha256")}
    env={"ProgramFiles(x86)":str(pf),"RUSTC":str(compiler),"LIB":";".join((str(ms),str(atl),str(ucrt).lower(),str(um).lower(),""))}
    @contextmanager
    def parents(*a):yield
    @contextmanager
    def held(api,p,*a,**kw):
        yield {"path":p,"meta":expected}
    F={"canonical":lambda p:known[str(p).casefold()],"api_scope":lambda:None,"held_parents":parents,"held_identity":held};P={"path":pathlib.PureWindowsPath}
    from unittest.mock import patch
    with patch.dict(L["profile_root_search"].__globals__,{"selected_msvc_root":lambda *_:vc}):
     q=L["profile_root_search"](F,P,env,work,cwd,["/LIBPATH:"+str(ms)])
     self.assertEqual(q["status"],"ACTUAL_PROFILE_ROOT_SEARCH_HELD");self.assertEqual(q["heldSearchDirectoryCount"],8);self.assertEqual(len(q["heldRootRoles"]),7)
     self.assertEqual(L["profile_root_search"](F,P,{**env,"LIB":env["LIB"].replace(str(um).lower(),"")},work,cwd,[])["status"],"INPUT_ROOTS_REFUSED")
     swapped=";".join((str(ms),str(atl),str(um).lower(),str(ucrt).lower(),""))
     self.assertEqual(L["profile_root_search"](F,P,{**env,"LIB":swapped},work,cwd,[])["status"],"SEARCH_NAMES_REFUSED")
     @contextmanager
     def wrong(api,p,*a,**kw):yield {"path":p,"meta":{"bytes":1,"sha256":"a"*64}}
     self.assertEqual(L["profile_root_search"]({**F,"held_identity":wrong},P,env,work,cwd,[])["status"],"LINKER_IDENTITY_REFUSED")
     @contextmanager
     def missing(api,p,*a,**kw):
         if p!=linker:raise ValueError("private")
         yield {"path":p,"meta":expected}
     self.assertEqual(L["profile_root_search"]({**F,"held_identity":missing},P,env,work,cwd,[])["status"],"HELD_SCOPE_REFUSED")
 def test_exact_vs_locator_scope_and_profile_overrides(self):
    from contextlib import contextmanager,ExitStack
    from unittest.mock import patch
    import hashlib
    path=pathlib.Path;pf=path(r"C:\Program Files");pf86=path(r"C:\Program Files (x86)")
    vs=pf/"Microsoft Visual Studio"/"2026"/"Enterprise";vc=vs/"VC"/"Tools"/"MSVC"/L["VC_TOOLSET"]
    locator=pf86/"Microsoft Visual Studio"/"Installer"/"vswhere.exe";cfg=vs/"VC"/"Auxiliary"/"Build"/"Microsoft.VCToolsVersion.default.txt"
    config=(L["VC_TOOLSET"]+"\n").encode();sha=hashlib.sha256(config).hexdigest();events=[]
    def canonical(p):events.append(("canonical",p));return p
    @contextmanager
    def parents(api,paths):events.append(("parents",paths));yield
    @contextmanager
    def held(api,p,limit):
        events.append(("hold",p))
        yield {"meta":{"sha256":L["VSWHERE_SHA"] if p==locator else sha},"chunks":lambda:iter((config,))}
    F={"canonical":canonical,"held_parents":parents,"held_identity":held}
    env={"ProgramFiles":str(pf),"ProgramFiles(x86)":str(pf86)}
    g=L["selected_msvc_root"].__globals__
    with patch.dict(g,{"VC_CONFIG_SHA":sha}),patch.object(g["subprocess"],"check_output",return_value=(str(vs)+"\n").encode()) as query:
        with ExitStack() as stack:self.assertEqual(L["selected_msvc_root"](F,env,path(r"D:\owned"),stack,None),vc)
        self.assertEqual(query.call_args.kwargs["stderr"],g["subprocess"].DEVNULL)
    alien=path(r"D:\private\Microsoft Visual Studio\2026\Enterprise")
    before=len(events)
    with patch.dict(g,{"VC_CONFIG_SHA":sha}),patch.object(g["subprocess"],"check_output",return_value=str(alien).encode()):
        with ExitStack() as stack,self.assertRaises(ValueError):L["selected_msvc_root"](F,env,path(r"D:\owned"),stack,None)
    self.assertFalse(any(event[0]=="canonical" and event[1]==alien for event in events[before:]))
    def failed_locator(*args,**kw):
        self.assertEqual(kw["stderr"],g["subprocess"].DEVNULL)
        raise g["subprocess"].CalledProcessError(1,args[0],stderr=b"PRIVATE PATH")
    with patch.dict(g,{"VC_CONFIG_SHA":sha}),patch.object(g["subprocess"],"check_output",side_effect=failed_locator):
        # No raw subprocess stderr becomes a diagnostic output; outer route
        # accepts only a finite refusal stage and false byte identity.
        R=L["profile_root_search"]({**F,"api_scope":lambda:None},{},dict(env,LIB="C:\fake"),path(r"D:\owned"),str(path(r"D:\owned")/"fixture"),[])
        self.assertEqual(R,{"status":"LINKER_IDENTITY_REFUSED","exactLinkerBytesMatched":False,"heldRootRoles":[],"heldSearchDirectoryCount":0})
    self.assertEqual(L["profile_environment"]({"CARGO_PROFILE_RELEASE_LTO":"false","CARGO_PROFILE_RELEASE_CODEGEN_UNITS":"16","X":"1"}),{"X":"1"})
    with self.assertRaises(ValueError):L["profile_environment"]({"CARGO_PROFILE_RELEASE_DEBUG":"true"})
    self.assertFalse(L["valid_root_search"]({**L["empty_root_search"](),"exactLinkerBytesMatched":True}))
    self.assertFalse(L["valid_root_search"]({**L["empty_root_search"](),"status":"INPUT_ROOTS_REFUSED"}))
if __name__=="__main__":unittest.main()
