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
 def test_bounded_debug_profile_no_raw_fields(self):
    import copy
    roles=["DEBUG","ALT_DEFAULT","DEBUGGER_INTRINSIC","NATVIS_OTHER","ALT_PRODUCER","BREPRO"]
    profile={"debugCount":1,"breproCount":1,"altDefaultCount":1,"altProducerCount":1,"altOtherCount":0,"natvisCount":2,"unknownNatvisCount":1,"duplicateNatvisCount":0,"definitionAnchor":False,"orderedRoles":roles}
    row={"kind":"VALIDATION","frames":[{"role":"DEBUG_PRODUCT_PLAN","line":80}],"debugProfile":profile}
    self.assertTrue(F["valid_failure_projection"](row))
    for mutate in (lambda r:r.update(frames=None),lambda r:r.update(frames=[]),lambda r:r["debugProfile"].update(orderedRoles=["C:\\private"]),lambda r:r["debugProfile"].update(natvisCount=0),lambda r:r["debugProfile"].update(secret="raw"),lambda r:r["debugProfile"].update(debugCount=True)):
        bad=copy.deepcopy(row);mutate(bad);self.assertFalse(F["valid_failure_projection"](bad))
 def test_bounded_input_option_profile_only(self):
    import copy
    counts={r:dict.fromkeys(F["INPUT_OPTION_SHAPES"],0) for r in F["INPUT_OPTION_ROLES"]}
    counts["LIBPATH"]["CASE_VARIANT"]=1
    counts["DEF"]["UPPER"]=1
    counts["WHOLEARCHIVE"]["MISSING_COLON"]=1
    profile={"argumentCount":10,"roles":counts,"firstMalformed":{"ordinal":8,"role":"WHOLEARCHIVE","shape":"MISSING_COLON"}}
    row={"kind":"VALIDATION","frames":[{"role":"DEBUG_PRODUCT_PLAN","line":80}],"inputOptionProfile":profile}
    self.assertTrue(F["valid_failure_projection"](row))
    for mutate in (lambda r:r.update(frames=None),lambda r:r.update(frames=[]),lambda r:r["inputOptionProfile"].update(argumentCount=2),lambda r:r["inputOptionProfile"]["firstMalformed"].update(role="C:\\private"),lambda r:r["inputOptionProfile"]["firstMalformed"].update(ordinal=10),lambda r:r["inputOptionProfile"]["firstMalformed"].update(shape="CASE_VARIANT"),lambda r:r["inputOptionProfile"]["roles"]["LIBPATH"].update(BARE_EXISTING=1),lambda r:r["inputOptionProfile"]["roles"]["WHOLEARCHIVE"].update(MISSING_COLON=False),lambda r:r["inputOptionProfile"].update(raw="secret")):
        bad=copy.deepcopy(row);mutate(bad);self.assertFalse(F["valid_failure_projection"](bad))
 def test_real_input_option_failure_bound_envelope(self):
    import json
    D=runpy.run_path(str(HERE/"windows-0111-product-debug-plan.py"))
    env={"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"42","GITHUB_RUN_ATTEMPT":"1"}
    try:D["input_options"](["/libpath:C:\\private\\input","/WHOLEARCHIVE"])
    except ValueError as error:row=F["failure_envelope"](env,error)
    else:self.fail("bare unreviewed option admitted")
    self.assertTrue(F["valid_failure_envelope"](row,env))
    self.assertEqual(row["failure"]["inputOptionProfile"]["firstMalformed"],{"ordinal":1,"role":"WHOLEARCHIVE","shape":"MISSING_COLON"})
    encoded=json.dumps(row).encode("ascii")
    self.assertLess(len(encoded),2048)
    self.assertNotIn(b"private",encoded)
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
    prior_raw=(HERE/"windows-0111-root-linker-profile-actual-53017063224.json").read_bytes()
    self.assertEqual(hashlib.sha256(prior_raw).hexdigest(),"8e219c8e424bfbc13f7642209f6449a9a39b97314d56d7b88ded55aaa9306aca")
    prior=json.loads(prior_raw);prior_env={"RF_EXPECTED_RECIPE_SHA":prior["recipe"],"RF_EXPECTED_RECIPE_TREE":prior["tree"],"GITHUB_RUN_ID":str(prior["runId"]),"GITHUB_RUN_ATTEMPT":"1"}
    self.assertEqual(L["validate_row"](prior,prior_env),prior);self.assertEqual(prior["pdbAltPathOtherCount"],1);self.assertNotIn("pdbAltPathRoles",prior)

    meta={"role":"intrinsic.natvis","bytes":3,"sha256":"a"*64,"heldIdentitySha256":"b"*64}
    opts=L["project_options"](["/DEBUG","/NATVIS:C:\\toolchain\\intrinsic.natvis","/NATVIS:C:\\private\\other.natvis","/PDBALTPATH:%_PDB%","/PDBALTPATH:nsh_platform_windows.pdb","/PDBALTPATH:SECRET","/Brepro","/WHATEVER:SECRET","/MAP:C:\\private\\map"],{"/BREPRO"},lambda raw:meta if raw.endswith("intrinsic.natvis") else None)
    self.assertEqual(opts["optionClasses"],{"DEBUG_BARE":1,"NATVIS_EXACT_TOOLCHAIN":1,"NATVIS_OTHER":1,"OTHER":1})
    self.assertEqual(opts["natvisHeld"],[meta]);self.assertEqual((opts["pdbAltPathProducerCount"],opts["pdbAltPathOtherCount"],opts["breproCount"]),(1,2,1))
    self.assertEqual(opts["pdbAltPathRoles"],["RUST_DEFAULT_EXACT","PRODUCER_EXACT","OTHER"])
    self.assertNotIn("private",str(opts));self.assertNotIn("SECRET",str(opts))
    row={**old,**opts,"scope":L["PROFILE_SCOPE_V2"],"profile":L["PROFILE"],"unknownOptionCount":4,"expandedArgumentCount":9,"rootSearch":L["empty_root_search"](),"locatorEvidence":L["empty_locator_evidence"]()}
    self.assertEqual(L["validate_row"](row,old_env),row)
    # PDBALTPATH, unknown and Brepro are disjoint actual argv categories.
    # Even individually-valid counts cannot collectively exceed expanded argv.
    impossible={**row,"expandedArgumentCount":28,"pdbAltPathRoles":["RUST_DEFAULT_EXACT"]*31+["PRODUCER_EXACT"],"pdbAltPathOtherCount":31}
    with self.assertRaises(ValueError):L["validate_row"](impossible,old_env)
    with self.assertRaises(ValueError):L["validate_row"]({**row,"expandedArgumentCount":7},old_env)

    for delta in ({"unknownOptionCount":5},{"natvisHeld":[{**meta,"role":"SECRET"}]},{"responseParsed":False},{"profile":{**L["PROFILE"],"incremental":0}},{"probeRootLinkInvoked":True},{"pdbAltPathRoles":["PRIVATE"]},{"pdbAltPathProducerCount":0}):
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
    vs=pf/"Microsoft Visual Studio"/"18"/"Enterprise";vc=vs/"VC"/"Tools"/"MSVC"/L["VC_TOOLSET"]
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
        trace=L["empty_locator_evidence"]()
        with ExitStack() as stack:self.assertEqual(L["selected_msvc_root"](F,env,path(r"D:\owned"),stack,None,trace),vc)
        self.assertEqual(trace["stage"],"TOOLSET_ROOT");self.assertEqual(trace["vsRole"],"VS2026_ENTERPRISE_18")
        self.assertTrue(trace["toolsetVersionExact"]);self.assertEqual(trace["configSha256"],sha)
        self.assertEqual(query.call_args.kwargs["stderr"],g["subprocess"].DEVNULL)
    for alien in (path(r"D:\private\Microsoft Visual Studio\18\Enterprise"),pf/"Microsoft Visual Studio"/"2026"/"Enterprise",pf/"Microsoft Visual Studio"/"19"/"Enterprise",pf/"Microsoft Visual Studio"/"18"/"Community",pf86/"Microsoft Visual Studio"/"18"/"Enterprise",pf/"Microsoft Visual Studio"/"18"/".."/"18"/"Enterprise"):
        before=len(events);trace=L["empty_locator_evidence"]()
        with patch.dict(g,{"VC_CONFIG_SHA":sha}),patch.object(g["subprocess"],"check_output",return_value=str(alien).encode()):
            with ExitStack() as stack,self.assertRaises(ValueError):L["selected_msvc_root"](F,env,path(r"D:\owned"),stack,None,trace)
        self.assertEqual(trace["stage"],"VS_SHAPE");self.assertEqual(trace["vsRole"],"OTHER")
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
    refused={"status":"LINKER_IDENTITY_REFUSED","exactLinkerBytesMatched":False,"heldRootRoles":[],"heldSearchDirectoryCount":0}
    self.assertTrue(L["valid_locator_evidence"]({**L["empty_locator_evidence"](),"stage":"LOCATOR_PIN","locatorSha256":"b"*64},refused))
    self.assertFalse(L["valid_locator_evidence"]({**L["empty_locator_evidence"](),"stage":"PRIVATE"},refused))
    self.assertFalse(L["valid_locator_evidence"]({**L["empty_locator_evidence"](),"stage":"COMPLETE"},refused))
    self.assertFalse(L["valid_locator_evidence"]({**L["empty_locator_evidence"](),"stage":"INPUT_ROOTS"}, {**refused,"status":"INPUT_ROOTS_REFUSED","exactLinkerBytesMatched":True}))
if __name__=="__main__":unittest.main()
