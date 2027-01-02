"""Source-only managed-probe tests; never invoke Win32 or actual linker."""
import ast,copy,hashlib,json,inspect,pathlib,runpy,struct,unittest,unittest.mock
HERE=pathlib.Path(__file__).resolve().parent
LIVE_OWNER=runpy.run_path(str(HERE/"windows-0111-product-owned-link.py"))
# Isolated fixture-positive tests use the explicitly parked product gate.
O={**LIVE_OWNER,"APPROVED_PRODUCT_JOB_SHA256":None}
P=runpy.run_path(str(HERE/"windows-0111-product-managed-probe.py"))
class ManagedProbe(unittest.TestCase):
 def test_exact_fixture_only_active_and_no_raw_launcher(self):
    self.assertEqual(P["METADATA_POLICY_SHA256"],"7be94c92f1169381394302d0941182a2ca517a0b81cc0a563028427f77505ec7");self.assertEqual(P["sha"](P["canonical"](P["METADATA_MATERIAL"])),P["METADATA_POLICY_SHA256"])
    self.assertEqual(P["FIXTURE_POLICY_SHA256"],"1a7107844f76f4cb562637788d4a85f1144658b6b969bf1778968690908a729f")
    self.assertEqual(P["sha"](P["canonical"](P["FIXTURE_MATERIAL"])),P["FIXTURE_POLICY_SHA256"])
    self.assertIsNone(O["APPROVED_PRODUCT_JOB_SHA256"]);self.assertEqual(LIVE_OWNER["APPROVED_PRODUCT_JOB_SHA256"],O["sha"]((HERE/"windows-0111-product-controlled-material-proposal.json").read_bytes()[:-1]))
    self.assertNotIn("capture_owned",O);self.assertNotIn("_capture_owned",O)
    with unittest.mock.patch.object(O["C"],"WinDLL") as native:
        with self.assertRaisesRegex(ValueError,"exact hosted metadata/fixture role"):O["capture_probe_fixture"]({})
        with self.assertRaisesRegex(ValueError,"exact hosted metadata/fixture role"):P["observe_metadata"](O,{})
        with self.assertRaisesRegex(ValueError,"exact hosted metadata/fixture role"):P["run_fixture"](O,{},capture_owned=lambda *_:self.fail("actual capture"))
        native.assert_not_called()
 def test_exact_fixture_activation_admission_and_mutations(self):
    # The admitted recipe is synthetic; the exact source bytes/material checks
    # are real, no Win32, Git subprocess, locator or linker invocation.
    head="a"*40;tree="b"*40
    env={P["MODE"]:"fixture","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_WORKFLOW_REF":"blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_RUN_ID":"42","GITHUB_SHA":head,"RF_EXPECTED_RECIPE_SHA":head,"RF_EXPECTED_RECIPE_TREE":tree}
    material=P["FIXTURE_MATERIAL"];self.assertEqual(material["maxSeconds"],90);self.assertEqual(material["maxMembers"],3)
    self.assertEqual(material["gitExecutable"],O["exact_host_git_pin"]());self.assertEqual(material["imagePins"],P["historical_image_pins"]())
    def git(*args):
        if args==("rev-parse","HEAD"):return head
        if args==("rev-parse","HEAD^{tree}"):return tree
        return args[1].split(":rillframe-dist/",1)[1]
    def immutable(_git,kind,oid):return (HERE/oid).read_bytes() if kind=="blob" else b"synthetic"
    call=unittest.mock.Mock(return_value=git)
    owner={**O,"exact_git":call,"immutable_git_object":immutable}
    self.assertEqual(P["require"](owner,env,"fixture"),(material,{"recipeHead":head,"recipeTree":tree,"runId":42,"runAttempt":1}))
    call.assert_called_once_with(HERE.parent,env,material["gitExecutable"]);call.reset_mock()
    for role in ("off","metadata","invalid"):
        with self.assertRaises(ValueError):P["require"](owner,{**env,P["MODE"]:role},"fixture")
    self.assertEqual(P["require"](owner,{**env,P["MODE"]:"metadata"},"metadata")[0],P["METADATA_MATERIAL"]);call.reset_mock()
    for role in ("RF_PRODUCT_FULLPATH_REPLAY_0111","RF_STANDARD_USER_NATIVE_0111","RF_EXACT_SOURCE_FIRST_LAYOUT_0111","RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111"):
        with self.subTest(role=role),self.assertRaisesRegex(ValueError,"separate cheap role"):P["require"](owner,{**env,role:"true"},"fixture")
    for key,value in (("GITHUB_RUN_ATTEMPT","2"),("GITHUB_SHA","c"*40),("RF_EXPECTED_RECIPE_TREE","bad"),("GITHUB_WORKFLOW_REF","wrong"),("GITHUB_RUN_ID","0")):
        with self.subTest(key=key),self.assertRaises(ValueError):P["require"](owner,{**env,key:value},"fixture")
    with self.assertRaisesRegex(ValueError,"product job must stay parked"):P["require"]({**owner,"APPROVED_PRODUCT_JOB_SHA256":"1"*64},env,"fixture")
    globals_=P["require"].__globals__
    for key in ("FIXTURE_MATERIAL","FIXTURE_POLICY_SHA256"):
        with unittest.mock.patch.dict(globals_,{key:None}),self.assertRaisesRegex(ValueError,"DORMANT"):P["require"](owner,env,"fixture")
    for key,value in (("maxSeconds",91),("maxMembers",4),("fixtureObjectSha256","0"*64),("gitExecutable",{}),("imagePins",{})):
        with unittest.mock.patch.dict(globals_,{"FIXTURE_MATERIAL":{**material,key:value}}),self.assertRaisesRegex(ValueError,"DORMANT"):P["require"](owner,env,"fixture")
    call.assert_not_called()
 def test_direct_product_owner_rejects_any_mixed_probe_even_with_hypothetical_pin(self):
    policy={"schema":1,"scope":"EXACT_DORMANT_PRODUCT_LINK_JOB","recipe":"a"*40,"tree":"b"*40,"linker":{"bytes":1,"sha256":"a"*64},"gitExecutable":O["exact_host_git_pin"](),"imagePins":{"link.exe":{"bytes":1,"sha256":"a"*64,"signatureSha256":"b"*64}},"maxSeconds":10,"maxMembers":1,"controlledAuxiliaryAllowed":False,"releaseAuthorized":False}
    pin=O["sha"](O["body"]({k:v for k,v in policy.items() if k not in ("recipe","tree")}))
    env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":policy["recipe"],"RF_EXPECTED_RECIPE_SHA":policy["recipe"],"RF_EXPECTED_RECIPE_TREE":policy["tree"],"RF_PRODUCT_FULLPATH_REPLAY_0111":"true","RF_STANDARD_USER_NATIVE_0111":"true"}
    with unittest.mock.patch.dict(O["policy_gate"].__globals__,{"APPROVED_PRODUCT_JOB_SHA256":pin}),unittest.mock.patch.object(O["C"],"WinDLL") as native:
        self.assertEqual(O["policy_gate"](policy,env),policy)
        self.assertEqual(O["policy_gate"](policy,{**env,P["MODE"]:"off"}),policy)
        for mode in ("metadata","fixture","true","invalid"):
            mixed={**env,P["MODE"]:mode}
            with self.assertRaisesRegex(ValueError,"exclusive product role"):O["policy_gate"](policy,mixed)
            with self.assertRaisesRegex(ValueError,"exclusive product role"):O["capture_product_link"](*([policy,mixed,None,"bad"]+[None]*16))
        native.assert_not_called()
 def test_same_nested_job_body_no_natural_gate_weakened(self):
    # AST positions locate the same direct nested definition; hash its exact
    # lexical source, not version-dependent ast.dump serialization of fields.
    expected="9cc81595733f4f60948000585fa6628466cedc1f7057224abf87afccac9b15d4"
    src=inspect.getsource(O["_managed_entry"])
    def nested_source_sha(source):
        dispatcher=ast.parse(source).body[0]
        inner=[n for n in dispatcher.body if isinstance(n,ast.FunctionDef) and n.name=="capture_owned"]
        self.assertEqual(len(inner),1)
        segment=ast.get_source_segment(source,inner[0])
        self.assertIsNotNone(segment)
        return hashlib.sha256(segment.encode("utf-8")).hexdigest()
    # A version-specific serializer is deliberately unavailable here.
    with unittest.mock.patch.object(ast,"dump",side_effect=AssertionError("must not serialize AST")):
        self.assertEqual(nested_source_sha(src),expected)
        self.assertEqual(nested_source_sha(src.replace(' or mismatch.get("outputCallbackFailure") is True',"",1)),'45087616f9ede31d398eec9668b54dcb93e23b4d42c105b3f372c66e442985db')
        self.assertEqual(src.count("term(job,1)"),1)
        changed=src.replace("term(job,1)","term(job,0)")
        self.assertNotEqual(nested_source_sha(changed),expected)
    self.assertIn('return _capture_product_link(*args,capture_owned=capture_owned)',src);self.assertIn('return P["run_fixture"](globals(),*args,capture_owned=capture_owned)',src)
    self.assertEqual(src.count("fixture_controlled_completion("),1);self.assertNotIn("terminate_exact",src);self.assertNotIn("controlled_cleanup",src)
 def test_held_member_failure_only_witness(self):
    path=pathlib.PureWindowsPath(r"C:\MSVC\bin\link.exe")
    pin={"bytes":3,"sha256":"a"*64,"signatureSha256":"b"*64};held=(None,"c"*64,"a"*64)
    images={"link.exe":(path,held[1],pin)}
    root={"role":"ROOT","identitySha256":"d"*64,"imageSha256":"a"*64,"size":3}
    self.assertEqual(O["validate_member_image"](path,held,root,images),{**root,"signatureSha256":"b"*64})
    for candidate,held_,row,check in ((path.with_name("vctip.exe"),held,{**root,"role":"TOOLSET_SIBLING"},"namePinned"),
        (path.with_name("private-user-secret.exe"),held,{**root,"role":"OTHER_OWNED_IMAGE"},"namePinned"),
        (pathlib.PureWindowsPath(r"C:\elsewhere\link.exe"),held,root,"pathMatches"),
        (path,(None,"e"*64,"a"*64),root,"heldIdentityMatches"),
        (path,held,{**root,"imageSha256":"f"*64},"imageShaMatches"),
        (path,held,{**root,"size":4},"sizeMatches")):
        sink={}
        with self.subTest(check=check,candidate=candidate),self.assertRaisesRegex(ValueError,"unknown product member image"):O["validate_member_image"](candidate,held_,row,images,sink)
        self.assertFalse(sink["member"]["checks"][check])
        self.assertEqual(sink["member"]["role"],row["role"])
        self.assertEqual(sink["member"]["identitySha256"],row["identitySha256"])
        self.assertEqual(sink["member"]["imageSha256"],row["imageSha256"])
        if "private-user-secret" in candidate.name:
            self.assertIsNone(sink["member"]["publicBasename"]);self.assertNotIn(b"private-user-secret",P["canonical"](sink))
        self.assertNotIn(str(candidate).encode(),P["canonical"](sink))
        sink["cleanup"]="OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED"
        receipt=P["mismatch_receipt"](O,sink,ValueError("unknown product member image"))
        self.assertFalse(receipt["naturalComplete"]);self.assertFalse(receipt["imageAdmissionAuthorized"])
        self.assertLessEqual(len(P["canonical"](receipt)),2048)
        sink["cleanup"]="OWNED_FAILURE_CLEANUP_UNVERIFIED"
        receipt=P["mismatch_receipt"](O,sink,ValueError("product owned cleanup unverified"))
        self.assertEqual(receipt["cleanup"],"OWNED_FAILURE_CLEANUP_UNVERIFIED")
        with self.assertRaises(ValueError):P["mismatch_receipt"](O,sink,ValueError("unknown product member image"))
        with self.assertRaises(ValueError):O["validate_member_image"](candidate,held_,row,images)
        sink["member"]["publicBasename"]="private-user-secret.exe"
        with self.assertRaises(ValueError):P["mismatch_receipt"](O,sink,ValueError("product owned cleanup unverified"))
    with self.assertRaises(ValueError):P["mismatch_receipt"](O,{"member":{}},ValueError("unknown product member image"))
 def test_run_fixture_publishes_only_sanitized_nonpass_diagnostic(self):
    import tempfile
    from contextlib import contextmanager
    material=P["FIXTURE_MATERIAL"];ident={"runId":42,"recipeHead":"a"*40,"recipeTree":"b"*40,"runAttempt":1}
    with tempfile.TemporaryDirectory(prefix="rf-member-diagnostic-pure-") as tmp:
        work=pathlib.Path(tmp).resolve();linker=work/"link.exe";observed=work/"private-unknown-tool.exe"
        @contextmanager
        def held(*args):yield (None,"a"*64,P["sha"](P["fixture_object"]()))
        api=type("Synthetic",(),{"held":staticmethod(held)})()
        captured=[]
        def reject(*args,mismatch,**controls):
            with self.assertRaisesRegex(ValueError,"unknown product member image"):
                O["validate_member_image"](observed,(None,"b"*64,"c"*64),{"role":"OTHER_OWNED_IMAGE","identitySha256":"d"*64,"imageSha256":"c"*64,"size":4},{},mismatch)
            mismatch["cleanup"]="OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED"
            raise ValueError("unknown product member image")
        @contextmanager
        def console_held(*args):
            signed=json.loads((HERE/P["CONHOST_SIGNED"]).read_bytes())
            yield work/"conhost.exe",material["systemConsole"]["heldIdentitySha256"],signed["signature"]
        replacements={"require":lambda *_:(material,ident),"source_deps":lambda *_:({"api_scope":lambda:api,"canonical":lambda p:p},{},{},{}),"held_system_console":console_held,
                      "locate_linker":lambda *_:linker,"create_work":lambda *_:work,"hold_images":lambda *_:({},{}),
                      "publish":lambda _owner,_work,row,_env:captured.append(row)}
        with unittest.mock.patch.dict(P["run_fixture"].__globals__,replacements):
            with self.assertRaisesRegex(ValueError,"managed natural fixture NONPASS"):P["run_fixture"](O,{},capture_owned=reject)
        self.assertEqual(len(captured),1);row=captured[0];self.assertEqual(row["status"],"NONPASS");self.assertEqual(row["failureClass"],"UNKNOWN_MEMBER_IMAGE")
        self.assertTrue(all(row[k] is False for k in P["NEGATIVE"]));self.assertFalse(row["actualNaturalComplete"]);self.assertFalse(row["failedOwnedCleanupAuthority"])
        self.assertFalse(row["heldMemberMismatch"]["naturalComplete"]);self.assertFalse(row["heldMemberMismatch"]["imageAdmissionAuthorized"])
        raw=P["canonical"](row);self.assertNotIn(b"private-unknown-tool",raw);self.assertNotIn(str(work).encode(),raw)
        self.assertFalse(any(k in row for k in ("job","members","outputs","generatedObject","memberScope")))
 def test_conhost_metadata_exact_prior_and_signature_scope(self):
    material=P["METADATA_MATERIAL"];pin=P["conhost_evidence"](material)
    self.assertEqual(pin,{"role":"SYSTEM32_CONHOST","bytes":1015808,"sha256":"baba49309239d69742d8c7508d21ae2141761b4c194049e42b31c27259b5eb6b"})
    for key,value in (("priorRoleReceiptSha256","0"*64),("mismatchReceiptSha256","0"*64),("conhost",{**pin,"bytes":1})):
        with self.assertRaises(ValueError):P["conhost_evidence"]({**material,key:value})
    chain={"derSha256":["a"*64],"trustedRoot":True,"chainErrorStatus":0,"policyError":0,"providerError":0,"policyApiSuccess":True,"elementErrors":[[0,0,0]]}
    sig={"status":"OBSERVED","winVerifyTrustStatus":0,"subjectMode":"embedded","wholeChainRevocationRequested":True,"noUI":True,"signer":chain,"timestamps":[],"catalog":None}
    H=O["load_exact"]("windows-0111-native-host-preflight.py",O["DEPENDENCIES"]["windows-0111-native-host-preflight.py"])
    self.assertTrue(P["valid_console_signature"](sig,H))
    catalog={"sha256":"b"*64,"memberHashSha256":"c"*64,"memberTag":"C"*64,"firstCatalogOnly":True}
    self.assertTrue(P["valid_console_signature"]({**sig,"subjectMode":"catalog","catalog":catalog},H))
    for bad in ({**sig,"noUI":False},{**sig,"wholeChainRevocationRequested":False},{**sig,"signer":{**chain,"trustedRoot":False}},{**sig,"subjectMode":"catalog","catalog":{**catalog,"memberTag":"bad"}}):
        self.assertFalse(P["valid_console_signature"](bad,H))
 def test_conhost_metadata_held_route_no_spawn_catalog_fallback_and_nonpass(self):
    from contextlib import contextmanager
    material=P["METADATA_MATERIAL"];pin=material["conhost"]
    ident={"runId":42,"recipeHead":"a"*40,"recipeTree":"b"*40,"runAttempt":1}
    system=pathlib.Path(r"C:\Windows\System32");path=system/"conhost.exe"
    chain={"derSha256":["a"*64],"trustedRoot":True,"chainErrorStatus":0,"policyError":0,"providerError":0,"policyApiSuccess":True,"elementErrors":[[0,0,0]]}
    sig={"status":"OBSERVED","winVerifyTrustStatus":0,"subjectMode":"embedded","wholeChainRevocationRequested":True,"noUI":True,"signer":chain,"timestamps":[],"catalog":None}
    H=O["load_exact"]("windows-0111-native-host-preflight.py",O["DEPENDENCIES"]["windows-0111-native-host-preflight.py"])
    W=O["load_exact"]("windows-0111-held-signature-observation.py",O["DEPENDENCIES"]["windows-0111-held-signature-observation.py"])
    cat={"sha256":"b"*64,"memberHashSha256":"c"*64,"memberTag":"C"*64,"firstCatalogOnly":True}
    for mode in ("embedded","catalog","wrong-backing","wrong-bytes","wrong-role","untrusted","close-failure"):
        with self.subTest(mode=mode):
            events=[];captured=[]
            @contextmanager
            def parents(*args):yield
            @contextmanager
            def directory(*args):yield {"handle":1}
            @contextmanager
            def held(p,flag):
                self.assertEqual((p,flag),(path,False));events.append("hold")
                yield 2,"d"*64,("0"*64 if mode=="wrong-bytes" else pin["sha256"])
                if mode=="close-failure":raise ValueError("synthetic hold close failure")
                events.append("file-close")
            def final(handle,buf,_size,flag):
                self.assertEqual(flag,2);buf.value=r"\Device\HarddiskVolume1\Windows\System32"+(r"\conhost.exe" if handle==2 and mode!="wrong-backing" else r"\wrong.exe" if handle==2 else "");return len(buf.value)
            api=unittest.mock.Mock()
            api.system_root.return_value=pathlib.Path(r"C:\Windows\SysWOW64") if mode=="wrong-role" else system
            api.held.side_effect=held;api.file_identity.return_value=(1,2,3,pin["bytes"]);api.final.side_effect=final
            F={"api_scope":lambda:api,"canonical":lambda p:p,"held_parents":parents,"held_identity":directory}
            trust=unittest.mock.Mock()
            trust.verify.return_value={"winVerifyTrustStatus":W["NOSIG"]} if mode=="catalog" else {**sig,"noUI":False} if mode=="untrusted" else sig
            trust.catalog.return_value={**sig,"subjectMode":"catalog","catalog":cat}
            WR={**W,"APIs":lambda:trust};HR={**H,"signature_projection":lambda x:x}
            replacements={"require":lambda *_:(material,ident),"source_deps":lambda *_:(F,{},WR,HR),"create_work":lambda *_:system,
                          "publish":lambda _owner,_work,row,_env:captured.append(row),"locate_linker":lambda *_:self.fail("locator must not run")}
            with unittest.mock.patch.dict(P["observe_metadata"].__globals__,replacements),unittest.mock.patch.object(P["subprocess"],"check_output",side_effect=AssertionError("no process")) as spawn:
                if mode in ("embedded","catalog"):P["observe_metadata"](O,{})
                else:
                    with self.assertRaisesRegex(ValueError,"metadata NONPASS"):P["observe_metadata"](O,{})
                spawn.assert_not_called()
            self.assertEqual(len(captured),1);row=captured[0]
            self.assertTrue(all(row[k] is False for k in (*P["NEGATIVE"],"consoleExecuted","jobCreated","linkerExecuted","imageAdmissionAuthorized")))
            if mode in ("embedded","catalog"):
                self.assertEqual(row["status"],"OBSERVED_REVIEW_REQUIRED");self.assertTrue(row["heldCloseVerified"])
                self.assertTrue(row["systemRoleVerified"]);self.assertTrue(row["nativeBackingVerified"])
                self.assertEqual(row["signature"]["subjectMode"],mode);self.assertEqual(events[-1],"file-close")
                self.assertEqual(trust.catalog.call_count,int(mode=="catalog"))
            else:
                self.assertEqual(row["status"],"NONPASS");self.assertFalse(row["heldCloseVerified"]);self.assertNotIn("signature",row)
                if mode in ("wrong-backing","wrong-bytes","wrong-role"):trust.verify.assert_not_called()
            self.assertNotIn(str(path).encode(),P["canonical"](row))
 def test_exact_signed_system_console_fixture_roles_and_optional_vctip(self):
    material=P["FIXTURE_MATERIAL"];console=P["signed_console_evidence"](O,material)
    self.assertEqual(console["signatureSha256"],"f818f7740f0c7e55147147091a3f27318e8deeac898410a68f75b1b384f3cf58")
    for key,value in (("metadataReceiptSha256","0"*64),("heldIdentitySha256","1"*64),("signatureSha256","2"*64),("bytes",1)):
        with self.assertRaises(ValueError):P["signed_console_evidence"](O,{**material,"systemConsole":{**console,key:value}})
    pins=material["imagePins"]
    def member(role,pin,token):return {"role":role,"identitySha256":token*64,"imageSha256":pin["sha256"],"size":pin["bytes"],"signatureSha256":pin["signatureSha256"],"exitCode":0,"newObserved":True}
    root=member("ROOT",pins["link.exe"],"a");con=member("SYSTEM32_CONHOST",console,"b");vctip=member("TOOLSET_SIBLING",pins["vctip.exe"],"c")
    result={"rootIdentitySha256":"a"*64,"jobTotal":2}
    proof=P["natural_member_scope"](result,[root,con],pins,console);self.assertTrue(proof["consoleObserved"]);self.assertFalse(proof["vctipObserved"]);self.assertFalse(proof["actualProductLifecycleVerified"])
    self.assertTrue(P["natural_member_scope"]({**result,"jobTotal":3},[root,con,vctip],pins,console)["vctipObserved"])
    for rows in ([root,vctip],[root,con,{**con,"identitySha256":"e"*64}],[root,con,{**con,"role":"OTHER_OWNED_IMAGE"}],[root,{**con,"imageSha256":"f"*64}]):
        with self.assertRaises(ValueError):P["natural_member_scope"]({**result,"jobTotal":len(rows)},rows,pins,console)
    path=pathlib.PureWindowsPath(r"C:\Windows\System32\conhost.exe");held=(None,console["heldIdentitySha256"],console["sha256"])
    images={"conhost.exe":(path,held[1],{k:console[k] for k in ("bytes","sha256","signatureSha256")})}
    row={"role":"OTHER_OWNED_IMAGE","identitySha256":"b"*64,"imageSha256":console["sha256"],"size":console["bytes"]}
    self.assertEqual(O["validate_member_image"](path,held,row,images,fixture_console=True)["role"],"SYSTEM32_CONHOST")
    self.assertEqual(O["validate_member_image"](path,held,row,images)["role"],"OTHER_OWNED_IMAGE")
    for wrong in (pathlib.PureWindowsPath(r"C:\temp\conhost.exe"),path.with_name("unknown.exe")):
        with self.assertRaises(ValueError):O["validate_member_image"](wrong,held,row,images,fixture_console=True)
    with self.assertRaises(ValueError):O["validate_member_image"](path,held,{**row,"role":"ROOT"},images,fixture_console=True)
 def test_fixture_console_pin_drift_precedes_capture_and_roles_unique(self):
    import tempfile
    from contextlib import contextmanager
    material=P["FIXTURE_MATERIAL"];console=material["systemConsole"]
    signed=json.loads((HERE/P["CONHOST_SIGNED"]).read_bytes())
    ident={"runId":42,"recipeHead":"a"*40,"recipeTree":"b"*40,"runAttempt":1}
    for mode in ("held-identity","signature"):
        with self.subTest(mode=mode),tempfile.TemporaryDirectory(prefix="rf-console-pin-pure-") as tmp:
            work=pathlib.Path(tmp).resolve();captured=[]
            @contextmanager
            def held_console(*args):
                sig=signed["signature"] if mode=="held-identity" else {**signed["signature"],"noUI":False}
                yield work/"conhost.exe","0"*64 if mode=="held-identity" else console["heldIdentitySha256"],sig
            api=object()
            replacements={"require":lambda *_:(material,ident),"source_deps":lambda *_:({"api_scope":lambda:api,"canonical":lambda p:p},{},{},{}),
                          "locate_linker":lambda *_:work/"link.exe","create_work":lambda *_:work,"hold_images":lambda *_:({},{}),"held_system_console":held_console,
                          "publish":lambda _owner,_work,row,_env:captured.append(row)}
            launch=unittest.mock.Mock(side_effect=AssertionError("must not launch"))
            with unittest.mock.patch.dict(P["run_fixture"].__globals__,replacements):
                with self.assertRaisesRegex(ValueError,"managed natural fixture NONPASS"):P["run_fixture"](O,{},capture_owned=launch)
            launch.assert_not_called();self.assertEqual(captured[0]["stage"],"held-input-and-images");self.assertFalse(captured[0]["actualNaturalComplete"])
    seen=set()
    for role in ("ROOT","SYSTEM32_CONHOST","TOOLSET_SIBLING"):
        O["fixture_role_once"](seen,role)
        with self.assertRaises(ValueError):O["fixture_role_once"](seen,role)
    with self.assertRaises(ValueError):O["fixture_role_once"](seen,"OTHER_OWNED_IMAGE")
 def test_deadline_snapshot_roles_missing_active_and_event_gaps(self):
    import tempfile
    L=O["Lifetime"];key=O["KEY"]
    with tempfile.TemporaryDirectory(prefix="rf-deadline-pure-") as tmp:
        work=pathlib.Path(tmp);(work/"fixture.dll").write_bytes(b"1");(work/"fixture.map").write_bytes(b"");(work/"fixture_entry.obj").write_bytes(b"x")
        outputs=O["fixture_output_states"](work);self.assertEqual(outputs["dll"],{"state":"NONEMPTY","bytes":1});self.assertEqual(outputs["map"],{"state":"EMPTY","bytes":0})
        for rows,events,states,counts in (
            ({11:{"role":"ROOT"},12:{"role":"SYSTEM32_CONHOST"}},[(6,11),(6,12),(7,11)],{11:("EXITED",0),12:("ACTIVE",None)},(2,1)),
            ({11:{"role":"ROOT"},12:{"role":"SYSTEM32_CONHOST"},13:{"role":"TOOLSET_SIBLING"}},[(6,11),(6,12),(6,13),(7,11),(7,12)],{11:("EXITED",0),12:("EXITED",0),13:("ACTIVE",None)},(3,1)),
            ({11:{"role":"ROOT"}},[(6,11),(6,12)],{11:("ACTIVE",None)},(2,2)),
            ({11:{"role":"ROOT"}},[],{11:("UNAVAILABLE",None)},(1,1))):
            life=L(11,3)
            for msg,pid in events:life.event(key,msg,pid)
            handles={pid:pid for pid in rows}
            snap=O["fixture_deadline_snapshot"](life,rows,handles,lambda p:states[p],lambda:counts,[False,True],(23,0),outputs,90001,True)
            self.assertEqual(snap["recognizedCount"],len(rows));self.assertEqual(snap["rootExitState"],states[11][0])
            self.assertEqual(snap["eventLedger"]["unrecognizedNewCount"],len(life.new-set(rows)))
            self.assertEqual(snap["roles"]["TOOLSET_SIBLING"]["observed"],13 in rows)
            receipt=P["deadline_receipt"]({"deadline":snap,"cleanup":"OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED"},ValueError("product root deadline"))
            self.assertFalse(receipt["naturalComplete"]);self.assertFalse(receipt["imageAdmissionAuthorized"])
            self.assertNotIn(str(work).encode(),P["canonical"](receipt))
            self.assertNotIn(b'"pid"',P["canonical"](receipt))
            unverified=P["deadline_receipt"]({"deadline":snap,"cleanup":"OWNED_FAILURE_CLEANUP_UNVERIFIED"},ValueError("product owned cleanup unverified"))
            self.assertFalse(unverified["naturalComplete"])
            with self.assertRaises(ValueError):P["deadline_receipt"]({"deadline":snap,"cleanup":"OWNED_FAILURE_CLEANUP_UNVERIFIED"},ValueError("product root deadline"))
            with self.assertRaises(ValueError):P["deadline_receipt"]({"deadline":{**snap,"recognizedCount":9},"cleanup":"OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED"},ValueError("product root deadline"))
        # An unavailable current accounting/handle status remains unknown.
        def unavailable(*_):raise ValueError("synthetic inaccessible")
        snap=O["fixture_deadline_snapshot"](L(11,3),{11:{"role":"ROOT"}},{11:11},unavailable,unavailable,[False,False],(0,0),outputs,90003,False)
        self.assertEqual(snap["accounting"],{"total":None,"active":None});self.assertEqual(snap["rootExitState"],"UNAVAILABLE")
        self.assertFalse(P["deadline_receipt"]({"deadline":snap,"cleanup":"OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED"},ValueError("product root deadline"))["naturalComplete"])
 def test_deadline_nonpass_route_publishes_only_precleanup_status(self):
    import tempfile
    from contextlib import contextmanager
    material=P["FIXTURE_MATERIAL"];signed=json.loads((HERE/P["CONHOST_SIGNED"]).read_bytes());ident={"runId":42,"recipeHead":"a"*40,"recipeTree":"b"*40,"runAttempt":1}
    with tempfile.TemporaryDirectory(prefix="rf-deadline-route-pure-") as tmp:
        work=pathlib.Path(tmp).resolve()
        @contextmanager
        def held(*args):yield None,"a"*64,P["sha"](P["fixture_object"]())
        @contextmanager
        def console(*args):yield work/"conhost.exe",material["systemConsole"]["heldIdentitySha256"],signed["signature"]
        api=type("Synthetic",(),{"held":staticmethod(held)})();captured=[]
        def deadline(*args,mismatch,**controls):
            life=O["Lifetime"](11,3)
            for msg,pid in ((6,11),(6,12),(7,11),(7,12),(4,0)):life.event(O["KEY"],msg,pid)
            rows={11:{"role":"ROOT"},12:{"role":"SYSTEM32_CONHOST"}}
            mismatch["deadline"]=O["fixture_deadline_snapshot"](life,rows,{11:11,12:12},lambda _:("EXITED",0),lambda:(2,0),[False,True],(23,0),O["fixture_output_states"](work),90001,True)
            mismatch["cleanup"]="OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED"
            raise ValueError("product root deadline")
        replacements={"require":lambda *_:(material,ident),"source_deps":lambda *_:({"api_scope":lambda:api,"canonical":lambda p:p},{},{},{}),"held_system_console":console,
                      "locate_linker":lambda *_:work/"link.exe","create_work":lambda *_:work,"hold_images":lambda *_:({},{}),"publish":lambda _o,_w,row,_e:captured.append(row)}
        with unittest.mock.patch.dict(P["run_fixture"].__globals__,replacements):
            with self.assertRaisesRegex(ValueError,"managed natural fixture NONPASS"):P["run_fixture"](O,{},capture_owned=deadline)
        self.assertEqual(len(captured),1);row=captured[0];self.assertEqual(row["failureClass"],"NATURAL_DRAIN_DEADLINE");self.assertEqual(row["status"],"NONPASS")
        self.assertTrue(all(row[k] is False for k in (*P["NEGATIVE"],"actualNaturalComplete","failedOwnedCleanupAuthority")))
        diag=row["deadlineDiagnostic"];self.assertFalse(diag["naturalComplete"]);self.assertFalse(diag["imageAdmissionAuthorized"])
        self.assertTrue(diag["preCleanup"]["eventLedger"]["zeroObserved"]);self.assertFalse(diag["preCleanup"]["stdout"]["eof"])
        self.assertEqual(diag["preCleanup"]["accounting"]["active"],0)
        self.assertFalse(any(k in row for k in ("job","members","outputs","generatedObject","memberScope","heldMemberMismatch")))
        self.assertNotIn(str(work).encode(),P["canonical"](row))
    src=inspect.getsource(O["_managed_entry"]);self.assertLess(src.index("fixture_deadline_snapshot"),src.index("term(job,1)"))
 def test_controlled_auxiliary_exact_only_and_failures(self):
    import time
    life_cls=O["Lifetime"];key=O["KEY"];path=pathlib.PureWindowsPath(r"C:\MSVC\bin\vctip.exe");pin={"bytes":3,"sha256":"a"*64,"signatureSha256":"b"*64};held=(None,"c"*64,"a"*64)
    observed={"role":"TOOLSET_SIBLING","identitySha256":"d"*64,"imageSha256":"a"*64,"size":3}
    original={11:{"role":"ROOT"},12:{"role":"SYSTEM32_CONHOST"},13:{**observed,"signatureSha256":"b"*64}}
    for mode in ("ok","event8","wrong_role","wrong_handle","wrong_identity","wrong_signature","wrong_backing","eof","active","exit","gap","output_before","output_after","signal_failure","drain_gap","close_failure"):
        with self.subTest(mode=mode):
            life=life_cls(11,3)
            for msg,pid in ((6,11),(6,12),(6,13),(7,11),(7,12)):life.event(key,msg,pid)
            rows=copy.deepcopy(original);members={11:101,12:102,13:103};states={101:("EXITED",0),102:("EXITED",0),103:("ACTIVE",None),104:("ACTIVE",None)}
            if mode=="wrong_role":rows[13]["role"]="OTHER_OWNED_IMAGE"
            if mode=="exit":states[102]=("EXITED",1)
            if mode=="gap":life.exits.remove(12)
            eof=[False,True] if mode=="eof" else [True,True]
            active=[3,2 if mode=="active" else 1];sig=(path,held[1],pin);images={"vctip.exe":sig}
            observer=unittest.mock.Mock();observer.material={13:(path.with_name("other.exe") if mode=="wrong_backing" else path,held)}
            observer.open.return_value=0 if mode=="wrong_handle" else 104
            observer.observe.return_value=observed
            observer.birth.side_effect=lambda h,p:2 if mode=="wrong_identity" and h==104 else 1
            marks=[];output=unittest.mock.Mock(side_effect=[{"x":1},{"x":2}] if mode=="output_before" else [{"x":1},{"x":1},{"x":2}] if mode=="output_after" else [{"x":1}]*3)
            def signal(handle,code):
                self.assertEqual((handle,code),(104,O["CONTROLLED_EXIT"]))
                if mode=="signal_failure":return False
                states[103]=states[104]=("EXITED",code);active[1]=0
                if mode!="drain_gap":
                    life.event(key,8 if mode=="event8" else 7,13,controlled=marks[-1]);life.event(key,4,0)
                else:active[0]=4
                return True
            observer.terminate_exact.side_effect=signal
            close=unittest.mock.Mock(side_effect=ValueError("close failed") if mode=="close_failure" else None)
            fn=O["fixture_controlled_completion"]
            args=(13,life,rows,members,observer,images,states.__getitem__,lambda:tuple(active),eof,b"",lambda:None,lambda:True,marks.append,output,lambda:() if mode=="wrong_signature" else sig,close,time.monotonic()+10)
            if mode in ("ok","event8"):
                codes,proof=fn(*args);self.assertEqual(codes,{11:0,12:0,13:O["CONTROLLED_EXIT"]});self.assertEqual(proof["preOutput"],proof["postOutput"]);self.assertTrue(proof["terminationHandleRebound"]);observer.terminate_exact.assert_called_once_with(104,O["CONTROLLED_EXIT"]);close.assert_called_once_with(104)
                with self.assertRaises(ValueError):life.finish(3,0,{11:0,12:0,13:O["CONTROLLED_EXIT"]})
            else:
                with self.assertRaises(ValueError):fn(*args)
                if mode not in ("signal_failure","drain_gap","output_after","close_failure"):observer.terminate_exact.assert_not_called()
            if mode=="wrong_handle":close.assert_not_called()
    # Abnormal event remains inadmissible for any other or ordinary production member.
    for controlled in (None,12):
        life=life_cls(11,3);life.event(key,6,13)
        with self.assertRaises(ValueError):life.event(key,8,13,controlled=controlled)

 def test_controlled_deadline_and_distinct_receipt(self):
    mat=P["FIXTURE_MATERIAL"];self.assertTrue(P["require_controlled_deadline"](mat,42))
    for altered,run in (({**mat,"controlledDeadlineSha256":"0"*64},42),(mat,52986315059)):
        with self.assertRaises(ValueError):P["require_controlled_deadline"](altered,run)
    pins=mat["imagePins"];console=mat["systemConsole"]
    rows=[]
    for i,(role,pin) in enumerate((("ROOT",pins["link.exe"]),("SYSTEM32_CONHOST",console),("TOOLSET_SIBLING",pins["vctip.exe"]))):
        rows.append({"role":role,"identitySha256":str(i+1)*64,"imageSha256":pin["sha256"],"size":pin["bytes"],"signatureSha256":pin["signatureSha256"],"exitCode":0 if i<2 else O["CONTROLLED_EXIT"],"newObserved":True})
    res={"jobTotal":3,"jobActive":0,"rootIdentitySha256":rows[0]["identitySha256"],"assignedBeforeResume":True,"naturalDrain":False,"forcedTermination":True,"controlledAuxiliaryDrain":True,"allLifetimeMembersObserved":True}
    out={"dll":{"bytes":1,"sha256":"a"*64},"map":{"bytes":2,"sha256":"b"*64}}
    proof={"identitySha256":rows[2]["identitySha256"],"signalExitCode":O["CONTROLLED_EXIT"],"preJobTotal":3,"preJobActive":1,"postJobTotal":3,"postJobActive":0,"terminationHandleRebound":True,"exitEventObserved":True,"zeroObserved":True,"preOutput":out,"postOutput":copy.deepcopy(out)}
    res["controlledAuxiliaryProof"]=proof
    scope=P["controlled_member_scope"](O,res,rows,pins,console);self.assertEqual(scope["scope"],"CONTROLLED_TINY_ROOT_CONSOLE_AND_EXACT_VCTIP");self.assertFalse(scope["actualProductLifecycleVerified"])
    with self.assertRaises(ValueError):P["natural_member_scope"](res,rows,pins,console)
    for key,val in (("identitySha256","e"*64),("signalExitCode",0),("preJobActive",2),("terminationHandleRebound",False),("exitEventObserved",False),("zeroObserved",False),("postOutput",{})):
        with self.assertRaises(ValueError):P["controlled_member_scope"](O,{**res,"controlledAuxiliaryProof":{**proof,key:val}},rows,pins,console)
    for key in ("naturalDrain","forcedTermination","controlledAuxiliaryDrain","allLifetimeMembersObserved"):
        with self.assertRaises(ValueError):P["controlled_member_scope"](O,{**res,key:not res[key]},rows,pins,console)

 def test_controlled_fixture_publication_not_natural_and_output_drift_rejected(self):
    import tempfile
    from contextlib import contextmanager
    mat=P["FIXTURE_MATERIAL"];pins=mat["imagePins"];console=mat["systemConsole"]
    signed=json.loads((HERE/P["CONHOST_SIGNED"]).read_bytes());ident={"runId":42,"recipeHead":"a"*40,"recipeTree":"b"*40,"runAttempt":1}
    members=[{"role":role,"identitySha256":str(i+1)*64,"imageSha256":pin["sha256"],"size":pin["bytes"],"signatureSha256":pin["signatureSha256"],"exitCode":0 if i<2 else O["CONTROLLED_EXIT"],"newObserved":True} for i,(role,pin) in enumerate((("ROOT",pins["link.exe"]),("SYSTEM32_CONHOST",console),("TOOLSET_SIBLING",pins["vctip.exe"])))]
    for drift in (False,True):
      with self.subTest(drift=drift),tempfile.TemporaryDirectory(prefix="rf-fixture-controlled-publication-") as tmp:
        work=pathlib.Path(tmp).resolve();captured=[];path=work/"vctip.exe";fakepins={"vctip.exe":(path,"c"*64,pins["vctip.exe"])}
        @contextmanager
        def held(p,*args):
            yield p,"a"*64,P["sha"](p.read_bytes())
        @contextmanager
        def held_console(*args):yield work/"conhost.exe",console["heldIdentitySha256"],signed["signature"]
        api=type("Synthetic",(),{"held":staticmethod(held),"file_identity":staticmethod(lambda p,_:(0,0,0,p.stat().st_size))})()
        def capture(*args,mismatch,fixture_output,fixture_signature):
            (work/"fixture.dll").write_bytes(b"mock-dll");(work/"fixture.map").write_bytes(b"mock-map")
            self.assertEqual(fixture_signature(),fakepins["vctip.exe"]);pre=fixture_output();self.assertEqual(fixture_output(),pre)
            proof={"identitySha256":members[2]["identitySha256"],"signalExitCode":O["CONTROLLED_EXIT"],"preJobTotal":3,"preJobActive":1,"postJobTotal":3,"postJobActive":0,"terminationHandleRebound":True,"exitEventObserved":True,"zeroObserved":True,"preOutput":pre,"postOutput":copy.deepcopy(pre)}
            if drift:(work/"fixture.map").write_bytes(b"mock-modified")
            return {"jobTotal":3,"jobActive":0,"rootIdentitySha256":members[0]["identitySha256"],"rootExitCode":0,"assignedBeforeResume":True,"naturalDrain":False,"forcedTermination":True,"controlledAuxiliaryDrain":True,"allLifetimeMembersObserved":True,"stdoutEof":True,"stderrEof":True,"controlledAuxiliaryProof":proof},b"",b"",members
        fmt=unittest.mock.Mock()
        synthetic_O={**O,"load_exact":lambda *_:{"verify_fixture_link_outputs":fmt}}
        replacements={"require":lambda *_:(mat,ident),"source_deps":lambda *_:({"api_scope":lambda:api,"canonical":lambda p:p},{},{},{}),"held_system_console":held_console,
                      "locate_linker":lambda *_:work/"link.exe","create_work":lambda *_:work,"hold_images":lambda *_:({},dict(fakepins)),"publish":lambda _o,_w,row,_e:captured.append(row)}
        with unittest.mock.patch.dict(P["run_fixture"].__globals__,replacements):
            if drift:
                with self.assertRaisesRegex(ValueError,"managed natural fixture NONPASS"):P["run_fixture"](synthetic_O,{},capture_owned=capture)
            else:P["run_fixture"](synthetic_O,{},capture_owned=capture)
        self.assertEqual(len(captured),1);row=captured[0];self.assertFalse(row["actualNaturalComplete"]);self.assertTrue(all(row[k] is False for k in P["NEGATIVE"]))
        self.assertEqual(row["actualControlledAuxiliaryComplete"],not drift)
        self.assertEqual(row["status"],"NONPASS" if drift else "ACTUAL_CONTROLLED_AUXILIARY_TINY_REVIEW_REQUIRED")
        if not drift:self.assertEqual(row["outputs"],row["job"]["controlledAuxiliaryProof"]["preOutput"]);self.assertFalse(row["memberScope"]["actualProductLifecycleVerified"])
        else:self.assertNotIn("job",row);self.assertNotIn("outputs",row)
        self.assertNotIn(str(work).encode(),P["canonical"](row))

 def test_fixed_no_entry_fixture_and_map_contract(self):
    raw=P["fixture_object"]();self.assertEqual(raw,P["fixture_object"]())
    machine,sections,stamp,symbol_at,num_syms,opt,flags=struct.unpack_from("<HHIIIHH",raw)
    self.assertEqual((machine,sections,stamp,num_syms,opt,flags),(0x8664,1,0,1,0,0))
    self.assertEqual(symbol_at,76);self.assertEqual(raw[60],0xc3);self.assertEqual(raw[94+4:],b"rf_fixture_entry\x00")
    args=P["fixture_args"](pathlib.Path("synthetic"))
    self.assertEqual(args[:7],["/DLL","/NOENTRY","/NODEFAULTLIB","/MACHINE:X64","/INCREMENTAL:NO","/EXPORT:rf_fixture_entry","/VERBOSE:LIB"])
    self.assertTrue(args[-1].endswith("fixture_entry.obj"))
    hist=P["tiny_reference"]();self.assertEqual(hist["linker"]["sha256"],"5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276")
    pins=P["historical_image_pins"]();self.assertEqual(pins["link.exe"]["signatureSha256"],"bbcdb87d89ee70d405a1d27651f4e37ee3429412e65423d585d048d4e071a09c");self.assertEqual(pins["vctip.exe"]["signatureSha256"],"6924ceb7bf428a0c0a6eb018c13f5e6010ecbfa72fa59deb9a5d7ebf9c6ac895")
 def test_root_only_is_not_vctip_observation_and_publish_guard_is_durable(self):
    pins=P["historical_image_pins"]()
    def member(role,name,token):
        x=pins[name];return {"role":role,"identitySha256":token*64,"imageSha256":x["sha256"],"size":x["bytes"],"signatureSha256":x["signatureSha256"],"exitCode":0,"newObserved":True}
    root=member("ROOT","link.exe","1");vctip=member("TOOLSET_SIBLING","vctip.exe","2")
    only=P["natural_member_scope"]({"jobTotal":1,"rootIdentitySha256":"1"*64},[root],pins)
    self.assertFalse(only["vctipObserved"]);self.assertEqual(only["scope"],"NATURAL_TINY_ROOT_ONLY_NO_SIBLING_OBSERVED")
    both=P["natural_member_scope"]({"jobTotal":2,"rootIdentitySha256":"1"*64},[root,vctip],pins)
    self.assertTrue(both["vctipObserved"]);self.assertFalse(both["actualProductLifecycleVerified"])
    with self.assertRaises(ValueError):P["natural_member_scope"]({"jobTotal":2,"rootIdentitySha256":"1"*64},[root,{**vctip,"imageSha256":"0"*64}],pins)
    src=inspect.getsource(P["publish"]);self.assertLess(src.index('F["canonical"](Path(env["GITHUB_OUTPUT"]))'),src.index('C["save"]'))
    self.assertLess(src.index('C["save"]'),src.index('C["workflow_output"]'));self.assertIn('path.read_bytes()==raw',src)
    self.assertIn("GITHUB_WORKFLOW_REF",inspect.getsource(P["require"]))
 def test_finite_unknown_and_residual_diagnostics_and_cheap_workflow(self):
    self.assertEqual(P["failure_class"](ValueError("product root deadline")),"NATURAL_DRAIN_DEADLINE")
    self.assertEqual(P["failure_class"](ValueError("unknown product member image")),"UNKNOWN_MEMBER_IMAGE")
    self.assertEqual(P["failure_class"](ValueError("private arbitrary details")),"EXACT_PROBE_STAGE_NONPASS")
    w=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
    self.assertIn("observe_0111_managed_probe:",w)
    self.assertIn("default: 'off'",w)
    self.assertEqual(w.count("&& inputs.observe_0111_managed_probe == 'off'"),1)
    managed_setup_roles="(inputs.observe_0111_managed_probe == 'off' || inputs.observe_0111_managed_probe == 'linker-env' || inputs.observe_0111_managed_probe == 'debug-pdb' || inputs.observe_0111_managed_probe == 'product-argv' || inputs.observe_0111_managed_probe == 'libtest-manifest' || inputs.observe_0111_managed_probe == 'libtest-manifest-marker-observation')"
    self.assertEqual(w.count(managed_setup_roles),2)
    for heading in ("- uses: actions-rust-lang/setup-rust-toolchain@a188e68d0fd2bd36ad51dccb2b07ba6e75105f30", "- name: Use exact compiler"):
        step=w.split(heading,1)[1].split("\n      - ",1)[0]
        self.assertEqual(step.count(managed_setup_roles),1)
    step=w.split("- name: Separate exact cheap product managed linker probe",1)[1].split("- name: Upload only sanitized cheap managed linker probe",1)[0]
    self.assertIn("run: python -I -S -B rillframe-dist/windows-0111-product-managed-probe.py",step)
    self.assertNotIn("cargo",step.lower())
    artifact=w.split("- name: Upload only sanitized cheap managed linker probe",1)[1].split("      - uses:",1)[0]
    self.assertIn("/probe.json",artifact);self.assertIn("steps.managed_probe.outputs.managed_probe_ready == 'true'",artifact)
    self.assertNotIn("fixture.dll",artifact);self.assertNotIn("fixture.map",artifact)
 def test_independently_reviewed_metadata_prior_binding(self):
    row={"schema":1,"scope":"EXACT_LINK_VCTIP_IMAGE_METADATA_ONLY","recipeHead":"a"*40,"recipeTree":"b"*40,"runId":77,"runAttempt":1,"status":"OBSERVED_REVIEW_REQUIRED","images":{"link.exe":{},"vctip.exe":{}},"toolsetVersion":"synthetic","linker":{},"matchesHistorical":True,"toolsetLocatorExecuted":True,"linkerExecuted":False,**dict.fromkeys(P["NEGATIVE"],False)}
    raw=P["canonical"](row);material={"basisSha256":P["sha"](raw),"imagePins":row["images"],"toolsetVersion":row["toolsetVersion"],"linker":row["linker"]}
    self.assertEqual(P["validate_prior_metadata"](raw,material,88),row)
    with self.assertRaises(ValueError):P["validate_prior_metadata"](raw,material,77)
    with self.assertRaises(ValueError):P["validate_prior_metadata"](raw+b"\n",material,88)
    bad=dict(row,rightsApproved=True);badraw=P["canonical"](bad)
    with self.assertRaises(ValueError):P["validate_prior_metadata"](badraw,{**material,"basisSha256":P["sha"](badraw)},88)
if __name__=="__main__":unittest.main()
