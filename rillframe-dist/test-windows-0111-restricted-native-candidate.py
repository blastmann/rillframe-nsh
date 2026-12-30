import ast,copy,runpy,unittest,threading,subprocess,sys
from contextlib import contextmanager
from pathlib import Path,PureWindowsPath
from unittest.mock import Mock

HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
RESTRICT=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
class CandidateSource(unittest.TestCase):
    def token(self,kind=1,identity="a"):
        return {"identitySha256":identity*64,"effectiveStateSha256":"b"*64,"tokenType":kind,"restricted":True,"adminEnabled":False,"soleBuiltinUsersRestrictingSid":True,"dangerousPrivilegesAbsent":sorted(RESTRICT["PRIVILEGES"])}
    def test_actual_child_token_id_and_effective_state(self):
        parent=self.token();imp=self.token(2,"c");child=self.token(1,"d")
        self.assertEqual(M["check_child_token"](parent,imp,child,RESTRICT),"d"*64)
        for key,val in (("effectiveStateSha256","f"*64),("tokenType",2),("restricted",False),("adminEnabled",True),("soleBuiltinUsersRestrictingSid",False),("dangerousPrivilegesAbsent",[])):
            bad=dict(child,**{key:val})
            with self.assertRaises((ValueError,RuntimeError,RESTRICT["Stop"])):M["check_child_token"](parent,imp,bad,RESTRICT)
    def test_same_token_access_and_parent_roles(self):
        roles=["runtime-file","runtime-directory","windows-directory","candidate-file","candidate-directory","candidate-ancestor-0"]
        rows=[{"role":r,"heldIdentitySha256":"a"*64,"impersonationIdentitySha256":"b"*64,"securityDescriptorSha256":"c"*64,"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":1179817,"readOnlyCandidate":True} for r in roles]
        self.assertEqual(set(M["check_held_rows"](rows,roles,"b"*64,RESTRICT["mapped_readonly"])),set(roles))
        for key,value in (("maximumAllowedMappedAccess",1179823),("impersonationIdentitySha256","f"*64),("accessStatus",False),("readOnlyCandidate",False),("heldIdentitySha256","bad")):
            bad=copy.deepcopy(rows);bad[-1][key]=value
            with self.assertRaises(ValueError):M["check_held_rows"](bad,roles,"b"*64,RESTRICT["mapped_readonly"])
        with self.assertRaises(ValueError):M["check_held_rows"](rows[:-1],roles,"b"*64,RESTRICT["mapped_readonly"])
    def module(self):
        claim={"candidatePath":r"C:\scratch\restricted-candidate\nsh_platform_windows.dll","candidateSha256":"a"*64,"candidateIdentitySha256":"b"*64,"runtimePath":r"C:\Windows\System32\vcruntime140_1.dll","runtimeSha256":"c"*64,"runtimeIdentitySha256":"d"*64,"childTokenIdentitySha256":"e"*64}
        observed={**claim,"moduleHandle":123,"runtimeHandle":456,"candidateDirectoryCollision":False,"defaultSearchSystem32Only":True,"activationContextUnredirected":True}
        return claim,observed
    def test_module_path_token_and_handle_negatives(self):
        claim,observed=self.module();self.assertEqual(M["check_module"](claim,observed),123)
        for key,value in (("moduleHandle",0),("moduleHandle",True),("runtimeHandle",123),("runtimePath",r"C:\Python\vcruntime140_1.dll"),("candidatePath",r"C:\other.dll"),("childTokenIdentitySha256","f"*64),("candidateDirectoryCollision",True),("defaultSearchSystem32Only",False),("activationContextUnredirected",False)):
            with self.assertRaises(ValueError):M["check_module"](claim,dict(observed,**{key:value}))
        wrong=dict(claim,runtimePath=r"C:\Python\vcruntime140_1.dll")
        with self.assertRaises(ValueError):M["check_module"](wrong,dict(observed,runtimePath=wrong["runtimePath"]))
    def test_capability_not_hardware_claim(self):
        observed={"actualWindowsSession":True,"actualNativeWindowCapability":True,"actualD3dCapability":True,"driverKind":"warp"}
        self.assertFalse(M["require_fixture_capability"]("test-desktop-host-r3.py",observed)["physicalGpuAcceptance"])
        for key in ("actualWindowsSession","actualNativeWindowCapability","actualD3dCapability"):
            with self.assertRaises(ValueError):M["require_fixture_capability"]("test-desktop-host-r3.py",dict(observed,**{key:False}))
    def test_environment_exact_no_ambient_credentials(self):
        root=PureWindowsPath(r"C:\Windows");profile=PureWindowsPath(r"C:\scratch\profile");tmp=PureWindowsPath(r"C:\scratch\tmp")
        env={"SystemRoot":str(root),"WINDIR":str(root),"PATH":str(root/"System32"),"USERPROFILE":str(profile),"TEMP":str(tmp),"TMP":str(tmp),"PYTHONNOUSERSITE":"1"}
        M["check_environment"](env,root,profile,tmp)
        for bad in (dict(env,PATH="C:\\ambient"),dict(env,SECRET_TOKEN="x"),dict(env,TEMP=str(profile))):
            with self.assertRaises(ValueError):M["check_environment"](bad,root,profile,tmp)
    def test_exact_hosted_context_is_not_ambient_environment(self):
        root=PureWindowsPath(r"C:\Windows");profile=PureWindowsPath(r"C:\scratch\profile");tmp=PureWindowsPath(r"C:\scratch\tmp")
        paths={"SystemRoot":str(root),"WINDIR":str(root),"PATH":str(root/"System32"),"USERPROFILE":str(profile),"TEMP":str(tmp),"TMP":str(tmp),"PYTHONNOUSERSITE":"1"}
        owner={k:"owner-"+k for k in M["HOSTED_KEYS"]};env={**paths,**owner}
        M["check_environment"](env,root,profile,tmp,hosted_identity=owner)
        for bad in (dict(env,GITHUB_RUN_ID="other"),dict(env,GH_TOKEN="secret"),dict(env,github_sha=owner["GITHUB_SHA"]),{k:v for k,v in env.items() if k!="GITHUB_REF"}):
            with self.assertRaises(ValueError):M["check_environment"](bad,root,profile,tmp,hosted_identity=owner)
        with self.assertRaises(ValueError):M["check_environment"](env,root,profile,tmp)
        with self.assertRaises(ValueError):M["check_environment"](env,root,profile,tmp,hosted_identity={**owner,"GH_TOKEN":"secret"})
    def test_hard_refusal_before_any_api_callback_or_import(self):
        mock=Mock(side_effect=AssertionError("must not invoke"));claim,obs=self.module()
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
            with M["hold_fresh_access"](None,None,mock,None):pass
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
            with M["launch_suspended"](None,None,None,None,None,None,None,None,mock,None,None,None):pass
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
            with M["prospective_suspended_scope"](None,None,None,None,None,None,None,None,None):pass
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
            M["run_foreign_with_verified_handle"]("test-desktop-embed.py",None,None,mock,claim,obs,None)
        mock.assert_not_called()
    def test_fixture_module_seam_and_owned_resume(self):
        tree=ast.parse((HERE/"windows-0111-restricted-native-candidate.py").read_text(encoding="utf8"))
        calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call)]
        self.assertEqual(sum(isinstance(n.func,ast.Name) and n.func.id=="resume" for n in calls),1)
        capture=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="capture_own_restricted_child")
        self.assertEqual(ast.unparse(capture.body[0]),"require_admission()")
        self.assertFalse(any(isinstance(n.func,ast.Attribute) and n.func.attr in ("ResumeThread","CreateProcess") for n in calls))
        for name in M["CASES"]:
            tree=ast.parse((HERE/name).read_text(encoding="utf8"))
            main=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="main")
            self.assertEqual([a.arg for a in main.args.kwonlyargs],["verified_module","argv"])
            branch=next(n for n in main.body if isinstance(n,ast.If))
            self.assertEqual(ast.unparse(branch.test),"verified_module is None")
            self.assertIn("CDLL",ast.unparse(branch.body[1] if len(branch.body)>1 else branch.body[0]))
            self.assertNotIn("CDLL",ast.unparse(branch.orelse[0]))
    def claim(self):
        c,obs=self.module();claim={**c,"schema":1,"nonce":"1"*32,"recipeHead":"2"*40,"recipeTree":"3"*40,"runId":123,"case":"test-desktop-host-r3.py","childPid":456,"childCreation":"789","childEffectiveStateSha256":"f"*64,"parentPid":123,"parentCreation":"456","parentImageSha256":"f"*64,"bundlePath":r"C:\scratch\generic\bundle.nshc","bundleSha256":"9"*64,"bundleIdentitySha256":"8"*64,"proofs":{n:"7"*64 for n in M["REQUIRED_PROOFS"]},"sourcePins":{n:"6"*64 for n in M["SOURCE_NAMES"]}}
        policy=[{"path":c[n+"Path"],"sha256":c[n+"Sha256"],"identitySha256":c[n+"IdentitySha256"],"role":n} for n in ("candidate","runtime")]
        claim["modulePolicy"]=policy;claim["modulePolicySha256"]=M["sha"](M["canonical_json"](policy))
        return claim
    def test_one_nonce_exact_child_parent_and_policy(self):
        claim=self.claim();raw=M["canonical_json"](claim)
        self.assertEqual(M["validate_claim"](raw,claim["nonce"]),claim)
        with self.assertRaises(ValueError):M["validate_claim"](raw,"0"*32)
        with self.assertRaises(ValueError):M["validate_claim"](raw+b"\n",claim["nonce"])
        for k,v in (("childPid",True),("recipeTree","bad"),("modulePolicySha256","0"*64),("proofs",{"ownerAdmission":"1"*64}),("parentPid",claim["childPid"])):
            with self.assertRaises(ValueError):M["validate_claim"](M["canonical_json"](dict(claim,**{k:v})),claim["nonce"])
        token={"identitySha256":claim["childTokenIdentitySha256"],"effectiveStateSha256":claim["childEffectiveStateSha256"]}
        M["verify_child_identity"](claim,claim["childPid"],claim["childCreation"],token)
        with self.assertRaises(ValueError):M["verify_child_identity"](claim,123,claim["childCreation"],token)
        with self.assertRaises(ValueError):M["verify_child_identity"](claim,claim["childPid"],claim["childCreation"],dict(token,identitySha256="0"*64))
        M["verify_control_parent"](claim,claim["parentPid"],claim["childPid"],claim["parentCreation"],claim["parentImageSha256"])
        for bad in ((999,claim["childPid"],claim["parentCreation"],claim["parentImageSha256"]),(claim["parentPid"],999,claim["parentCreation"],claim["parentImageSha256"]),(claim["parentPid"],claim["childPid"],"999",claim["parentImageSha256"])):
            with self.assertRaises(ValueError):M["verify_control_parent"](claim,*bad)
        M["validate_claim"](raw,claim["nonce"],consume=True)
        with self.assertRaisesRegex(ValueError,"already consumed"):M["validate_claim"](raw,claim["nonce"],consume=True)
        M["USED_NONCES"].clear()
    def test_exact_43_plus_symbol_no_import_relaxation(self):
        old=tuple("lib"+str(i)+".dll" for i in range(42))
        row={"sha256":"a"*64,"machine":"AMD64","exports":list(M["EXPECTED_EXPORTS"]),"imports":sorted((*old,"vcruntime140_1.dll")),"delayImports":[],"runtimeImportedSymbols":["__CxxFrameHandler4"],"importObservation":{"required":True,"missingR4":[],"extraR4":["vcruntime140_1.dll"],"delayed":[]}}
        M["check_import_observation"](row,"a"*64,old)
        for k,v in (("imports",sorted((*old,"unknown.dll"))),("runtimeImportedSymbols",["wrong"]),("delayImports",["user.dll"]),("machine","i386")):
            with self.assertRaises(ValueError):M["check_import_observation"](dict(row,**{k:v}),"a"*64,old)
    def test_exact_child_exit_capture_and_no_extra_process(self):
        claim=self.claim();job={"rootExitCode":0,"jobTotalProcesses":1,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False}
        receipt={"schema":1,"nonce":claim["nonce"],"case":claim["case"],"claimSha256":M["sha"](M["canonical_json"](claim)),"pid":claim["childPid"],"creation":claim["childCreation"],"childTokenIdentitySha256":claim["childTokenIdentitySha256"],"candidateSha256":claim["candidateSha256"],"runtimeSha256":claim["runtimeSha256"],"fixtureBundleSha256":claim["bundleSha256"],"actualMappedModulesSha256":"a"*64,"marker":M["MARKERS"][claim["case"]],"foreignAbiPass":True,"sourceRustTestsExecuted":False,"hardwareAcceptance":False,"driverKind":"unknown","actualHiddenD3dReadback":True}
        raw=M["canonical_json"](receipt)
        self.assertEqual(M["verify_capture"](raw,b"",claim,job)["status"],"CANDIDATE_FOREIGN_RESULT_PENDING_CALLER")
        for key,val in (("rootExitCode",1),("jobTotalProcesses",2),("jobActiveProcesses",1),("stdoutEof",False),("stderrEof",False),("naturalDrain",False),("forcedTermination",True)):
            with self.assertRaises(ValueError):M["verify_capture"](raw,b"",claim,dict(job,**{key:val}))
        for key,val in (("nonce","0"*32),("candidateSha256","0"*64),("marker","wrong"),("childTokenIdentitySha256","0"*64),("hardwareAcceptance",True),("actualHiddenD3dReadback",False)):
            with self.assertRaises(ValueError):M["verify_capture"](M["canonical_json"](dict(receipt,**{key:val})),b"",claim,job)
        with self.assertRaises(ValueError):M["verify_capture"](raw,b"unexpected stderr",claim,job)
        with self.assertRaises(ValueError):M["verify_capture"](raw+b"extra",b"",claim,job)
    def test_direct_imports_no_python_runtime_or_ambient_alias(self):
        system=PureWindowsPath(r"C:\Windows\System32")
        names=["vcruntime140.dll","vcruntime140_1.dll","api-ms-win-core-x.dll"]
        actual={str(system/n).casefold():i+1 for i,n in enumerate(names[:2])}
        policy={p:{"role":"runtime" if p.endswith("_1.dll") else "approved-system-module"} for p in actual}
        M["check_direct_import_paths"](names,actual,policy,system,complete=True)
        ambient=r"c:\python\vcruntime140.dll";bad=dict(actual,**{ambient:3})
        with self.assertRaises(ValueError):M["check_direct_import_paths"](names,bad,dict(policy,**{ambient:{"role":"approved-host-module"}}),system,complete=False)
        missing=dict(actual);missing.pop(next(iter(missing)))
        with self.assertRaises(ValueError):M["check_direct_import_paths"](names,missing,policy,system,complete=True)
    def test_owned_stage_and_data_acl_not_candidate_parent(self):
        root=PureWindowsPath(r"C:\work");candidate=root/"restricted-candidate"/"nsh_platform_windows.dll";case="test-desktop-host-r3.py";cwd=root/"restricted-abi-test-desktop-host-r3"
        M["check_owned_scope"](candidate,cwd,cwd/"profile",cwd/"temp",case)
        for profile,temp in ((root/"profile",cwd/"temp"),(cwd/"profile",candidate.parent)):
            with self.assertRaises(ValueError):M["check_owned_scope"](candidate,cwd,profile,temp,case)
        access={"accessCheckApiSuccess":True,"accessStatus":True,"securityDescriptorSha256":"a"*64,"maximumAllowedMappedAccess":0x1200af}
        M["check_data_access"](access)
        for mask in (0x1200a9,0x1f01ff):
            with self.assertRaises(ValueError):M["check_data_access"](dict(access,maximumAllowedMappedAccess=mask))
    def test_live_scope_linear_resume_no_caller_dict_or_foreign_scope(self):
        claim=self.claim()
        # Source/mock only: register a test object in the private registry, not
        # through public launch. Production mint occurs after actual Win32 checks.
        scope=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        foreign=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        verify=Mock();resume=Mock(return_value=1)
        row={"mode":"foreign","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],
             "childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],
             "candidateIdentitySha256":claim["candidateIdentitySha256"],"runtimeIdentitySha256":claim["runtimeIdentitySha256"],"runtimeSha256":claim["runtimeSha256"],
             "writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread(),"recheck":verify,"resume":resume}
        M["_LIVE_SCOPES"][scope]=row
        try:
            for x,c in (({"actualChildSuspended":True},claim),(foreign,claim),(None,claim),(scope,dict(claim,nonce="0"*32)),(scope,dict(claim,childPid=999)),(scope,dict(claim,runtimeIdentitySha256="0"*64))):
                with self.assertRaises(ValueError):
                    with M["_capture_lease"](x,c):pass
            verify.assert_not_called();resume.assert_not_called()
            with M["_capture_lease"](scope,claim) as active:
                self.assertIs(active,row);self.assertTrue(row["captureActive"])
            self.assertFalse(row["captureActive"])
            self.assertTrue(row["resumed"]);verify.assert_called_once();resume.assert_called_once()
            with self.assertRaises(ValueError):
                with M["_capture_lease"](scope,claim):pass
            verify.assert_called_once();resume.assert_called_once()
        finally:M["_LIVE_SCOPES"].pop(scope,None)
        with self.assertRaises(ValueError):
                with M["_capture_lease"](scope,claim):pass
        verify.assert_called_once();resume.assert_called_once()
    def test_live_scope_recheck_failure_is_consumed_without_resume(self):
        claim=self.claim();scope=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        verify=Mock(side_effect=ValueError("actual process/thread/Job changed"));resume=Mock(return_value=1)
        row={"mode":"foreign","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],
             "childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],
             "candidateIdentitySha256":claim["candidateIdentitySha256"],"runtimeIdentitySha256":claim["runtimeIdentitySha256"],"runtimeSha256":claim["runtimeSha256"],
             "writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread(),"recheck":verify,"resume":resume}
        M["_LIVE_SCOPES"][scope]=row
        try:
            with self.assertRaisesRegex(ValueError,"actual process/thread/Job"):
                with M["_capture_lease"](scope,claim):pass
            self.assertTrue(row["resumed"]);verify.assert_called_once();resume.assert_not_called()
            with self.assertRaises(ValueError):
                with M["_capture_lease"](scope,claim):pass
            verify.assert_called_once();resume.assert_not_called()
        finally:M["_LIVE_SCOPES"].pop(scope,None)
    def test_resume_binds_immutable_claim_before_actual_recheck(self):
        claim=self.claim();raw=M["canonical_json"](claim);scope=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        def recheck():claim["candidateSha256"]="0"*64
        resume=Mock(return_value=1)
        row={"mode":"foreign","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],
             "childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],
             "candidateIdentitySha256":claim["candidateIdentitySha256"],"runtimeIdentitySha256":claim["runtimeIdentitySha256"],"runtimeSha256":claim["runtimeSha256"],
             "writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread(),"recheck":recheck,"resume":resume}
        M["_LIVE_SCOPES"][scope]=row
        try:
            with M["_capture_lease"](scope,claim):
                self.assertEqual(row["claimRaw"],raw);self.assertNotEqual(M["canonical_json"](claim),raw)
        finally:M["_LIVE_SCOPES"].pop(scope,None)
    def test_concurrent_close_refused_before_unwind_and_failure_cleanup(self):
        claim=self.claim();scope=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        verify=Mock();resume=Mock(return_value=1);cleanup=Mock()
        row={"mode":"foreign","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],
             "childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],
             "candidateIdentitySha256":claim["candidateIdentitySha256"],"runtimeIdentitySha256":claim["runtimeIdentitySha256"],"runtimeSha256":claim["runtimeSha256"],
             "writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread(),"recheck":verify,"resume":resume}
        @contextmanager
        def mocked_owned_inner():
            M["_LIVE_SCOPES"][scope]=row
            try:yield scope
            finally:
                self.assertFalse(row["captureActive"])
                self.assertTrue(row["closing"])
                cleanup();M["_LIVE_SCOPES"].pop(scope,None)
        inner=M["_OwnerBoundContext"](mocked_owned_inner());outer_cleanup=Mock()
        @contextmanager
        def mocked_held_stage():
            with inner as child:
                try:yield child
                finally:outer_cleanup()
        ctx=M["_OwnerBoundContext"](mocked_held_stage())
        self.assertIs(ctx.__enter__(),scope)
        errors=[]
        def foreign_capture():
            try:
                with M["_capture_lease"](scope,claim):errors.append("unexpected capture")
            except ValueError:errors.append("foreign capture refused")
        t=threading.Thread(target=foreign_capture);t.start();t.join(2)
        self.assertFalse(t.is_alive());self.assertEqual(errors,["foreign capture refused"])
        verify.assert_not_called();resume.assert_not_called();cleanup.assert_not_called()
        def foreign_close():
            try:ctx.__exit__(None,None,None);errors.append("unexpected close")
            except ValueError:errors.append("foreign close refused")
        with self.assertRaisesRegex(ValueError,"mock capture failure"):
            with M["_capture_lease"](scope,claim):
                t=threading.Thread(target=foreign_close);t.start();t.join(2)
                self.assertFalse(t.is_alive());self.assertEqual(errors[-1],"foreign close refused")
                with self.assertRaisesRegex(ValueError,"capture lease active"):ctx.__exit__(None,None,None)
                self.assertTrue(row["captureActive"]);self.assertFalse(row["closing"])
                with self.assertRaisesRegex(ValueError,"capture lease active"):inner.__exit__(None,None,None)
                cleanup.assert_not_called();outer_cleanup.assert_not_called();self.assertIn(scope,M["_LIVE_SCOPES"])
                raise ValueError("mock capture failure")
        self.assertFalse(row["captureActive"]);verify.assert_called_once();resume.assert_called_once()
        ctx.__exit__(None,None,None);cleanup.assert_called_once();outer_cleanup.assert_called_once()
        self.assertNotIn(scope,M["_LIVE_SCOPES"])
        with self.assertRaises(ValueError):ctx.__exit__(None,None,None)
        cleanup.assert_called_once()
    def _run_reentrant_close_callbacks(self):
        claim=self.claim();scope=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        inner_cleanup=Mock();outer_cleanup=Mock();events=[]
        row={"mode":"foreign","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],
             "childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],
             "candidateIdentitySha256":claim["candidateIdentitySha256"],"runtimeIdentitySha256":claim["runtimeIdentitySha256"],"runtimeSha256":claim["runtimeSha256"],
             "writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread()}
        @contextmanager
        def owned_inner():
            M["_LIVE_SCOPES"][scope]=row
            try:yield scope
            finally:
                self.assertFalse(row["captureActive"]);self.assertTrue(row["closing"])
                inner_cleanup();M["_LIVE_SCOPES"].pop(scope,None)
        inner=M["_OwnerBoundContext"](owned_inner())
        @contextmanager
        def held_stage():
            with inner as c:
                try:yield c
                finally:outer_cleanup()
        outer=M["_OwnerBoundContext"](held_stage())
        def callback(label):
            self.assertTrue(row["captureActive"]);self.assertTrue(row["resumed"])
            for context in (outer,inner):
                with self.assertRaisesRegex(ValueError,"capture lease active"):
                    context.__exit__(None,None,None)
            with self.assertRaises(ValueError):
                with M["_capture_lease"](scope,claim):pass
            self.assertFalse(row["closing"]);inner_cleanup.assert_not_called();outer_cleanup.assert_not_called()
            events.append(label)
        row["recheck"]=lambda:callback("recheck")
        def resume():
            callback("resume");return 1
        row["resume"]=resume
        self.assertIs(outer.__enter__(),scope)
        with M["_capture_lease"](scope,claim):
            self.assertEqual(events,["recheck","resume"]);self.assertTrue(row["captureActive"])
        self.assertFalse(row["captureActive"])
        outer.__exit__(None,None,None)
        inner_cleanup.assert_called_once();outer_cleanup.assert_called_once()
        self.assertNotIn(scope,M["_LIVE_SCOPES"])
    def test_same_owner_reentrant_close_during_recheck_and_resume_bounded(self):
        # A regression of the non-reentrant lock deadlock must fail the test
        # promptly rather than hang the entire source suite.
        result=subprocess.run([sys.executable,"-B",str(Path(__file__).resolve()),"--reentrant-close-probe"],capture_output=True,timeout=5)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),b"REENTRANT_CLOSE_CALLBACKS_PASS")
    def test_capture_no_external_writer_arguments_and_launcher_mint(self):
        tree=ast.parse((HERE/"windows-0111-restricted-native-candidate.py").read_text(encoding="utf8"))
        capture=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="capture_own_restricted_child")
        self.assertEqual([x.arg for x in capture.args.args],["scope","claim"])
        self.assertEqual([x.arg for x in capture.args.kwonlyargs],["timeout"])
        self.assertEqual(ast.unparse(capture.body[0]),"require_admission()")
        launch=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="launch_suspended")
        text=ast.unparse(launch)
        for token in ("GetProcessId", "GetThreadId","GetProcessIdOfThread","GetThreadTimes","IsProcessInJob","QueryInformationJobObject","actual suspended child token changed","_LiveRestrictedChild(_SCOPE_MINT)"):
            self.assertIn(token,text)
    def test_loader_and_capture_actual_entries_hardblocked(self):
        for method,args,kw in (("child_bootstrap",(None,),{}),("actual_child_loader",(None,None,None,None),{}),("run_one_candidate",(None,)*8,{}),("capture_own_restricted_child",(None,None),{})):
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M[method](*args,**kw)
if __name__=="__main__":
    if sys.argv[1:]==["--reentrant-close-probe"]:
        CandidateSource()._run_reentrant_close_callbacks()
        print("REENTRANT_CLOSE_CALLBACKS_PASS")
    else:unittest.main()
