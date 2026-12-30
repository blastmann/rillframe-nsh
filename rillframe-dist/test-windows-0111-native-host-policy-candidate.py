import copy,json,os,runpy,threading,unittest
from unittest.mock import Mock,patch
from contextlib import contextmanager
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name("windows-0111-native-host-policy-candidate.py")))
class Tests(unittest.TestCase):
    def setUp(self):
        self.proposal=P["project"]()
        self.raw=(Path(__file__).parent/"windows-0111-native-owner-policy-proposal.json").read_bytes()
        self.rows=[{**{k:r[k] for k in ("base","relative","sha256","size","signatureSha256","accessMask")},"identitySha256":"a"*64,"mappedBackingVerified":True} for r in self.proposal["staticModulePins"] if r["historicalOrdinaryMapped"]]
    def test_exact_retained_projection(self):
        self.assertEqual(P["validate_proposal"](self.raw),self.proposal)
        self.assertEqual(len(self.proposal["staticModulePins"]),78)
        self.assertEqual(len(self.proposal["directConcrete"]),33)
        self.assertEqual(len(self.proposal["directVirtual"]),10)
        self.assertEqual(len(self.proposal["sourceTests"]),27)
        self.assertEqual(len(self.proposal["foreignCases"]),3)
        self.assertEqual(self.proposal["historical"]["terminal"],"NONPASS_IMMUTABLE")
        self.assertTrue(self.proposal["bannerObservation"]["bannerChanged"])
        self.assertEqual(len(self.proposal["historicalOrdinaryDirectCollisions"]),1)
    def test_baseline_collision_even_exact_static_pins(self):
        r=P["baseline_verdict"](self.proposal,self.rows)
        self.assertEqual(r["status"],"DIRECT_BASENAME_COLLISION")
        self.assertEqual(r["collisions"],[["python","vcruntime140.dll"]])
        self.assertFalse(r["nativeLoadAuthorized"])
    def test_compatible_rows_do_not_claim_actual_restricted_or_authority(self):
        rows=[r for r in self.rows if (r["base"],r["relative"])!=("python","vcruntime140.dll")]
        r=P["baseline_verdict"](self.proposal,rows)
        self.assertEqual(r["status"],"STATIC_ROWS_COMPATIBLE_RESTRICTED_CAPTURE_STILL_REQUIRED")
        self.assertFalse(r["restrictedHelperBaselineExecuted"])
        self.assertFalse(r["nativeLoadAuthorized"])
    def test_unknown_duplicate_and_resealed_wrong_pin(self):
        for rows in (self.rows+[self.rows[0]],self.rows+[dict(self.rows[0],relative="other.dll")],[dict(self.rows[0],mappedBackingVerified=False),*self.rows[1:]],[dict(self.rows[0],sha256="b"*64),*self.rows[1:]],[dict(self.rows[0],size=True),*self.rows[1:]],[dict(self.rows[0],accessMask=0),*self.rows[1:]]):
            with self.assertRaises(ValueError):P["baseline_verdict"](self.proposal,rows)
        for key in ("nativeLoadAuthorized","restrictedHelperBaselineExecuted","releaseAuthorized","retentionAuthorized"):
            with self.assertRaises(ValueError):P["validate_proposal"](P["canon"](dict(self.proposal,**{key:True})))
    def mock_owned(self):
        R=P["N"]["RESTRICT"];pins=[{**{k:r[k] for k in ("base","relative","sha256","size","signatureSha256","accessMask")},"identitySha256":"a"*64} for r in self.proposal["staticModulePins"]]
        py=next(x for x in pins if (x["base"],x["relative"])==("python","python.exe"))
        sources={n:"b"*64 for n in R["SOURCE_NAMES"]}
        binding={role:{"identitySha256":"c"*64,"descriptorSha256":"d"*64} for role in R["UI_MASKS"]}
        claim={"schema":2,"desktopBindingSha256":P["sha"](P["canon"](binding)),"mode":"pre-cargo-baseline","nonce":"1"*32,"recipeHead":"2"*40,"recipeTree":"3"*40,"runId":4,"childPid":5,"childCreation":"6","childTokenIdentitySha256":"7"*64,"childEffectiveStateSha256":"8"*64,"parentPid":9,"parentCreation":"10","parentImageSha256":py["sha256"],"ownerAdmissionSha256":"c"*64,"proposalSha256":P["sha"](self.raw),"modulePinsSha256":P["sha"](P["canon"](pins)),"modulePins":pins,"sourcePins":sources}
        raw=P["canon"](claim);R["validate_baseline_claim"](raw,claim["nonce"])
        mapped=[{**r,"mappedBackingVerified":True} for r in pins if (r["base"],r["relative"]) in {(x["base"],x["relative"]) for x in self.rows}]
        child={"schema":2,"desktopBindingSha256":claim["desktopBindingSha256"],"mode":"pre-cargo-baseline","nonce":claim["nonce"],"claimSha256":P["sha"](raw),"pid":5,"creation":"6","childTokenIdentitySha256":"7"*64,"modules":mapped,"noCandidateMapped":True}
        job={"rootExitCode":0,"jobTotalProcesses":1,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False}
        capture=R["verify_baseline_capture"](P["canon"](child),b"",job,claim)
        verdict=P["baseline_verdict"](self.proposal,mapped)
        tc=P["pinned_history"]()[0]["toolchainObservation"]
        tools={n:{"sha256":r["sha256"],"size":r["size"],"scope":r["scope"],"identitySha256":"a"*64} for n,r in self.proposal["tools"].items()}
        sh=R["sha"];mk=R["prerequisite_row"]
        prereq_rows=[mk("module-image",sh((r["base"]+"/"+r["relative"]).encode("ascii")),identity=r["identitySha256"],descriptor="d"*64,mask=0xa0000000,mandatory="e"*64,outcome="PASS") for r in pins]
        prereq_rows.extend(mk("startup-file",sh(n.encode("ascii")),identity="c"*64,descriptor="d"*64,mask=0x80000000,mandatory="e"*64,outcome="PASS") for n in R["STARTUP_FILES"])
        prereq_rows.extend(mk("helper-source",sh(n.encode("ascii")),identity="c"*64,descriptor="d"*64,mask=0x80000000,mandatory="e"*64,outcome="PASS") for n in R["SOURCE_NAMES"]|{"windows-0111-native-owner-policy-proposal.json","windows-0111-baseline-owner-policy-proposal.json"})
        prereq_rows.append(mk("ancestor","f"*64,identity="c"*64,descriptor="d"*64,mask=0x1000a0,mandatory="e"*64,outcome="PASS"))
        for role,mask in (("window-station",0x2016f),("desktop",0x201ff)):
            prereq_rows.append(mk(role,sh(role.encode("ascii")),identity="c"*64,descriptor="d"*64,mask=mask,outcome="PASS",station_visible=False if role=="window-station" else None))
        for row in prereq_rows:
            if row["role"] not in R["UI_MASKS"]:row.update(restrictedOpen=True,restrictedRead=None if row["role"]=="ancestor" else True,restrictedNativeIdentity=True,normalizedAfterRestore=True,handleClosed=True)
        token=dict(R["empty_token_trace"](),stage="verified",assigned=True,verified=True,restoreStage="restored")
        owned=dict(R["empty_owned_ui"](),stage="complete",originalStationIdentitySha256="a"*64,originalDesktopIdentitySha256="b"*64,originalStationDescriptorSha256="a"*64,originalDesktopDescriptorSha256="b"*64,originalStationVisible=True,stationDaclVerified=True,desktopDaclVerified=True,originalRestored=True,stationClosed=True,desktopClosed=True,childStarted=True,childDrained=True,binding=binding)
        prereq=dict(R["empty_startup_prerequisites"](),rows=prereq_rows,tokenIntegritySha256="f"*64,tokenMandatoryPolicy=1,tokenIdentitySha256="1"*64,tokenEffectiveStateSha256=claim["childEffectiveStateSha256"],restoredThreadToken=True,status="PASS",tokenInitial=dict(token),tokenAccess=dict(token),ownedUI=owned)
        result={"schema":4,"startupPrerequisites":prereq,"mode":"pre-cargo-restricted-helper-baseline","status":"OWNED_BASELINE_COLLISION","recipeHead":claim["recipeHead"],"recipeTree":claim["recipeTree"],"runId":4,"runAttempt":1,"proposalSha256":claim["proposalSha256"],"ownerAdmissionSha256":claim["ownerAdmissionSha256"],"claim":claim,"capture":capture,"collisionVerdict":verdict,"toolchainObservation":tc,"heldToolRows":tools,"ownerScope":"windows-0111-hosted-synthetic-native-only","setupActionProbeScope":P["H"]["SETUP_PROBE_SCOPE"],"actualRestrictedChildCaptured":True,"cargoInvokedBeforeBaseline":False,"nativeLoadAuthorized":False,"candidateLoaded":False,"releaseAuthorized":False,"retentionAuthorized":False}
        return result,{"recipeHeadSha":"2"*40,"recipeTree":"3"*40,"runId":4},{"restrictedSourcePins":sources,"scope":"windows-0111-hosted-synthetic-native-only"}
    def test_owned_receipt_resealed_negatives(self):
        result,identity,policy=self.mock_owned()
        verify=lambda x:P["verify_owned_receipt"](x,self.proposal,identity,"c"*64,policy)
        self.assertEqual(verify(result)["status"],"DIRECT_BASENAME_COLLISION")
        for change in (lambda x:x["startupPrerequisites"]["ownedUI"].update(originalRestored=False),lambda x:x["claim"].update(desktopBindingSha256="f"*64),lambda x:x["startupPrerequisites"].update(tokenEffectiveStateSha256="1"*64),lambda x:x.update(schema=1),lambda x:x["startupPrerequisites"]["rows"].pop(),lambda x:x.update(status="OWNED_BASELINE_COMPATIBLE_PENDING_EXTERNAL_CALLER"),lambda x:x.update(actualRestrictedChildCaptured=1),lambda x:x.update(runId=5),lambda x:x["capture"]["job"].update(jobTotalProcesses=2),lambda x:x["capture"]["child"].update(noCandidateMapped=False),lambda x:x["capture"]["child"]["modules"][0].update(identitySha256="d"*64),lambda x:x["heldToolRows"]["python"].update(identitySha256="d"*64),lambda x:x["toolchainObservation"]["tools"]["cl.exe"].update(bannerSha256="d"*64),lambda x:x["claim"]["sourcePins"].update({"windows-0111-pe-review.py":"d"*64}),lambda x:x["capture"].update(stdoutBytes=1),lambda x:x.update(nativeLoadAuthorized=True)):
            bad=copy.deepcopy(result);change(bad)
            with self.assertRaises(ValueError):verify(bad)
    def test_baseline_lease_exact_mode_and_binding(self):
        R=P["N"]["RESTRICT"];result,_,_=self.mock_owned();claim=result["claim"]
        scope=R["_LiveRestrictedChild"](R["_SCOPE_MINT"]);resume=Mock(return_value=1);recheck=Mock()
        row={"mode":"baseline","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],"childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],"proposalSha256":claim["proposalSha256"],"modulePinsSha256":claim["modulePinsSha256"],"desktopBindingSha256":claim["desktopBindingSha256"],"writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread(),"recheck":recheck,"resume":resume}
        R["_LIVE_SCOPES"][scope]=row
        try:
            for c,b in ((claim,False),(dict(claim,childPid=999),True),(dict(claim,proposalSha256="d"*64),True)):
                with self.assertRaises(ValueError):
                    with R["_capture_lease"](scope,c,baseline=b):pass
            resume.assert_not_called()
            with R["_capture_lease"](scope,claim,baseline=True) as active:
                self.assertTrue(active["captureActive"])
            self.assertFalse(row["captureActive"]);resume.assert_called_once();recheck.assert_called_once()
            with self.assertRaises(ValueError):
                with R["_capture_lease"](scope,claim,baseline=True):pass
            resume.assert_called_once()
        finally:R["_LIVE_SCOPES"].pop(scope,None)
    def test_parent_access_pins_all_78_and_fresh_mask_change(self):
        R=P["N"]["RESTRICT"];N=P["N"];result,_,_=self.mock_owned()
        system=Path(r"C:\Windows\System32");python=Path(r"C:\Python\python.exe");staged=Path(r"C:\scratch\restricted-candidate\nsh_platform_windows.dll")
        roots={"system32":system,"python":python.parent}
        pins=result["claim"]["modulePins"]
        bypath={str(roots[r["base"]]/Path(r["relative"])).casefold():r for r in pins}
        class API:
            def system_root(self):return system
            @contextmanager
            def held(self,path,_directory):
                if path==staged:yield ("candidate","e"*64,"f"*64)
                else:
                    r=bypath[str(path).casefold()];yield (str(path).casefold(),r["identitySha256"],r["sha256"])
            def file_identity(self,h,_directory):return (0,0,0,bypath[h]["size"])
        api=API()
        runtime=next(r for r in pins if (r["base"],r["relative"])==("system32","vcruntime140_1.dll"))
        policy={"runtimeTrust":{"runtimeSha256":runtime["sha256"]},"modulePins":[{**{k:r[k] for k in ("base","relative","sha256")},"role":"approved-system-module" if r["base"]=="system32" else "approved-host-module"} for r in pins if r is not runtime]}
        fn=N["module_policy_for_case"]
        with patch.dict(fn.__globals__,{"NATIVE_POLICY_SHA256":"a"*64,"recipe_file":lambda x:Path(x)}):
            rows,raw=fn(policy,{"dll":{"sha256":"f"*64}},api,staged,python,result)
        bindings=R["validate_parent_baseline_access"](rows,raw)
        self.assertEqual(len(rows),79);self.assertEqual(bindings,{k:r["accessMask"] for k,r in bypath.items()})
        ns=runpy.run_path(str(Path(__file__).with_name("windows-0111-restricted-access-observation.py")))
        readonly=ns["mapped_readonly"]
        for row in rows:
            mask=bindings.get(row["path"].casefold(),0x1200a9)
            access={"accessCheckApiSuccess":True,"accessStatus":True,"readOnlyCandidate":True,"maximumAllowedMappedAccess":mask}
            R["check_fresh_module_access"](row,access,bindings,readonly)
            changed=mask^0x100000
            self.assertTrue(readonly(changed))
            if row["role"]=="candidate":R["check_fresh_module_access"](row,dict(access,maximumAllowedMappedAccess=changed),bindings,readonly)
            else:
                with self.assertRaisesRegex(ValueError,"effective access mask differs"):R["check_fresh_module_access"](row,dict(access,maximumAllowedMappedAccess=changed),bindings,readonly)
        r=json.loads(raw)
        for bad in (r[:-1],r+[r[0]],list(reversed(r)),[dict(r[0],identitySha256="d"*64),*r[1:]],[dict(r[0],accessMask=True),*r[1:]],[{**rows[0],"accessMask":0x1200a9},*r[1:]]):
            with self.assertRaises(ValueError):R["validate_parent_baseline_access"](rows,P["canon"](bad))
        with self.assertRaises(ValueError):R["validate_parent_baseline_access"](rows,raw+b" ")
    def test_baseline_single_resume_failure_preserves_numeric_error_and_consumes_lease(self):
        R=P["N"]["RESTRICT"];result,_,_=self.mock_owned();claim=result["claim"]
        scope=R["_LiveRestrictedChild"](R["_SCOPE_MINT"]);resume=Mock(return_value=0xffffffff);recheck=Mock()
        row={"mode":"baseline","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],"childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],"proposalSha256":claim["proposalSha256"],"modulePinsSha256":claim["modulePinsSha256"],"desktopBindingSha256":claim["desktopBindingSha256"],"writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread(),"recheck":recheck,"resume":resume}
        trace=R["CaptureDiagnostic"]();launch=R["LaunchDiagnostic"]();R["_LIVE_SCOPES"][scope]=row
        try:
            with patch.object(R["C"],"set_last_error",return_value=None,create=True) as clear,patch.object(R["C"],"get_last_error",return_value=5,create=True):
                with self.assertRaisesRegex(ValueError,"resume refused"):
                    with R["_capture_lease"](scope,claim,baseline=True,capture_trace=trace):self.fail("failed resume yielded")
                clear.assert_called_once_with(0)
            d=trace.receipt(launch);self.assertEqual(d["substage"],"single-resume");self.assertEqual(d["resumeResult"],0xffffffff);self.assertEqual(d["resumeLastError"],5)
            self.assertTrue(row["resumed"]);self.assertFalse(row["captureActive"]);resume.assert_called_once();recheck.assert_called_once()
            with self.assertRaises(ValueError):
                with R["_capture_lease"](scope,claim,baseline=True,capture_trace=trace):self.fail("second resume yielded")
            resume.assert_called_once()
        finally:R["_LIVE_SCOPES"].pop(scope,None)
    def test_actual_route_hardblocked_before_path_or_api(self):
        R=P["N"]["RESTRICT"]
        # Source tests also run inside the admitted baseline-only workflow.
        # Explicitly test the absent default context, never inherit active
        # hosted mode or read CI stdin/enter any native API in this negative.
        with patch.dict(os.environ,{},clear=True),patch.object(R["C"],"WinDLL",side_effect=AssertionError("negative cannot call Win32"),create=True) as api:
            with self.assertRaisesRegex(ValueError,"RESTRICTED_HELPER_PRE_CARGO_BASELINE_NOT_ADMITTED"):R["baseline_child_bootstrap"]("1"*32)
            with self.assertRaisesRegex(ValueError,"RESTRICTED_BASELINE_NONPASS_owner-preflight"):R["run_pre_cargo_baseline"](None,None,None)
            api.assert_not_called()
    def test_no_policy_or_positive_rows_can_bypass_actual_pre_cargo_gate(self):
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaisesRegex(ValueError,"RESTRICTED_HELPER_PRE_CARGO_BASELINE_NOT_ADMITTED"):
                P["require_pre_cargo_baseline"](self.proposal)
    def test_hosted_active_baseline_preflight_is_pure_not_execution(self):
        # Simulated hosted flag/identity shape, no actual historical policy/run claim;
        # no bootstrap/native API. The admitted policy selects only the pure proposal.
        env={"RF_NATIVE_BASELINE_0111":"true","RF_NATIVE_0111":"false","RF_NATIVE_HOST_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_WORKFLOW_REF":"blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","RF_EXPECTED_RECIPE_SHA":"f1de6c51afc35aa78817c0d0c5f14a40286fb693","GITHUB_SHA":"f1de6c51afc35aa78817c0d0c5f14a40286fb693","RF_EXPECTED_RECIPE_TREE":"b9ac1a29cad49abf395cea34339e2decdccee1ca","GITHUB_RUN_ID":"52709680976"}
        R=P["N"]["RESTRICT"]
        with patch.dict(os.environ,env,clear=True),patch.object(R["C"],"WinDLL",side_effect=AssertionError("pure baseline preflight cannot call Win32"),create=True) as api:
            owner_sha,policy,_=R["require_baseline_owner"]()
            self.assertEqual(owner_sha,"e916584254a0eca86e75fc174429de8bd97058abb5161e8c03ff403e68cdfde9")
            self.assertIs(policy["cargoAuthorized"],False);self.assertIs(policy["nativeLoadAuthorized"],False)
            self.assertEqual(P["require_pre_cargo_baseline"](policy),self.proposal)
            self.assertFalse(self.proposal["restrictedHelperBaselineExecuted"])
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):R["require_admission"]()
            api.assert_not_called()
if __name__=="__main__":unittest.main()
