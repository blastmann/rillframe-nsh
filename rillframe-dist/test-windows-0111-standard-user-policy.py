import copy,ctypes as C,hashlib,json,os,runpy,unittest
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
P=runpy.run_path(str(HERE/"windows-0111-standard-user-admission.py"))
R=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
H=lambda x:hashlib.sha256(x.encode()).hexdigest()
class Policy(unittest.TestCase):
    def test_exact_policy_and_prior_nonpass(self):
        raw=(HERE/"windows-0111-standard-user-policy-proposal.json").read_bytes()
        doc=P["verify"](raw);self.assertEqual(hashlib.sha256(raw).hexdigest(),P["PROPOSAL_SHA256"])
        self.assertEqual(doc["restrictedBaseline"]["status"],"NOT_PASS");self.assertEqual(len(doc["modulePins"]),78)
        self.assertEqual(doc["privilegeRows"],[{"name":"SeChangeNotifyPrivilege","attributes":3},{"name":"SeIncreaseWorkingSetPrivilege","attributes":0}])
        self.assertEqual(doc["previousExactPrivilegeNonpass"]["status"],"NOT_PASS")
        self.assertEqual(doc["membershipProvisioning"],{"scope":"FRESH_OWNED_ACCOUNT_EXACT_BUILTIN_USERS_ADD_REMOVE","groupSid":"S-1-5-32-545","freshAccountOnly":True,"noOtherGroups":True,"requireActualEmpty":True})
        for k,v in (("scope","native"),("nativeLoadAuthorized",True),("modulePins",doc["modulePins"][:-1]),("sourcePins",{}),("privilegeRows",[{"name":"SeChangeNotifyPrivilege","attributes":2},{"name":"SeIncreaseWorkingSetPrivilege","attributes":0}]),("stdlibProvenance","upstream-approved")):
            altered=copy.deepcopy(doc);altered[k]=v
            with self.assertRaises(ValueError):P["verify"](G["canonical"](altered))
    def test_stdlib_subset_not_resealed_or_vacuous(self):
        rows=[{"relative":r,"sha256":H(r),"size":100} for r in sorted(R["REQUIRED_STARTUP"],key=str.casefold)]
        manifest={"schema":1,"stdlib":rows,"modules":R["historical_module_pins"](),"provenance":"CURRENT_HOST_MATERIAL_OBSERVATION_ONLY"}
        self.assertEqual(R["validate_manifest"](manifest),manifest)
        for item in ("Lib/site-packages/evil.py","Lib/../x.py","C:/x.py"):
            q=copy.deepcopy(manifest);q["stdlib"][0]["relative"]=item
            with self.assertRaises(ValueError):R["validate_manifest"](q)
        q=copy.deepcopy(manifest);q["modules"][0]["sha256"]=H("wrong")
        with self.assertRaises(ValueError):R["validate_manifest"](q)
        proof={"indexes":list(range(len(rows))),"count":len(rows),"sha256":H(G["canonical"](rows).decode("ascii"))}
        self.assertEqual(R["verify_subset"](rows,proof),proof)
        q={"indexes":[0],"count":1,"sha256":H(G["canonical"]([rows[0]]).decode("ascii"))}
        with self.assertRaises(ValueError):R["verify_subset"](rows,q)
    def test_actual_preflight_policy_only_and_inactive_caller_guard(self):
        e={"RF_STANDARD_USER_PREFLIGHT_0111":"true","RF_NATIVE_HOST_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_BASELINE_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"RF_EXPECTED_RECIPE_SHA":"d"*40,"GITHUB_SHA":"d"*40,"RF_EXPECTED_RECIPE_TREE":"e"*40,"GITHUB_RUN_ID":"123"}
        with patch.dict(os.environ,e,clear=True),patch.object(C,"WinDLL",side_effect=AssertionError("actual API"),create=True) as w:
            policy=G["require_preflight_admission"](os.environ)
            self.assertEqual(policy,P["verify"]((HERE/"windows-0111-standard-user-policy-proposal.json").read_bytes()))
            caller=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
            with patch.dict(os.environ,{"RF_STANDARD_USER_PREFLIGHT_0111":"false"}):
                with self.assertRaises(ValueError):caller["main"]()
            obs=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
            self.assertEqual(obs["standard_preflight"](),policy)
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):G["require_native_admission"](os.environ)
            with self.assertRaises(ValueError):obs["dispatch_options"](os.environ)
            w.assert_not_called()
    def test_membership_failure_receipt_privacy_cleanup(self):
        a=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
        c=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
        diag=a["membership_report"]()
        for key,flags in (("direct",0),("includingIndirect",1)):
            diag[key]={"flags":flags,"netStatus":0,"entriesRead":0,"totalEntries":0,"bufferPresent":False,"bufferSizeStatus":None,"bufferBytes":None,"groups":[],"freed":True}
        diag["usersAliasLookup"]={"stage":"complete","win32Error":None,"sidUse":4,"matched":False}
        error=a["MembershipFailure"](diag)
        expected={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":123,"nonce":"c"*32,"policySha256":"d"*64}
        row=c["failure"](expected,error)
        self.assertEqual(row["schema"],5);self.assertEqual(row["failureBoundary"],"account-membership")
        self.assertIs(row["accountCleanupVerified"],False);self.assertEqual(row["membershipDiagnostic"],diag)
        error.accountCleanupVerified=True;error.cleanupStage="EXACT_SID_DELETED_ABSENT"
        row=c["failure"](expected,error);self.assertTrue(row["accountCleanupVerified"])
        q=c["failure"](expected,ValueError("private user name or path"))
        self.assertEqual(q["failureBoundary"],"UNVERIFIED");self.assertIsNone(q["membershipDiagnostic"])
    def test_token_failure_diagnostic_safe(self):
        a=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
        c=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
        diag=a["token_diagnostic"](2,tuple(sorted(a["PRIVILEGE_NAMES"])))
        diag.update(stage="user",win32Error=5)
        error=a["TokenDiagnosticFailure"](diag)
        scope={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":123,"nonce":"c"*32,"policySha256":"d"*64}
        row=c["failure"](scope,error)
        self.assertEqual(row["failureBoundary"],"token");self.assertEqual(row["tokenDiagnostic"],diag)
        self.assertIsNone(row["membershipDiagnostic"])
    def test_material_failure_receipt_exact_private_row(self):
        a=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"));c=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
        old=json.loads((HERE/"producer-evidence-history/52732697299/standard-user-preflight.json").read_bytes())
        self.assertEqual(old["failureBoundary"],"STANDARD_USER_HOST_MATERIAL_NONPASS");self.assertEqual(old["status"],"STANDARD_USER_PREFLIGHT_NONPASS")
        trace=R["material_trace"]("module-access",4);trace["access"]={"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":0x1f01ff}
        err=a["ProvisioningFailure"](R["MaterialDiagnosticFailure"](trace),old["membershipProvisioning"])
        scope={k:old[k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")}
        row=c["failure"](scope,err);self.assertEqual(row["schema"],5);self.assertEqual(row["materialDiagnostic"],trace);self.assertTrue(row["accountCleanupVerified"]);self.assertEqual(row["failureBoundary"],"STANDARD_USER_HOST_MATERIAL_NONPASS")
        for k,v in (("stage","private-path"),("rowIndex",78),("reportedError",5),("openDenied",True),("observedSha256","b"*64)):
            q=copy.deepcopy(trace);q[k]=v
            with self.assertRaises(ValueError):R["validate_material_diagnostic"](q)
    def test_material_path_scope_failure_no_real_api(self):
        # Simulates only exact admission and an initial path check failure.
        # The diagnostic must precede API setup and remain finite.
        g=R["held_runtime"].__wrapped__.__globals__
        with patch.dict(g,{"path_scope":lambda *_:(_ for _ in ()).throw(ValueError("private-path"))}),patch.dict(g["G"],{"require_preflight_admission":lambda _:None}),patch.object(C,"WinDLL",side_effect=AssertionError("actual API"),create=True) as api:
            with self.assertRaises(R["MaterialDiagnosticFailure"]) as e:
                with R["held_runtime"](None,None,{},HERE,HERE):self.fail()
            self.assertEqual(e.exception.materialDiagnostic,R["material_trace"]("path-scope"));api.assert_not_called()
    def test_material_exact_module_hash_and_access_failure_held_cleanup(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        g=R["held_runtime"].__wrapped__.__globals__;pin={"base":"python","relative":"python.exe","sha256":"a"*64,"size":17,"signatureSha256":"c"*64}
        for actual,mask,stage in (("b"*64,0x120089,"module-hash"),("a"*64,0x1f01ff,"module-access")):
            events=[]
            class Fake:
                def duplicate(self,*args):
                    C.cast(args[-1],C.POINTER(C.c_void_p))[0]=123;events.append("duplicate");return True
                def close(self,h):events.append("close-token");return True
                @contextmanager
                def held(self,p,directory):
                    events.append("hold");yield (123,None,actual);events.append("close-file")
                def file_identity(self,h,directory):return (None,None,None,17)
                def effective_access(self,h,imp):events.append("access");return {"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":mask}
            def lookup(path):
                return {"APIs":lambda:object()} if "signature-observation" in path else {}
            with patch.dict(g,{"path_scope":lambda *_:None,"sys":SimpleNamespace(path=[],executable=str(HERE/"python.exe")),"runpy":SimpleNamespace(run_path=lookup)}),patch.dict(g["G"],{"require_preflight_admission":lambda _:None}),patch.dict(g["U"],{"canonical":lambda p:p}),patch.object(C,"WinDLL",side_effect=AssertionError("actual API"),create=True) as api:
                with self.assertRaises(R["MaterialDiagnosticFailure"]) as e:
                    with R["held_runtime"](Fake(),None,{"modulePins":[pin]},HERE,HERE):self.fail()
                self.assertEqual(e.exception.materialDiagnostic["stage"],stage);self.assertEqual(e.exception.materialDiagnostic["rowIndex"],0)
                if stage=="module-hash":self.assertEqual(e.exception.materialDiagnostic["observedSha256"],actual)
                else:self.assertEqual(e.exception.materialDiagnostic["access"]["maximumAllowedMappedAccess"],mask)
                self.assertEqual(events,["duplicate","hold"]+(["access"] if stage=="module-access" else [])+["close-file","close-token"]);api.assert_not_called()
    def test_workflow_separate_no_compiler_setup(self):
        raw=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("observe_0111_standard_user_preflight:\n        description:",raw)
        self.assertIn("run: python -I -S -B rillframe-dist/windows-0111-standard-user-caller.py",raw)
        self.assertIn("name: Use exact compiler\n        if: '!inputs.observe_0111_standard_user_preflight'",raw)
        self.assertIn("if: '!inputs.observe_0111_native_host && !inputs.observe_0111_standard_user_preflight'",raw)
if __name__=="__main__":unittest.main()
