import ctypes as C,copy,hashlib,os,runpy,unittest
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
J=runpy.run_path(str(HERE/"windows-0111-standard-user-job.py"))
O=runpy.run_path(str(HERE/"windows-0111-standard-user-owner.py"))
G=J["G"]
H=lambda x:hashlib.sha256(x.encode()).hexdigest()
class Tests(unittest.TestCase):
    def setUp(self):
        token={"userSidSha256":H("user"),"logonSidSha256":H("logon"),"sessionId":2,"tokenType":1,"integrityRid":8192,"elevationType":1,"elevated":False,"administratorsPresent":False,"administratorsEnabled":False,"administratorsDenyOnly":False,"builtinUsersEnabled":True,"restrictingSidCount":0,"privilegeRowsSha256":hashlib.sha256(G["canonical"](G["PRIVILEGE_ROWS"])).hexdigest(),"privilegePolicyVerified":True}
        self.claim={"nonce":"a"*32,"token":token,"privilegeNames":[],"profileIdentitySha256":H("profile"),"stationIdentitySha256":H("st"),"desktopIdentitySha256":H("de"),"stationDescriptorSha256":H("std"),"desktopDescriptorSha256":H("ded"),"runtimeManifestSha256":H("manifest")}
        self.proof={k:v for k,v in self.claim.items() if k!="privilegeNames"};self.proof.update(marker="STANDARD_USER_PREFLIGHT_CHILD",sourceMaterialSha256=H("sources"),profileEnvironmentMatched=True,stdlibSubset={"indexes":[0],"count":1,"sha256":H("stdlib")},moduleSubset={"indexes":[0],"count":1,"sha256":H("module")})
    def test_raw_proof_exact(self):self.assertEqual(J["validate_proof"](G["canonical"](self.proof),self.claim),self.proof)
    def test_raw_proof_rejects_resealed_wrong_identity(self):
        for k,v in [("nonce","b"*32),("profileEnvironmentMatched",False),("profileIdentitySha256",H("other")),("stationDescriptorSha256",H("other")),("desktopIdentitySha256",H("other"))]:
            q=copy.deepcopy(self.proof);q[k]=v
            with self.assertRaises(J["JobError"]):J["validate_proof"](G["canonical"](q),self.claim)
        q=copy.deepcopy(self.proof);q["token"]["administratorsPresent"]=True
        with self.assertRaises(J["JobError"]):J["validate_proof"](G["canonical"](q),self.claim)
        with self.assertRaises(J["JobError"]):J["validate_proof"](G["canonical"](self.proof)+b"\n",self.claim)
    def test_actual_apis_hardfalse(self):
        with patch.dict(os.environ,{"RF_STANDARD_USER_PREFLIGHT_0111":"false","RF_STANDARD_USER_CPWL_0111":"false","RF_STANDARD_USER_NATIVE_0111":"false"}),patch.object(C,"WinDLL",side_effect=AssertionError("no actual APIs"),create=True) as w:
            for f,args in [(J["run_harmless"],(None,)*12),(O["run_preflight"],(None,None))]:
                with self.assertRaises(ValueError):f(*args)
            child=runpy.run_path(str(HERE/"windows-0111-standard-user-child.py"))
            with self.assertRaises(ValueError):child["main"]()
            w.assert_not_called()
    def test_job_ledger_fail_closed(self):
        with self.assertRaises(J["JobError"]):J["JobLedger"](object())
        l=J["JobLedger"](J["_MINT"])
        with self.assertRaises(J["JobError"]):l.require_closed()
        l._start()
        with self.assertRaises(J["JobError"]):l._no_launch()
        with self.assertRaises(J["JobError"]):l.require_closed()
        l._close();l.require_closed()
        with self.assertRaises(J["JobError"]):l._start()
    def test_account_cleanup_needs_actual_private_scope_completion(self):
        x=O["OwnerResources"]()
        with self.assertRaises(Exception):x.account_closed_ready()
        x.no_launch_if_fresh()
        with self.assertRaises(ValueError):x.account_closed_ready()
        x.complete_resources();x.account_closed_ready()
        with self.assertRaises(ValueError):x.complete_resources()
    def test_minimal_env(self):
        e={"RF_STANDARD_USER_PREFLIGHT_0111":"true","RF_STANDARD_USER_CPWL_0111":"false","RF_NATIVE_HOST_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_BASELINE_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"RF_EXPECTED_RECIPE_SHA":"d"*40,"GITHUB_SHA":"d"*40,"RF_EXPECTED_RECIPE_TREE":"e"*40,"GITHUB_RUN_ID":"123","GITHUB_TOKEN":"not forwarded","PATH":"not forwarded"}
        result=J["child_environment"](e,Path("C:/Windows"),Path("C:/Users/rf"),Path("D:/scope/temp"))
        self.assertNotIn("GITHUB_TOKEN",result);self.assertEqual(result["PATH"],str(Path("C:/Windows/System32")));self.assertEqual(set(result),set(J["HOST_KEYS"])|{"SystemRoot","WINDIR","PATH","USERPROFILE","TEMP","TMP","PYTHONNOUSERSITE"})
    def test_job_diagnostic_actual_prelaunch_api_failure(self):
        t=J["JobTrace"]();t.row.update(ledgerStarted=True,jobCreated=True)
        def denied(*args):C.set_last_error(1314);return 0
        self.assertFalse(t.api("process-create",denied));t.capture(J["JobError"]("create"))
        t.row.update(cleanupDrainVerified=True,ledgerClosed=True)
        r=t.report();self.assertEqual(r["firstFailure"],{"phase":"process-create","category":"create","win32Error":1314,"ctypesArgumentError":False})
        self.assertFalse(r["processCreated"]);self.assertTrue(r["ledgerClosed"]);self.assertIsNone(r["rootExit"])
        for k,v in (("assigned",True),("resumed",True),("rootExit",0),("naturalDrain",True),("cleanupDrainVerified",False)):
            altered=dict(r);altered[k]=v
            with self.assertRaises(J["JobError"]):J["validate_job_diagnostic"](altered)
    def test_job_diagnostic_actual_exit_and_separate_cleanup(self):
        t=J["JobTrace"]();t.row.update(ledgerStarted=True,jobCreated=True,processCreated=True,processHandlePresent=True,threadHandlePresent=True,processHandles=True,assigned=True,resumed=True,rootSignaled=True,rootExit=0xc0000022,totalProcesses=1,activeProcesses=0,stdoutSize=0,stderrSize=0,stdoutEof=True,stderrEof=True)
        t.begin("root-exit");t.capture(J["JobError"]("drain"))
        def denied(*args):C.set_last_error(6);return 0
        t.api("cleanup-handles",denied);t.capture(J["JobError"]("close"),cleanup=True)
        r=t.report();self.assertEqual(r["rootExit"],0xc0000022);self.assertEqual(r["firstFailure"]["phase"],"root-exit");self.assertEqual(r["rollbackFailure"]["win32Error"],6);self.assertFalse(r["ledgerClosed"])
        self.assertNotIn("private",str(r))
    def test_successful_create_missing_process_handle_cannot_drain(self):
        self.assertFalse(J["no_process_drain"](True,None));self.assertFalse(J["no_process_drain"](True,0))
        self.assertTrue(J["no_process_drain"](False,None))
        self.assertFalse(J["no_process_drain"](False,123))
        t=J["JobTrace"]();t.row.update(ledgerStarted=True,jobCreated=True,processCreated=True,threadHandlePresent=True)
        t.begin("process-handles");t.capture(J["JobError"]("create"))
        t.begin("cleanup-holds");t.capture(J["JobError"]("drain"),cleanup=True)
        r=t.report();self.assertFalse(r["cleanupDrainVerified"]);self.assertFalse(r["ledgerClosed"])
        for updates in ({"cleanupDrainVerified":True},{"cleanupDrainVerified":True,"ledgerClosed":True},{"rootSignaled":True},{"cleanupKillAttempted":True},{"processHandles":True}):
            with self.assertRaises(J["JobError"]):J["validate_job_diagnostic"]({**r,**updates})
    def test_assigned_cleanup_requires_exact_one_zero_accounting(self):
        t=J["JobTrace"]();t.row.update(ledgerStarted=True,jobCreated=True,processCreated=True,processHandlePresent=True,threadHandlePresent=True,processHandles=True,assigned=True,rootSignaled=True,totalProcesses=1,activeProcesses=0,cleanupDrainVerified=True,ledgerClosed=True)
        t.begin("process-create");t.capture(J["JobError"]("create"));r=t.report()
        for updates in ({"activeProcesses":1},{"totalProcesses":None,"activeProcesses":None},{"totalProcesses":True},{"activeProcesses":False},{"totalProcesses":2}):
            with self.assertRaises(J["JobError"]):J["validate_job_diagnostic"]({**r,**updates})
        # No assigned Job accounting exists on the valid unassigned owned
        # root exit; never invent a 1/0 row just to satisfy the parser.
        self.assertEqual(J["validate_job_diagnostic"]({**r,"assigned":False,"totalProcesses":None,"activeProcesses":None})["cleanupDrainVerified"],True)
    def test_stale_last_error_and_ctypes_arguments(self):
        t=J["JobTrace"]();C.set_last_error(777)
        t.api("process-create",lambda:0);t.capture(J["JobError"]("create"))
        self.assertIsNone(t.report()["firstFailure"]["win32Error"])
        t=J["JobTrace"]();t.begin("startup");t.capture(C.ArgumentError("private path"))
        self.assertTrue(t.report()["firstFailure"]["ctypesArgumentError"]);self.assertNotIn("private",str(t.report()))
    def test_exact_stage_acl(self):
        a,b="S-1-5-21-1-2-3-4","S-1-5-21-1-2-3-5"
        self.assertEqual(O["stage_sddl"](a,b,False),f"D:P(A;OICI;FA;;;{a})(A;OICI;0x1200a9;;;{b})")
        self.assertEqual(O["stage_sddl"](a,b,True),f"D:P(A;OICI;FA;;;{a})(A;OICI;0x1301bf;;;{b})")
        for x,y in [(a,a),(a,"S-1-5-32-545"),("SY",b)]:
            with self.assertRaises(ValueError):O["stage_sddl"](x,y,False)
if __name__=="__main__":unittest.main()
