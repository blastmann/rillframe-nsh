import copy,os,runpy,unittest
from unittest.mock import patch
from pathlib import Path
HERE=Path(__file__).resolve().parent
E=runpy.run_path(str(HERE/"windows-0111-native-evidence.py"));M=E["M"]
O=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
P=runpy.run_path(str(HERE/"windows-0111-native-owner-admission.py"))
H="a"*64
def cap(raw=b"x",count=1):
    return {"status":"SOURCE_OWNED_CAPTURE_PENDING_EXTERNAL_CALLER","stdoutSha256":M["sha"](raw),"stdoutBytes":len(raw),"stderrSha256":M["sha"](b""),"stderrBytes":0,"rootPid":1,"rootCreation":"1","rootExitCode":0,"jobTotalProcesses":count,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False}
def sr(names,c):
    return {"passed":len(names),"failed":0,"ignored":0,"names":list(names),"stdoutSha256":c["stdoutSha256"],"scope":"SOURCE_TEST_EXECUTABLE_NOT_CANDIDATE_DLL"}
def fixture():
    plan={"dll":{"sha256":H},"fixtures":{"generic":{"sha256":"b"*64}}}
    policy={"sourceExeAllowedImports":["kernel32.dll"],"allowHostedD3dFixture":True,"runtimeTrust":{"runtimeSha256":"c"*64}}
    c={"status":"ACTUAL_HOSTED_WARP_CAPABILITY","featureLevel":1,"windowStationObserved":True,"hardwareAcceptance":False}
    a=cap()
    s={"sourceCompile":cap(count=3),"actualTestExe":{"sha256":H,"bytes":1},"sourceImports":["kernel32.dll"],"listing":a,"sourceCapture":a,"sourceTests":sr(M["CASES"],a),"nativeCandidateDllUsedBySourceTests":False,"d3d":{"status":"ACTUAL_SOURCE_D3D_FIXTURE_PENDING_CALLER","driverKind":"unknown","hardwareAcceptance":False,"capability":c,"capabilityCapture":cap(M["canonical"](c)),"capture":a,"result":sr([M["D3D"]],a)}}
    foreign={}
    for i,case in enumerate(M["FOREIGN"],1):
        child={"schema":1,"nonce":str(i)*32,"case":case,"claimSha256":H,"pid":i,"creation":str(i),"childTokenIdentitySha256":H,"candidateSha256":H,"runtimeSha256":"c"*64,"fixtureBundleSha256":"b"*64,"actualMappedModulesSha256":H,"marker":M["MARKERS"][case],"foreignAbiPass":True,"sourceRustTestsExecuted":False,"hardwareAcceptance":False,"driverKind":"unknown","actualHiddenD3dReadback":case=="test-desktop-host-r3.py"}
        raw=M["canonical"](child)
        foreign[case]={"status":"CANDIDATE_FOREIGN_RESULT_PENDING_CALLER","actualChildReceipt":child,"stdoutBytes":len(raw),"stdoutSha256":M["sha"](raw),"stderrBytes":0,"stderrSha256":M["sha"](b""),"job":{k:v for k,v in a.items() if k in ("rootExitCode","jobTotalProcesses","jobActiveProcesses","stdoutEof","stderrEof","naturalDrain","forcedTermination")},"releaseAuthorized":False}
    return plan,policy,{"schema":1,"status":"SAME_RUN_NATIVE_RESULT_PENDING_EXTERNAL_CALLER","planSha256":M["sha"](M["canonical"](plan)),"source":s,"foreign":foreign,"actualCandidateDllSha256":H,"hardwareAcceptance":False,"releaseAuthorized":False,"retentionAuthorized":False}
class Tests(unittest.TestCase):
    def test_default_and_exact_optin(self):
        with patch.dict(os.environ,{},clear=True):self.assertIsNone(O["native_preflight"]())
        with patch.dict(os.environ,{"RF_NATIVE_0111":"false"},clear=True):self.assertIsNone(O["native_preflight"]())
        for value in ("TRUE","1","true"):
            with patch.dict(os.environ,{"RF_NATIVE_0111":value},clear=True):
                with self.assertRaises(ValueError):O["native_preflight"]()
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):P["load_policy"]()
    def test_pending_only_and_negative_fields(self):
        p,o,r=fixture();self.assertTrue(E["validate_result"](r,p,o))
        for key in ("releaseAuthorized","hardwareAcceptance","retentionAuthorized"):
            with self.assertRaises(ValueError):E["validate_result"](dict(r,**{key:True}),p,o)
        b=copy.deepcopy(r);b["source"]["sourceTests"]["names"].reverse()
        with self.assertRaises(ValueError):E["validate_result"](b,p,o)
        b=copy.deepcopy(r);b["source"]["sourceCapture"]["forcedTermination"]=True
        with self.assertRaises(ValueError):E["validate_result"](b,p,o)
        b=copy.deepcopy(r);b["source"]["d3d"]["capabilityCapture"]["stdoutSha256"]=H
        with self.assertRaises(ValueError):E["validate_result"](b,p,o)
    def test_foreign_order_and_nonce(self):
        p,o,r=fixture();a,b,c=M["FOREIGN"]
        v=copy.deepcopy(r);v["foreign"][a]={"status":"NONPASS_RESTRICTED_CANDIDATE"}
        with self.assertRaises(ValueError):E["validate_result"](v,p,o)
        for case in (b,c):v["foreign"][case]={"status":"NOT_RUN_AFTER_PREVIOUS_GATE"}
        self.assertFalse(E["validate_result"](v,p,o))
        for key,value in (("nonce",r["foreign"][a]["actualChildReceipt"]["nonce"]),("candidateSha256","d"*64),("marker","fake"),("foreignAbiPass",False)):
            v=copy.deepcopy(r);entry=v["foreign"][b];entry["actualChildReceipt"][key]=value;raw=M["canonical"](entry["actualChildReceipt"]);entry.update(stdoutBytes=len(raw),stdoutSha256=M["sha"](raw))
            with self.assertRaises(ValueError):E["validate_result"](v,p,o)
    def test_outer_failed_receipt_cannot_self_admit(self):
        graph=b"{}";receipt={"status":"IMPORT_REVIEW_REQUIRED","failedStage":None,"cargoReviewSha256":M["sha"](graph),"recipeHeadSha":"a"*40,"recipeTree":"b"*40,"runId":123}
        raw=M["canonical"](receipt);policy={}
        doc=E["failed_envelope"](receipt,graph,policy);doc["historicalV6RawSha256"]=M["sha"](raw)
        self.assertEqual(E["verify_envelope"](doc,raw,graph,policy),"NATIVE_NONPASS")
        for key,value in (("externalCallerVerified",True),("status","PASS"),("historicalV6RawSha256","0"*64),("runId",124)):
            with self.assertRaises(ValueError):E["verify_envelope"](dict(doc,**{key:value}),raw,graph,policy)
    def test_d3d_not_run_cannot_pass(self):
        p,o,r=fixture()
        r["source"]["d3d"]={"status":"NOT_RUN_HOSTED_CAPABILITY_NOT_ADMITTED","hardwareAcceptance":False}
        with self.assertRaises(ValueError):E["validate_result"](r,p,o)
        r["foreign"]={c:{"status":"NOT_RUN_AFTER_PREVIOUS_GATE"} for c in M["FOREIGN"]}
        self.assertFalse(E["validate_result"](r,p,o))
if __name__=="__main__":unittest.main()
