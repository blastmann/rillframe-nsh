"""Pure actual historical witness + synthetic v6 future plan tests."""
import copy,ctypes,json,os,runpy,subprocess,unittest
from unittest.mock import patch
from pathlib import Path
HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-standard-user-native-plan.py"))
H=M["HISTORY"];RAW=(H/"standard-user-cpwl-preflight.json").read_bytes();WITNESS=(H/"external-caller-observation.json").read_bytes()
V=runpy.run_path(str(HERE/"test-windows-0111-v6-validation.py"))
GRAPH=(HERE/"producer-evidence-history/52686722349/cargo-review.json").read_bytes()
C=M["G"]["canonical"]
class Tests(unittest.TestCase):
    def synthetic(self):
        row=V["synthetic_v6"]();row["schema"]="nsh-windows-0111-producer-observation-v6"
        access=row["restrictedAccessObservation"]["receipt"];row["restrictedAccessObservation"]["receipt"]={"access":access,"stageParents":V["synthetic_parents"](access)}
        return row
    def test_actual_external_harmless_witness(self):
        with patch.object(ctypes,"WinDLL",side_effect=AssertionError("no Win32"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no process")) as spawn:
            got=M["historical_harmless"](RAW,WITNESS)
            self.assertEqual(got["status"],"ACTUAL_EXTERNAL_CALLER_SUCCESS");self.assertFalse(got["rawExternalCallerVerified"]);self.assertTrue(got["actualHostedExternalSuccess"]);self.assertTrue(got["exactOwnedCleanup"])
            self.assertEqual((got["stdlibCount"],got["modulePins"],got["actualMappedModules"],got["sourceCount"]),(137,79,34,43))
            self.assertFalse(got["nativeLoadAuthorized"]);self.assertFalse(got["releaseAuthorized"]);api.assert_not_called();spawn.assert_not_called()
    def test_historical_witness_never_resealed(self):
        r=json.loads(RAW);w=json.loads(WITNESS)
        for key,value in (("externalCallerVerified",True),("status","PASS"),("nativeLoadAuthorized",True),("runId",1),("recipeHead","0"*40)):
            with self.assertRaises(ValueError):M["historical_harmless"](C({**r,key:value}),WITNESS)
        for key,value in (("runConclusion","failure"),("jobConclusion","failure"),("event","pull_request"),("runAttempt",2),("recipeTree","0"*40),("nativeLoadAuthorized",True)):
            with self.assertRaises(ValueError):M["historical_harmless"](RAW,C({**w,key:value}))
        changed=copy.deepcopy(w);changed["stepOutcomes"][3]["conclusion"]="skipped"
        with self.assertRaises(ValueError):M["historical_harmless"](RAW,C(changed))
        changed=copy.deepcopy(w);changed["artifact"]["memberSha256"]="0"*64
        with self.assertRaises(ValueError):M["historical_harmless"](RAW,C(changed))
    def test_future_plan_keeps_exact_common_blockers_and_authority_false(self):
        r=self.synthetic();p=M["build_plan"](C(r),GRAPH,RAW,WITNESS);common=p["currentSameRun"]["candidatePlan"]
        self.assertEqual(p["status"],"NOT_ADMITTED");self.assertEqual(common["nativeAdmissionBlockers"],M["M"]["build_same_run_plan"](r,GRAPH)["nativeAdmissionBlockers"])
        self.assertTrue(p["currentSameRun"]["harmlessPreflightRequiredBeforeCargo"]);self.assertFalse(p["currentSameRun"]["preflightReceiptVerified"])
        self.assertEqual(p["restrictedBaseline"]["status"],"NOT_PASS");self.assertEqual(common["dll"]["sha256"],r["dllSha256"])
        self.assertEqual(len(p["fixtureContract"]["source"]["namedTests"]),27);self.assertEqual(len(p["fixtureContract"]["foreign"]["cases"]),3)
        self.assertEqual(p["fixtureContract"]["source"]["ignoredFixture"],"desktop_embed::d3d11::tests::d3d_owner_lease")
        for key in ("cargoAuthorized","nativeLoadAuthorized","actualSourceTests","actualD3dFixture","actualForeignAbi","hardwareAcceptance","actualProductUiAcceptance","linkedMaterialComplete","rightsApproved","relinkVerified","packageApproved","releaseAuthorized","retentionAuthorized"):
            self.assertFalse(p[key])
        self.assertIsNone(p["nativePolicySha256"])
    def test_common_candidate_and_graph_binding_not_weakened(self):
        for mutate in (lambda r:r.update(dllSha256="0"*64),lambda r:r["stagedCandidate"].update(sha256="0"*64),lambda r:r["foreignAbi"].update({"test-desktop-embed.py":"PASS"}),lambda r:r.update(releaseAuthorized=True),lambda r:r["fixtureBundles"].pop("d3d11")):
            r=self.synthetic();mutate(r)
            with self.assertRaises((ValueError,KeyError)):M["build_plan"](C(r),GRAPH,RAW,WITNESS)
        with self.assertRaises(ValueError):M["build_plan"](C(self.synthetic()),GRAPH+b" ",RAW,WITNESS)
    def test_hardfalse_no_API_or_caller_override(self):
        with patch.dict(os.environ,{"RF_NATIVE_0111":"true","RF_STANDARD_USER_CPWL_0111":"true"}),patch.object(ctypes,"WinDLL",side_effect=AssertionError("no Win32"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no process")) as spawn:
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["require_native_admission"](True,{"releaseAuthorized":True})
            with self.assertRaises(ValueError):M["G"]["require_native_admission"]({"RF_NATIVE_0111":"true"})
            api.assert_not_called();spawn.assert_not_called()
if __name__=="__main__":unittest.main()
