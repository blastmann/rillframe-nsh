"""Pure candidate-layout and typed fixture tests. No hosted launch or native load."""
import copy,ctypes,json,os,runpy,subprocess,unittest
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
R=N["runtime"]();G=N["G"];P=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl.py"))
HIST=json.loads((HERE/"producer-evidence-history/52759534341/standard-user-cpwl-preflight.json").read_bytes())
def digest(s):return N["sha"](s.encode("ascii"))
def subset(pins,rows):
    ix=sorted(pins.index(r) for r in rows);return {"indexes":ix,"count":len(ix),"sha256":N["sha"](G["canonical"]([pins[i] for i in ix]))}
class Tests(unittest.TestCase):
    def setUp(self):
        self.pins=N["layout_pins"]();old=HIST["runtimeManifest"]["modules"];self.actual=[old[i] for i in HIST["childProof"]["moduleSubset"]["indexes"]]
        self.mapped=[r for r in self.actual if r!=N["LOCAL_VC"]]+[N["SYSTEM_VC"]]
    def test_exact_actual_collision_no_general_waiver(self):
        old=R["cpwl_module_pins"]();self.assertEqual(len(old),79);self.assertEqual(self.pins,[x for x in old if x!=N["LOCAL_VC"]]);self.assertEqual(len(self.pins),78)
        self.assertIn(N["LOCAL_VC"],self.actual);self.assertNotIn(N["SYSTEM_VC"],self.actual);self.assertNotEqual(N["LOCAL_VC"]["sha256"],N["SYSTEM_VC"]["sha256"])
        self.assertEqual(set(N["DIRECT"])-{x["relative"] for x in self.pins if x["base"]=="system32"}-{x for x in N["DIRECT"] if x.startswith("api-ms-")},set())
        with self.assertRaises(ValueError):N["validate_collision_free_baseline"](old,HIST["childProof"]["moduleSubset"])
        with self.assertRaises(ValueError):N["validate_collision_free_baseline"](self.pins,subset(self.pins,[r for r in self.mapped if r!=N["SYSTEM_VC"]]))
        projected=N["validate_collision_free_baseline"](self.pins,subset(self.pins,self.mapped))
        self.assertFalse(projected["candidateLoaded"]);self.assertFalse(projected["nativeLoadAuthorized"])
        for bad in (self.pins+[N["LOCAL_VC"]],self.pins[:-1],[{**self.pins[0],"sha256":digest("bad")},*self.pins[1:]]):
            with self.assertRaises(ValueError):N["validate_collision_free_baseline"](bad,subset(self.pins,self.mapped))
        proof=subset(self.pins,self.mapped)
        for bad in ({**proof,"count":1},{**proof,"indexes":proof["indexes"]+[proof["indexes"][-1]]},{**proof,"sha256":digest("bad")}):
            with self.assertRaises(ValueError):N["validate_collision_free_baseline"](self.pins,bad)
    def test_manifest_schema_distinct_no_layout_fallback(self):
        row=copy.deepcopy(HIST["runtimeManifest"]);row.update(schema=4,modules=self.pins,sources=[{"relative":n,"sha256":N["sha"]((HERE/n).read_bytes()),"size":(HERE/n).stat().st_size} for n in N["layout_source_names"]()])
        self.assertEqual(R["validate_manifest"](row,cpwl=True,native_layout=True),row)
        with self.assertRaises(ValueError):R["validate_manifest"](row,cpwl=True)
        with self.assertRaises(ValueError):R["validate_manifest"]({**row,"modules":R["cpwl_module_pins"]()},cpwl=True,native_layout=True)
        with self.assertRaises(ValueError):R["validate_manifest"]({**row,"sources":row["sources"][:-1]},cpwl=True,native_layout=True)
    def test_typed_foreign_current_plan_and_result(self):
        plan={"status":"NOT_ADMITTED","currentSameRun":{"preflightReceiptVerified":True,"currentLayoutReceiptSha256":digest("layout"),"originalProducerReceiptSha256":digest("producer"),"candidatePlan":{"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":1,"dll":{"sha256":digest("dll"),"bytes":100},"fixtures":{"generic":{"sha256":digest("bundle"),"bytes":100}}}}}
        expected={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":1,"nonce":"c"*32}
        claim={"schema":1,**expected,"case":"test-desktop-host-r3.py","candidateSha256":digest("dll"),"candidateSize":100,"bundleSha256":digest("bundle"),"bundleSize":100,"manifestSha256":digest("manifest"),"sourceMaterialSha256":digest("source"),"modulePolicySha256":digest("modules"),"profileIdentitySha256":digest("profile"),"stationIdentitySha256":digest("station"),"desktopIdentitySha256":digest("desktop"),"childToken":HIST["actualChildToken"],"childRootIdentitySha256":digest("root"),"currentHarmlessReceiptSha256":digest("layout"),"currentLayoutReceiptSha256":digest("layout"),"currentProducerReceiptSha256":digest("producer"),"nativePlanSha256":N["sha"](G["canonical"](plan))}
        self.assertEqual(N["validate_foreign_claim"](claim,expected,plan),claim)
        for key,value in (("case","arbitrary.py"),("candidateSha256",digest("wrong")),("candidateSize",101),("bundleSha256",digest("wrong")),("currentLayoutReceiptSha256",digest("old")),("nativePlanSha256",digest("forged")),("nonce","d"*32),("childToken",{**claim["childToken"],"adminEnabled":True})):
            with self.assertRaises(ValueError):N["validate_foreign_claim"]({**claim,key:value},expected,plan)
        bp=copy.deepcopy(HIST["childProof"]);bp.update(nonce=claim["nonce"],token=claim["childToken"],runtimeManifestSha256=claim["manifestSha256"],sourceMaterialSha256=claim["sourceMaterialSha256"],profileIdentitySha256=claim["profileIdentitySha256"],stationIdentitySha256=claim["stationIdentitySha256"],desktopIdentitySha256=claim["desktopIdentitySha256"])
        result={"schema":1,"baselineProof":bp,"nonce":claim["nonce"],"case":claim["case"],"marker":N["MARKERS"][claim["case"]],"token":claim["childToken"],"childRootIdentitySha256":claim["childRootIdentitySha256"],"candidateSha256":claim["candidateSha256"],"bundleSha256":claim["bundleSha256"],"mappedBeforeSha256":digest("before"),"mappedAfterSha256":digest("after"),"mappedFinalSha256":digest("final"),"runtimeSha256":N["SYSTEM_FH4"]["sha256"],"runtimeVcSha256":N["SYSTEM_VC"]["sha256"],"actualHiddenD3dReadback":True,"foreignAbiPass":True,"hardwareAcceptance":False,"actualProductUiAcceptance":False,"releaseAuthorized":False}
        self.assertEqual(N["foreign_result"](G["canonical"](result),claim),result)
        for key,value in (("marker","fake"),("runtimeVcSha256",N["LOCAL_VC"]["sha256"]),("foreignAbiPass",False),("actualHiddenD3dReadback",False),("actualProductUiAcceptance",True),("baselineProof",{**bp,"nonce":"f"*32})):
            with self.assertRaises(ValueError):N["foreign_result"](G["canonical"]({**result,key:value}),claim)
    def test_all_new_actual_entries_hardfalse(self):
        with patch.object(ctypes,"WinDLL",side_effect=AssertionError("no actual API"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no process")) as spawn:
            for fn,args,kw in ((N["actual_foreign_case"],(None,)*7,{}),(N["execute_foreign_fixture"],(None,)*6,{}),(R["held_runtime"],(None,)*5,{"cpwl":True,"native_layout":True}),(R["module_subset"],(None,)*4,{"native_layout":True}),(P["run_preflight"],(None,None),{"native_layout":True}),(P["run_cpwl"],(None,)*16,{"native_layout":True})):
                with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
                    if fn is R["held_runtime"]:
                        with fn(*args,**kw):self.fail()
                    else:fn(*args,**kw)
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):runpy.run_path(str(HERE/"windows-0111-standard-user-native-child.py"))["main"]()
            api.assert_not_called();spawn.assert_not_called()
if __name__=="__main__":unittest.main()
