import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch
M=runpy.run_path(str(Path(__file__).with_name("ios_0111_neutral_probe.py")))
H="a"*40;T="b"*40
def env():
    return {"GITHUB_REPOSITORY":M["REPO"],"GITHUB_REF":M["REF"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"macOS","RUNNER_ARCH":"ARM64","IOS_RUNNER_LABEL":"macos-26","IOS_NATIVE_PROBE":"true","IOS_PREFLIGHT":"false","ANDROID_EMBED":"false","EXPECTED_HEAD":H,"EXPECTED_TREE":T,"GITHUB_SHA":H,"GITHUB_RUN_ID":"1","IOS_SIMULATOR_TEST":"false"}
def raw(x):return json.dumps(x).encode()
class Test(unittest.TestCase):
    def test_exact_scope(self):
        self.assertFalse(M["identity"](env())["simulatorTestRequested"])
        for k,v in {"IOS_RUNNER_LABEL":"macos-26-xlarge","IOS_PREFLIGHT":"true","ANDROID_EMBED":"true","GITHUB_REF":"refs/heads/main","GITHUB_RUN_ATTEMPT":"2","RUNNER_ARCH":"X64","EXPECTED_TREE":"bad","IOS_SIMULATOR_TEST":"1"}.items():
            with self.assertRaises(ValueError):M["identity"]({**env(),k:v})
    def test_simulator_shutdown_only_no_identifier_export(self):
        r="com.apple.CoreSimulator.SimRuntime.iOS-26-1"
        udid="11111111-2222-3333-4444-555555555555"
        dev={"isAvailable":True,"state":"Shutdown","deviceTypeIdentifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17","udid":udid}
        runtimes={"runtimes":[{"identifier":r,"version":"26.1","isAvailable":True}]}
        device,summary=M["selected_simulator"](raw(runtimes),raw({"devices":{r:[dev]}}))
        self.assertEqual(device,udid);self.assertNotIn(udid,str(summary))
        device,summary=M["selected_simulator"](raw(runtimes),raw({"devices":{r:[{**dev,"state":"Booted"}]}}))
        self.assertIsNone(device);self.assertEqual(summary["availableShutdownIPhones"],0)
        with self.assertRaises(ValueError):M["selected_simulator"](raw(runtimes),raw({"devices":{r:[dev,dev]}}))
    def test_exact_tests_all_pass(self):
        cases=[{"nodeType":"Test Case","name":n,"result":"Passed"} for n in sorted(M["TESTS"])]
        row={"testNodes":[{"children":cases}]}
        self.assertEqual(set(M["validate_tests"](raw(row))),M["TESTS"])
        for bad in (cases[:-1],cases+cases[:1],[{**cases[0],"result":"Skipped"},*cases[1:]], [{**cases[0],"name":"unexpected"},*cases[1:]]):
            with self.assertRaises(ValueError):M["validate_tests"](raw({"testNodes":[{"children":bad}]}))
    def test_build_plan_never_signs_and_test_requires_explicit_opt_in(self):
        root=Path.cwd().resolve();project=root/"NeutralProbe.xcodeproj";dest=root/"Owned"
        udid="11111111-2222-3333-4444-555555555555"
        for req,device in ((False,udid),(True,None)):
            plan=M["command_plan"](project,dest,req,device)
            self.assertIsNone(plan["test"]);self.assertEqual(plan["build"][-1],"build-for-testing")
        plan=M["command_plan"](project,dest,True,udid)
        self.assertEqual(plan["test"][-1],"test-without-building")
        for args in plan.values():
            self.assertIn("CODE_SIGNING_ALLOWED=NO",args);self.assertIn("CODE_SIGNING_REQUIRED=NO",args)
            self.assertIn("CODE_SIGN_IDENTITY=",args);self.assertNotIn("-allowProvisioningUpdates",args)
        with self.assertRaises(ValueError):M["command_plan"](project,dest,True,"host-or-remote")
    def test_diagnostic_projection_does_not_disclose_raw_line(self):
        raw=(b'CODE_SIGNING_ALLOWED=NO\n'
             b'xcodebuild: error: Unable to find a destination matching /private/SECRET-id\n'
             b'error: Failed to install app. Error Domain=MIInstallerErrorDomain Code=13 path=/secret/UDID\n'
             b'error: unknown reason token=PRIVATE\n')
        out=M["diagnostic_bytes"](raw)
        self.assertEqual(out["categories"],["DESTINATION_UNAVAILABLE","SIMULATOR_INSTALL"])
        self.assertEqual(out["knownDomainCodes"],[{"domain":"MIInstallerErrorDomain","code":13}])
        self.assertEqual(out["errorLineCount"],3);self.assertEqual(len(out["firstErrorLineSha256"]),3)
        for word in ("SECRET","UDID","PRIVATE","/private","/secret"):
            self.assertNotIn(word,str(out))
        self.assertEqual(M["diagnostic_bytes"](b'xcodebuild: error: unknown token')['categories'],['OTHER_ERROR'])
    def test_destination_selected_only_in_available_section(self):
        udid="11111111-2222-3333-4444-555555555555"
        available=(f'Available destinations for the "NeutralProbe" scheme:\n {{ platform:iOS Simulator, arch:arm64, id:{udid}, name:iPhone }}\n').encode()
        row=M["destination_observation"](available,udid);self.assertTrue(row['exactSelectedAdvertised']);self.assertNotIn(udid,str(row))
        bad=(f'Ineligible destinations for the "NeutralProbe" scheme:\n {{ platform:iOS Simulator, id:{udid}, error:Unavailable }}\n').encode()
        self.assertFalse(M["destination_observation"](available+bad,udid)['exactSelectedAdvertised'])
        self.assertIsNone(M["destination_observation"](bad,udid)['exactSelectedAdvertised'])
        intel=available.splitlines()[1].replace(b'arch:arm64',b'arch:x86_64')+b'\n'
        self.assertTrue(M["destination_observation"](available+intel,udid)['exactSelectedAdvertised'])
        no_arch=available.replace(b'arch:arm64, ',b'')
        self.assertFalse(M["destination_observation"](no_arch,udid)['exactSelectedAdvertised'])
        ineligible_with_arch=bad.replace(b'id:',b'arch:x86_64, id:')
        self.assertFalse(M["destination_observation"](available+ineligible_with_arch,udid)['exactSelectedAdvertised'])
    def test_diagnostic_projection_bound_explicit(self):
        out=M["diagnostic_bytes"](b'error: '+b'x'*17000+b'\n'+b'error: unknown\n')
        self.assertFalse(out['projectionComplete']);self.assertEqual(out['errorLineCount'],1)
        self.assertTrue(M["diagnostic_bytes"](b'error: unknown')['projectionComplete'])
    def test_failure_result_is_observation_not_pass(self):
        row={"testNodes":[{"children":[{"nodeType":"Test Case","name":"testNativeNavigationState()","result":"Failed"},{"nodeType":"Test Case","name":"secret name","result":"Passed"}]}]}
        out=M["test_result_observation"](raw(row));self.assertEqual(out['knownCases'],[{'name':'testNativeNavigationState()','result':'Failed'}]);self.assertEqual(out['unknownCaseCount'],1);self.assertNotIn('secret',str(out))
        with self.assertRaises(ValueError):M["validate_tests"](raw(row))
    def test_diagnostic_failure_still_runs_actual_postflight_control_flow(self):
        glob=M["execute_test"].__globals__;calls=[];receipt={"exitCode":65,"guard":None};root=Path.cwd().resolve()
        for error in (ValueError("hash mismatch"),OSError("read failure"),TypeError("malformed")):
            obs={"testPostflightVerified":False}
            def fail(*args):raise error
            with patch.dict(glob,{"owned_command":lambda *args:receipt,"command_diagnostic":fail}):
                with self.assertRaises(type(error)):
                    M["execute_test"]({"test":["unused"]},root,{},root,obs,lambda:calls.append("postflight") or True)
            self.assertEqual(obs["test"],receipt);self.assertEqual(obs["testDiagnostic"],{"status":"NOT_PROVEN"});self.assertTrue(obs["testPostflightVerified"])
        self.assertEqual(calls,["postflight"]*3)
        obs={"testPostflightVerified":True}
        def broken_postflight():raise OSError("private")
        with patch.dict(glob,{"owned_command":lambda *args:receipt,"command_diagnostic":lambda *args:{}}):
            M["execute_test"]({"test":["unused"]},root,{},root,obs,broken_postflight)
        self.assertFalse(obs["testPostflightVerified"])
    def test_postflight_checks_both_even_if_toolchain_query_fails(self):
        calls=[];glob=M["postflight_checks"].__globals__
        def host(*args):calls.append("host");raise OSError("private")
        def source(*args):calls.append("source");return {"exact":True}
        with patch.dict(glob,{"host":host,"git_source":source}):
            self.assertFalse(M["postflight_checks"](Path.cwd(),{},None,{}, {"exact":True}))
        self.assertEqual(calls,["host","source"])
    def test_intersection_selects_only_explicit_eligible_and_hides_uuids(self):
        a="11111111-2222-3333-4444-555555555555";b="22222222-2222-3333-4444-555555555555";c="33333333-2222-3333-4444-555555555555";d="44444444-2222-3333-4444-555555555555"
        candidates={a:((26,5),"iPhone-17",a,"26.5"),b:((26,4),"iPhone-16",b,"26.4"),c:((26,5),"iPhone-17",c,"26.5"),d:((26,5),"iPhone-17",d,"26.5")}
        rows=(f'Available destinations for the scheme:\n {{ platform:iOS Simulator, id:{a}, name:iPhone }}\n'
              f' {{ platform:iOS Simulator, arch:arm64, id:{b}, name:iPhone }}\n'
              f' {{ platform:iOS Simulator, arch:x86_64, id:{b}, name:iPhone }}\n'
              f' {{ platform:iOS Simulator, arch:arm64, id:{c}, name:iPhone }}\n'
              f' {{ platform:iOS Simulator, arch:arm64, id:{d}, name:iPhone }}\n'
              f' {{ platform:iOS Simulator, arch:arm64, id:{d}, name:iPhone }}\n'
              f'Ineligible destinations for the scheme:\n {{ platform:iOS Simulator, id:{c}, error:Unavailable }}\n').encode()
        chosen,obs=M["destination_intersection"](rows,candidates)
        self.assertEqual(chosen,b);self.assertEqual(obs['selectedRuntimeVersion'],'26.4');self.assertEqual(obs['counts'],{'eligibleShutdownIPhones':4,'availableSimulatorRows':6,'availableExplicitArm64Rows':4,'availableMissingArchRows':1,'availableOtherArchRows':1,'matchingAvailableUUIDs':4,'matchingIneligibleUUIDs':1,'ambiguousArm64UUIDs':1,'intersectionUUIDs':1})
        for uid in candidates:self.assertNotIn(uid,str(obs))
        for unexpected in (a+'Z',b+'Z'):
            text=(f'Available destinations for the scheme:\n {{ platform:iOS Simulator, arch:arm64, id:{unexpected}, name:iPhone }}\n').encode()
            selected,row=M["destination_intersection"](text,candidates);self.assertIsNone(selected);self.assertEqual(row['counts']['intersectionUUIDs'],0)
    def test_intersection_no_arch_or_ineligible_never_selects(self):
        a="11111111-2222-3333-4444-555555555555";c={a:((26,5),"iPhone-17",a,"26.5")}
        rows=(f'Available destinations for the scheme:\n {{ platform:iOS Simulator, id:{a}, name:iPhone }}\n').encode()
        selected,obs=M["destination_intersection"](rows,c);self.assertIsNone(selected);self.assertEqual(obs['counts']['availableMissingArchRows'],1)
        rows=(f'Available destinations for the scheme:\n {{ platform:iOS Simulator, arch:arm64, id:{a}, name:iPhone }}\nIneligible destinations for the scheme:\n {{ platform:iOS Simulator, arch:x86_64, id:{a}, name:iPhone }}\n').encode()
        selected,obs=M["destination_intersection"](rows,c);self.assertIsNone(selected);self.assertEqual(obs['counts']['matchingIneligibleUUIDs'],1)
    def test_requested_simulator_without_proven_candidate_is_nonpass(self):
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace
        glob=M["collect"].__globals__
        for requested,failed,expected in ((True,False,"NO_ELIGIBLE_SHUTDOWN_IPHONES"),(True,True,"SIMULATOR_QUERY_NOT_PROVEN"),(False,False,None),(False,True,None)):
            with self.subTest(requested=requested,query_failed=failed), TemporaryDirectory() as temp:
                calls=[]
                def query(*args,**kwargs):
                    if failed:raise OSError("unproven")
                    return raw({"runtimes":[]}) if "runtimes" in args[0] else raw({"devices":{}})
                def command(*args):
                    calls.append(args[4]);return {"exitCode":0,"guard":None}
                with patch.dict(glob,{"platform":SimpleNamespace(system=lambda:"Darwin",machine=lambda:"arm64"),
                        "shutil":SimpleNamespace(disk_usage=lambda p:SimpleNamespace(free=M["MIN_FREE"])),
                        "git_source":lambda *a:{"exact":True},"historical_compile":lambda *a:{},
                        "historical_diagnostic":lambda *a:{},"host":lambda *a:({},{"exact":True}),
                        "query":query,"ordinary":lambda p,*a:p,"owned_command":command,
                        "test_products":lambda *a:{"status":"OBSERVED"}}):
                    row=M["collect"](Path(temp),Path(temp),{**env(),"IOS_SIMULATOR_TEST":"true" if requested else "false"})
                self.assertEqual(calls,["build"]);self.assertEqual(row["build"]["exitCode"],0)
                self.assertEqual(row["status"],"NONPASS" if requested else "COMPILE_ONLY_SIMULATOR_NOT_RUN")
                self.assertEqual(row["phase"],"simulator-eligibility" if requested else "complete")
                self.assertEqual(row["simulator"]["availableShutdownIPhones"],None if failed else 0)
                self.assertEqual(row["simulator"].get("selectionReason"),expected)
                for key in ("destinations","test","testDiagnostic","testResultObservation","testCases"):
                    self.assertIsNone(row[key])
                self.assertFalse(row["testPostflightVerified"])
    def test_exact_prior_destination_block(self):
        row=M["historical_diagnostic"](Path(__file__).resolve().parents[1]);self.assertEqual(row['compileExit'],0);self.assertEqual(row['simulatorTest'],'NOT_RUN');self.assertEqual(row['overall'],'NONPASS')
    def test_exact_prior_compile_nonpass(self):
        row=M["historical_compile"](Path(__file__).resolve().parents[1]);self.assertEqual(row['compileExit'],0);self.assertEqual(row['simulatorTestExit'],65);self.assertEqual(row['overall'],'NONPASS')
    def test_project_inventory_exact(self):
        root=Path(__file__).parent/"neutral-ios-probe"
        self.assertEqual({p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()},M["FILES"])
        project=(root/"NeutralProbe.xcodeproj/project.pbxproj").read_text()
        self.assertNotIn("DEVELOPMENT_TEAM",project)
        self.assertNotIn("XCRemoteSwiftPackageReference",project)
        self.assertIn("CODE_SIGNING_ALLOWED = NO",project)
        ids=set(re.findall(r"(?m)^\s*([0-9A-F]{24}) = \{isa",project))
        self.assertTrue(ids);self.assertEqual(ids,set(re.findall(r"[0-9A-F]{24}",project)))
        tree=ET.parse(root/"NeutralProbe.xcodeproj/xcshareddata/xcschemes/NeutralProbe.xcscheme")
        self.assertTrue(all(x.attrib["BlueprintIdentifier"] in ids for x in tree.iter("BuildableReference")))
if __name__=="__main__":unittest.main()
