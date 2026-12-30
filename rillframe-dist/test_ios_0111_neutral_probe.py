import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
import runpy
import unittest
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
