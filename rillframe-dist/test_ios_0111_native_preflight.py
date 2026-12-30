import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch
from types import SimpleNamespace
M=runpy.run_path(str(Path(__file__).with_name("ios_0111_native_preflight.py")))
G=M["collect"].__globals__
H="a"*40
T="b"*40
def env():
 return {"GITHUB_REPOSITORY":M["REPO"],"GITHUB_REF":M["REF"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"macOS","RUNNER_ARCH":"ARM64","GITHUB_SHA":H,"EXPECTED_HEAD":H,"EXPECTED_TREE":T,"GITHUB_RUN_ID":"123","ImageVersion":"20261230.1"}
runtime="com.apple.CoreSimulator.SimRuntime.iOS-26-1"
rr={"runtimes":[{"identifier":runtime,"version":"26.1","isAvailable":True}]}
dd={"devices":{runtime:[{"isAvailable":True,"deviceTypeIdentifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17","udid":"NONEXPORTED"}]}}
class TestPreflight(unittest.TestCase):
 def test_identity_and_rejections(self):
  self.assertEqual(M["identity"](env()),{"head":H,"tree":T,"attempt":1,"runId":123})
  for k,v in {"GITHUB_REPOSITORY":"unknown","GITHUB_REF":"refs/heads/main","GITHUB_RUN_ATTEMPT":"2","RUNNER_ENVIRONMENT":"self-hosted","RUNNER_ARCH":"X64","EXPECTED_TREE":"short","GITHUB_SHA":"c"*40}.items():
   e=env();e[k]=v
   with self.assertRaises(ValueError):M["identity"](e)
 def test_sanitized_sim_runtime(self):
  row=M["parse_simulators"](rr,dd)
  self.assertEqual(row,{"iosRuntimeVersions":["26.1"],"availableIPhoneCount":1})
  self.assertNotIn("NONEXPORTED",json.dumps(row))
  with self.assertRaises(ValueError):M["parse_simulators"]({"runtimes":rr["runtimes"]*2},dd)
 def test_observed_and_missing_target_never_admit(self):
  calls=[]
  def query(a,cwd=None):
   calls.append(a)
   if a==["git","rev-parse","HEAD"]:return H
   if a==["git","rev-parse","HEAD^{tree}"]:return T
   if a[0]=="/usr/bin/xcodebuild":return "Xcode 26.1\nBuild version 17A100"
   if "--show-sdk-version" in a:return "26.1"
   if "-print-target-info" in a:return json.dumps({"target":{"triple":a[-1]},"paths":["not retained"]})
   if "runtimes" in a:return json.dumps(rr)
   if "devices" in a:return json.dumps(dd)
   if a[:3]==["rustup","toolchain","list"]:return "1.99.1-aarch64-apple-darwin (default)"
   if "rustc" in a:return "rustc 1.99.1 (abcdef0 2026-12-01)"
   if "cargo" in a:return "cargo 1.99.1 (abcdef0 2026-12-01)"
   if a[:3]==["rustup","target","list"]:return "aarch64-apple-ios-sim"
   raise AssertionError(a)
  with patch.object(G["platform"],"system",return_value="Darwin"),patch.object(G["platform"],"machine",return_value="arm64"),patch.dict(G,{"verify_source":lambda *a:{"commit":M["COMMIT"]}}),patch.object(G["shutil"],"disk_usage",return_value=SimpleNamespace(free=14<<30)):
   obs=M["collect"](Path("."),Path("."),env(),query)
  self.assertEqual(obs["observations"]["rust"]["value"]["targetNames"],["aarch64-apple-ios-sim"])
  self.assertEqual(obs["status"],"OBSERVED_NOT_BUILD_ADMITTED")
  self.assertFalse(any(obs[k] for k in ("compilerInvokedForBuild","simulatorBooted","runtimeInstalled","releaseAuthorized","nativeFixturePassed","rightsApproved")))
  self.assertNotIn("NONEXPORTED",json.dumps(obs));self.assertNotIn("not retained",json.dumps(obs))
  self.assertFalse(any(x in a for a in calls for x in ("build","install","boot")))
 def test_host_precondition_failure(self):
  with patch.object(G["platform"],"system",return_value="Linux"),self.assertRaises(ValueError):
   M["collect"](Path("."),Path("."),env(),lambda *a:self.fail("no actual query"))
if __name__=="__main__":unittest.main()
