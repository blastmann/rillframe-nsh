"""Synthetic preflight only; no device, sudo or SDK work."""
import unittest,stat
from types import SimpleNamespace
from unittest.mock import patch
from preflight_hosted import inventory,failures,SDK_FILES,GIB,Ops,hosted_context,REPO,may_prepare,PINNED_SDK_MISSING
E={"ANDROID_HOME":"/usr/local/lib/android/sdk","RUNNER_TEMP":"/tmp/neutral"}
class Fake:
 def __init__(self,missing=(),kvm=True,rw=True,permit=True,accel=True,disk=13*GIB):
  self.missing=set(missing);self.present=kvm;self.rw=rw;self.permit=permit;self.accelerates=accel;self.free=disk;self.prepares=0;self.accels=0
 def directory(self,p):return True
 def file(self,p):return not any(str(p.as_posix()).endswith(i) for i in self.missing)
 def executable(self,p):return self.file(p)
 def kvm_present(self):return self.present
 def kvm_access(self):return self.rw
 def kvm_prepare(self):self.prepares+=1;self.rw=self.permit;return self.permit
 def accel(self,p):self.accels+=1;return self.accelerates
 def disk(self,p):return self.free
 def command(self,n):return True
class Tests(unittest.TestCase):
 def test_hosted_context_rejects_missing_selfhosted_and_nonlinux(self):
  verified=dict(RUNNER_ENVIRONMENT="github-hosted",GITHUB_ACTIONS="true",GITHUB_REPOSITORY=REPO,GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REF="refs/heads/codex/nsh-0111-generic-nested-view",GITHUB_RUN_ATTEMPT="1")
  self.assertTrue(hosted_context(verified,"linux"))
  self.assertFalse(hosted_context({**verified,"RUNNER_ENVIRONMENT":"self-hosted"},"linux"))
  self.assertFalse(hosted_context({k:v for k,v in verified.items() if k!="RUNNER_ENVIRONMENT"},"linux"))
  self.assertFalse(hosted_context(verified,"win32"))
 def test_kvm_lstat_refuses_link_and_regular_file(self):
  for mode,expected in ((stat.S_IFCHR,True),(stat.S_IFLNK,False),(stat.S_IFREG,False)):
   with patch("pathlib.Path.lstat",return_value=SimpleNamespace(st_mode=mode)):
    self.assertEqual(Ops().kvm_present(),expected)
    if not expected:
     with patch("subprocess.run") as run:self.assertFalse(Ops().kvm_prepare());run.assert_not_called()
 def test_kvm_identity_change_before_privileged_command(self):
  old=SimpleNamespace(st_mode=stat.S_IFCHR,st_dev=1,st_ino=2,st_rdev=3)
  replaced=SimpleNamespace(st_mode=stat.S_IFCHR,st_dev=1,st_ino=4,st_rdev=3)
  with patch("pathlib.Path.lstat",side_effect=[old,old,replaced]),patch("os.getuid",return_value=1000,create=True),patch("os.getgid",return_value=1000,create=True),patch("subprocess.run") as run:
   self.assertFalse(Ops().kvm_prepare());run.assert_not_called()
 def test_sdk_setup_opt_in_exact_only(self):
  self.assertFalse(may_prepare({},PINNED_SDK_MISSING))
  self.assertFalse(may_prepare({"SDK_PREPARE":"false"},PINNED_SDK_MISSING))
  self.assertTrue(may_prepare({"SDK_PREPARE":"true"},PINNED_SDK_MISSING))
  self.assertFalse(may_prepare({"SDK_PREPARE":"true"},PINNED_SDK_MISSING|{"kvm_device_present"}))
  self.assertFalse(may_prepare({"SDK_PREPARE":"true"},set()))
 def test_ready(self):
  f=Fake();self.assertEqual(failures(inventory(E,f)),[]);self.assertEqual(f.prepares,0);self.assertEqual(f.accels,1)
 def test_kvm_missing_and_multiple_sdk_missing(self):
  f=Fake(kvm=False,missing=[SDK_FILES["emulator_binary"],SDK_FILES["system_image_api35_google_apis_x86_64"]],disk=GIB)
  fail=failures(inventory(E,f))
  self.assertEqual(f.prepares,0);self.assertEqual(f.accels,0)
  self.assertIn("kvm_device_present",fail);self.assertIn("emulator_binary",fail);self.assertIn("system_image_api35_google_apis_x86_64",fail);self.assertIn("runner_disk_12GiB",fail)
  self.assertIn("emulator_accel_check",fail)
 def test_permission_and_acceleration_fail(self):
  f=Fake(rw=False,permit=False);self.assertIn("kvm_read_write_after",failures(inventory(E,f)));self.assertEqual(f.prepares,1);self.assertEqual(f.accels,0)
  f=Fake(accel=False);self.assertEqual(failures(inventory(E,f)),["emulator_accel_check"])
 def test_redacts_unknown_sdk_root(self):
  f=Fake();rows=inventory({**E,"ANDROID_HOME":"/private/secret"},f);self.assertIn("sdk_root",failures(rows));self.assertNotIn("secret",str(rows));self.assertEqual(f.accels,0)
if __name__=="__main__":unittest.main(verbosity=2)
