"""Synthetic preflight only; no device, sudo or SDK work."""
import unittest
from preflight_hosted import inventory,failures,SDK_FILES,GIB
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
