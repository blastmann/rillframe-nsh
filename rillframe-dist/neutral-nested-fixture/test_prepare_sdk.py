"""Offline SDK pin and scope contracts; no network or sdkmanager."""
import hashlib,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import prepare_sdk as p
LICENSE="synthetic license"
def metadata(id,version=None,archive_hash=None,dependency=None):
 v=p.PIN[id];parts=(version or v["revision"]).split(".")
 rev="".join(f"<{k}>{x}</{k}>" for k,x in zip(("major","minor","micro"),parts))
 deps="" if id==p.EMULATOR else '<dependencies><dependency path="'+(dependency or p.EMULATOR)+'"><min-revision><major>33</major><minor>1</minor><micro>24</micro></min-revision></dependency></dependencies>'
 detail="" if id==p.EMULATOR else "<type-details><api-level>35</api-level><abi>x86_64</abi><tag><id>google_apis</id></tag></type-details>"
 host="<host-os>linux</host-os><host-arch>x64</host-arch>" if id==p.EMULATOR else ""
 arc=v["archive"].rsplit("/",1)[-1]
 return f'<root><license id="android-sdk-license">{LICENSE}</license><remotePackage path="{id}">{detail}<revision>{rev}</revision><uses-license ref="android-sdk-license"/>{deps}<channelRef ref="channel-0"/><archives><archive><complete><size>{v["size"]}</size><checksum type="sha1">{archive_hash or v["sha1"]}</checksum><url>{arc}</url></complete>{host}</archive></archives></remotePackage></root>'.encode()
class Tests(unittest.TestCase):
 def test_exact_metadata_and_revision_drift(self):
  with patch.object(p,"LICENSE_HASH",hashlib.sha1(LICENSE.encode()).hexdigest()):
   for id in p.PIN:
    p.validate_metadata(metadata(id),id)
    with self.assertRaises(RuntimeError):p.validate_metadata(metadata(id,"999"),id)
    with self.assertRaises(RuntimeError):p.validate_metadata(metadata(id,archive_hash="0"*40),id)
   with self.assertRaises(RuntimeError):p.validate_metadata(metadata(p.IMAGE,dependency="wrong"),p.IMAGE)
 def test_stable_list_exact(self):
  good="Installed packages:\nPath | Version\nAvailable Packages:\nPath | Version\nemulator | 37.3.10 | Android Emulator\nsystem-images;android-35;google_apis;x86_64 | 9 | Image\nAvailable Updates:\n"
  self.assertEqual(p.available(good),{p.EMULATOR:"37.3.10",p.IMAGE:"9"})
  for bad in (good.replace("37.3.10","37.4.0"),good.replace("Available Packages:","Installed packages:"),good.replace("Available Updates:","emulator | 37.3.10")):
   with self.assertRaises(RuntimeError):p.available(bad)
 def test_only_missing_exact_blockers(self):
  rows=[(x,"SKIPPED" if x=="emulator_accel_check" else "FAIL","") for x in p.MISSING]
  self.assertTrue(p.allowed_missing(rows));self.assertFalse(p.allowed_missing(rows+[("kvm_device_present","FAIL","")]));self.assertFalse(p.allowed_missing(rows[:-1]));self.assertFalse(p.allowed_missing([]))
 def test_install_delta(self):
  prior={"platform-tools":("37.0.3","hash")}
  after={**prior,p.EMULATOR:("37.3.10","a"),p.IMAGE:("9","b")}
  p.verify_delta(prior,after)
  for bad in ({**after,"unrequested":("1","x")},{**after,"platform-tools":("38","x")},{**after,p.EMULATOR:("37.4","a")}):
   with self.assertRaises(RuntimeError):p.verify_delta(prior,bad)
 def test_package_xml_snapshot_normalizes_stable_versions(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);f=root/"package.xml";f.write_text('<root><localPackage path="system-images;android-35;google_apis;x86_64"><revision><major>9</major><minor>0</minor><micro>0</micro></revision></localPackage></root>')
   self.assertEqual(p.package_map(root)[p.IMAGE][0],"9")
   f.write_text('<root><localPackage path="platforms;android-37"><revision><major>3</major><preview>1</preview></revision></localPackage></root>')
   self.assertEqual(p.package_map(root)["platforms;android-37"][0],"3-preview1")
 def test_existing_license_only(self):
  with tempfile.TemporaryDirectory() as d:
   r=Path(d);self.assertFalse(p.license_present(r));(r/"licenses").mkdir();f=r/"licenses/android-sdk-license";f.write_text("other\n");self.assertFalse(p.license_present(r));f.write_text("other\n"+p.LICENSE_HASH+"\n");self.assertTrue(p.license_present(r))
 def test_exact_download_bound(self):
  self.assertEqual(sum(x["size"] for x in p.PIN.values()),2088884790)
  self.assertEqual(set(p.PIN),{p.EMULATOR,p.IMAGE})
if __name__=="__main__":unittest.main(verbosity=2)
