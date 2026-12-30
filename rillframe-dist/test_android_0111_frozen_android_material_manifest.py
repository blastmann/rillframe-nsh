import json,os
from pathlib import Path
import unittest
import android_0111_frozen_android_material_manifest as m

MANIFEST=Path(__file__).with_name("android-0111-frozen-android-material-observation.json")

class FrozenMaterialCheckpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=MANIFEST.read_bytes();cls.row=m.parse(cls.raw)
    def test_exact_canonical_checkpoint(self):
        self.assertEqual(self.raw,m.pack(self.row))
        self.assertEqual(m.sha(self.raw),"a0b78a165a1131b2d561e31208c66f0223e92498d9c5375eb52057583bb66a75")
        self.assertEqual(self.row["producer"]["run"],52731933172)
        self.assertEqual(self.row["source"]["cargoLockSha256"],m.LOCK)
        self.assertEqual(set(self.row["subjects"]),set(m.SUBJECTS))
    def test_no_release_or_old_pair_relabel(self):
        g=self.row["gates"]
        self.assertIs(g["releaseAuthorized"],False);self.assertIs(g["consumerDefaultAuthorized"],False)
        self.assertEqual(g["newPairedGenericNative"],"NOT_RUN")
        self.assertEqual(g["rights"],"NOT_REVIEWED")
        self.assertEqual(g["relink"],"NOT_RUN_OBJECT_BYTES_NOT_RETAINED")
        self.assertNotEqual(self.row["historicalPair"]["oldAarSha256"],self.row["subjects"]["out/android/nsh.aar"]["sha256"])
        self.assertEqual(self.row["historicalPair"]["status"],"OLD_PAIR_ONLY_NOT_THIS_FROZEN_AAR")
    def test_actual_root_candidates_not_linked_closure(self):
        for row in self.row["targets"].values():
            self.assertEqual(len(row["rootObjects"]),2)
            self.assertEqual(set(row["unresolvedRootTokenSha256"]),{x["pathTokenSha256"] for x in row["rootObjects"]})
            self.assertEqual(len(row["redactedLineSha256"]),8)
            self.assertEqual(row["packagesWithoutRootNoticeCandidate"],{"registry":25,"workspace":10})
        self.assertEqual(self.row["noticeObjects"]["count"],309)
        self.assertEqual(self.row["gates"]["linkedClosure"],"NOT_REVIEWED")

    @unittest.skipUnless(os.environ.get("NSH_0111_FROZEN_ANDROID_ARTIFACT_TEST"),"exact actual artifact required")
    def test_actual_frozen_artifact_replay(self):
        p=Path(os.environ["NSH_0111_FROZEN_ANDROID_ARTIFACT_TEST"])
        self.assertEqual(m.pack(m.derive(p)),self.raw)

if __name__=="__main__":unittest.main()
