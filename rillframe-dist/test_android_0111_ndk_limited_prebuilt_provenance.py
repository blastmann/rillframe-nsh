from pathlib import Path
import runpy
import unittest
M=runpy.run_path(str(Path(__file__).with_name("android_0111_ndk_limited_prebuilt_provenance.py")))
RAW=Path(__file__).with_name(M["MANIFEST"]).read_bytes()
class Witness(unittest.TestCase):
    def test_exact(self):
        d=M["validate"](RAW)
        self.assertEqual(len(d["api28PrebuiltRows"]),24)
        self.assertEqual(d["newHeldTargetObservation"]["sameExactNdkRows"],27)
        self.assertFalse(d["rightsApproved"])
    def test_mismatch_not_relabelled(self):
        with self.assertRaises(ValueError):
            M["validate"](RAW.replace(b'"exactPrebuiltBlobMatch":false',b'"exactPrebuiltBlobMatch":true',1))
    def test_independent_count_not_overclaimed(self):
        with self.assertRaises(ValueError):
            M["validate"](RAW.replace(b'"officialMetadataIndependentlyTranscribed":false',b'"officialMetadataIndependentlyTranscribed":true',1))
    def test_bionic_revision_not_inferred(self):
        with self.assertRaises(ValueError):
            M["validate"](RAW.replace(b'"exactBionicSourceCommitProven":false',b'"exactBionicSourceCommitProven":true'))
if __name__=="__main__":unittest.main()
