from pathlib import Path
import runpy
import unittest
M=runpy.run_path(str(Path(__file__).with_name("android_linux_0111_shared_source_delivery_checkpoint.py")))
RAW=Path(__file__).with_name(M["M"]).read_bytes()
class TestCheckpoint(unittest.TestCase):
    def test_exact_local_checkpoint(self):
        d=M["validate"](RAW)
        self.assertEqual(d["coverage"]["sharedRegistryArchives"],636)
        self.assertFalse(d["releaseAuthorized"])
    def test_tampered_envelope_rejected(self):
        with self.assertRaises(ValueError):M["validate"](RAW.replace(b'"rightsApproved":false',b'"rightsApproved":true'))
    def test_fake_delivery_evidence_rejected(self):
        with self.assertRaises(ValueError):M["validate"](RAW,b"{}\n")
if __name__=="__main__":unittest.main()
