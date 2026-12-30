from pathlib import Path
import runpy
import unittest
M=runpy.run_path(str(Path(__file__).with_name("android_linux_0111_rust_src_native_member_witness.py")))
RAW=Path(__file__).with_name(M["M"]).read_bytes()
class Witness(unittest.TestCase):
    def test_actual_pins(self):
        d=M["validate"](RAW);self.assertEqual(d["compilerRtSourceCandidate"]["actualNativeMemberCount"],29);self.assertFalse(d["releaseAuthorized"])
    def test_resealed_claim_rejected(self):
        with self.assertRaises(ValueError):M["validate"](RAW.replace(b'"rightsApproved":false',b'"rightsApproved":true'))
    def test_missing_native_object_rejected(self):
        with self.assertRaises(ValueError):M["validate"](RAW.replace(b'"nativeNamedMembers":25',b'"nativeNamedMembers":24'))
if __name__=="__main__":unittest.main()
