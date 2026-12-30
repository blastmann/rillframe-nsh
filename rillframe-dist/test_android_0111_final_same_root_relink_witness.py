from pathlib import Path
import runpy
import unittest
M=runpy.run_path(str(Path(__file__).with_name("android_0111_final_same_root_relink_witness.py")))
RAW=Path(__file__).with_name(M["MANIFEST"]).read_bytes()
class Witness(unittest.TestCase):
    def test_exact(self):
        d=M["validate"](RAW)
        self.assertEqual(len(d["subjects"]),8)
        self.assertEqual([v["heldInputs"] for v in d["targets"].values()],[388,387,389])
        self.assertFalse(d["releaseAuthorized"])
    def test_rights_tamper(self):
        with self.assertRaises(ValueError):
            M["validate"](RAW.replace(b'"rightsApproved":false',b'"rightsApproved":true'))
    def test_relabel_linux_reproduction(self):
        with self.assertRaises(ValueError):
            M["validate"](RAW.replace(b'NONPASS_SEPARATE_EVIDENCE',b'PASS'))
    def test_shrink_inputs(self):
        with self.assertRaises(ValueError):
            M["validate"](RAW.replace(b'"heldInputs":388',b'"heldInputs":387'))
if __name__=="__main__":unittest.main()
