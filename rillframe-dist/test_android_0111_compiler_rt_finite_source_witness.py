from pathlib import Path
import runpy
import unittest
M = runpy.run_path(str(Path(__file__).with_name("android_0111_compiler_rt_finite_source_witness.py")))
P = Path(__file__).parent
RAW = (P / M["RECEIPT"]).read_bytes()
OLD = (P / M["PREVIOUS"]).read_bytes()
def validate(raw=RAW, old=OLD):
    return M["validate"](raw, old, P / M["LICENSE_ARCHIVE"])
class Witness(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(len(validate()["rows"]), 23)
    def test_authority_tamper(self):
        with self.assertRaises(ValueError):
            validate(RAW.replace(b'"rightsApproved":false', b'"rightsApproved":true'))
    def test_old_member_tamper(self):
        with self.assertRaises(ValueError):
            validate(old=OLD.replace(b'"nativeNamedMembers":25', b'"nativeNamedMembers":24'))
    def test_wrong_object(self):
        with self.assertRaises(ValueError):
            M["exact_object"](b"wrong", validate()["rows"][0])
    def test_wrong_member(self):
        with self.assertRaises(ValueError):
            M["mapped_source"]("armv7-linux-androideabi", "123-foreign.o")
if __name__ == "__main__":
    unittest.main()
