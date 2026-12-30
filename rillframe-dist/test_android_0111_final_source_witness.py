import pathlib
import tempfile
import unittest
import android_0111_final_source_witness as v
ROOT=pathlib.Path(__file__).resolve().parent
class Witness(unittest.TestCase):
    def test_exact(self):
        self.assertFalse(v.validate(ROOT)["releaseAuthorized"])
    def test_manifest_changed(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);(p/v.M).write_bytes((ROOT/v.M).read_bytes()+b" ")
            with self.assertRaisesRegex(ValueError,"manifest identity"):v.validate(p)
    def test_zip_changed(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);(p/v.M).write_bytes((ROOT/v.M).read_bytes());(p/v.Z).write_bytes((ROOT/v.Z).read_bytes()[:-1])
            with self.assertRaisesRegex(ValueError,"object ZIP identity"):v.validate(p)
if __name__=="__main__":unittest.main()
