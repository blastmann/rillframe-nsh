import pathlib
import tempfile
import unittest
import linux_0111_rust_library_attribution as v

ROOT=pathlib.Path(__file__).resolve().parent
class Attribution(unittest.TestCase):
    def test_exact(self):
        self.assertFalse(v.validate(ROOT)["releaseAuthorized"])
    def test_manifest_changed(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)
            (p/v.M).write_bytes((ROOT/v.M).read_bytes()+b" ")
            with self.assertRaisesRegex(ValueError,"manifest identity"):v.validate(p)
    def test_prior_changed(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)
            (p/v.M).write_bytes((ROOT/v.M).read_bytes())
            (p/v.PRIOR).write_bytes((ROOT/v.PRIOR).read_bytes()+b" ")
            with self.assertRaisesRegex(ValueError,"prior manifest identity"):v.validate(p)
if __name__=="__main__":unittest.main()
