import pathlib
import tempfile
import unittest
import linux_0111_ubuntu_crt_full_source_object_plan as v
ROOT=pathlib.Path(__file__).resolve().parent
class Plan(unittest.TestCase):
    def test_exact(self):
        self.assertFalse(v.validate(ROOT)["releaseAuthorized"])
    def test_plan_changed(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);(p/v.PLAN).write_bytes((ROOT/v.PLAN).read_bytes()+b" ")
            (p/v.CORR).write_bytes((ROOT/v.CORR).read_bytes());(p/v.PRIOR).write_bytes((ROOT/v.PRIOR).read_bytes())
            with self.assertRaisesRegex(ValueError,"plan/correspondence identity"):v.validate(p)
    def test_orig_missing(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileNotFoundError):v.validate(ROOT,orig_dir=pathlib.Path(d))
if __name__=="__main__":unittest.main()
