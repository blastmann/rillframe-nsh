import pathlib
import shutil
import tempfile
import unittest
import linux_0111_frozen_linked_source_coverage as v

ROOT = pathlib.Path(__file__).resolve().parent

class Coverage(unittest.TestCase):
    def test_exact(self):
        self.assertFalse(v.validate(ROOT)["releaseAuthorized"])
    def test_modified_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            (p/v.MANIFEST).write_bytes((ROOT/v.MANIFEST).read_bytes()+b" ")
            with self.assertRaisesRegex(ValueError, "manifest identity"):
                v.validate(p)
    def test_modified_archive(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            shutil.copyfile(ROOT/v.MANIFEST, p/v.MANIFEST)
            (p/v.ZIP).write_bytes((ROOT/v.ZIP).read_bytes()[:-1])
            with self.assertRaisesRegex(ValueError, "object archive identity"):
                v.validate(p)

if __name__ == "__main__":
    unittest.main()
