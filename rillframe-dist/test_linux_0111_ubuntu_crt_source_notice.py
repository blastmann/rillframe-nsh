import pathlib
import tempfile
import unittest
import linux_0111_ubuntu_crt_source_notice as v
ROOT=pathlib.Path(__file__).resolve().parent
class Evidence(unittest.TestCase):
    def test_exact(self):
        self.assertFalse(v.validate(ROOT)["releaseAuthorized"])
    def test_manifest_changed(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);(p/v.M).write_bytes((ROOT/v.M).read_bytes()+b" ")
            with self.assertRaisesRegex(ValueError,"manifest identity"):v.validate(p)
    def test_duplicate_checksum(self):
        with self.assertRaisesRegex(ValueError,"duplicate checksum"):
            v.checksum_rows(b"Checksums-Sha256:"+bytes([10])+b" "+b"0"*64+b" 1 file"+bytes([10])+b" "+b"0"*64+b" 1 file"+bytes([10]))
if __name__=="__main__":unittest.main()
