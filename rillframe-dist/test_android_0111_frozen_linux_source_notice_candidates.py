import pathlib
import tempfile
import unittest
import android_0111_frozen_linux_source_notice_candidates as V

M=V.HERE/"android-0111-frozen-linux-source-notice-closure-candidates.json"
Z=V.HERE/"android-0111-frozen-linux-source-notice-objects.zip"
class LinuxMaterialTests(unittest.TestCase):
    def test_exact_source_and_notice_objects(self):
        self.assertEqual(V.verify(M,Z),"LINUX_SOURCE_NOTICE_CANDIDATES_MATCH_RELEASE_BLOCKED")
    def test_forged_authority_and_zip_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            p=pathlib.Path(directory)/"forged"
            p.write_bytes(M.read_bytes().replace(b'"rightsApproved":false',b'"rightsApproved":true',1))
            with self.assertRaises(ValueError):V.verify(p,Z)
            p.write_bytes(Z.read_bytes()+b"extra")
            with self.assertRaises(ValueError):V.verify(M,p)
    def test_missing_actual_and_historical_input_rejected(self):
        with self.assertRaises(ValueError):V.verify(M,Z,old=M)
        with self.assertRaises(ValueError):V.verify(M,Z,material=M)
if __name__=="__main__":unittest.main()
