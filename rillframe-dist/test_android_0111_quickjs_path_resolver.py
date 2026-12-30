"""Synthetic delta negatives and exact retained source replay; never invoke Cargo."""
import copy
import unittest
from pathlib import Path
import android_0111_quickjs_path_resolver as Q
LOCK=Q.F.MATERIAL/"Cargo.lock"
OLD=LOCK.read_bytes()
# Test only: model the prospective single-row change in memory, NEVER save
# these bytes as a Cargo.lock or claim actual resolution.
TEST_OLD_ROW=b'name = "quickjs-jit-macro"\nversion = "0.15.3"\nsource = "'+Q.R.REGISTRY.encode()+b'"\nchecksum = "'+Q.ARCHIVE_SHA.encode()+b'"\n'
TEST_PATH_ROW=b'name = "quickjs-jit-macro"\nversion = "0.15.3"\n'
def synthetic():
    assert OLD.count(TEST_OLD_ROW)==1
    return OLD.replace(TEST_OLD_ROW,TEST_PATH_ROW)
class Resolver(unittest.TestCase):
    def test_exact_source_plan(self):
        raw=(Q.MATERIAL/"source-projection.json").read_bytes()
        self.assertEqual(Q.sha(raw),"1fd9a61ff39d4c547f1e9b8c93f7dd3aea62a3eff207dd358984543e875171d7")
        self.assertFalse(Q.RESOLVER_ADMITTED)
    def test_synthetic_single_row_positive(self):
        a,b=Q.verify_lock_delta(OLD,synthetic());self.assertEqual(len(a),len(b));self.assertIn(Q.NEW,b)
    def test_synthetic_other_checksum_negative(self):
        new=synthetic();marker=b'checksum = "'
        at=new.index(marker)+len(marker)
        tampered=new[:at]+(b"0" if new[at:at+1]!=b"0" else b"1")+new[at+1:]
        with self.assertRaisesRegex(ValueError,"UNCHANGED_OTHER_CHECKSUMS"):Q.verify_lock_delta(OLD,tampered)
    def test_synthetic_extra_package_negative(self):
        with self.assertRaisesRegex(ValueError,"ONLY_REGISTRY_TO_PATH_ROW"):Q.verify_lock_delta(OLD,synthetic()+b'\n[[package]]\nname = "difference"\nversion = "2.0.0"\n')
    def test_synthetic_edge_negative(self):
        new=synthetic().replace(TEST_PATH_ROW+b'dependencies = [\n',TEST_PATH_ROW+b'dependencies = [\n "adler2",\n',1)
        self.assertNotEqual(new,synthetic())
        with self.assertRaises(ValueError):Q.verify_lock_delta(OLD,new)
    def test_patch_exact_context_and_path_negative(self):
        good=b"--- a/x\n+++ b/x\n@@ -1,1 +1,1 @@\n-a\n+b\n"
        self.assertEqual(Q.patch_exact({"x":b"a\n"},good,{"x"}),{"x":b"b\n"})
        with self.assertRaises(ValueError):Q.patch_exact({"x":b"c\n"},good,{"x"})
        with self.assertRaises(ValueError):Q.patch_exact({"x":b"a\n"},good.replace(b"a/x",b"a/other"),{"x"})
if __name__=="__main__":unittest.main()
