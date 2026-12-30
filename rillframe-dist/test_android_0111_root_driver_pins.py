import copy,json,unittest
from pathlib import Path
import android_0111_root_driver_pins as P

class Tests(unittest.TestCase):
    def setUp(self):self.rows=copy.deepcopy([*P.DRIVERS.values(),*P.TOOLCHAIN])
    def test_exact_prior_driver_and_toolchain_rows(self):
        self.assertEqual(P.verify_observed_rows(self.rows),P.PINS)
        self.assertEqual(set(P.PINS),{"aarch64-linux-android","armv7-linux-androideabi","x86_64-linux-android"})
    def test_wrapper_and_underlying_toolchain_drift_rejected(self):
        for i in range(len(self.rows)):
            for k,v in (("sha256","0"*64),("bytes",1),("resolved","elsewhere")):
                q=copy.deepcopy(self.rows);q[i][k]=v
                with self.subTest(i=i,k=k),self.assertRaisesRegex(ValueError,"SDK_DRIVER_OR_TOOLCHAIN_DRIFT"):P.verify_observed_rows(q)
    def test_missing_duplicate_or_malformed_rows(self):
        for q in (self.rows[:-1],self.rows+self.rows[:1],[{**self.rows[0],"extra":True}]+self.rows[1:]):
            with self.assertRaises(ValueError):P.verify_observed_rows(q)
    def test_no_unreviewed_sdk_receipt(self):
        for b in (b"",b"{}",b"x"*P.PRIOR_SDK_BYTES):
            with self.assertRaisesRegex(ValueError,"SDK_PRIOR_ATTESTED_IDENTITY_MISMATCH"):P.derive(b)
    def test_workflow_default_off_and_unchanged_android_scope(self):
        root=Path(__file__).resolve().parents[1]
        actual=(root/".github/workflows/rillframe-promote.yml").read_bytes();template=(root/"rillframe-dist/android-0111-material-observation.yml.in").read_bytes()
        self.assertEqual(actual,template);s=actual.decode()
        self.assertIn("root_codegen_witness:\n",s)
        self.assertIn("description: Observe exact root driver and temporary object hashes (no relink or release)\n        type: boolean\n        default: false",s)
        observe=s.split("\n  observe:\n",1)[1].split("\n  resolve_reviewed_candidate_locks:\n",1)[0]
        self.assertIn("inputs.candidate == true && inputs.android_only == true",observe);self.assertIn("part: [android]",observe);self.assertNotIn("candidate/cli.py",observe)
        # The existing separately reviewed Linux-only producer is intentionally
        # present in the same workflow; it is not part of the Android lane.
        if "\n  linux_frozen_cli:\n" in s:
            linux=s.split("\n  linux_frozen_cli:\n",1)[1];self.assertIn("candidate/cli.py",linux);self.assertIn("inputs.android_only == false",linux)
        self.assertLess(observe.index("ROOT_DRIVER_PINS_PREFLIGHT_PASS"),observe.index("timeout 600s cargo fetch --locked"))
        build=observe.split("name: Build existing exact producer with actual root-link observation",1)[1]
        self.assertLess(build.index("unset NSH_AUDIT_ROOT_WITNESS NSH_AUDIT_ROOT_DRIVER_PINS"),build.index("export NSH_AUDIT_ROOT_WITNESS=1"))
        self.assertIn("test_android_0111_root_driver_pins",s);self.assertIn("test_android_0111_root_link_witness",s)
        self.assertNotIn("publish_release",s)
if __name__=="__main__":unittest.main()
