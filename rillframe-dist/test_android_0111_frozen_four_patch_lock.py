import os
from pathlib import Path
import unittest

import android_0111_four_patch_resolver as resolver
import android_0111_frozen_four_patch_lock as frozen

class RetainedEvidenceTests(unittest.TestCase):
    def test_exact_retained_bytes(self):
        candidate=(frozen.MATERIAL/"Cargo.lock").read_bytes()
        receipt=(frozen.MATERIAL/"resolver-receipt.json").read_bytes()
        self.assertEqual((len(candidate),resolver.sha(candidate)),(218725,frozen.CANDIDATE_LOCK))
        self.assertEqual((len(receipt),resolver.sha(receipt)),(3509,frozen.RECEIPT_SHA))

@unittest.skipUnless(os.environ.get("NSH_0111_ORIGINAL_LOCK_TEST"),
                     "exact original upstream lock fixture required")
class ActualLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original=Path(os.environ["NSH_0111_ORIGINAL_LOCK_TEST"]).read_bytes()
        cls.candidate=(frozen.MATERIAL/"Cargo.lock").read_bytes()
        cls.receipt=(frozen.MATERIAL/"resolver-receipt.json").read_bytes()
    def test_default_preserves_exact_upstream(self):
        raw,proof=frozen.select_lock(self.original)
        self.assertEqual(raw,self.original)
        self.assertEqual(proof["mode"],"UPSTREAM_DEFAULT")
    def test_explicit_frozen_four_pin_and_receipt(self):
        raw,proof=frozen.select_lock(self.original,candidate_only=True,
                                     expected_candidate_sha256=frozen.CANDIDATE_LOCK)
        self.assertEqual(raw,self.candidate)
        self.assertEqual(proof["mode"],"FROZEN_CANDIDATE_ONLY")
        self.assertEqual(proof["resolverRun"],"52722704409")
        self.assertFalse(proof["rightsApproved"])
        self.assertFalse(proof["releaseAuthorized"])
        self.assertFalse(proof["producerActivated"])
    def test_default_with_candidate_pin_rejected(self):
        with self.assertRaisesRegex(ValueError,"AMBIGUOUS_CANDIDATE_OPT_IN"):
            frozen.select_lock(self.original,expected_candidate_sha256=frozen.CANDIDATE_LOCK)
    def test_non_boolean_opt_in_rejected(self):
        with self.assertRaisesRegex(ValueError,"AMBIGUOUS_CANDIDATE_OPT_IN"):
            frozen.select_lock(self.original,candidate_only=1)
    def test_missing_pin_rejected(self):
        with self.assertRaisesRegex(ValueError,"UNREVIEWED_CANDIDATE_PIN"):
            frozen.select_lock(self.original,candidate_only=True)
    def test_unreviewed_pin_rejected(self):
        with self.assertRaisesRegex(ValueError,"UNREVIEWED_CANDIDATE_PIN"):
            frozen.select_lock(self.original,candidate_only=True,expected_candidate_sha256="a"*64)
    def test_mutated_original_rejected(self):
        with self.assertRaisesRegex(ValueError,"ORIGINAL_LOCK_IDENTITY"):
            frozen.verify_frozen_candidate(self.original+b"\n",self.candidate,self.receipt)
    def test_mutated_candidate_rejected(self):
        with self.assertRaisesRegex(ValueError,"FROZEN_CANDIDATE_LOCK_IDENTITY"):
            frozen.verify_frozen_candidate(self.original,self.candidate+b"\n",self.receipt)
    def test_mutated_receipt_rejected(self):
        with self.assertRaisesRegex(ValueError,"FROZEN_RESOLVER_RECEIPT_IDENTITY"):
            frozen.verify_frozen_candidate(self.original,self.candidate,self.receipt.replace(b'"rightsApproved":false',b'"rightsApproved":true'))

if __name__=="__main__":unittest.main()
