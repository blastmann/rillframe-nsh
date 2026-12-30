"""Frozen exact resolver artifact, product selector and source-only gate tests."""
from pathlib import Path
import json
import os
import tempfile
import unittest
from unittest.mock import patch
import android_0111_frozen_quickjs_path_lock as FQ
import android_0111_producer_lock as P

class ExactCandidate(unittest.TestCase):
    def test_retained_actual_lock_delta_and_receipt(self):
        new=(FQ.MATERIAL/"Cargo.lock").read_bytes();receipt=(FQ.MATERIAL/"resolver-receipt.json").read_bytes();projection=(FQ.MATERIAL/"source-projection.json").read_bytes()
        self.assertEqual((len(new),FQ.Q.sha(new)),(218582,FQ.CANDIDATE_LOCK))
        self.assertEqual((len(receipt),FQ.Q.sha(receipt)),(3022,FQ.RECEIPT_SHA))
        self.assertEqual(FQ.Q.sha(projection),FQ.PROJECTION_SHA)
        FQ.Q.verify_lock_delta((FQ.old.MATERIAL/"Cargo.lock").read_bytes(),new)
        self.assertEqual(P.selected_profile(False),FQ.old);self.assertEqual(P.selected_profile(True),FQ)
        self.assertNotEqual(FQ.old.CANDIDATE_LOCK,FQ.CANDIDATE_LOCK)
    @unittest.skipUnless(os.environ.get("NSH_0111_ORIGINAL_LOCK_TEST"),"exact original lock not supplied")
    def test_actual_frozen_pin_and_negative(self):
        original=Path(os.environ["NSH_0111_ORIGINAL_LOCK_TEST"]).read_bytes()
        new,proof=FQ.select_lock(original)
        self.assertEqual(proof["mode"],FQ.MODE);self.assertEqual(proof["sourceProjectionSha256"],FQ.PROJECTION_SHA);self.assertFalse(proof["releaseAuthorized"])
        receipt=(FQ.MATERIAL/"resolver-receipt.json").read_bytes();projection=(FQ.MATERIAL/"source-projection.json").read_bytes()
        with self.assertRaisesRegex(ValueError,"EXACT_QUICKJS_ACTUAL_ARTIFACT"):
            FQ.verify_frozen_candidate(original,new,receipt.replace(b'"rightsApproved":false',b'"rightsApproved":true'),projection)
    def test_old_seed_to_new_lock_only_with_exact_projected_files(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();old=(FQ.old.MATERIAL/"Cargo.lock").read_bytes();new=(FQ.MATERIAL/"Cargo.lock").read_bytes()
            (root/"Cargo.lock").write_bytes(old);(root/"Cargo.toml").write_bytes(b"old-root")
            files={"Cargo.toml":b"macro","src/methods.rs":b"changed"}
            with patch.object(FQ,"source_projection",return_value=(b"new-root",files)):
                FQ.stage_projected(root,b"old-root",root,new)
                self.assertEqual(FQ.verify_projected(root,b"old-root",root),set(files))
                self.assertEqual((root/"Cargo.lock").read_bytes(),new)
                (root/FQ.Q.RELATIVE_PATH/"src/foreign").write_bytes(b"bad")
                with self.assertRaisesRegex(ValueError,"FOREIGN_OR_CHANGED_PATCHED_FILE"):FQ.verify_projected(root,b"old-root",root)
    def test_explicit_event_product_modes_no_fallback(self):
        from android_0111_quickjs_path_resolver_hosted import MODES
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();upstream=root/"upstream";upstream.mkdir()
            head="a"*40;tree="b"*40;event=root/"event.json"
            keys=set(MODES)|{"resolve_quickjs_path_lock_only","use_quickjs_path_lock"}
            true={"candidate","root_codegen_witness","use_frozen_four_patch_lock","use_quickjs_path_lock","android_only","observe_android_relink"}
            inputs={k:("true" if k in true else "false") for k in keys};inputs.update(expected_head=head,expected_tree=tree)
            event.write_text(json.dumps({"inputs":inputs}),encoding="utf8")
            env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/dot/android-0111-release-graph","GITHUB_RUN_ATTEMPT":"1","NSH_USE_FROZEN_FOUR_PATCH_LOCK":"true","NSH_USE_QUICKJS_PATH_LOCK":"true","GITHUB_EVENT_PATH":str(event),"GITHUB_WORKSPACE":str(root),"EXPECTED_HEAD":head,"EXPECTED_TREE":tree,"GITHUB_SHA":head}
            with patch.object(P,"git",return_value=(head+":"+tree).encode()):
                P.hosted_stage_gate(upstream,FQ.CANDIDATE_LOCK,env,quickjs_path=True)
                inputs["observe_android_relink"]="false";event.write_text(json.dumps({"inputs":inputs}))
                with self.assertRaisesRegex(ValueError,"QUICKJS_PRODUCT_MODE"):P.hosted_stage_gate(upstream,FQ.CANDIDATE_LOCK,env,quickjs_path=True)
                with self.assertRaisesRegex(ValueError,"QUICKJS_STAGE_NOT_AUTHORIZED"):P.hosted_stage_gate(upstream,FQ.CANDIDATE_LOCK,dict(env,NSH_USE_QUICKJS_PATH_LOCK="false"),quickjs_path=True)
                with self.assertRaisesRegex(ValueError,"FROZEN_STAGE_NOT_AUTHORIZED"):P.hosted_stage_gate(upstream,FQ.old.CANDIDATE_LOCK,env,quickjs_path=True)
if __name__=="__main__":unittest.main()
