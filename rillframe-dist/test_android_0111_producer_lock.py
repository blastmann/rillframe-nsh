import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import android_0111_four_patch_resolver as resolver
import android_0111_frozen_four_patch_lock as frozen
import android_0111_producer_lock as producer

@unittest.skipUnless(os.environ.get("NSH_0111_ORIGINAL_LOCK_TEST"),
                     "exact original upstream lock fixture required")
class ProducerLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original=Path(os.environ["NSH_0111_ORIGINAL_LOCK_TEST"]).read_bytes()
        cls.candidate=(frozen.MATERIAL/"Cargo.lock").read_bytes()
        _,cls.proof=frozen.select_lock(cls.original,candidate_only=True,
                                      expected_candidate_sha256=frozen.CANDIDATE_LOCK)
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.path=self.root/"Cargo.lock"
        self.status=b""
        self.path.write_bytes(self.original)
    def git(self,root,*args):
        if args==("show","-s","--format=%H:%T","HEAD"):
            return (resolver.SOURCE+":"+resolver.TREE+"\n").encode()
        if args==("show","HEAD:Cargo.lock"):
            return self.original
        if args[:2]==("status","--porcelain=v1"):
            return self.status
        raise AssertionError(args)
    def test_upstream_default(self):
        with patch.object(producer,"git",self.git):
            self.assertEqual(producer.verify_lock(self.root)["mode"],"UPSTREAM_DEFAULT")
    def test_candidate_mode_only_exact_dirty_lock(self):
        self.path.write_bytes(self.candidate)
        self.status=b" M Cargo.lock\n"
        with patch.object(producer,"git",self.git):
            self.assertEqual(producer.verify_lock(self.root,use_frozen=True),self.proof)
    def test_default_does_not_accept_candidate(self):
        self.path.write_bytes(self.candidate);self.status=b" M Cargo.lock\n"
        with patch.object(producer,"git",self.git),self.assertRaisesRegex(ValueError,"PRODUCER_SELECTED_LOCK_BYTES"):
            producer.verify_lock(self.root)
    def test_candidate_does_not_accept_baseline(self):
        with patch.object(producer,"git",self.git),self.assertRaisesRegex(ValueError,"PRODUCER_SELECTED_LOCK_BYTES"):
            producer.verify_lock(self.root,use_frozen=True)
    def test_other_tracked_change_rejected(self):
        self.path.write_bytes(self.candidate);self.status=b" M Cargo.lock\n M Cargo.toml\n"
        with patch.object(producer,"git",self.git),self.assertRaisesRegex(ValueError,"PRODUCER_UNEXPECTED_SOURCE_CHANGE"):
            producer.verify_lock(self.root,use_frozen=True)
    def test_staged_change_rejected(self):
        self.path.write_bytes(self.candidate);self.status=b"M  Cargo.lock\n"
        with patch.object(producer,"git",self.git),self.assertRaisesRegex(ValueError,"PRODUCER_UNEXPECTED_SOURCE_CHANGE"):
            producer.verify_lock(self.root,use_frozen=True)
    def test_local_stage_rejected_before_write(self):
        with patch.dict(os.environ,{},clear=True),self.assertRaisesRegex(ValueError,"FROZEN_STAGE_NOT_AUTHORIZED"):
            producer.stage_frozen(self.root,frozen.CANDIDATE_LOCK)
        self.assertEqual(self.path.read_bytes(),self.original)
    def test_metadata_wrong_target(self):
        with self.assertRaisesRegex(ValueError,"FROZEN_METADATA_LOCK"):
            producer.verify_frozen_metadata({},"unknown",self.candidate)
    def test_metadata_baseline_lock_rejected(self):
        with self.assertRaisesRegex(ValueError,"FROZEN_METADATA_LOCK"):
            producer.verify_frozen_metadata({},"aarch64-linux-android",self.original)
    def test_metadata_actual_digest_mismatch(self):
        with patch.object(resolver,"graph",return_value=[]),self.assertRaisesRegex(ValueError,"FROZEN_METADATA_GRAPH_IDENTITY"):
            producer.verify_frozen_metadata({},"aarch64-linux-android",self.candidate)
    def product_fixture(self):
        env={"GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"12345","GITHUB_RUN_ATTEMPT":"1"}
        row={"commit":resolver.SOURCE,"tree":resolver.TREE,"cargoLockSha256":frozen.CANDIDATE_LOCK,
             "aarSha256":"b"*64,"lockSelection":self.proof,"recipe":env["GITHUB_SHA"],
             "run":env["GITHUB_RUN_ID"],"attempt":"1","candidateOnly":True}
        return env,row
    def test_product_receipt_binding(self):
        env,row=self.product_fixture();p=self.root/"candidate.json";p.write_text(json.dumps(row))
        self.assertEqual(producer.verify_product_receipt(p,"b"*64,self.proof,env),resolver.sha(p.read_bytes()))
    def test_old_binary_or_lock_receipt_rejected(self):
        env,row=self.product_fixture();p=self.root/"candidate.json"
        for key,value in (("cargoLockSha256",resolver.BASE_LOCK),("aarSha256","c"*64),
                          ("recipe","d"*40),("run","12344"),("lockSelection",{})):
            bad=dict(row);bad[key]=value;p.write_text(json.dumps(bad))
            with self.assertRaisesRegex(ValueError,"FROZEN_PRODUCT_RECEIPT_IDENTITY"):
                producer.verify_product_receipt(p,"b"*64,self.proof,env)
    def test_missing_hosted_env_rejected(self):
        _,row=self.product_fixture();p=self.root/"candidate.json";p.write_text(json.dumps(row))
        with self.assertRaisesRegex(ValueError,"FROZEN_PRODUCT_RECEIPT_IDENTITY"):
            producer.verify_product_receipt(p,"b"*64,self.proof,{})

class WorkflowSourceTests(unittest.TestCase):
    def test_default_false_mutually_exclusive_no_solver_in_producer(self):
        root=Path(__file__).resolve().parents[1]
        actual=root/".github/workflows/rillframe-promote.yml"
        template=root/"rillframe-dist/android-0111-material-observation.yml.in"
        self.assertEqual(actual.read_bytes(),template.read_bytes())
        text=actual.read_text()
        self.assertIn("use_frozen_four_patch_lock:\n        description: Explicit opt-in to the reviewed candidate lock (producer evidence only)\n        type: boolean\n        default: false",text)
        observe,resolve=text.split("  resolve_reviewed_candidate_locks:\n",1)
        self.assertNotIn("cargo update",observe)
        self.assertIn("inputs.resolve_reviewed_candidate_locks_only == false",observe)
        self.assertIn("inputs.use_frozen_four_patch_lock == false",resolve)
        self.assertIn("selected="+resolver.BASE_LOCK,observe)
        self.assertIn("selected="+frozen.CANDIDATE_LOCK,observe)
        self.assertIn('if [[ "$NSH_USE_FROZEN_FOUR_PATCH_LOCK" == true ]]; then',observe)
        self.assertEqual(observe.count("--stage-frozen"),1)
        self.assertIn('candidate/android.py upstream out/android "${frozen_args[@]}"',observe)
        self.assertIn('--out evidence/material-observation.json "${frozen_args[@]}"',observe)
        self.assertIn("sha256sum out/android/candidate.json",observe)

class StageGateTests(unittest.TestCase):
    def test_exact_hosted_stage_scope_mock(self):
        with tempfile.TemporaryDirectory() as folder:
            workspace=Path(folder).resolve();upstream=workspace/"upstream";upstream.mkdir()
            env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
                 "GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_EVENT_NAME":"workflow_dispatch",
                 "GITHUB_REF":"refs/heads/dot/android-0111-release-graph","GITHUB_RUN_ATTEMPT":"1",
                 "NSH_USE_FROZEN_FOUR_PATCH_LOCK":"true","GITHUB_WORKSPACE":str(workspace),
                 "GITHUB_SHA":"a"*40,"EXPECTED_HEAD":"a"*40,"EXPECTED_TREE":"b"*40}
            with patch.object(producer,"git",return_value=("a"*40+":"+"b"*40+"\n").encode()):
                producer.hosted_stage_gate(upstream,frozen.CANDIDATE_LOCK,env)
                for key in ("NSH_USE_FROZEN_FOUR_PATCH_LOCK","GITHUB_RUN_ATTEMPT","GITHUB_REF"):
                    bad=dict(env);bad[key]="false"
                    with self.assertRaisesRegex(ValueError,"FROZEN_STAGE_NOT_AUTHORIZED"):
                        producer.hosted_stage_gate(upstream,frozen.CANDIDATE_LOCK,bad)
                with self.assertRaisesRegex(ValueError,"FROZEN_STAGE_WRONG_SOURCE"):
                    producer.hosted_stage_gate(workspace,frozen.CANDIDATE_LOCK,env)
                with self.assertRaisesRegex(ValueError,"FROZEN_STAGE_NOT_AUTHORIZED"):
                    producer.hosted_stage_gate(upstream,"a"*64,env)
            with patch.object(producer,"git",return_value=b"wrong"):
                with self.assertRaisesRegex(ValueError,"FROZEN_STAGE_RECIPE_IDENTITY"):
                    producer.hosted_stage_gate(upstream,frozen.CANDIDATE_LOCK,env)

if __name__=="__main__":unittest.main()
