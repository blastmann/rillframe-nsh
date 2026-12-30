import copy
import unittest
from unittest.mock import patch
import android_0111_frozen_pair_inputs as F
import android_0111_cross_run_promotion as P
import android_0111_frozen_pair_rebind_draft as D

class Draft(unittest.TestCase):
    def setUp(self):self.pair=F.read_pair(F.PAIR_FILE.read_bytes(),F.REVIEWED_PAIR_SHA)
    def test_old_manifest_and_gate_unchanged(self):
        self.assertIsNone(F.NATIVE_PAIR_ADMITTED_SHA)
        self.assertEqual(self.pair["nativeStatus"],"NOT_RUN")
    def test_relink_variant_requires_eight(self):
        p=copy.deepcopy(self.pair)
        a=p["producers"]["android"];a["artifactName"]=F.ANDROID_RELINK_ARTIFACT_NAME
        b=P.pack(p)
        with self.assertRaises(ValueError):F.read_pair(b,P.sha(b))
        for n in F.ANDROID_RELINK_SIDECARS:a["subjects"][n]={"bytes":1,"sha256":"1"*64}
        b=P.pack(p);self.assertEqual(len(F.read_pair(b,P.sha(b))["producers"]["android"]["subjects"]),8)
        a["artifactName"]=F.ARTIFACT_NAMES["android"]
        b=P.pack(p)
        with self.assertRaises(ValueError):F.read_pair(b,P.sha(b))
    def test_relink_upload_and_preflight_are_exclusive(self):
        a=copy.deepcopy(self.pair["producers"]["android"])
        a["artifactName"]=F.ANDROID_RELINK_ARTIFACT_NAME
        art={"id":a["artifactId"],"name":a["artifactName"],"size_in_bytes":a["zipBytes"],"digest":"sha256:"+a["zipSha256"],"expired":False,"workflow_run":{"id":a["run"],"head_sha":a["recipe"]}}
        run={"id":a["run"],"head_sha":a["recipe"],"head_branch":P.REF.removeprefix("refs/heads/"),"workflow_id":P.WORKFLOW_ID,"path":P.WORKFLOW,"event":"workflow_dispatch","run_attempt":1,"status":"completed","conclusion":"success"}
        commit={"sha":a["recipe"],"commit":{"tree":{"sha":a["tree"]}}}
        steps=[{"name":n,"status":"completed","conclusion":"success"} for n in F.STEPS["android"][:-1]+(F.ANDROID_RELINK_PREFLIGHT_STEP,F.ANDROID_RELINK_UPLOAD_STEP)]
        steps.append({"name":F.STEPS["android"][-1],"status":"completed","conclusion":"skipped"})
        job={"id":a["job"],"run_id":a["run"],"name":F.JOB_NAMES["android"],"status":"completed","conclusion":"success","steps":steps}
        def api(n):
            return {"actions/artifacts":art,"actions/runs":run,"actions/jobs":job,"commits":commit}[n.rsplit("/",1)[0]]
        self.assertTrue(F.online_identity("android",a,api))
        steps[-1]["conclusion"]="success"
        with self.assertRaisesRegex(ValueError,"old Android upload"):F.online_identity("android",a,api)
        steps[-1]["conclusion"]="skipped";steps[-3]["conclusion"]="skipped"
        with self.assertRaisesRegex(ValueError,"required actual producer step"):F.online_identity("android",a,api)
    def test_future_lock_must_update_explicit_policy(self):
        u=dict(F.UPSTREAM,lockSha256="1"*64)
        with patch.object(D,"draft_pin",side_effect=AssertionError("must not open")):
            with self.assertRaisesRegex(ValueError,"policy not yet rebound"):D.draft_pair(u,b"",{},b"",{},None)
    def test_wrapper_expected_hash_checked_before_parse(self):
        a=self.pair["producers"]["android"]
        identity={k:a[k] for k in ("recipe","tree","run","job","artifactId","artifactName","zipBytes","zipSha256")}
        with self.assertRaisesRegex(ValueError,"exact reviewed wrapper"):D.draft_pin("android",b"bad",identity,None)
if __name__=="__main__":unittest.main()
