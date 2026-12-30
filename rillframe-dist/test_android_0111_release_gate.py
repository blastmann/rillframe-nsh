import hashlib
import io
import json
from pathlib import Path
import types
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile
import android_0111_release_gate as G


def raw(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class GateTests(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 64
        self.files = {
            "source-inventory.json": raw([{"id": "crate:a@1", "sourceSha256": self.sha}]),
            "graph.json": raw({target: ["crate:a@1"] for target in G.TARGETS}),
            "bom.json": raw([{"id": "crate:a@1", "sourceSha256": self.sha, "licenseId": "Apache-2.0"}]),
            "notice-manifest.json": raw([{"id": "crate:a@1", "noticeSha256": self.sha}]),
            "rebuild.md": b"Non-authoritative synthetic instructions " * 10,
        }

    def review(self, files):
        return raw({"schema": 1, "scope": "android-cli-release-evidence-only", "recipe": G.RECIPE, "tree": G.TREE,
                    "producerRun": G.RUN, "nativeReceiptSha256": G.NATIVE_RECEIPT, "independentReview": "GO",
                    "evidenceSha256": {k: G.digest(v) for k, v in files.items()}})

    def test_no_publish_even_complete_synthetic_structure(self):
        review = self.review(self.files)
        result = G.verify_review_evidence(review, G.digest(review), self.files, verify_objects=lambda expected: expected)
        self.assertIs(result["publishAuthorized"], False)
        self.assertEqual(result["materials"], 1)

    def test_wrong_review_digest_and_missing_files(self):
        review = self.review(self.files)
        with self.assertRaises(ValueError): G.verify_review_evidence(review, self.sha, self.files, verify_objects=lambda expected: expected)
        for key in self.files:
            partial = {k: v for k, v in self.files.items() if k != key}
            with self.assertRaises(ValueError): G.verify_review_evidence(review, G.digest(review), partial, verify_objects=lambda expected: expected)

    def test_rehashed_but_incomplete_graph_bom_source_notice(self):
        for name, bad in (
            ("graph.json", raw({"android:arm64-v8a": ["crate:a@1"]})),
            ("graph.json", raw({target: ["crate:a@1", "crate:other@1"] for target in G.TARGETS})),
            ("bom.json", raw([{"id":"crate:a@1","sourceSha256":self.sha,"licenseId":"NOASSERTION"}])),
            ("bom.json", raw([{"id":"crate:a@1","sourceSha256":"b"*64,"licenseId":"MIT"}])),
            ("source-inventory.json", raw([{"id":"../outside","sourceSha256":self.sha}])),
            ("notice-manifest.json", raw([{"id":"crate:other@1","noticeSha256":self.sha}])),
        ):
            with self.subTest(name=name):
                files = {**self.files, name: bad}; review = self.review(files)
                with self.assertRaises(ValueError): G.verify_review_evidence(review, G.digest(review), files, verify_objects=lambda expected: expected)

    def test_material_objects_actual_bytes_inventory(self):
        with TemporaryDirectory() as d:
            root=Path(d); payload=b"test object"; name=G.digest(payload); path=root/name
            path.write_bytes(payload)
            self.assertEqual(G.verify_material_objects(root,{name}),{name})
            with self.assertRaises(ValueError): G.verify_material_objects(root,{name,G.digest(b"missing")})
            path.write_bytes(b"tampered")
            with self.assertRaises(ValueError): G.verify_material_objects(root,{name})
        review = self.review(self.files)
        with self.assertRaises(ValueError): G.verify_review_evidence(review,G.digest(review),self.files,verify_objects=lambda expected:set())

    def test_duplicate_json_keys(self):
        with self.assertRaisesRegex(ValueError,"duplicate"): G.parse(b'{"a":1,"a":2}')

    def test_exact_actual_metadata_shape_and_mix_attempt(self):
        aid,name,n,sha = G.ARTS["android"]
        meta = dict(id=aid,name=name,size_in_bytes=n,digest="sha256:"+sha,expired=False,workflow_run=dict(id=G.RUN,head_sha=G.RECIPE))
        G.check_artifact_meta("android",meta)
        for key, val in (("id",1),("expired",True),("digest","sha256:"+self.sha),("workflow_run",dict(id=1,head_sha=G.RECIPE))):
            with self.assertRaises(ValueError): G.check_artifact_meta("android",{**meta,key:val})
        run = dict(id=G.RUN,head_sha=G.RECIPE,run_attempt=1,conclusion="success",event="push",path=".github/workflows/nsh-0111-candidate.yml")
        G.check_run(run)
        for key,val in (("head_sha","0"*40),("run_attempt",2),("conclusion","failure"),("path",".github/workflows/old.yml")):
            with self.assertRaises(ValueError): G.check_run({**run,key:val})

    def test_candidate_wrapper_wrong_inventory_even_rehashed(self):
        def zipped(rows):
            b=io.BytesIO()
            with zipfile.ZipFile(b,"w") as z:
                for name,data in rows: z.writestr(name,data)
            return b.getvalue()
        good=[("android/LICENSE-APACHE",b"abc"),("android/candidate.json",b"{}"),("android/nsh.aar",b"aar")]
        for rows in (good,good+[('../outside',b'x')],good+[('ANDROID/NSH.AAR',b'x')]):
            data=zipped(rows); meta=(1,"test",len(data),G.digest(data))
            with patch.dict(G.ARTS,{"android":meta}),patch.dict(G.MEMBERS,{"android":{k:len(v) for k,v in good}}),patch.dict(G.PINS,{k:G.digest(v) for k,v in good[1:]}),patch.object(G,"LICENSE",G.digest(good[0][1])):
                if rows==good: self.assertEqual(set(G.wrapper(data,"android")),set(dict(good)))
                else:
                    with self.assertRaises(ValueError):G.wrapper(data,"android")

    def test_attestation_requires_exact_origin_and_actual_success(self):
        calls=[]
        def runner(cmd,**kwargs):
            calls.append(cmd); return types.SimpleNamespace(returncode=0,stdout=b"[{}]")
        self.assertEqual(G.verify_candidate_attestation(Path("archive.zip"),runner=runner),"PASS")
        for key,val in (("--repo",G.REPO),("--source-digest",G.RECIPE),("--signer-digest",G.RECIPE),("--signer-workflow",G.REPO+"/.github/workflows/nsh-0111-candidate.yml")):
            self.assertEqual(calls[0][calls[0].index(key)+1],val)
        self.assertIn("--deny-self-hosted-runners",calls[0])
        for returncode, stdout in ((1,b"[{}]"),(0,b"[]"),(0,b"")):
            with self.assertRaises(ValueError):G.verify_candidate_attestation(Path("archive.zip"),runner=lambda *_a,**_k:types.SimpleNamespace(returncode=returncode,stdout=stdout))

    def test_version_namespace_and_exact_stable_not_touched(self):
        self.assertEqual(G.TAG,"nsh-android-v0.11.1-r1")
        self.assertEqual(set(G.ARTS),{"android","cli"})
        self.assertEqual(G.RUN,52673869493)

if __name__ == "__main__": unittest.main()
