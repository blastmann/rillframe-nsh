"""Synthetic producer admission/evidence tests. Never launches Cargo or a DLL."""
import copy
import pathlib
import runpy
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
M = runpy.run_path(str(HERE / "observe-windows-0111-producer.py"))
PE = runpy.run_path(str(HERE / "windows-0111-pe-review.py"))
SOURCE_TESTS = runpy.run_path(str(HERE / "check-windows-0111-source.py"))
SHA = "a" * 40
TREE = "b" * 40
REF = "refs/heads/dot/windows-0111-producer-evidence"
ENV = dict(GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="Windows",
           GITHUB_REPOSITORY=M["REPO"], GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ATTEMPT="1",
           GITHUB_REF=REF, GITHUB_WORKFLOW_REF=f'{M["REPO"]}/{M["WORKFLOW"]}@{REF}', GITHUB_SHA=SHA,
           RF_EXPECTED_RECIPE_SHA=SHA, RF_EXPECTED_RECIPE_TREE=TREE, GITHUB_RUN_ID="123")


class Producer(unittest.TestCase):
    def test_exact_hosted_identity(self):
        good = M["hosted_identity"](ENV, SHA, TREE)
        self.assertEqual(good["validatedSourceRevision"], M["SOURCE"])
        for key, value in dict(GITHUB_ACTIONS="false", RUNNER_ENVIRONMENT="self-hosted", RUNNER_OS="Linux",
                               GITHUB_REPOSITORY="other/repo", GITHUB_EVENT_NAME="push", GITHUB_RUN_ATTEMPT="2",
                               GITHUB_REF="refs/heads/main", GITHUB_WORKFLOW_REF="other", GITHUB_SHA="c"*40,
                               RF_EXPECTED_RECIPE_SHA="", RF_EXPECTED_RECIPE_TREE="c"*40, GITHUB_RUN_ID="0").items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                M["hosted_identity"](dict(ENV, **{key: value}), SHA, TREE)

    def test_strict_r4_imports_unchanged_and_observation_not_approval(self):
        old = set(PE["IMPORTS"])
        self.assertFalse(PE["import_review"](old, set())["required"])
        for imports, delayed in ((old | {"new.dll"}, set()), (old - {next(iter(old))}, set()), (old, {"delay.dll"})):
            with self.assertRaises(ValueError):
                PE["import_review"](imports, delayed)
            review = PE["import_review"](imports, delayed, observe_imports=True)
            self.assertTrue(review["required"])
            self.assertFalse(M["native_decision"]({"importObservation": review, "delayImports": list(delayed), "exports": list(M["EXPORTS"])}))
        self.assertTrue(M["native_decision"]({"importObservation": PE["import_review"](old, set()), "delayImports": [], "exports": list(M["EXPORTS"])}))

    def fixture(self, root, status):
        graph = {"sourceRevision": SHA, "sourceTree": TREE, "cargoLockSha256": M["LOCK"], "normalCount": 1,
                 "normalAndBuildCount": 1, "packages": [{"name": "fixture", "status": "unmatched"}]}
        M["write_json"](root / "cargo-review.json", graph)
        M["write_json"](root / "workspace-asset-candidates.json", {"files": []})
        drift = status == "IMPORT_REVIEW_REQUIRED"
        receipt = {"schema": "nsh-windows-0111-producer-observation-v1", **M["hosted_identity"](ENV, SHA, TREE),
                   **dict.fromkeys(M["NEGATIVE"], False), "status": status, "failedStage": None,
                   "normalCount": 1, "normalAndBuildCount": 1, "cHeaderChecks": "3/3 passed",
                   "cargoReviewSha256": M["sha_file"](root / "cargo-review.json"),
                   "workspaceAssetsSha256": M["sha_file"](root / "workspace-asset-candidates.json"),
                   "dll": {"importObservation": {"required": drift}, "delayImports": [], "exports": list(M["EXPORTS"])},
                   "foreignAbi": {name: "NOT_RUN_UNREVIEWED_IMPORTS" if drift else "PASS" for name, _, _ in M["FOREIGN"]},
                   "nativeRust": {name: "NOT_RUN_UNREVIEWED_IMPORTS" if drift else "PASS" for name in (*SOURCE_TESTS["TESTS"], SOURCE_TESTS["D3D_FIXTURE_TEST"])}}
        return receipt

    def seal(self, root, receipt):
        path = root / "producer-evidence.json"
        if path.exists():
            path.unlink()
        M["write_json"](path, receipt)
        (root / "SHA256SUMS").write_bytes("".join(f'{M["sha_file"](root/name)}  {name}\n' for name in sorted(M["EVIDENCE_NAMES"])).encode("ascii"))

    def test_exact_evidence_and_authority_flags(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch)
            receipt = self.fixture(root, "IMPORT_REVIEW_REQUIRED")
            self.seal(root, receipt)
            paths = {"require_no_private_paths": lambda raw: None}
            self.assertEqual(M["verify_evidence"](root, paths)["status"], "IMPORT_REVIEW_REQUIRED")
            bad = copy.deepcopy(receipt); bad["foreignAbi"][next(iter(bad["foreignAbi"]))] = "PASS"
            self.seal(root, bad)
            with self.assertRaises(ValueError): M["verify_evidence"](root, paths)
            for flag in M["NEGATIVE"]:
                bad = copy.deepcopy(receipt); bad[flag] = True; self.seal(root, bad)
                with self.assertRaises(ValueError): M["verify_evidence"](root, paths)
            self.seal(root, receipt); (root / "unexpected.dll").write_bytes(b"fixture")
            with self.assertRaises(ValueError): M["verify_evidence"](root, paths)

    def test_positive_native_observation_still_unapproved_and_hash_bound(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch); receipt = self.fixture(root, "ABI_TESTS_PASSED_GRAPH_UNAPPROVED")
            self.seal(root, receipt); paths = {"require_no_private_paths": lambda raw: None}
            self.assertFalse(M["verify_evidence"](root, paths)["publishEligible"])
            bad = copy.deepcopy(receipt); bad["nativeRust"].pop(next(iter(bad["nativeRust"])))
            self.seal(root, bad)
            with self.assertRaises(ValueError): M["verify_evidence"](root, paths)
            self.seal(root, receipt); (root / "cargo-review.json").write_bytes(b"{}")
            with self.assertRaises(ValueError): M["verify_evidence"](root, paths)

    def test_workflow_uploads_only_named_evidence(self):
        workflow = (HERE.parent / M["WORKFLOW"]).read_text(encoding="utf-8")
        self.assertIn("contents: read", workflow)
        self.assertIn("observe_0111_producer:", workflow)
        self.assertIn("default: false", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertNotIn("attestations: write", workflow)
        self.assertNotIn("contents: write", workflow)
        self.assertNotIn("gh release", workflow)
        self.assertNotIn("nsh_platform_windows.dll", workflow)
        for name in M["EVIDENCE_NAMES"] | {"SHA256SUMS"}:
            self.assertIn("/evidence/" + name, workflow)
        self.assertEqual(workflow.count("actions/upload-artifact@"), 1)


if __name__ == "__main__":
    unittest.main()
