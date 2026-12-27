"""Source-only r2 recipe regressions; no actual DLL, network or release."""
import json
import os
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
M = runpy.run_path(str(HERE / "build-windows-desktop-r2-release.py"))
B, N = M["B"], M["N"]


class Recipe(unittest.TestCase):
    def test_exact_reviewed_r2_policy_and_r1_compatibility(self):
        bom, policy, notice = M["update_reviewed_manifest"](N["BOM"].read_bytes(), N["POLICY"].read_bytes())
        self.assertEqual(bom, M["BOM"].read_bytes())
        self.assertEqual(policy, M["POLICY"].read_bytes())
        self.assertEqual(M["sha"](bom), "15951c76af3b77af3bedcefec2b1fbcd88aa6d4485f71c131feb682590c4c1f4")
        self.assertEqual(M["sha"](policy), "91f4de202bc2001c1d4d09d4198b30346da28558f61f93332819709b644b2753")
        old, new = json.loads(N["POLICY"].read_bytes()), json.loads(policy)
        self.assertEqual(len(old["staticMembers"]), 853)
        self.assertEqual(len(new["staticMembers"]), 855)
        changed = {k for k, v in old["staticMembers"].items() if new["staticMembers"][k] != v}
        self.assertEqual(changed, {M["SOURCE_NOTICE"]})
        self.assertEqual(set(new["staticMembers"]) - set(old["staticMembers"]), set(M["NEW_HEADERS"]))
        self.assertEqual(new["staticMembers"][M["SOURCE_NOTICE"]], M["sha"](notice))
        self.assertIn(M["SOURCE"].encode(), notice)
        self.assertNotIn(B["SOURCE"].encode(), notice)
        self.assertEqual(json.loads(N["BOM"].read_bytes())["packages"], json.loads(bom)["packages"])
        self.assertEqual(set(M["EXPORTS"]) - set(M["PE"]["EXPORTS"]),
                         {"nsh_desktop_embed_query_v2", "nsh_windows_desktop_host_query_v1"})
        self.assertEqual(B["INTENDED_PACKAGE_TAG"], "nsh-windows-desktop-v1-r1")
        self.assertEqual(M["TAG"], "nsh-windows-desktop-v1-r2")

    def test_only_exact_new_workspace_manifest_can_normalize(self):
        new = {"sourceRevision": M["SOURCE"], "sourceTree": M["TREE"], "packages": [
            {"name": "nsh-platform-windows", "source": None, "manifestSha256": M["NEW_MANIFEST"]},
            {"name": "other", "source": "registry+"}], "extra": "preserved"}
        old = json.loads(M["normalize_audit"](M["canonical"](new)))
        self.assertEqual(old["sourceRevision"], B["SOURCE"])
        self.assertEqual(old["sourceTree"], B["TREE"])
        self.assertEqual(old["packages"][0]["manifestSha256"], M["OLD_MANIFEST"])
        self.assertEqual(old["packages"][1], new["packages"][1])
        self.assertEqual(old["extra"], new["extra"])
        for bad in ({**new, "sourceRevision": B["SOURCE"]}, {**new, "sourceTree": B["TREE"]},
                    {**new, "packages": [{"name": "nsh-platform-windows", "source": None, "manifestSha256": M["OLD_MANIFEST"]}]},
                    {**new, "packages": new["packages"] + [new["packages"][0]]}):
            with self.assertRaises(ValueError):
                M["normalize_audit"](M["canonical"](bad))
        with self.assertRaisesRegex(ValueError, "graph/notice"):
            M["old_inventory"](M["canonical"](new))

    def test_r2_collector_requires_owned_local_git_source_for_workspace_material(self):
        fn = M["collect_r2"]
        source, work, cache = Path("source"), Path("scratch"), Path("cache")
        class ReachedCollector(Exception):
            pass
        def collect(actual_work, actual_source, actual_cache, actual_inventory, *, workspace_git=None):
            self.assertEqual((actual_work, actual_source, actual_cache, actual_inventory),
                             (work, source, cache, b"exact old inventory"))
            self.assertEqual(workspace_git, source)
            raise ReachedCollector
        with patch.dict(fn.__globals__, committed_r2=lambda: (b"bom", b"policy", b"notice"),
                        old_inventory=lambda audit: b"exact old inventory"), patch.dict(N, collect=collect):
            with self.assertRaises(ReachedCollector):
                fn(work, source, cache, b"actual checked audit")

    def test_exact_native_proof_rejects_skip_duplicate_failure_or_noise(self):
        names = {"alpha", "beta"}
        good = "test alpha ... ok\ntest beta ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out; finished in 0.02s"
        M["exact_native_tests"](good, names)
        for bad in (good.replace("beta ... ok", "beta ... ignored"),
                    good.replace("0 failed", "1 failed"), good.replace("beta", "alpha"),
                    good + "\ntest extra ... ok", good.replace("0 ignored", "1 ignored")):
            with self.assertRaises(ValueError):
                M["exact_native_tests"](bad, names)

    def test_first_attempt_main_exact_workflow_only(self):
        recipe = "2" * 40
        env = dict(GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted",
                   GITHUB_REPOSITORY=B["REPOSITORY"], GITHUB_EVENT_NAME="workflow_dispatch",
                   GITHUB_REF="refs/heads/main", GITHUB_SHA=recipe,
                   GITHUB_WORKFLOW_REF=f'{B["REPOSITORY"]}/{M["WORKFLOW"]}@refs/heads/main',
                   GITHUB_RUN_ATTEMPT="1", GITHUB_RUN_ID="123")
        with patch.dict(B, endpoints=lambda *_: recipe), patch.dict(os.environ, env, clear=True):
            self.assertEqual(M["hosted_identity"]()["sourceRevision"], M["SOURCE"])
            for key, value in (("GITHUB_RUN_ATTEMPT", "2"), ("GITHUB_REF", "refs/heads/feature"),
                               ("GITHUB_WORKFLOW_REF", "other"), ("RUNNER_ENVIRONMENT", "self-hosted")):
                with patch.dict(os.environ, {key: value}), self.assertRaises(ValueError):
                    M["hosted_identity"]()

    def test_workflow_only_normal_assets_and_two_subject_attestation(self):
        body = (HERE.parent / M["WORKFLOW"]).read_text()
        self.assertIn("nsh-windows-desktop-v1-r2-package-candidate", body)
        self.assertNotIn("review_candidate_quarantine", body)
        self.assertNotIn("gh release", body)
        self.assertEqual(body.count("attestations: write"), 1)
        for name in (B["ARCHIVE"], B["ARCHIVE"] + ".sha256", B["BOM"], B["RECEIPT"]):
            self.assertIn("/release-input/" + name + "\n", body)
        self.assertEqual(body.count("/release-input/"), 4)
        self.assertIn("--compare-subjects", body)
        self.assertIn("--emit-subjects", body)


if __name__ == "__main__":
    unittest.main()
