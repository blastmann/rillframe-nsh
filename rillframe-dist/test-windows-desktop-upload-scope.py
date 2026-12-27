from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

T = runpy.run_path(str(Path(__file__).with_name("check-windows-desktop-upload-scope.py")))
M = T["M"]


class TestUploadGate(unittest.TestCase):
    def setUp(self):
        self.identity = dict(repository=M["REPOSITORY"], workflowPath=M["WORKFLOW"], sourceRef=M["SOURCE_REF"],
                             recipeHeadSha="1" * 40, sourceRevision=M["SOURCE"], sourceTree=M["TREE"],
                             cargoLockSha256=M["LOCK"], runId=100, runAttempt=1)
        self.env = {"name": T["ENVIRONMENT"], "deployment_branch_policy": {
            "protected_branches": False, "custom_branch_policies": True},
            "protection_rules": [{"type": "required_reviewers", "prevent_self_review": True,
                                  "reviewers": [{"id": 9}]}]}
        self.branches = {"total_count": 1, "branch_policies": [{"type": "branch", "name": "main"}]}

    def test_environment_only_approved_branch_and_independent_reviewer(self):
        T["environment_ok"](lambda path: self.branches if "branch-policies" in path else self.env)

    def test_environment_denies_self_review(self):
        self.env["protection_rules"][0]["prevent_self_review"] = False
        with self.assertRaisesRegex(ValueError, "Independent"):
            T["environment_ok"](lambda path: self.branches if "branch-policies" in path else self.env)

    def test_environment_denies_wildcard_branch(self):
        self.branches["branch_policies"][0]["name"] = "*"
        with self.assertRaisesRegex(ValueError, "Only main"):
            T["environment_ok"](lambda path: self.branches if "branch-policies" in path else self.env)

    def test_live_recipe_history_must_include_current_run(self):
        with self.assertRaisesRegex(ValueError, "unconsumed"):
            T["unused_scope"](self.identity, lambda _: {"total_count": 0, "workflow_runs": []})

    def test_previous_partial_attestation_cannot_retry(self):
        r = lambda n, status: {"id": n, "head_sha": self.identity["recipeHeadSha"], "status": status}
        def f(path):
            if "/jobs" in path:
                return {"total_count": 1, "jobs": [{"steps": [{
                    "name": "Attest exact engine ZIP and its authenticated receipt",
                    "status": "completed", "conclusion": "failure"}]}]}
            return {"total_count": 2, "workflow_runs": [r(100, "in_progress"), r(98, "completed")]}
        with self.assertRaisesRegex(ValueError, "already attempted"):
            T["unused_scope"](self.identity, f)

    def test_same_recipe_current_only(self):
        T["unused_scope"](self.identity, lambda _: {"total_count": 1, "workflow_runs": [
            {"id": 100, "head_sha": self.identity["recipeHeadSha"], "status": "in_progress"}]})

    def test_scope_exact_pin(self):
        raw = b"synthetic policy only"
        ok = T["approval"](self.identity, M["sha"](raw), "a" * 64)
        pin = M["sha"](M["json_bytes"](ok))
        self.assertEqual(T["scope"](self.identity, raw, "a" * 64, pin), ok)
        with self.assertRaisesRegex(ValueError, "commitment"):
            T["scope"](self.identity, raw, "b" * 64, pin)
        with self.assertRaisesRegex(ValueError, "commitment"):
            T["scope"](self.identity, raw + b"changed", "a" * 64, pin)

    def test_missing_or_altered_reviewed_policy_is_refused(self):
        fn = T["checked_policy"]
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(fn.__globals__, HERE=Path(tmp)):
                with self.assertRaisesRegex(ValueError, "absent"):
                    fn(self.identity["recipeHeadSha"], "a" * 64)
            raw = (Path(__file__).parent / "windows-desktop-release-policy.json").read_bytes()
            with patch("subprocess.check_output", return_value=raw):
                self.assertEqual(fn(self.identity["recipeHeadSha"], M["sha"](raw)), raw)
                with self.assertRaisesRegex(ValueError, "commitment"):
                    fn(self.identity["recipeHeadSha"], "a" * 64)
            with patch("subprocess.check_output", return_value=raw+b"x"):
                with self.assertRaisesRegex(ValueError, "commitment"):
                    fn(self.identity["recipeHeadSha"], M["sha"](raw))

    def test_exact_receipt_files_and_tamper(self):
        dll = b"synthetic non-executable fixture"
        namespace = "licenses/fake-0.0.0/LICENSE"
        members = {**{name: b"synthetic" for name in M["HEADERS"]}, namespace: b"synthetic only"}
        graph = {"fake-0.0.0"}
        bom = M["json_bytes"](dict(format=1, target=M["TARGET"], sourceRevision=M["SOURCE"], sourceTree=M["TREE"],
                                   packages={"fake-0.0.0": [namespace]}, nativeNotices=[namespace]))
        policy = M["json_bytes"](dict(format=1, target=M["TARGET"], sourceRevision=M["SOURCE"], sourceTree=M["TREE"],
                lockSha256=M["LOCK"], features=M["FEATURES"], auditedPackageCount=1,
                staticMembers={n: M["sha"](v) for n, v in members.items()}, bomSha256=M["sha"](bom),
                sourceReviewed=True, completeThirdPartyNoticeBundle=True))
        approval = T["approval"](self.identity, M["sha"](policy), M["sha"](dll))
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "outside-not-shippable"
            M["package"](path, dll, policy, bom, members, self.identity, graph)
            # Substitute PE inspection only for the explicitly non-executable fixture.
            globals = T["verify_input"].__globals__
            with patch.dict(globals, {"runpy": SimpleNamespace(run_path=lambda _: {"inspect": lambda data: {"sha256": M["sha"](data)}})}):
                got = T["verify_input"](path, self.identity, policy, approval)
                self.assertEqual(got["dllSha256"], M["sha"](dll))
                with self.assertRaisesRegex(ValueError, "DLL has drifted"):
                    T["verify_input"](path, self.identity, policy, {**approval, "engineDllSha256": "a" * 64})
                p = path / (M["ARCHIVE"] + ".sha256")
                p.write_text("changed")
                with self.assertRaisesRegex(ValueError, "checksum"):
                    T["verify_input"](path, self.identity, policy, approval)
                (path / "notes.txt").write_text("extra")
                with self.assertRaisesRegex(ValueError, "Unexpected"):
                    T["verify_input"](path, self.identity, policy, approval)


if __name__ == "__main__":
    unittest.main()
