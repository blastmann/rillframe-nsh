"""Synthetic tests only. No hosted attorney/approval/attestation, binaries or GitHub writes."""
import base64
import copy
import hashlib
import os
from io import BytesIO
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

V = runpy.run_path(str(Path(__file__).with_name("verify-windows-desktop-attested-input.py")))
S, M = V["S"], V["M"]


class Fixture(unittest.TestCase):
    def setUp(self):
        self.run, self.recipe, self.artifact_id = 100, "1"*40, 200
        self.identity = dict(repository=M["REPOSITORY"], workflowPath=M["WORKFLOW"], sourceRef=M["SOURCE_REF"],
                             recipeHeadSha=self.recipe, sourceRevision=M["SOURCE"], sourceTree=M["TREE"],
                             cargoLockSha256=M["LOCK"], runId=self.run, runAttempt=1)
        self.dll = b"synthetic non-executable only"
        notice = "licenses/fake/LICENSE"
        members = {**{name: b"synthetic header" for name in M["HEADERS"]}, notice: b"synthetic notice"}
        graph = {f"fake-{i}" for i in range(V["GRAPH_COUNT"])}
        bom = M["json_bytes"](dict(format=1, target=M["TARGET"], sourceRevision=M["SOURCE"], sourceTree=M["TREE"],
                                   packages={name: [notice] for name in graph}, nativeNotices=[notice]))
        self.policy = M["json_bytes"](dict(format=1, target=M["TARGET"], sourceRevision=M["SOURCE"], sourceTree=M["TREE"],
              lockSha256=M["LOCK"], features=M["FEATURES"], auditedPackageCount=len(graph),
              staticMembers={n: M["sha"](v) for n, v in members.items()}, bomSha256=M["sha"](bom),
              sourceReviewed=True, completeThirdPartyNoticeBundle=True))
        self.scope = S["approval"](self.identity, M["sha"](self.policy), M["sha"](self.dll))
        self.pin = M["sha"](M["json_bytes"](self.scope))
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        folder = Path(self.tmp.name) / "non-shippable-synthetic"
        M["package"](folder, self.dll, self.policy, bom, members, self.identity, graph)
        self.members = {f.name: f.read_bytes() for f in folder.iterdir()}
        self.transport = self.pack(self.members)
        self.workflow = Path(__file__).with_name("windows-desktop-release-build-approved.yml.in").read_bytes()
        self.run_row = {"id": self.run, "run_attempt": 1, "workflow_id": V["WORKFLOW_ID"],
            "head_branch": "main", "head_sha": self.recipe, "event": "workflow_dispatch", "path": M["WORKFLOW"],
            "status": "completed", "conclusion": "success",
            "repository": {"id": V["REPO_ID"]}, "head_repository": {"id": V["REPO_ID"]},
            "actor": {"id": 55}, "triggering_actor": {"id": 55}}
        self.jobs = {"total_count": 2, "jobs": [
            {"name": name, "run_id": self.run, "run_attempt": 1, "head_sha": self.recipe,
             "status": "completed", "conclusion": "success",
             "steps": [{"name": step, "status": "completed", "conclusion": "success"} for step in sorted(steps)]}
            for name, steps in V["REQUIRED_STEPS"].items()]}
        self.env = {"name": S["ENVIRONMENT"], "deployment_branch_policy": {
            "protected_branches": False, "custom_branch_policies": True}, "protection_rules": [
            {"type": "required_reviewers", "prevent_self_review": True, "reviewers": [{"id": 9}]}]}
        self.branches = {"total_count": 1, "branch_policies": [{"type": "branch", "name": "main"}]}
        self.reviews = [{"state": "approved", "user": {"id": 9}, "environments": [{"name": S["ENVIRONMENT"]}]}]
        self.official = True
        self.certificate = {"issuer": "https://token.actions.githubusercontent.com",
            "subjectAlternativeName": V["WORKFLOW_URI"], "buildSignerURI": V["WORKFLOW_URI"], "buildSignerDigest": self.recipe,
            "buildConfigURI": V["WORKFLOW_URI"], "buildConfigDigest": self.recipe,
            "runnerEnvironment": "github-hosted", "sourceRepositoryURI": V["REPO_URI"],
            "sourceRepositoryDigest": self.recipe, "sourceRepositoryRef": "refs/heads/main",
            "sourceRepositoryIdentifier": str(V["REPO_ID"]), "sourceRepositoryOwnerIdentifier": str(V["OWNER_ID"]),
            "sourceRepositoryVisibilityAtSigning": "public", "buildTrigger": "workflow_dispatch",
            "runInvocationURI": f"{V['REPO_URI']}/actions/runs/{self.run}/attempts/1"}
        self.invoked = []

    @staticmethod
    def pack(members):
        stream = BytesIO()
        with zipfile.ZipFile(stream, "w") as z:
            for name, data in members.items():
                z.writestr(name, data)
        return stream.getvalue()

    @staticmethod
    def content(path, data):
        return {"path": path, "type": "file", "encoding": "base64", "size": len(data),
                "sha": hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest(),
                "content": base64.b64encode(data).decode()}

    def get(self, path):
        if path == f"actions/runs/{self.run}":
            return self.run_row
        if path == f"actions/runs/{self.run}/attempts/1/jobs?per_page=100":
            return self.jobs
        if path == f"actions/runs/{self.run}/approvals":
            return self.reviews
        if path == f"environments/{S['ENVIRONMENT']}":
            return self.env
        if path == f"environments/{S['ENVIRONMENT']}/deployment-branch-policies":
            return self.branches
        if path == f"actions/runs/{self.run}/artifacts?per_page=100":
            return {"total_count": 1, "artifacts": [{"id": self.artifact_id, "name": V["ARTIFACT"], "expired": False,
               "size_in_bytes": len(self.transport), "digest": "sha256:" + M["sha"](self.transport),
               "workflow_run": {"id": self.run, "head_sha": self.recipe, "head_branch": "main",
                                "repository_id": V["REPO_ID"], "head_repository_id": V["REPO_ID"]}}]}
        if path == f"git/commits/{M['SOURCE']}":
            return {"sha": M["SOURCE"], "tree": {"sha": M["TREE"]}}
        if path == f"contents/{M['WORKFLOW']}?ref={self.recipe}":
            return self.content(M["WORKFLOW"], self.workflow)
        if path == f"contents/rillframe-dist/windows-desktop-release-policy.json?ref={self.recipe}":
            return self.content("rillframe-dist/windows-desktop-release-policy.json", self.policy)
        raise AssertionError("Unexpected synthetic route " + path)

    def attest(self, path, recipe):
        self.assertEqual(recipe, self.recipe)
        self.assertEqual(path.read_bytes(), self.members[path.name])
        self.invoked.append(path.name)
        if not self.official:
            return []
        subjects = [{"name": name, "digest": {"sha256": M["sha"](self.members[name])}}
                    for name in (M["ARCHIVE"], M["RECEIPT"])]
        return [{"verificationResult": {"signature": {"certificate": self.certificate}, "verifiedTimestamps": [{}],
            "statement": {"_type": "https://in-toto.io/Statement/v1", "predicateType": V["PREDICATE"], "subject": subjects}}}]

    def evaluate(self, transport=None, **kwargs):
        globals = S["verify_input"].__globals__
        # Only this synthetic fixture replaces executable PE inspection. Actual
        # production CLI accepts no injection or caller-supplied attestation JSON.
        with patch.dict(globals, {"runpy": SimpleNamespace(run_path=lambda _: {"inspect": lambda data: {"sha256": M["sha"](data)}})}):
            return V["verify"](self.transport if transport is None else transport, run=self.run, recipe=self.recipe,
                artifact_id=self.artifact_id, policy_sha=M["sha"](self.policy), dll_sha=M["sha"](self.dll),
                approval_sha=self.pin, get=self.get, attest=self.attest, **kwargs)

    def rewrite_zip(self, mutate):
        with zipfile.ZipFile(BytesIO(self.members[M["ARCHIVE"]])) as z:
            inside = {i.filename: z.read(i) for i in z.infolist()}
        mutate(inside)
        self.members[M["ARCHIVE"]] = self.pack(inside)
        self.members[M["ARCHIVE"] + ".sha256"] = f"{M['sha'](self.members[M['ARCHIVE']])}  {M['ARCHIVE']}\n".encode()
        receipt = M["read_json"](self.members[M["RECEIPT"]])
        receipt["files"] = {n: M["file_entry"](v) for n, v in self.members.items() if n != M["RECEIPT"]}
        self.members[M["RECEIPT"]] = M["json_bytes"](receipt)
        self.transport = self.pack(self.members)

    def test_synthetic_exact_scope_never_authorizes_release(self):
        result = self.evaluate()
        self.assertTrue(result["officialAttestationsVerified"])
        self.assertFalse(result["publishEligible"])
        self.assertFalse(result["releaseAuthorized"])
        self.assertFalse(result["appAdoptionAuthorized"])
        self.assertEqual(self.invoked, [M["ARCHIVE"], M["RECEIPT"]])

    def test_missing_attestation_wrong_cert_run_or_self_host(self):
        self.official = False
        with self.assertRaisesRegex(ValueError, "officially verified"):
            self.evaluate()
        self.official = True
        for field, value in (("runInvocationURI", "other"), ("sourceRepositoryDigest", "2"*40),
                             ("runnerEnvironment", "self-hosted"), ("buildSignerURI", "other")):
            expected = self.certificate[field]
            self.certificate[field] = value
            with self.assertRaisesRegex(ValueError, "certificate"):
                self.evaluate()
            self.certificate[field] = expected

    def test_missing_or_unreviewed_notice_policy_denied(self):
        self.policy = M["json_bytes"]({"sourceReviewed": False})
        with self.assertRaisesRegex(ValueError, "notice/BOM"):
            self.evaluate()

    def test_missing_bom_or_transport_path_denied(self):
        del self.members[M["BOM"]]
        self.transport = self.pack(self.members)
        with self.assertRaisesRegex(ValueError, "transport members"):
            self.evaluate()
        self.members["../release-bom.json"] = b"bad"
        self.transport = self.pack(self.members)
        with self.assertRaisesRegex(ValueError, "transport members"):
            self.evaluate()

    def test_inner_notice_missing_after_new_outer_hash_refused(self):
        self.rewrite_zip(lambda inside: inside.pop("licenses/fake/LICENSE"))
        with self.assertRaisesRegex(ValueError, "ZIP closure"):
            self.evaluate()

    def test_attested_subject_set_cannot_omit_receipt(self):
        real = self.attest
        def wrong(path, recipe):
            rows = real(path, recipe)
            rows[0]["verificationResult"]["statement"]["subject"].pop()
            return rows
        self.attest = wrong
        with self.assertRaisesRegex(ValueError, "attestation subjects"):
            self.evaluate()

    def test_wrong_inner_abi_denied_even_with_new_hashes(self):
        def mutate(inside):
            provenance = M["read_json"](inside["provenance.json"])
            provenance["abiMajor"] = 2
            inside["provenance.json"] = M["json_bytes"](provenance)
        self.rewrite_zip(mutate)
        with self.assertRaisesRegex(ValueError, "manifest"):
            self.evaluate()

    def test_wrong_source_and_protected_approval_refused(self):
        self.run_row["head_sha"] = "2"*40
        with self.assertRaisesRegex(ValueError, "producer run"):
            self.evaluate()
        self.run_row["head_sha"] = self.recipe
        self.reviews[0]["user"]["id"] = 55
        with self.assertRaisesRegex(ValueError, "independent protected approval"):
            self.evaluate()

    def test_wrong_workflow_not_even_candidate(self):
        self.workflow = b"unreviewed workflow"
        with self.assertRaisesRegex(ValueError, "approved-upload template"):
            self.evaluate()

    def test_unpinned_gh_never_searches_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "gh.exe"
            fake.write_bytes(b"MZsynthetic not executable")
            with patch.dict(os.environ, {"PATH": tmp}), patch("subprocess.Popen") as popen:
                with self.assertRaisesRegex(ValueError, "Trusted gh session"):
                    V["gh_json"](["api"])
                popen.assert_not_called()
                with self.assertRaisesRegex(ValueError, "Unsafe gh"):
                    with V["trusted_gh"]("gh.exe", "0"*64):
                        self.fail("relative executable accepted")
                with self.assertRaisesRegex(ValueError, "digest/identity mismatch"):
                    with V["trusted_gh"](fake, "0"*64):
                        self.fail("wrong digest accepted")
                popen.assert_not_called()
                # Exercise the actual held file identity without ever launching it.
                digest = hashlib.sha256(fake.read_bytes()).hexdigest()
                with V["trusted_gh"](fake, digest) as (exe, _, check):
                    self.assertEqual(exe, fake)
                    check()

    def test_session_explicit_executable_and_minimal_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "gh.exe"
            fake.write_bytes(b"MZsynthetic not executable")
            digest = hashlib.sha256(fake.read_bytes()).hexdigest()
            with patch.dict(os.environ, {"GH_TOKEN": "synthetic-token", "PATH": "malicious-path",
                                         "GH_HOST": "wrong", "OTHER_SECRET": "secret"}):
                with V["gh_session"](fake, digest):
                    exe, cwd, env, check = V["gh_json"].__globals__["_GH"]
                    self.assertEqual(exe, fake)
                    self.assertTrue(cwd.lower().endswith("system32"))
                    self.assertEqual(env["GH_TOKEN"], "synthetic-token")
                    self.assertNotIn("PATH", env)
                    self.assertNotIn("GH_HOST", env)
                    self.assertNotIn("OTHER_SECRET", env)
                    check()

    def test_official_command_is_fixed_and_requires_source_signer(self):
        captured = []
        with patch.dict(V["official_attest"].__globals__, {"gh_json": lambda argv: captured.append(argv) or []}):
            V["official_attest"](Path("explicit-synthetic.zip"), self.recipe)
        self.assertEqual(captured[0][0:2], ["attestation", "verify"])
        self.assertIn("--deny-self-hosted-runners", captured[0])
        self.assertIn("--source-digest", captured[0])
        self.assertIn("--signer-digest", captured[0])
        self.assertIn("--cert-identity", captured[0])
        self.assertNotIn("--signer-workflow", captured[0])  # gh marks this mutually exclusive with cert-identity
        self.assertNotIn("--bundle", captured[0])


if __name__ == "__main__":
    unittest.main()
