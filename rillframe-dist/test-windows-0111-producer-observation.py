"""Synthetic producer admission/evidence tests. Never launches Cargo or a DLL."""
import ast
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

    @staticmethod
    def observation(imports, delayed):
        return {"sha256": "c"*64, "size": 4096, "machine": "AMD64", "exports": list(M["EXPORTS"]),
                "imports": sorted(imports), "delayImports": sorted(delayed),
                "importObservation": PE["import_review"](imports, delayed, observe_imports=True)}

    def test_strict_r4_imports_unchanged_and_observation_not_approval(self):
        old = set(PE["IMPORTS"])
        self.assertFalse(PE["import_review"](old, set())["required"])
        for imports, delayed in ((old | {"new.dll"}, set()), (old - {next(iter(old))}, set()), (old, {"delay.dll"})):
            with self.assertRaises(ValueError):
                PE["import_review"](imports, delayed)
            review = PE["import_review"](imports, delayed, observe_imports=True)
            self.assertTrue(review["required"])
            self.assertFalse(M["native_decision"](self.observation(imports, delayed)))
        self.assertTrue(M["native_decision"](self.observation(old, set())))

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
                   "dll": self.observation(set(PE["IMPORTS"]) | ({"new.dll"} if drift else set()), set()), "dllSha256": "c"*64,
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

    def test_resealed_dll_shape_and_observation_drift_rejected(self):
        paths = {"require_no_private_paths": lambda raw: None}
        for status in ("IMPORT_REVIEW_REQUIRED", "ABI_TESTS_PASSED_GRAPH_UNAPPROVED"):
            with tempfile.TemporaryDirectory() as scratch:
                root = pathlib.Path(scratch); receipt = self.fixture(root, status)
                for key in receipt["dll"]:
                    bad = copy.deepcopy(receipt); bad["dll"].pop(key)
                    self.seal(root, bad)
                    with self.subTest(status=status, missing=key), self.assertRaises(ValueError):
                        M["verify_evidence"](root, paths)
                for key, value in (("sha256", "bad"), ("sha256", "d"*64), ("size", True), ("size", 0),
                                   ("size", M["MAX_DLL"]+1), ("machine", "ARM64"), ("exports", []),
                                   ("imports", ["invalid/path.dll"]), ("delayImports", ["late.dll"]),
                                   ("imports", sorted(set(PE["IMPORTS"]) | {"another.dll"}))):
                    bad = copy.deepcopy(receipt); bad["dll"][key] = value
                    self.seal(root, bad)
                    with self.subTest(status=status, field=key, value=value), self.assertRaises(ValueError):
                        M["verify_evidence"](root, paths)
                for key, value in (("required", not receipt["dll"]["importObservation"]["required"]),
                                   ("required", 0), ("missingR4", ["fake.dll"]), ("extraR4", ["fake.dll"]),
                                   ("delayed", ["fake.dll"])):
                    bad = copy.deepcopy(receipt); bad["dll"]["importObservation"][key] = value
                    self.seal(root, bad)
                    with self.subTest(status=status, declared=key, value=value), self.assertRaises(ValueError):
                        M["verify_evidence"](root, paths)
                bad = copy.deepcopy(receipt); bad["cHeaderChecks"] = "NOT_RUN"; self.seal(root, bad)
                with self.assertRaises(ValueError): M["verify_evidence"](root, paths)
                bad = copy.deepcopy(receipt); bad["dllSha256"] = None; self.seal(root, bad)
                with self.assertRaises(ValueError): M["verify_evidence"](root, paths)
                bad = copy.deepcopy(receipt)
                bad["dll"] = self.observation(set(PE["IMPORTS"]) | (set() if status == "IMPORT_REVIEW_REQUIRED" else {"new.dll"}), set())
                self.seal(root, bad)
                with self.assertRaises(ValueError): M["verify_evidence"](root, paths)

    def test_actual_main_native_branch_is_bound_to_strict_decision(self):
        tree = ast.parse((HERE / "observe-windows-0111-producer.py").read_text(encoding="utf-8"))
        main, = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main"]
        # Select the actual branch that sets the import-review outcome, not
        # the separately tested verifier. Compile its predicate and execute
        # both old and drift observations as the actual main would.
        branch, = [node for node in ast.walk(main) if isinstance(node, ast.If)
                   and any(isinstance(item, ast.Assign) and isinstance(item.value, ast.Constant)
                           and item.value.value == "IMPORT_REVIEW_REQUIRED" for item in node.body)]
        expression = ast.fix_missing_locations(ast.Expression(body=branch.test))
        decision = compile(expression, "main-native-branch", "eval")
        for imports, delayed, expected in (
                (set(PE["IMPORTS"]), set(), False),
                (set(PE["IMPORTS"]) | {"new.dll"}, set(), True),
                (set(PE["IMPORTS"]), {"delay.dll"}, True)):
            receipt = {"dll": self.observation(imports, delayed)}
            self.assertIs(eval(decision, {"native_decision": M["native_decision"]}, {"receipt": receipt}), expected)
        self.assertTrue(any(isinstance(item, ast.Call) and isinstance(item.func, ast.Subscript)
                            and isinstance(item.func.value, ast.Name) and item.func.value.id == "pe"
                            and isinstance(item.func.slice, ast.Constant) and item.func.slice.value == "inspect"
                            for item in ast.walk(ast.Module(body=branch.orelse, type_ignores=[]))))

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
