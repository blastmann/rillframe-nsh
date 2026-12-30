"""Source-only r4 recipe regression; no native DLL, network or release."""
import itertools
import json
from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).resolve().parent


class R4(unittest.TestCase):
    def profile(self, name):
        m = runpy.run_path(str(HERE / "build-windows-desktop-r2-release.py"))
        m["select_profile"](name)
        return m["select_profile"].__globals__

    def test_exact_r4_identity_and_r3_contract(self):
        m, r3 = self.profile("r4"), self.profile("r3")
        self.assertEqual(m["SOURCE"], "712c77097c1fed5e9a5f4a4713837355352920bb")
        self.assertEqual(m["TREE"], "c46cd85c2136036c574c2d576fb1ea5df994296a")
        self.assertEqual(m["ENGINE_REF"], "refs/remotes/origin/codex/windows-desktop-release-source-r4-candidate")
        self.assertEqual(m["TAG"], "nsh-windows-desktop-v1-r4")
        for field in ("EXPORTS", "HEADERS", "NEW_HEADERS", "NEW_MANIFEST", "HOST_TESTS", "V3_TESTS", "WORKFLOW"):
            self.assertEqual(m[field], r3[field])
        self.assertEqual(m["B"]["LOCK"], r3["B"]["LOCK"])
        self.assertEqual(r3["SOURCE"], "1dea92f4cba2f37a13fe622f4e74a39ddf780dba")
        for bad in ("r2", "r3", "unknown"):
            with self.assertRaises(ValueError):
                m["select_profile"](bad)

    def test_r4_bom_policy_changes_only_exact_source_and_notice(self):
        m, r3 = self.profile("r4"), self.profile("r3")
        bom, policy, notice = m["update_reviewed_manifest"](m["N"]["BOM"].read_bytes(), m["N"]["POLICY"].read_bytes())
        self.assertEqual((bom, policy), (m["BOM"].read_bytes(), m["POLICY"].read_bytes()))
        self.assertEqual(m["sha"](bom), "9a925a02ca9698c19e4bdf67ac0d16077f4ccf60fc0c5afb5e3d4fcd7ddd4580")
        self.assertEqual(m["sha"](policy), "6d2a7563d86ee7cdca3e3e1050a74b5e7eb3b4c9cb4b2cb1d9d1926157d39efc")
        self.assertEqual(m["sha"](notice), "6ca7db36d6bdc5916c082d26bf882032c9a3d01b86093341bc570179561f1b60")
        old_bom, new_bom = json.loads(r3["BOM"].read_bytes()), json.loads(bom)
        self.assertEqual(new_bom, {**old_bom, "sourceRevision": m["SOURCE"], "sourceTree": m["TREE"]})
        old_policy, new_policy = json.loads(r3["POLICY"].read_bytes()), json.loads(policy)
        self.assertEqual(len(old_policy["staticMembers"]), 856)
        old_policy["staticMembers"][m["SOURCE_NOTICE"]] = m["sha"](notice)
        self.assertEqual(new_policy, {**old_policy, "sourceRevision": m["SOURCE"], "sourceTree": m["TREE"], "bomSha256": m["sha"](bom)})
        self.assertEqual(new_policy["auditedPackageCount"], 443)

    def test_r4_exact_two_case_inventory_and_result_reject_drift(self):
        m = self.profile("r4")
        names = m["IMAGE_TLS_TESTS"]
        self.assertEqual(names, {
            "image::tests::image_callback_cancellation_during_own_tls_destruction_does_not_panic",
            "image::tests::image_callback_cancellation_handles_reentrancy_and_releases_borrow_before_drop",
        })
        self.assertEqual(m["IMAGE_TLS_FILTER"], "image::tests::image_callback_cancellation")
        alpha, beta = sorted(names)
        good = f"{alpha}: test\n{beta}: test\n\n2 tests, 0 benchmarks\n"
        m["exact_native_test_listing"](good, names)
        for bad in (good.replace(beta, alpha), good.replace(beta, "extra"), good.replace("2 tests", "1 test"),
                    good.replace("0 benchmarks", "1 benchmark"), good + "extra: test\n"):
            with self.assertRaises(ValueError): m["exact_native_test_listing"](bad, names)
        proof = f"test {alpha} ... ok\ntest {beta} ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 99 filtered out; finished in 0.01s"
        m["exact_native_tests"](proof, names)
        for bad in (proof.replace(beta, alpha), proof.replace("0 failed", "1 failed"),
                    proof.replace(f"test {beta} ... ok", f"test {beta} ... ignored")):
            with self.assertRaises(ValueError): m["exact_native_tests"](bad, names)

    def test_one_existing_workflow_one_hot_no_publication(self):
        m = self.profile("r4")
        wf = (HERE.parent / m["WORKFLOW"]).read_text()
        gate = "((inputs.package_reviewed_r2 && !inputs.package_reviewed_r3 && !inputs.package_reviewed_r4) || (!inputs.package_reviewed_r2 && inputs.package_reviewed_r3 && !inputs.package_reviewed_r4) || (!inputs.package_reviewed_r2 && !inputs.package_reviewed_r3 && inputs.package_reviewed_r4))"
        self.assertEqual(wf.count(gate), 2)
        for a, b, c in itertools.product((False, True), repeat=3):
            expr = gate
            for profile, value in zip(("r2", "r3", "r4"), (a, b, c)):
                expr = expr.replace(f"inputs.package_reviewed_{profile}", str(value))
            # Fixed source expression above, never input or workflow text.
            self.assertEqual(eval(expr.replace("&&", " and ").replace("||", " or ").replace("!", " not "), {"__builtins__": {}}), sum((a,b,c)) == 1)
        self.assertEqual(wf.count("default: false"), 4)
        self.assertEqual(wf.count("github.ref == 'refs/heads/main' && !inputs.run_neutral_input_evidence"), 2)
        self.assertIn("inputs.run_neutral_input_evidence && !inputs.package_reviewed_r2 && !inputs.package_reviewed_r3 && !inputs.package_reviewed_r4", wf)
        select = "inputs.package_reviewed_r4 && 'r4' || inputs.package_reviewed_r3 && 'r3' || 'r2'"
        artifact = "inputs.package_reviewed_r4 && 'nsh-windows-desktop-v1-r4-package-candidate' || inputs.package_reviewed_r3 && 'nsh-windows-desktop-v1-r3-package-candidate' || 'nsh-windows-desktop-v1-r2-package-candidate'"
        self.assertEqual(wf.count(select), 2)
        self.assertEqual(wf.count(artifact), 2)
        self.assertEqual(wf.count("/release-input/"), 4)
        self.assertEqual(wf.count("attestations: write"), 1)
        self.assertIn("test-build-windows-desktop-r4-release.py", wf)
        self.assertNotIn("gh release", wf)
        body = (HERE / "build-windows-desktop-r2-release.py").read_text()
        self.assertIn('if PROFILE in ("r3", "r4"):', body)
        self.assertIn('exact_native_test_listing(listing, IMAGE_TLS_TESTS)', body)
        self.assertIn('native_tests.append((IMAGE_TLS_FILTER, IMAGE_TLS_TESTS, []))', body)
        self.assertIn('exact_native_tests(proof, names)', body)


if __name__ == "__main__":
    unittest.main()
