"""Synthetic tests: no real policy, hosted claim or potentially shippable artifact."""
from pathlib import Path
import runpy
import tempfile
import unittest
import zipfile

HERE = Path(__file__).resolve().parent
M = runpy.run_path(str(HERE / "build-windows-desktop-release.py"))
P = runpy.run_path(str(HERE / "windows-desktop-pe.py"))


class TestStableInput(unittest.TestCase):
    def setUp(self):
        self.headers = {key: key.encode() for key in M["HEADERS"]}
        self.notices = {"licenses/example-0.0.0/NOTICE": b"fixture notice"}
        self.members = {**self.headers, **self.notices}
        self.graph = {"example-0.0.0"}
        self.bom = dict(format=1, target=M["TARGET"], sourceRevision=M["SOURCE"], sourceTree=M["TREE"],
                        packages={"example-0.0.0": list(self.notices)}, nativeNotices=list(self.notices))
        self.rb = M["json_bytes"](self.bom)
        self.policy = dict(format=1, target=M["TARGET"], sourceRevision=M["SOURCE"], sourceTree=M["TREE"],
                           lockSha256=M["LOCK"], features=M["FEATURES"], auditedPackageCount=1,
                           staticMembers={name: M["sha"](value) for name, value in self.members.items()},
                           bomSha256=M["sha"](self.rb), sourceReviewed=True, completeThirdPartyNoticeBundle=True)
        self.identity = dict(repository=M["REPOSITORY"], workflowPath=M["WORKFLOW"], sourceRef=M["SOURCE_REF"],
                             recipeHeadSha="1" * 40, sourceRevision=M["SOURCE"], sourceTree=M["TREE"],
                             cargoLockSha256=M["LOCK"], runId=42, runAttempt=1)

    def test_exact_shape_and_reproducible_archive(self):
        with tempfile.TemporaryDirectory() as dest:
            root = Path(dest)
            for sub in ("first", "second"):
                M["package"](root / sub, b"fixture, not PE", M["json_bytes"](self.policy), self.rb,
                             self.members, self.identity, self.graph)
            outer = root / "first"
            self.assertEqual({p.name for p in outer.iterdir()},
                             {M["ARCHIVE"], M["ARCHIVE"] + ".sha256", M["BOM"], M["RECEIPT"]})
            data = (outer / M["ARCHIVE"]).read_bytes()
            self.assertEqual(data, (root / "second" / M["ARCHIVE"]).read_bytes())
            receipt = M["read_json"]((outer / M["RECEIPT"]).read_bytes())
            self.assertEqual(receipt["files"][M["ARCHIVE"]], M["file_entry"](data))
            self.assertIs(receipt["publishEligible"], False)
            with zipfile.ZipFile(outer / M["ARCHIVE"]) as inside:
                self.assertEqual(set(inside.namelist()), set(self.members) | {M["DLL"], M["BOM"], "provenance.json"})
                self.assertEqual(inside.read(M["BOM"]), (outer / M["BOM"]).read_bytes())
                self.assertEqual(M["read_json"](inside.read("provenance.json"))["provenance"],
                                 {**self.identity, "reviewPolicySha256": M["sha"](M["json_bytes"](self.policy))})

    def test_absent_review_rejected(self):
        self.policy["sourceReviewed"] = False
        with self.assertRaisesRegex(ValueError, "policy"):
            M["reviewed_legal"](self.policy, self.bom, self.rb, self.members, self.graph)

    def test_duplicate_json_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            M["read_json"](b'{"format":1,"format":2}')

    def test_unexpected_package_rejected(self):
        with self.assertRaisesRegex(ValueError, "graph"):
            M["reviewed_legal"](self.policy, self.bom, self.rb, self.members, {"other-0.0.0"})

    def test_extra_unreviewed_file_rejected(self):
        with self.assertRaisesRegex(ValueError, "exact reviewed files"):
            M["reviewed_legal"](self.policy, self.bom, self.rb, {**self.members, "secrets.txt": b"x"}, self.graph)

    def test_mismatched_notice_rejected(self):
        bad = {**self.members, next(iter(self.notices)): b"wrong"}
        with self.assertRaisesRegex(ValueError, "Incorrect approved content"):
            M["reviewed_legal"](self.policy, self.bom, self.rb, bad, self.graph)

    def test_path_escape_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            M["trusted_file"](HERE, "../README.md")

    def test_truncated_pe_denied(self):
        with self.assertRaisesRegex(ValueError, "Invalid PE"):
            P["inspect"](b"MZ")


if __name__ == "__main__":
    unittest.main()
