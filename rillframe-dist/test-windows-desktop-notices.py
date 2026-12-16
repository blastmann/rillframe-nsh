import hashlib
from importlib.machinery import SourceFileLoader
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

mod = SourceFileLoader("notices", str(Path(__file__).with_name("check-windows-desktop-notices.py"))).load_module()


class TestExactNotices(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.key = "example-1.0.0"
        self.ref = self.path / "references" / self.key / "LICENSE"
        self.ref.parent.mkdir(parents=True)
        self.ref.write_bytes(b"attributable plaintext")
        vc = json.dumps({"git": {"sha1": "1" * 40}, "path_in_vcs": ""}).encode()
        reg = self.path / (self.key + ".crate")
        with tarfile.open(reg, "w:gz") as archive:
            entry = tarfile.TarInfo(self.key + "/.cargo_vcs_info.json")
            entry.size = len(vc)
            archive.addfile(entry, io.BytesIO(vc))
        dig = mod.sha(reg.read_bytes())
        body = self.ref.read_bytes()
        entry = {"sha256": mod.sha(body), "size": len(body),
                 "blob": hashlib.sha1(f"blob {len(body)}\0".encode()+body).hexdigest()}
        self.refs = [{"key": self.key, "archive": dig, "rev": "1" * 40, "path": "", "repo": "u/r",
                      "upstream": {"LICENSE": entry}}]
        self.bom = {"packages": [{"name": "example", "version": "1.0.0", "status": "unmatched",
                                 "sourceArchiveSha256": dig, "sourceArchiveVerified": True}],
                    "sourceRevision": "r", "sourceTree": "t", "cargoLockSha256": "c",
                    "additionalNativeEvidenceRequired": ["native"]}

    def test_exact_match_is_evidence_not_release_permission(self):
        result = mod.reconcile(self.bom, self.refs, self.path)
        self.assertIn(self.key, result["verifiedUpstreamReferences"])
        self.assertFalse(result["unresolvedRegistryNotices"])
        self.assertFalse(result["publishEligible"])

    def test_rejects_wrong_bytes(self):
        self.ref.write_bytes(b"something else")
        with self.assertRaisesRegex(ValueError, "Incorrect license"):
            mod.reconcile(self.bom, self.refs, self.path)

    def test_rejects_wrong_git_blob(self):
        self.refs[0]["upstream"]["LICENSE"]["blob"] = "2" * 40
        with self.assertRaisesRegex(ValueError, "Incorrect Git blob"):
            mod.reconcile(self.bom, self.refs, self.path)

    def test_rejects_wrong_vcs_revision(self):
        self.refs[0]["rev"] = "2" * 40
        with self.assertRaisesRegex(ValueError, "Wrong published"):
            mod.reconcile(self.bom, self.refs, self.path)

    def test_rejects_outside_path(self):
        self.refs[0]["upstream"]["../LICENSE"] = self.refs[0]["upstream"].pop("LICENSE")
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            mod.reconcile(self.bom, self.refs, self.path)

    def test_unmatched_remains_if_no_text(self):
        self.refs[0]["upstream"] = {}
        result = mod.reconcile(self.bom, self.refs, self.path)
        self.assertEqual(result["unresolvedRegistryNotices"], [self.key])


if __name__ == "__main__":
    unittest.main()
