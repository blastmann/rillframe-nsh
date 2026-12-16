"""Offline synthetic archive and source-pin tests."""
import hashlib
import importlib.util
import io
import json
import locale
import sys
from pathlib import Path
import tarfile
import subprocess
from unittest.mock import patch
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("bom", Path(__file__).with_name("audit-windows-counted-license-bom.py"))
bom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bom)


class LicenseEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "crate-demo.crate"

    def make(self, records):
        with tarfile.open(self.path, "w:gz") as archive:
            for path, data, typ in records:
                entry = tarfile.TarInfo("crate-demo-1.0.0/" + path)
                entry.type = typ
                if typ == tarfile.REGTYPE:
                    entry.size = len(data)
                else:
                    entry.linkname = "outside"
                archive.addfile(entry, io.BytesIO(data) if typ == tarfile.REGTYPE else None)
        return hashlib.sha256(self.path.read_bytes()).hexdigest()

    def verify(self, key, declared=None, special=()):
        return bom.scan_archive(self.path, key, "crate-demo-1.0.0", declared, special)

    def test_selects_exact_notice_candidates_only(self):
        pin = self.make([("LICENSE-MIT", b"notice", tarfile.REGTYPE),
                         ("nested/OTHER", b"specified", tarfile.REGTYPE),
                         ("nested/LICENSE-SECRET", b"do not select", tarfile.REGTYPE),
                         ("README.md", b"do not select", tarfile.REGTYPE)])
        records, missing = self.verify(pin, "nested/OTHER")
        self.assertEqual(set(records), {"LICENSE-MIT", "nested/OTHER"})
        self.assertEqual(records["LICENSE-MIT"]["sha256"], hashlib.sha256(b"notice").hexdigest())
        self.assertFalse(missing)

    def test_fails_wrong_archive_identity_before_inspecting(self):
        self.make([("LICENSE", b"notice", tarfile.REGTYPE)])
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.verify("0" * 64)

    def test_rejects_duplicate_or_linked_license_evidence(self):
        duplicates = [("LICENSE", b"notice", tarfile.REGTYPE)] * 2
        for entries in (duplicates, [("LICENSE", b"", tarfile.SYMTYPE)], [("LICENSE", b"", tarfile.LNKTYPE)]):
            with self.subTest(entries=entries), self.assertRaisesRegex(ValueError, "Ambiguous"):
                self.verify(self.make(entries))

    def test_reports_missing_embedded_and_rejects_traversal(self):
        pin = self.make([("LICENSE", b"notice", tarfile.REGTYPE)])
        records, missing = self.verify(pin, "declared/COPYING", ("native/NOTICE",))
        self.assertIn("LICENSE", records)
        self.assertEqual(missing, ["declared/COPYING", "native/NOTICE"])
        for name in ("../LICENSE", "C:/LICENSE", "/LICENSE", "path\\LICENSE"):
            with self.assertRaises(ValueError):
                bom.notice_path(name)


    def test_supplement_checks_published_revision_and_cache_without_copying(self):
        revision = "a" * 40
        valid = b'{"git":{"sha1":"' + revision.encode() + b'"}}'
        self.make([(".cargo_vcs_info.json", valid, tarfile.REGTYPE)])
        text = b"reviewed upstream license reference"
        digest = hashlib.sha256(text).hexdigest()
        (self.path.parent / digest).write_bytes(text)
        rule = {"type": "upstream", "crates": ["crate-demo-1.0.0"], "repo": "acme/demo",
                "rev": revision, "files": {"LICENSE": digest}}
        pkg = {"name": "crate-demo", "version": "1.0.0", "repository":"https://github.com/acme/demo"}
        status = lambda rules: bom.supplement_matches(pkg, self.path, "crate-demo-1.0.0", rules, self.path.parent)[0]
        self.assertIn("verified offline", status([rule])["status"])
        self.assertEqual(status([dict(rule, rev="b" * 40)])["status"], "crate published revision not matched")
        (self.path.parent / digest).write_bytes(b"changed")
        self.assertIn("hashed differently", status([rule])["status"])
        self.assertFalse((self.path.parent / "LICENSE").exists())


    def test_cargo_utf8_metadata_survives_windows_ansi_code_page(self):
        fields = {"packages": [{"license": "Apache-2.0", "description": "\u3041\u672c\u6587",
                                "manifest_path": "C:/Users/\u6d4b\u8bd5/Cargo.toml"}]}
        payload = json.dumps(fields, ensure_ascii=False).encode("utf-8")
        self.assertIn(b"\x81", payload)
        with self.assertRaises(UnicodeDecodeError):
            payload.decode("cp1252")
        original = subprocess.check_output

        def fake_cargo(args, **kwargs):
            self.assertEqual(args, ["cargo", "metadata", "--locked"])
            writer = [sys.executable, "-c", f"import sys; sys.stdout.buffer.write({payload!r})"]
            return original(writer, **kwargs)

        with patch.object(subprocess, "check_output", side_effect=fake_cargo), \
                patch.object(locale, "getencoding", return_value="cp1252"):
            self.assertEqual(json.loads(bom.cargo(self.path.parent, "metadata", "--locked")), fields)

    def test_cold_metadata_prefetch_warms_same_target_and_offline_scope(self):
        marker = self.path.parent / "warm"
        def offline_after(root, rules, cache):
            if not marker.is_file():
                raise subprocess.CalledProcessError(101, ["cargo", "metadata", "--offline"])
            return {"offline-review": True}
        def fake_fetch(args, **kwargs):
            self.assertEqual(args[0], "cargo")
            self.assertIn("--locked", args)
            self.assertIn("--filter-platform", args)
            self.assertIn(bom.TARGET, args)
            self.assertNotIn("--offline", args)
            self.assertTrue(kwargs["check"])
            self.assertEqual(kwargs["cwd"], self.path.parent)
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual([x for x in bom.cargo_metadata_arguments(True) if x != "--offline"], args[1:])
            marker.write_bytes(b"locked")
        with patch.object(bom, "audit", offline_after):
            with self.assertRaises(subprocess.CalledProcessError):
                bom.prepared_audit(self.path.parent, prepare=False, run=fake_fetch)
            self.assertFalse(marker.exists())
            self.assertEqual(bom.prepared_audit(self.path.parent, prepare=True, run=fake_fetch),
                             {"offline-review": True})

    def test_prefetch_auth_failure_does_not_run_inventory(self):
        def download_failed(*args, **kwargs):
            raise subprocess.CalledProcessError(101, args[0])
        with patch.object(bom, "audit") as mock:
            with self.assertRaises(subprocess.CalledProcessError):
                bom.prepared_audit(self.path.parent, prepare=True, run=download_failed)
            mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
