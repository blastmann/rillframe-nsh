"""Offline argument and publication-gate tests; no GitHub requests."""
import importlib.util
import json
from unittest.mock import patch
import os
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("promote.py")
PINS = ["--run", "49439549867", "--attempt", "1", "--recipe", "a"*40,
        "--source", "b"*40, "--tree", "c"*40, "--tag", "nsh-0.9.0-r3"]


class PromotionGuards(unittest.TestCase):
    def failure(self, args, diagnostic):
        env = {k:v for k,v in os.environ.items() if not k.startswith("GITHUB_")}
        child = subprocess.run([sys.executable, SCRIPT, *args], env=env, capture_output=True, text=True)
        self.assertEqual(child.returncode, 2)
        self.assertIn(diagnostic, child.stderr)

    def test_rejects_nonversioned_tag(self):
        self.failure(PINS[:-1] + ["latest"], "invalid version or source/run pins")

    def test_rejects_local_publish(self):
        self.failure(PINS + ["--publish"], "requires the dedicated manual workflow")

    def test_rejects_local_archive_publish(self):
        self.failure(PINS + ["--publish", "--archive-dir", "."], "requires the dedicated manual workflow")


class TagPreflight(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("promotion", SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.module.TAG = "nsh-0.9.0-r3"
        self.module.RECIPE = "a" * 40

    def test_conflicting_or_annotated_tag_never_writes(self):
        for kind, commit in [("commit", "b"*40), ("tag", "a"*40)]:
            ref = {"ref": "refs/tags/nsh-0.9.0-r3", "object": {"type": kind, "sha": commit}}
            with patch.object(self.module, "tag_ref", return_value=ref), patch.object(self.module, "gh") as writes:
                with self.assertRaisesRegex(ValueError, "exact recipe"):
                    self.module.preflight_tag([])
                writes.assert_not_called()

    def test_existing_exact_tag_does_not_write(self):
        ref = {"ref": "refs/tags/nsh-0.9.0-r3", "object": {"type": "commit", "sha": "a"*40}}
        with patch.object(self.module, "tag_ref", return_value=ref), patch.object(self.module, "gh") as writes:
            self.module.preflight_tag([{"draft": False}])
            writes.assert_not_called()

    def test_successful_http_response_parses_both_wire_newlines(self):
        ref = {"ref": "refs/tags/nsh-0.9.0-r3", "object": {"type": "commit", "sha": "a"*40}}
        for separator in ("\n", "\r\n"):
            stdout = separator.join(("HTTP/2.0 200 OK", "Content-Type: application/json", "", json.dumps(ref)))
            with self.subTest(separator=repr(separator)), patch.object(
                subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout, "")
            ):
                self.assertEqual(self.module.tag_ref(), ref)

    def test_malformed_success_headers_fail_closed(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "not HTTP", "")):
            with self.assertRaisesRegex(RuntimeError, "Unexpected response"):
                self.module.tag_ref()

        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "HTTP/2.0 403\n", "")):
            with self.assertRaisesRegex(RuntimeError, "verify release tag"):
                self.module.tag_ref()


if __name__ == "__main__":
    unittest.main()
