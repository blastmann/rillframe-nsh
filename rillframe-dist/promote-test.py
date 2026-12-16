"""Offline argument and publication-gate tests; no GitHub requests."""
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


if __name__ == "__main__":
    unittest.main()
