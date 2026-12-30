import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from homebrew import ASSETS, render


class HomebrewFormulaTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.sums = Path(self.temp.name)
        self.release = {"tagName": "v0.1.2", "isDraft": False, "isPrerelease": False}
        for i, asset in enumerate(ASSETS.values(), 1):
            (self.sums / (asset + ".sha256")).write_text(f"{str(i) * 64}  {asset}\n")

    def render(self, current=None):
        return render(self.release, self.sums, "longbridge/nsh", current)

    def test_versions_checksums_and_distribution_layout(self):
        formula = self.render()
        for i, asset in enumerate(ASSETS.values(), 1):
            self.assertIn(f"https://github.com/longbridge/nsh/releases/download/v0.1.2/{asset}", formula)
            self.assertIn(f'sha256 "{str(i) * 64}"', formula)
        self.assertNotIn("${", formula)
        self.assertIn("depends_on arch: :arm64", formula)
        self.assertIn("depends_on arch: :x86_64", formula)
        self.assertIn('libexec.install Dir["*"]', formula)
        self.assertIn('bin.install_symlink libexec/"bin/nsh"', formula)
        self.assertIn('"package", "hello", "--target", "web"', formula)
        self.assertIn('glob("nsh.*.wasm")', formula)
        self.assertIn('glob("nsh.*.js")', formula)

    def test_rejects_unpublished_and_prerelease_versions(self):
        for change in ({"isDraft": True}, {"isPrerelease": True},
                       {"tagName": "v0.1.2-rc.1"}, {"tagName": "0.1.2"},
                       {"tagName": "v01.2.3"}, {"tagName": 'v0.1.2\"\nputs 1'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                render(self.release | change, self.sums, "longbridge/nsh")

    def test_rejects_invalid_repository(self):
        with self.assertRaises(ValueError):
            render(self.release, self.sums, 'longbridge/nsh"', None)

    def test_checksums_must_match_the_asset(self):
        asset = next(iter(ASSETS.values()))
        path = self.sums / (asset + ".sha256")
        for value in ("", "1" * 63 + f"  {asset}", "z" * 64 + f"  {asset}",
                      "1" * 64 + "  wrong.tar.gz", "1" * 64 + f"  {asset}\nextra"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                path.write_text(value)
                self.render()
        path.write_text("A" * 64 + f" *{asset}\n")
        self.assertIn('sha256 "' + "a" * 64 + '"', self.render())

    def test_missing_checksum_fails(self):
        (self.sums / (next(iter(ASSETS.values())) + ".sha256")).unlink()
        with self.assertRaises(FileNotFoundError):
            self.render()

    def test_reruns_are_identical_and_never_downgrade(self):
        formula = self.render()
        self.assertEqual(self.render(current=formula), formula)
        self.assertEqual(self.render(current=formula.replace("v0.1.2/", "v0.1.1/")), formula)
        for version in ("0.1.3", "0.10.0", "1.0.0"):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "downgrade"):
                self.render(current=formula.replace("v0.1.2/", f"v{version}/"))
        with self.assertRaisesRegex(ValueError, "current Homebrew formula version"):
            self.render(current="an unrecognized formula")

    def test_failed_cli_preserves_existing_output(self):
        release = self.sums / "release.json"
        release.write_text(json.dumps(self.release | {"isDraft": True}))
        output = self.sums / "nsh.rb"
        output.write_text("existing formula")
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("homebrew.py")),
             "--release", str(release), "--sums", str(self.sums),
             "--repository", "longbridge/nsh", "--output", str(output)],
            capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("published stable release", result.stderr)
        self.assertEqual(output.read_text(), "existing formula")


class PackageWorkflowTest(unittest.TestCase):
    def test_fork_main_push_uses_exact_latest_release_id_and_gates_integration(self):
        body = (Path(__file__).resolve().parents[1] / "workflows" / "packages.yml").read_text(encoding="utf-8")
        probe, check = body.split("\n  check:\n", 1)
        self.assertIn("(github.event_name == 'push' && github.ref == 'refs/heads/main')", probe)
        self.assertIn('selected=$(gh api "repos/$GITHUB_REPOSITORY/releases/latest")', probe)
        self.assertIn('body=$(gh api "repos/$GITHUB_REPOSITORY/releases/$id")', probe)
        self.assertIn('test "$(jq -er .id <<< "$body")" = "$id"', probe)
        self.assertIn('test "$(jq -er .tag_name <<< "$body")" = "$tag"', probe)
        self.assertIn("(github.event_name != 'push' || github.ref != 'refs/heads/main')", check)
        self.assertIn("needs.fork_pr_inputs.result == 'success'", check)
        self.assertIn("needs.fork_pr_inputs.outputs.mode == 'fixtures'", check)
        self.assertIn("needs.fork_pr_inputs.outputs.tag || inputs.tag || github.event.release.tag_name", check)
        self.assertIn("if: env.FORK_FIXTURES_ONLY != 'true'", check)

    def test_windows_engine_publication_skips_package_jobs(self):
        path = Path(__file__).resolve().parents[1] / "workflows" / "packages.yml"
        check, homebrew = path.read_text(encoding="utf-8").split("\n  homebrew:\n", 1)
        self.assertIn(
            "      (github.event_name != 'release' ||\n"
            "       (!github.event.release.prerelease &&\n"
            "        !startsWith(github.event.release.tag_name, 'nsh-0.9.0-windows-desktop-v1-r') &&\n"
            "        !startsWith(github.event.release.tag_name, 'nsh-windows-desktop-v1-r')))\n",
            check,
        )
        self.assertIn('gh api "repos/$GITHUB_REPOSITORY/releases/$id"', check)
        self.assertIn('test "$(jq -er .tag_name <<< "$body")" = "$tag"', check)
        self.assertIn("needs.fork_pr_inputs.result == 'success'", check)
        self.assertIn("github.event_name == 'release' && startsWith(github.event.release.tag_name, 'nsh-windows-desktop-v1-r')", check)
        # Default success() dependency semantics prevent a skipped check from
        # scheduling the write-capable job. Only upstream may write to its tap.
        self.assertIn("    needs: check\n", homebrew)
        self.assertEqual(
            [line.strip() for line in homebrew.splitlines() if line.startswith("    if:")],
            ["if: github.repository == 'longbridge/nsh' && "
             "(github.event_name == 'release' || github.event_name == 'workflow_dispatch')"],
        )


if __name__ == "__main__":
    unittest.main()
