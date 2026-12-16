import unittest

from fork_pr_inputs import REQUIRED, classify


def asset(name, state="uploaded", size=8):
    return {"name": name, "state": state, "size": size}


class ForkPackageInputTest(unittest.TestCase):
    def test_independent_release_only_has_fixture_coverage(self):
        for tag in ("nsh-0.9.0-r4", "nsh-0.9.0-windows-desktop-v1-r2"):
            r = {"tag_name": tag, "draft": False, "prerelease": False,
                 "assets": [asset("independent.zip")]}
            self.assertEqual(classify(r), ("fixtures", ""))

    def test_stable_upstream_release_pins_tag_and_keeps_integration(self):
        self.assertEqual(classify({
            "tag_name": "v0.9.0", "draft": False, "prerelease": False,
            "assets": [asset(name) for name in REQUIRED | {"nsh.json"}],
        }), ("integration", "v0.9.0"))

    def test_regular_release_cannot_hide_missing_or_unuploaded_assets(self):
        wanted = sorted(REQUIRED)
        for assets in ([asset(name) for name in wanted[1:]],
                       [asset(wanted[0], state="starter")] + [asset(name) for name in wanted[1:]],
                       [asset(wanted[0], size=0)] + [asset(name) for name in wanted[1:]]):
            with self.subTest(assets=assets), self.assertRaisesRegex(ValueError, "missing assets"):
                classify({"tag_name": "v0.9.0", "draft": False, "prerelease": False, "assets": assets})

    def test_bad_response_cannot_turn_into_fixture_mode(self):
        original = {"tag_name": "nsh-0.9.0-r4", "draft": False, "prerelease": False, "assets": [asset("x.zip")]}
        for changes in (
            {"tag_name": "unknown"}, {"tag_name": "v01.2.3"}, {"draft": True}, {"prerelease": True},
            {"assets": None}, {"assets": [asset("x"), asset("x")]},
            {"assets": [asset("x", size=True)]}, {"assets": [asset("x", state=None)]},
        ):
            with self.subTest(change=changes), self.assertRaises(ValueError):
                classify(original | changes)
        with self.assertRaises(ValueError):
            classify({"message": "Bad credentials"})


if __name__ == "__main__":
    unittest.main()
