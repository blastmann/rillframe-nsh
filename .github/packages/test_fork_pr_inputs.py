import unittest

from fork_pr_inputs import REQUIRED, R4_ASSETS, R4_TAG, WINDOWS_ARCHIVE, classify

WINDOWS_TAG = "nsh-0.9.0-windows-desktop-v1-r2"
GOOD_HASH = "sha256:" + "a" * 64


def asset(name, state="uploaded", size=8, digest=None):
    return {"name": name, "state": state, "size": size, "digest": digest}


def release(tag, assets):
    return {"tag_name": tag, "draft": False, "prerelease": False, "assets": assets}


class ForkPackageInputTest(unittest.TestCase):
    def test_only_expected_independent_releases_have_fixture_coverage(self):
        self.assertEqual(classify(release(
            R4_TAG, [asset(n, digest=d) for n, d in R4_ASSETS.items()])), ("fixtures", ""))
        self.assertEqual(classify(release(
            WINDOWS_TAG, [asset(WINDOWS_ARCHIVE, digest=GOOD_HASH)])), ("fixtures", ""))

    def test_partial_or_altered_r4_cannot_turn_into_fixture_mode(self):
        exact = [asset(n, digest=d) for n, d in R4_ASSETS.items()]
        for assets in ([], exact[:-1], [asset("other.zip")], [exact[0] | {"state": "starter"}] + exact[1:],
                       [exact[0] | {"size": 0}] + exact[1:], [exact[0] | {"digest": GOOD_HASH}] + exact[1:],
                       exact + [asset("extra.zip")]):
            with self.subTest(assets=assets), self.assertRaisesRegex(ValueError, "incomplete or changed"):
                classify(release(R4_TAG, assets))

    def test_missing_or_unverified_windows_zip_cannot_turn_into_fixture_mode(self):
        exact = asset(WINDOWS_ARCHIVE, digest=GOOD_HASH)
        cases = ([], [asset("foreign.zip", digest=GOOD_HASH)], [exact, asset("extra.zip", digest=GOOD_HASH)],
                 [exact | {"digest": None}], [exact | {"digest": "wrong"}],
                 [exact | {"state": "starter"}], [exact | {"size": 0}])
        for assets in cases:
            with self.subTest(assets=assets), self.assertRaisesRegex(ValueError, "one complete SHA-256 asset"):
                classify(release(WINDOWS_TAG, assets))

    def test_unknown_independent_and_arbitrary_tags_are_rejected(self):
        for tag in ("nsh-0.9.0-r1", "nsh-0.9.0-r5", "nsh-0.9.0-linux-desktop-v1-r1",
                    "nsh-0.9.0-windows-desktop-v1-r0", "unrelated", "v01.2.3"):
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "unexpected latest release tag"):
                classify(release(tag, [asset(WINDOWS_ARCHIVE, digest=GOOD_HASH)]))

    def test_stable_upstream_release_pins_tag_and_keeps_integration(self):
        self.assertEqual(classify(release(
            "v0.9.0", [asset(name) for name in REQUIRED | {"nsh.json"}])), ("integration", "v0.9.0"))

    def test_regular_release_cannot_hide_missing_or_unuploaded_assets(self):
        wanted = sorted(REQUIRED)
        for assets in ([asset(name) for name in wanted[1:]],
                       [asset(wanted[0], state="starter")] + [asset(name) for name in wanted[1:]],
                       [asset(wanted[0], size=0)] + [asset(name) for name in wanted[1:]]):
            with self.subTest(assets=assets), self.assertRaisesRegex(ValueError, "missing assets"):
                classify(release("v0.9.0", assets))

    def test_bad_response_cannot_turn_into_fixture_mode(self):
        original = release(R4_TAG, [])
        for changes in (
            {"tag_name": None}, {"draft": True}, {"prerelease": True},
            {"assets": None}, {"assets": [asset("x"), asset("x")]},
            {"assets": [asset("x", size=True)]}, {"assets": [asset("x", state=None)]},
        ):
            with self.subTest(change=changes), self.assertRaises(ValueError):
                classify(original | changes)
        with self.assertRaises(ValueError):
            classify({"message": "Bad credentials"})


if __name__ == "__main__":
    unittest.main()
