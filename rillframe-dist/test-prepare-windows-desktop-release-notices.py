"""Offline packaging notice and mode regressions. No real binary or upload."""
import json
import os
import tempfile
from pathlib import Path
import runpy
import unittest
import urllib.error
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
M = runpy.run_path(str(HERE / "prepare-windows-desktop-release-notices.py"))
B = runpy.run_path(str(HERE / "build-windows-desktop-release.py"))
V = runpy.run_path(str(HERE / "verify-windows-desktop-package-candidate.py"))
POLICY = M["POLICY"].read_bytes()
BOM = M["BOM"].read_bytes()


class ReviewPackage(unittest.TestCase):
    def test_actual_committed_notice_plan_and_bom_exact_closure(self):
        p, b = json.loads(POLICY), json.loads(BOM)
        self.assertEqual(M["sha"](POLICY), "9e2770ae047adb6553647e863ac22a30e37fcfc2602c813e5a1e49d504da3ab0")
        self.assertEqual(M["sha"](BOM), "b8e189fb566e6be6d79fa90d203669c30adb878c3cbfa8e7cd0ae3842b9c705f")
        self.assertEqual(p["bomSha256"], M["sha"](BOM))
        self.assertEqual(len(b["packages"]), p["auditedPackageCount"])
        self.assertEqual(len(b["packages"]), 443)
        declared = set(b["nativeNotices"])
        for paths in b["packages"].values():
            self.assertTrue(paths)
            declared.update(paths)
        self.assertEqual(declared, set(p["staticMembers"]) - B["HEADERS"])
        self.assertEqual(len(p["staticMembers"]), 853)
        self.assertEqual(len(M["LLRT_NOTICE"]), 72)
        self.assertEqual(M["sha"](M["LLRT_NOTICE"]), M["LLRT_NOTICE_SHA"])
        self.assertEqual(p["staticMembers"]["licenses/native-components/llrt-types-NOTICE.txt"], M["LLRT_NOTICE_SHA"])
        self.assertFalse(any(path.endswith("-COPYING") for path in b["packages"][M["ZSTD"]]))
        self.assertTrue(any(path.endswith("-LICENSE.BSD-3-Clause") for path in b["packages"][M["ZSTD"]]))
        self.assertTrue(any("CC0-1.0.txt" in path for path in b["packages"]["hexf-parse-0.2.1"]))
        self.assertTrue(any("Apache-2.0.txt" in path for path in b["packages"]["mac-0.1.1"]))
        for leaf in ("katex-OFL.txt", "emoji-CLDR-LICENSE.txt", "llrt-types-Apache-2.0.txt", "llrt-types-NOTICE.txt",
                     "WGL-Khronos-NOTICE.txt", "SOURCE-AND-RUNTIME.txt"):
            self.assertIn("licenses/native-components/" + leaf, b["nativeNotices"])
        for path in b["packages"]["crc32c-0.6.9"]:
            if "combine.rs" in path or "zlib.h" in path:
                self.assertTrue(path.endswith(".NOTICE.txt"))
        self.assertTrue(all(not x.endswith((".crate", ".dll", ".map", ".obj", ".rlib")) for x in declared))

    def test_policy_bom_exact_bytes_required(self):
        f = M["require_reviewed"]
        self.assertEqual(f({"runAttempt":1}, BOM, POLICY), ({"runAttempt":1}, BOM, POLICY))
        for bom, policy in ((BOM+b" ", POLICY), (BOM, POLICY+b" ")):
            with self.assertRaisesRegex(ValueError, "policy/BOM differs"):
                f({"runAttempt":1}, bom, policy)

    def test_stage_and_license_gate_fail_before_any_payload_read(self):
        f = M["assemble_notices"]
        def never(*args):
            raise AssertionError("No payload read after evidence refusal")
        with patch.dict(f.__globals__["S"], validate_private_stage=lambda *_: (1,"bad",{})):
            with self.assertRaisesRegex(ValueError,"stage differs"):
                f(None, {}, {}, {}, never, b"")
        rows = [dict(name=f"fixture{i}", version="1", declaredLicense="MIT") for i in range(443)]
        rows[-1]["declaredLicense"] = "LGPL-2.1-only"
        normal = {f'{r["name"]}-{r["version"]}': [] for r in rows}
        with patch.dict(f.__globals__["S"], validate_private_stage=lambda *_: (M["STAGE_BYTES"],M["STAGE_SHA"],{})):
            with self.assertRaisesRegex(ValueError,"Unreviewed license"):
                f(None, normal, {}, {"packages":rows}, never, b"")

    def test_crc_only_attribution_not_implementation(self):
        source = b"//! line-by-line translation, Mark Adler\n\nconst GF2_DIM: usize = 32;"
        self.assertEqual(M["crc_notice"]("derivative/combine.rs", source),
                         b"//! line-by-line translation, Mark Adler\n")
        header = b"/* Copyright (C) fixture. This notice may not be removed */\n#define API"
        self.assertEqual(M["crc_notice"]("upstream/zlib.h", header),
                         b"/* Copyright (C) fixture. This notice may not be removed */\n")
        for name, raw in (("derivative/combine.rs", b"fn code() {}"), ("upstream/zlib.h", b"/* bad */")):
            with self.assertRaises(ValueError):
                M["crc_notice"](name,raw)

    def test_cache_ordinary_hardlinks_are_read_only_and_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, alias = root / "a.crate", root / "b.crate"
            source.write_bytes(b"fixture archive bytes")
            os.link(source, alias)
            self.assertEqual(M["read_cache_archive"](alias, 1024), source.read_bytes())
            self.assertEqual(source.stat().st_nlink, 2)
            with self.assertRaises(ValueError):
                M["read_cache_archive"](alias, 1)
            self.assertEqual(source.read_bytes(), b"fixture archive bytes")

    def test_pinned_workspace_git_reads_exact_blob_only_before_size_bound(self):
        fn = M["pinned_workspace_bytes"]
        prefix = M["WORKSPACE_URL"] + M["S"]["SUP"]["SOURCE"] + "/"
        path = "crates/nsh-platform-windows/Cargo.toml"
        spec = M["S"]["SUP"]["SOURCE"] + ":" + path
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(fn.__globals__["subprocess"], "check_output",
                              side_effect=[b"blob\n", b"3\n", b"abc"]) as git:
                self.assertEqual(fn(Path(tmp), prefix + path, 10), b"abc")
                self.assertEqual([call.args[0][-3:] for call in git.call_args_list],
                                 [["cat-file", "-t", spec], ["cat-file", "-s", spec], ["cat-file", "blob", spec]])
                self.assertTrue(all(call.kwargs["env"]["GIT_NO_LAZY_FETCH"] == "1"
                                    and call.kwargs["env"]["GIT_NO_REPLACE_OBJECTS"] == "1"
                                    and call.kwargs["timeout"] == 10 for call in git.call_args_list))
            for url in (prefix + "../LICENSE-APACHE", prefix + "README.md",
                        M["WORKSPACE_URL"] + "main/" + path, prefix + path + "?x"):
                with patch.object(fn.__globals__["subprocess"], "check_output") as git:
                    with self.assertRaises(ValueError):
                        fn(Path(tmp), url, 10)
                    git.assert_not_called()
            with patch.object(fn.__globals__["subprocess"], "check_output",
                              side_effect=[b"blob\n", b"11\n"]) as git:
                with self.assertRaisesRegex(ValueError, "outside bound"):
                    fn(Path(tmp), prefix + path, 10)
                self.assertEqual(git.call_count, 2)
            with patch.object(fn.__globals__["subprocess"], "check_output",
                              side_effect=[b"blob\n", b"3\n", b"ab"]):
                with self.assertRaisesRegex(ValueError, "size differs"):
                    fn(Path(tmp), prefix + path, 10)

    def test_pinned_external_retry_only_transient_bounded_no_redirect_or_hash_retry(self):
        fn = M["pinned_external_get"]
        url = "https://raw.githubusercontent.com/other/upstream/" + "a" * 40 + "/LICENSE"
        crate = "https://static.crates.io/crates/exact/exact-1.0.crate"
        class Fetch:
            def __init__(self, statuses):
                self.statuses = iter(statuses)
                self.calls = []
            def __call__(self, actual, maximum):
                self.calls.append((actual, maximum))
                code = next(self.statuses)
                if isinstance(code, int):
                    raise urllib.error.HTTPError(actual, code, "fixture", {}, None)
                if isinstance(code, Exception):
                    raise code
                return code
        for target in (url, crate):
            read, pauses = Fetch([503, 502, b"exact"]), []
            self.assertEqual(fn(read, target, 10, pause=pauses.append), b"exact")
            self.assertEqual(read.calls, [(target, 10)] * 3)
            self.assertEqual(pauses, [1, 2])
        read, pauses = Fetch([503, 503, 503, b"not attempted"]), []
        with self.assertRaises(urllib.error.HTTPError):
            fn(read, url, 10, pause=pauses.append)
        self.assertEqual(len(read.calls), 3)
        self.assertEqual(pauses, [1, 2])
        for target, error in ((url, 404), (url, 302), (url, ValueError("hash")),
                              (url.replace("a"*40, "main"), 503),
                              (url.replace("/LICENSE", "/../LICENSE"), 503),
                              (M["WORKSPACE_URL"] + M["S"]["SUP"]["SOURCE"] + "/Cargo.lock", 503)):
            read, pauses = Fetch([error, b"not attempted"]), []
            with self.assertRaises((urllib.error.HTTPError, ValueError)):
                fn(read, target, 10, pause=pauses.append)
            self.assertEqual(len(read.calls), 1)
            self.assertEqual(pauses, [])

    def test_attestation_subjects_bind_exact_current_build_commitments(self):
        fn = V["verified_subjects"]
        pins = dict(archiveSha256="a"*64, receiptSha256="b"*64, dllSha256="c"*64)
        with patch.dict(fn.__globals__["B"], committed_recipe_file=lambda path: (
                        POLICY if path.name.endswith("policy.json") else BOM),
                        trusted_file=lambda *_: BOM):
            with patch.dict(fn.__globals__["SCOPE"], verify_input=lambda *_: dict(pins)):
                data = fn(Path("fixture"), {}, pins)
                self.assertEqual(data, (f'{pins["archiveSha256"]}  {B["ARCHIVE"]}\n'
                                        f'{pins["receiptSha256"]}  {B["RECEIPT"]}\n').encode("ascii"))
                with self.assertRaisesRegex(ValueError,"Invalid same-run"):
                    fn(Path("fixture"), {}, dict(pins, archiveSha256=""))
                with self.assertRaisesRegex(ValueError,"same-run build commitments"):
                    fn(Path("fixture"), {}, dict(pins, receiptSha256="d"*64))
            with patch.dict(fn.__globals__["B"], trusted_file=lambda *_: BOM+b"x"):
                with self.assertRaisesRegex(ValueError,"BOM differs"):
                    fn(Path("fixture"), {}, pins)

    def test_package_requires_fresh_hosted_full_non_review_mode(self):
        f = B["validate_package_mode"]
        f(True, {"runAttempt":1}, None, False, False, None, False, False)
        f(False, None, None, False, False, None, True, True)
        for flags in ((None,None,False,False,None,False,False),
                      ({"runAttempt":2},None,False,False,None,False,False),
                      ({"runAttempt":True},None,False,False,None,False,False),
                      ({"runAttempt":1},Path("reviewed"),False,False,None,False,False),
                      ({"runAttempt":1},None,True,False,None,False,False),
                      ({"runAttempt":1},None,False,True,None,False,False),
                      ({"runAttempt":1},None,False,False,Path("quarantine"),False,False),
                      ({"runAttempt":1},None,False,False,None,True,False),
                      ({"runAttempt":1},None,False,False,None,False,True)):
            with self.assertRaisesRegex(ValueError,"fresh full hosted"):
                f(True,*flags)


if __name__ == "__main__":
    unittest.main()
