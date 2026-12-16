"""Offline embedding promotion tests; synthetic archives never leave this machine."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import embed_release as e
from embed_engine import BASE_REV, BASE_TREE, ENGINE_REV, ENGINE_TREE, PROJECTION
import promote as p

TAG = "nsh-0.9.0-r4"
RECIPE = "a" * 40
SOURCE = BASE_REV
TREE = BASE_TREE
RUN = "27"
ATTEMPT = "1"
PROOF = {"sourceRevision": SOURCE, "sourceTree": TREE, "githubActions": {
    "repository": e.REPOSITORY, "runId": RUN, "runAttempt": ATTEMPT, "recipeRevision": RECIPE,
}}


def make_elf(abi, alignment):
    klass, machine = e.NDK_ABIS[abi]
    data = bytearray(128)
    data[:6] = b"\x7fELF" + bytes([klass, 1])
    struct.pack_into("<HH", data, 16, 3, machine)
    struct.pack_into("<Q" if klass == 2 else "<I", data, 32 if klass == 2 else 28, 64)
    struct.pack_into("<HH", data, 54 if klass == 2 else 42, 56 if klass == 2 else 32, 1)
    struct.pack_into("<I", data, 64, 1)
    struct.pack_into("<Q" if klass == 2 else "<I", data, 112 if klass == 2 else 92, alignment)
    return data


class EmbedRelease(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.out = Path(workspace.name)
        self.stage = self.out / "android-embed"
        self.stage.mkdir()
        self.aar = self.stage / "nsh.aar"
        self.license = self.stage / "LICENSE-APACHE"
        self.license.write_bytes(b"fixture Apache notice")
        self.provenance = self.stage / "provenance.json"

    def make_package(self, *, minimum=28, abis=e.ABIS, alignment=16384, extra_class=False, app_reference=False, native_app_reference=False, **override):
        jar = io.BytesIO()
        with zipfile.ZipFile(jar, "w") as java:
            for name in e.BRIDGE:
                java.writestr(name, b"\xca\xfe\xba\xbe-test-class" + (b"downloadJobStart" if app_reference else b""))
            if extra_class:
                java.writestr("customer/Private.class", b"private")
        with zipfile.ZipFile(self.aar, "w") as archive:
            archive.writestr("AndroidManifest.xml", f'''
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.longbridge.nsh">
    <uses-sdk android:minSdkVersion="{minimum}" />
</manifest>''')
            archive.writestr("classes.jar", jar.getvalue())
            archive.writestr("R.txt", b"")
            archive.writestr("proguard.txt", b"fixture rules")
            archive.writestr("jni/", b"")
            for abi in abis:
                archive.writestr(f"jni/{abi}/", b"")
                archive.writestr(f"jni/{abi}/libnsh.so", make_elf(abi, alignment) +
                                         (b"Java_com_longbridge_nsh_Native_sessionStoreInit" if native_app_reference else b""))
        self.provenance.write_text(json.dumps({
            "format": 2, **PROJECTION, "androidAbis": list(e.ABIS), "sha256": e.sha(self.aar),
            "githubActions": PROOF["githubActions"], **override,
        }), encoding="utf-8")

    def verify(self, filename="result.zip"):
        return e.verify_directory(self.stage, self.out / filename, PROOF, e.sha(self.license), p.elf_loads)

    def test_normalized_wrapper_preserves_aar_and_is_reproducible(self):
        self.make_package()
        result = self.verify()
        self.assertEqual(result, self.verify("same.zip"))
        with zipfile.ZipFile(self.out / "result.zip") as archive:
            self.assertEqual(archive.namelist(), sorted(e.OUTER))
            self.assertEqual(archive.read("nsh.aar"), self.aar.read_bytes())
            self.assertEqual(archive.read("provenance.json"), self.provenance.read_bytes())

    def test_opt_in_cli_dry_run_adds_a_third_verified_asset_without_writes(self):
        self.make_package()
        with zipfile.ZipFile(self.out / f"{p.NAMES[0]}.zip", "w") as windows:
            windows.writestr("LICENSE-APACHE", self.license.read_bytes())
        argv = ["promote.py", "--run", RUN, "--attempt", ATTEMPT, "--recipe", RECIPE, "--source", SOURCE,
                "--tree", TREE, "--tag", TAG, "--archive-dir", str(self.out), "--android-embed"]
        info = {"head_sha": RECIPE, "workflow_id": p.WORKFLOW, "head_branch": "rillframe-nsh-0.9-services",
                "run_attempt": 1, "status": "completed", "conclusion": "success", "id": int(RUN),
                "event": "workflow_dispatch", "path": ".github/workflows/rillframe-packages.yml",
                "head_repository": {"full_name": e.REPOSITORY}, "repository": {"full_name": e.REPOSITORY}}
        def api(route):
            if route == f"git/commits/{BASE_REV}":
                return {"tree": {"sha": TREE}}
            if route == f"git/commits/{ENGINE_REV}":
                return {"sha": ENGINE_REV, "tree": {"sha": ENGINE_TREE}, "parents": [{"sha": BASE_REV}]}
            return info
        import contextlib
        buf = io.StringIO()
        with patch.object(sys, "argv", argv), patch.object(p, "gh_json", side_effect=api), \
             patch.object(p, "verify_zip", return_value="f"*64), contextlib.redirect_stdout(buf), \
             patch.object(p, "gh") as gh:
            p.main()
        data = json.loads(buf.getvalue())
        self.assertTrue(data["dryRun"])
        self.assertEqual(len(data["assets"]), 3)
        self.assertIn(e.ASSET, data["assets"])
        gh.assert_not_called()

        def detached_engine(route):
            reply = api(route)
            if route == f"git/commits/{ENGINE_REV}":
                return {**reply, "parents": [{"sha": "d"*40}]}
            return reply
        with patch.object(sys, "argv", argv), patch.object(p, "gh_json", side_effect=detached_engine), \
             patch.object(p, "verify_zip", return_value="f"*64), patch.object(e, "verify_directory") as wrap, \
             self.assertRaisesRegex(ValueError, "source lineage"):
            p.main()
        wrap.assert_not_called()

    def test_wrong_api_or_abi_or_alignment_or_app_class_is_rejected(self):
        for kwargs, message in (
            ({"minimum": 26}, "API 28"), ({"abis": ("x86_64",)}, "layout or ABIs"),
            ({"alignment": 4096}, "16 KiB"), ({"extra_class": True}, "non-engine payload"),
            ({"app_reference": True}, "App-owned class or JNI reference"),
            ({"native_app_reference": True}, "App-owned JNI marker"),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError, message):
                self.make_package(**kwargs)
                self.verify()

    def test_wrong_attempt_recipe_source_digest_or_license_is_rejected(self):
        for update in ({"baseRevision": "d"*40}, {"engineRevision": "d"*40}, {"engineTree": "d"*40},
                       {"format": 1}, {"sha256": "a"*64},
                       {"githubActions": {**PROOF["githubActions"], "runAttempt": "2"}},
                       {"githubActions": {**PROOF["githubActions"], "recipeRevision": "e"*40}}):
            with self.subTest(update=update), self.assertRaisesRegex(ValueError, "checksum, clean projection pins or hosted"):
                self.make_package(**update)
                self.verify()
        self.make_package()
        with self.assertRaisesRegex(ValueError, "Apache notice differs"):
            e.verify_directory(self.stage, self.out / "no.zip", PROOF, "f"*64, p.elf_loads)

    def test_corrupt_or_duplicate_actions_artifact_fails_before_payload_is_used(self):
        asset = {"id": 8, "name": e.ARTIFACT, "digest": "sha256:" + "e"*64,
                 "size_in_bytes": 3, "expired": False}
        receipt = {**asset, "workflow_run": {"id": int(RUN), "head_sha": RECIPE}}
        with patch.object(e.subprocess, "run") as network:
            for matched, detail in (([asset, asset], receipt), ([asset], {**receipt, "workflow_run": {"id": 1, "head_sha": RECIPE}})):
                gh = lambda route: {"artifacts": matched, "total_count": len(matched)} if "runs/" in route else detail
                with self.assertRaises(ValueError):
                    e.download(RUN, RECIPE, self.out, gh)
            network.assert_not_called()

    def test_artifact_download_checks_raw_sha_before_using_archive(self):
        self.make_package()
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w") as wrapper:
            for name in e.OUTER:
                wrapper.writestr(name, (self.stage / name).read_bytes())
        data = outer.getvalue()
        import hashlib
        asset = {"id": 8, "name": e.ARTIFACT, "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                 "size_in_bytes": len(data), "expired": False}
        metadata = lambda route: {"artifacts": [asset], "total_count": 1} if "runs/" in route else {
            **asset, "workflow_run": {"id": int(RUN), "head_sha": RECIPE}}
        download = self.out / "download"
        download.mkdir()
        def transfer(*args, stdout, **kwargs):
            stdout.write(data)
            return subprocess.CompletedProcess(args[0], 0)
        with patch.object(e.subprocess, "run", side_effect=transfer):
            stage = e.download(RUN, RECIPE, download, metadata)
        self.assertEqual((stage / "nsh.aar").read_bytes(), self.aar.read_bytes())
        wrong = self.out / "wrong"
        wrong.mkdir()
        asset["digest"] = "sha256:" + "0"*64
        with patch.object(e.subprocess, "run", side_effect=transfer), self.assertRaisesRegex(ValueError, "digest mismatch"):
            e.download(RUN, RECIPE, wrong, metadata)


class PromotionIntegration(unittest.TestCase):
    def test_r3_rejects_opt_in_before_using_github(self):
        argv = ["promote.py", "--run", RUN, "--attempt", ATTEMPT, "--recipe", RECIPE, "--source", SOURCE,
                "--tree", TREE, "--tag", "nsh-0.9.0-r3", "--android-embed"]
        with patch.object(sys, "argv", argv), patch.object(p, "gh_json") as gh, self.assertRaises(SystemExit):
            p.main()
        gh.assert_not_called()

    def test_default_dry_run_still_selects_only_the_legacy_pair(self):
        argv = ["promote.py", "--run", RUN, "--attempt", ATTEMPT, "--recipe", RECIPE, "--source", SOURCE,
                "--tree", TREE, "--tag", "nsh-0.9.0-r3", "--archive-dir", "."]
        info = {"head_sha": RECIPE, "workflow_id": p.WORKFLOW, "head_branch": "rillframe-nsh-0.9-services",
                "run_attempt": 1, "status": "completed", "conclusion": "success"}
        gh = lambda route: {"tree": {"sha": TREE}} if route.startswith("git/commits/") else info
        with patch.object(sys, "argv", argv), patch.object(p, "gh_json", side_effect=gh), \
             patch.object(p, "verify_zip", return_value="f"*64) as verify, patch.object(e, "download") as embed:
            p.main()
        self.assertEqual([c.args[0].name for c in verify.call_args_list], [f"{n}.zip" for n in p.NAMES])
        embed.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
