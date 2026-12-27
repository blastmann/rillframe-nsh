"""Pure prelink projection fixtures; no compiler, linker or native build."""
import runpy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import hashlib
import os
from types import SimpleNamespace

M = runpy.run_path(str(Path(__file__).with_name("observe-windows-desktop-prelink.py")))
inspect = M["inspect_arguments"]
parse = M["response_tokens"]


class Review(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.scratch = self.root / "scratch"
        self.target = self.root / "target"
        self.scratch.mkdir()
        self.target.mkdir()
        self.archive = self.target / "libnative.lib"
        self.archive.write_bytes(b"fixture archive")

    def test_direct_and_unresolved(self):
        value, rows = inspect([str(self.archive), "/DEFAULTLIB:kernel32.lib", "foo.rlib",
                               str(self.archive)], self.scratch, self.target)
        self.assertEqual(len(rows), 1)
        self.assertEqual(value["directArchiveInputs"][0]["sha256"],
                         hashlib.sha256(b"fixture archive").hexdigest())
        self.assertEqual(value["unresolvedArchiveArguments"], 2)
        self.assertFalse(value["archiveListComplete"])
        self.assertNotIn(str(self.root), str(value))

    def test_response_bytes_and_direct_inputs(self):
        response = self.scratch / "link.rsp"
        raw = b"\xff\xfe" + ('"' + str(self.archive) + '"\n/NOLOGO\n').encode("utf-16-le")
        response.write_bytes(raw)
        value, rows = inspect(["@" + str(response)], self.scratch, self.target)
        self.assertEqual(len(rows), 2)
        self.assertEqual(value["responseFiles"][0]["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(len(value["directArchiveInputs"]), 1)
        self.assertTrue(value["responseFiles"][0]["tokenizationRecognized"])

    def test_unrecognized_and_nested_response_not_complete(self):
        response = self.scratch / "link.rsp"
        response.write_bytes(b'@nested.rsp\n')
        value, _ = inspect(["@" + str(response)], self.scratch, self.target)
        self.assertEqual(value["unparsedResponseFiles"], 1)
        response.write_bytes(b'"first" "second"\n')
        value, _ = inspect(["@" + str(response)], self.scratch, self.target)
        self.assertEqual(value["unparsedResponseFiles"], 1)

    def test_outside_response_rejected_without_read(self):
        outside = self.root / "outside.rsp"
        outside.write_bytes(b"not permitted")
        with self.assertRaisesRegex(ValueError, "owned scratch"):
            inspect(["@" + str(outside)], self.scratch, self.target)

    def test_outside_archive_not_read_or_projected(self):
        value, rows = inspect([str(self.root / "outside.lib")], self.scratch, self.target)
        self.assertEqual(rows, [])
        self.assertEqual(value["unresolvedArchiveArguments"], 1)

    def test_unresolved_roles_and_no_external_basename(self):
        args = ["/DEFAULTLIB:kernel32.lib", "/WHOLEARCHIVE:private\\nested.lib",
                "/NODEFAULTLIB:oldlib", str(self.root / "outside.lib"), "foo.rlib",
                "/LIBPATH:C:\\private.lib", "/WHOLEARCHIVE", "/NOLOGO"]
        value, observed = inspect(args, self.scratch, self.target)
        self.assertEqual(observed, [])
        rows = value["unresolvedArchiveArgumentRows"]
        self.assertEqual(value["unresolvedArchiveArguments"], len(rows))
        self.assertEqual([x["ordinal"] for x in rows], list(range(7)))
        self.assertEqual([x["role"] for x in rows], ["defaultlib", "wholearchive", "nodefaultlib", "unresolved_operand", "unresolved_operand", "libpath", "wholearchive"])
        self.assertEqual([x["basename"] for x in rows], ["kernel32.lib", None, "oldlib", None, "foo.rlib", None, None])
        self.assertTrue(all(x["resolutionVerified"] is False for x in rows))
        self.assertNotIn("private", str(rows))

    def test_library_search_directories_are_unresolved_without_path_disclosure(self):
        response = self.scratch / "search.rsp"
        response.write_bytes(("/LIBPATH:C:\\SDK\\lib\\x64\n-LIBPATH:relative\\lib\n").encode("ascii"))
        args = ["/LIBPATH:C:\\Private SDK\\Lib", "-libpath:lib", "/LIBPATH",
                "@" + str(response), str(self.archive)]
        value, observed = inspect(args, self.scratch, self.target)
        rows = value["unresolvedArchiveArgumentRows"]
        self.assertEqual(len(rows), 5)
        self.assertEqual([r["ordinal"] for r in rows], list(range(5)))
        self.assertTrue(all(r["role"] == "libpath" and r["basename"] is None
                            and r["resolutionVerified"] is False for r in rows))
        self.assertEqual([r["pathForm"] for r in rows],
                         ["absolute", "bare", "relative_or_directive", "absolute",
                          "relative_or_directive"])
        self.assertEqual(len(observed), 2)
        self.assertFalse(value["librarySearchResolved"])
        self.assertNotIn("Private SDK", str(value))
        self.assertNotIn("SDK", str(value))

    def test_unresolved_projection_tamper_refused(self):
        value, _ = inspect(["/DEFAULTLIB:kernel32.lib"], self.scratch, self.target)
        validate = M["validate_unresolved_projection"]
        validate(value)
        for update in ({"basename": "private\\path.lib"}, {"resolutionVerified": True}, {"ordinal": True}, {"role": "resolved"}):
            bad = dict(value, unresolvedArchiveArgumentRows=[dict(value["unresolvedArchiveArgumentRows"][0], **update)])
            with self.assertRaises(ValueError):
                validate(bad)

    def test_unresolved_projection_cap(self):
        with self.assertRaisesRegex(ValueError, "projection bound"):
            inspect(["foo.lib"] * 1025, self.scratch, self.target)

    def test_argument_commitment_order(self):
        left, _ = inspect(["/NOLOGO", str(self.archive)], self.scratch, self.target)
        right, _ = inspect([str(self.archive), "/NOLOGO"], self.scratch, self.target)
        self.assertNotEqual(left["argumentSha256"], right["argumentSha256"])

    def test_executable_named_and_handle_hash(self):
        exe = self.target / "fixture.exe"
        exe.write_bytes(b"ordinary fixture image bytes; never executed")
        expected = {"bytes": exe.stat().st_size, "sha256": hashlib.sha256(exe.read_bytes()).hexdigest()}
        self.assertEqual(M["hash_executable"](exe), expected)
        with M["held_executable"](exe) as held:
            self.assertEqual(held, expected)
            self.assertEqual(M["hash_executable"](exe), expected)
            with self.assertRaises(PermissionError):
                exe.rename(self.target / "moved.exe")
            with self.assertRaises(PermissionError):
                exe.write_bytes(b"altered")

    def test_executable_identity_refuses_nonsynthetic_mismatch(self):
        exe = self.target / "fixture.exe"
        exe.write_bytes(b"fixture bytes")
        named = exe.lstat()
        with exe.open("rb") as stream:
            opened = os.fstat(stream.fileno())
        check = M["executable_handle_mismatches"]
        self.assertEqual(check(named, opened), [])
        fields = ("st_mode", "st_dev", "st_ino", "st_size", "st_mtime_ns", "st_nlink",
                  "st_file_attributes")
        values = {field: getattr(opened, field) for field in fields}
        for key, value, reason in (
            ("st_mode", opened.st_mode ^ 0o200, "nonexecute_mode"),
            ("st_mode", 0o040755, "regular_type"),
            ("st_dev", opened.st_dev + 1, "volume"),
            ("st_ino", opened.st_ino + 1, "file_id"),
            ("st_size", opened.st_size + 1, "size"),
            ("st_mtime_ns", opened.st_mtime_ns + 1, "mtime"),
            ("st_nlink", opened.st_nlink + 1, "link_count"),
            ("st_file_attributes", 1024, "reparse"),
        ):
            with self.subTest(field=key):
                bad = SimpleNamespace(**{**values, key: value})
                self.assertIn(reason, check(named, bad))
                with self.assertRaisesRegex(ValueError, reason):
                    M["verify_executable_handle"](named, bad)

    def test_held_file_digest_and_deny_replacement(self):
        held = M["held_executable"]
        with held(self.archive) as row:
            self.assertEqual(row["sha256"], hashlib.sha256(b"fixture archive").hexdigest())
            with self.assertRaises(PermissionError):
                self.archive.rename(self.target / "moved.lib")
            with self.assertRaises(PermissionError):
                self.archive.write_bytes(b"changed")
        self.archive.rename(self.target / "moved.lib")

    def test_program_files_lookup_independent_of_environment_key_case(self):
        x86 = self.root / "Program Files (x86)"
        x64 = self.root / "Program Files"
        where = x86 / "Microsoft Visual Studio/Installer/vswhere.exe"
        where.parent.mkdir(parents=True)
        where.write_bytes(b"fixture vswhere")
        install = x64 / "Microsoft Visual Studio/2022/Enterprise"
        version = install / "VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt"
        version.parent.mkdir(parents=True)
        version.write_text("14.44.35207\n", encoding="utf8")
        linker = install / "VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/link.exe"
        linker.parent.mkdir(parents=True)
        linker.write_bytes(b"fixture link")
        find = M["tool_path"]
        for env in ({}, {"PROGRAMFILES(X86)": str(x86), "PROGRAMFILES": str(x64)},
                    {"pRoGrAmFiLeS(x86)": "wrong", "pRoGrAmFiLeS": "wrong"}):
            with self.subTest(env_keys=sorted(env)):
                with patch.dict(find.__globals__, {"known_program_files": lambda: (x86, x64)}):
                    with patch("subprocess.check_output", return_value=str(install).encode()) as run:
                        actual, selected = find(env)
                    self.assertEqual(actual, linker)
                    self.assertEqual(selected, "14.44.35207")
                    self.assertEqual(run.call_args.args[0][0], str(where))
                    self.assertEqual(run.call_args.kwargs["timeout"], 15)

    def test_response_bound_and_unknown_encoding(self):
        response = self.scratch / "link.rsp"
        response.write_bytes(b"x" * 128)
        with patch.dict(inspect.__globals__, {"CAP": 64}):
            with self.assertRaises(ValueError):
                inspect(["@" + str(response)], self.scratch, self.target)
        self.assertIsNone(parse(b"\xfe\xff\0a"))
        self.assertIsNone(parse(b"a b"))
        self.assertIsNone(parse(b"a\0b"))


if __name__ == "__main__":
    unittest.main()
