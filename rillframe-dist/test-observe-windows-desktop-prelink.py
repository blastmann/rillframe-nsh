"""Pure prelink projection fixtures; no compiler, linker or native build."""
import runpy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import hashlib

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

    def test_argument_commitment_order(self):
        left, _ = inspect(["/NOLOGO", str(self.archive)], self.scratch, self.target)
        right, _ = inspect([str(self.archive), "/NOLOGO"], self.scratch, self.target)
        self.assertNotEqual(left["argumentSha256"], right["argumentSha256"])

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
