from pathlib import Path
import runpy
import unittest

P = runpy.run_path(str(Path(__file__).with_name("windows-desktop-source-paths.py")))


class TestPathPrivacy(unittest.TestCase):
    def test_rust_last_native_first_with_both_separators(self):
        rust, native = P["mapping_arguments"]([(r"C:\Sandbox\nsh", "/build/source"),
                                               (r"C:\Sandbox", "/build/parent")])
        self.assertIn(r"--remap-path-prefix=C:\Sandbox\nsh=/build/source", rust)
        self.assertIn("--remap-path-prefix=C:/Sandbox/nsh=/build/source", rust)
        self.assertTrue(rust[0].endswith("/build/parent"))
        self.assertEqual(native[0], "/experimental:deterministic")
        self.assertIn(r'/pathmap:"C:\Sandbox\nsh=/build/source"', native)
        self.assertIn('/pathmap:"C:/Sandbox/nsh=/build/source"', native)
        self.assertTrue(native[1].endswith('/build/source"'))
        self.assertTrue(native[-1].endswith('/build/parent"'))

    def test_compiler_option_injection_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            P["mapping_arguments"]([(r'C:\a" /DKEY=1', "/build/source")])
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            P["mapping_arguments"]([(r"C:\Sandbox", "/build/a"), ("c:/Sandbox", "/build/b")])

    def test_relative_diagnostics_and_windows_system_paths_stay(self):
        b = b"/build/nsh-win-desktop/source/quickjs.c\0nsh_platform_windows.pdb\0C:\\Windows\\System32\0"
        b += "D:\\Windows\\System32\\wgl.dll".encode("utf-16le")
        self.assertFalse(P["private_path_findings"](b))
        P["require_no_private_paths"](b, {})

    def test_fails_generic_local_and_git_hosted_names(self):
        fixtures = [r"\build\host\.codex\temp\lib.rs", r"X:\Users\Synthetic\main.c",
                    r"D:\a\public\project\fixture.c", r"/home/runner/work/project/main.rs",
                    r"Z:\special\temporary\debug.pdb"]
        for item in fixtures:
            with self.subTest(item=item):
                for encoding in ("ascii", "utf-16le"):
                    raw = b"!" + item.encode(encoding)
                    with self.assertRaisesRegex(ValueError, "disclosure refused") as e:
                        P["require_no_private_paths"](raw, {})
                    self.assertNotIn(item, str(e.exception))

    def test_configured_runner_workspace_not_known_literal(self):
        data = b"Z:/ephemeral/runner-pool-012/private-name/source.c"
        with self.assertRaisesRegex(ValueError, "configured-runner_temp"):
            P["require_no_private_paths"](data, {"RUNNER_TEMP": r"Z:\ephemeral\runner-pool-012"})

    def test_utf16_either_alignment(self):
        raw = r"D:\a\one\two\src.c".encode("utf-16le")
        for fixture in (raw, b"!" + raw):
            self.assertTrue(P["private_path_findings"](fixture))

    def test_protected_roots_missing_on_local_fails(self):
        with self.assertRaisesRegex(ValueError, "Missing hosted path"):
            P["checked_hosted_paths"]({}, Path("."), Path("."))


if __name__ == "__main__":
    unittest.main()
