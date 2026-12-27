"""Cheap source contract regression; real Win32 behavior is tested by candidate CI."""
import pathlib, unittest
ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / 'crates/nsh-platform-windows/src'
class V3(unittest.TestCase):
    def test_additive_query_and_close_control(self):
        h=(ROOT/'rillframe-dist/nsh_desktop_embed_v3.h').read_text(encoding="utf-8")
        e=(SRC/'desktop_embed.rs').read_text(encoding="utf-8")
        self.assertIn('nsh_desktop_embed_query_v3',h)
        self.assertIn('take_close_request',h)
        self.assertIn('if self.close_request == 0',e)
        self.assertRegex(e,r'self\.waiting\.len\(\) == 1\s+&& self\.close_request == 0')
        self.assertIn('queue.has_waiting()', (SRC/'desktop_host.rs').read_text(encoding="utf-8"))
    def test_close_paths_intercept_before_destroy_or_quit(self):
        e=(SRC/'window_close.rs').read_text(encoding="utf-8")
        self.assertLess(e.index('host_request_close(surface, 1)'),e.index('let closes'))
        self.assertLess(e.index('host_request_close(surface, 2)'),e.index('PostMessageW(Some(hwnd), WM_NSH_CLOSE'))
        c=(SRC/'chrome.rs').read_text(encoding="utf-8").split('fn quit(surface: &Surface) {',1)[1]
        self.assertLess(c.index('host_request_close(surface, 2)'),c.index('PostQuitMessage(0)'))
        self.assertIn('crate::desktop_embed::host_request_close(surface, 2)', (SRC/'window.rs').read_text(encoding="utf-8"))
    def test_hidden_snapshot_explicit_bounds(self):
        e=(SRC/'desktop_embed.rs').read_text(encoding="utf-8")
        self.assertIn('snapshot_hidden_bgra',e)
        self.assertIn('snapshot_allowed', e)
        self.assertIn('16 * 1024 * 1024',e)
        self.assertIn('IsWindowVisible',e)
        self.assertLess(e.index('if cap < needed_bytes'),e.index('crate::render::snapshot'))
if __name__ == '__main__': unittest.main()
