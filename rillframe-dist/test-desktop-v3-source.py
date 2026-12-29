"""Cheap source contract regression; real Win32 behavior is tested by candidate CI."""
import os, pathlib, subprocess, unittest
ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / 'crates/nsh-platform-windows/src'

def read(path):
    revision = os.environ.get('NSH_SOURCE_REVISION')
    if revision:
        return subprocess.check_output(['git','-C',str(ROOT),'show',revision+':'+path.relative_to(ROOT).as_posix()]).decode('utf-8')
    return path.read_text(encoding='utf-8')

class V3(unittest.TestCase):
    def test_additive_query_and_close_control(self):
        h=read(ROOT/'rillframe-dist/nsh_desktop_embed_v3.h')
        e=read(SRC/'desktop_embed.rs')
        self.assertIn('nsh_desktop_embed_query_v3',h)
        self.assertIn('take_close_request',h)
        self.assertIn('if self.close_request == 0',e)
        self.assertRegex(e,r'self\.waiting\.len\(\) == 1\s+&& self\.close_request == 0')
        self.assertIn('queue.has_waiting()', read(SRC/'desktop_host.rs'))
    def test_close_paths_intercept_before_destroy_or_quit(self):
        e=read(SRC/'window_close.rs')
        self.assertLess(e.index('host_request_close(surface, 1)'),e.index('let closes'))
        self.assertLess(e.index('host_request_close(surface, 2)'),e.index('PostMessageW(Some(hwnd), WM_NSH_CLOSE'))
        c=read(SRC/'chrome.rs').split('fn quit(surface: &Surface) {',1)[1]
        self.assertLess(c.index('host_request_close(surface, 2)'),c.index('PostQuitMessage(0)'))
        self.assertIn('crate::desktop_embed::host_request_close(surface, 2)', read(SRC/'window.rs'))
    def test_hidden_snapshot_explicit_bounds(self):
        e=read(SRC/'desktop_embed.rs')
        self.assertIn('snapshot_hidden_bgra',e)
        self.assertIn('snapshot_allowed', e)
        self.assertIn('16 * 1024 * 1024',e)
        self.assertIn('IsWindowVisible',e)
        self.assertLess(e.index('if cap < needed_bytes'),e.index('crate::render::snapshot'))
    def test_menu_quit_bypasses_listener_only_for_v3(self):
        c=read(SRC/'chrome.rs').split('Some(MenuRole::Quit) if top_level(host) => {',1)[1].split('Some(MenuRole::Quit) =>',1)[0]
        self.assertLess(c.index('host_request_close(surface, 2)'),c.index('quit_request::ask(surface, false)'))
    def test_snapshot_refuses_shared_draw_and_cross_view_callback(self):
        e=read(SRC/'desktop_embed.rs')
        self.assertIn('SNAPSHOT_ACTIVE.with(Cell::get)',e)
        self.assertIn('crate::render::shared_draw_active()',e)
        self.assertIn('d3d11::any_drawing()',e)
        self.assertNotIn('then_some(Self)',e.split('struct SnapshotGuard',1)[1].split('impl Drop',1)[0])
        d=read(SRC/'render.rs').split('pub(crate) fn draw_into(',1)[1]
        self.assertLess(d.index('SharedDrawGuard::enter()'),d.index('crate::decor::begin_frame()'))
    def test_popup_navigation_offscreen_and_native_callback_are_guarded(self):
        e=read(SRC/'render.rs')
        popup=e.split('pub(crate) fn draw_popup(',1)[1]
        self.assertLess(popup.index('SharedDrawGuard::enter()'),popup.index('DrawSession::begin'))
        offscreen=e.split('pub(crate) fn draw_offscreen(',1)[1]
        self.assertLess(offscreen.index('SharedDrawGuard::enter()'),offscreen.index('dc.BeginDraw()'))
        callback=e.split('Any native draw callback',1)[1]
        self.assertLess(callback.index('SharedDrawGuard::enter()'),callback.index('native.item.draw'))
        nav=read(SRC/'navigation.rs').split('fn record(surface:',1)[1]
        self.assertLess(nav.index('crate::render::SharedDrawGuard::enter()'),nav.index('dc.BeginDraw()'))
if __name__ == '__main__': unittest.main()
