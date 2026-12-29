"""Source contracts for the 0.11.1 port; not native Windows execution."""
import pathlib, unittest
ROOT=pathlib.Path(__file__).resolve().parent.parent / 'crates/nsh-platform-windows/src'
def read(name):return (ROOT/name).read_text(encoding='utf-8')
class Keyboard(unittest.TestCase):
    def test_press_state_binds_key_window_and_view(self):
        k=read('keyboard.rs'); self.assertIn('activation: RefCell<Option<(u16, NodeId, NshView)>>',k)
        a=k.split('pub(crate) fn activate(',1)[1].split('fn set_pressed',1)[0]
        self.assertIn('Some((event.vk, window, view.clone()))',a);self.assertNotIn('surface.event(view.id(), EventKind::Press,',a)
    def test_release_clears_then_clicks_only_matching_owner(self):
        k=read('keyboard.rs'); a=k.split('pub(crate) fn finish_activation(',1)[1].split('/// The Menu key',1)[0]
        self.assertIn('*key == event.vk',a);self.assertIn('owner == surface.input_root().id()',a)
        self.assertLess(a.index('set_pressed(surface, &view, false, true)'),a.index('EventKind::Press,'));self.assertIn('may_focus(surface, &view)',a)
        self.assertIn('crate::keyboard::finish_activation(surface, &event)',read('input.rs'))
    def test_window_and_modal_cancellation_are_scoped(self):
        t=read('text_input.rs').split('pub(crate) fn window_focus_for(',1)[1]
        self.assertIn('cancel_activation_outside(surface, window)',t);self.assertIn('cancel_activation_in(surface, window)',t)
        s=read('system.rs').split('pub(crate) fn show_dialog(',1)[1]
        self.assertLess(s.index('cancel_activation_in(surface, window)'),s.index('add_overlay(surface, serial, OverlayKind::Dialog(item))'))
    def test_focus_guards_refuse_reentrant_scope(self):
        n=read('navigation.rs').split('pub(crate) fn allows_focus(',1)[1].split('/// Whether `view` is attached',1)[0]
        self.assertIn('window_of(surface, view)',n);self.assertIn('focus_scope_in(surface, root)',n);self.assertIn('.is_ok_and(',n)
        s=read('system.rs').split('pub(crate) fn focus_blocked_in(',1)[1].split('/// Whether a dialog shows',1)[0]
        self.assertIn('try_borrow().map_or(true',s);self.assertIn('.unwrap_or(true)',s)
    def test_pointerless_field_and_explicit_tab_anchor_preserved(self):
        k=read('keyboard.rs').split('pub(crate) fn tab_stop(',1)[1].split('/// Whether `view`',1)[0]
        self.assertIn('focusable != Some(false) && field_targetable(view)',k);self.assertNotIn('PointerEvents::None',k)
        i=read('input.rs'); self.assertIn('if from == Some(view)',i);self.assertIn('crate::keyboard::tab_stop(view)',i)
    def test_removal_does_not_replace_upstream_hosted_focus_contract(self):
        k=read('keyboard.rs');self.assertIn('pub(crate) fn forget(surface: &Surface, view: &NshView) -> Option<NshView>',k)
        self.assertIn('forgotten.pop()',k);self.assertIn('pending_activation: RefCell<FxHashSet<NodeId>>',k);self.assertIn('cancel_matching(surface, |_, held| within(held, view), false)',k)
    def test_accessibility_focus_remains_separate_from_keyboard(self):
        a=read('access/uia.rs'); self.assertIn('let focused = super::focused_in(&surface, keys)',a);self.assertIn('focus_control(&t.surface, &t.view)',a)
        self.assertIn('super::focus(&t.surface, &t.view)',a);self.assertIn('control.focusable() || s.events.contains',a)
        self.assertIn('fn get_focus_and_has_keyboard_focus_are_scoped_per_window()',a)
    def test_upstream_text_pipeline_and_native_test_fixtures_retained(self):
        t=read('text_input.rs');self.assertIn('pub(crate) fn type_text_to(editor: &Editor, text: &str)',t);self.assertIn('EM_REPLACESEL',t)
        k=read('keyboard.rs');self.assertIn('fn explicit_focus_waits_for_stable_window_scope()',k);self.assertIn('fn pointerless_input_remains_a_tab_stop_unless_explicitly_excluded()',k)
        self.assertIn('press waits for release',k);self.assertIn('other window cannot cancel',k)
if __name__ == '__main__': unittest.main()
