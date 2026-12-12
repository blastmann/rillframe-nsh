//! Keyboard focus for pressable views. Text inputs keep their caret and IME
//! lifecycle in text_input; this module adds traversal, focus state and
//! keyboard activation for other focus stops.

#[cfg(test)]
use nsh_core::NodeId;
use std::rc::Rc;

use nsh_core::{
    EventKind, EventPayload, PointerEvents, ViewKind,
    tailwind::state::{FOCUSED, PRESSED},
};

use crate::{input::KeyEvent, surface::Surface, view::NshView};

const VK_RETURN: u16 = 0x0D;
const VK_SPACE: u16 = 0x20;

/// The text input or view currently holding keyboard focus.
pub(crate) fn focused(surface: &Surface) -> Option<NshView> {
    crate::text_input::focused(surface)
        .filter(can_programmatically_focus)
        .or_else(|| {
            surface
                .input
                .keyboard_focus
                .borrow()
                .clone()
                .filter(can_programmatically_focus)
        })
}

/// Whether `view` is a visible, enabled keyboard traversal stop.
pub(crate) fn can_focus_stop(view: &NshView) -> bool {
    let state = view.state();
    let enabled = !state.props.accessibility.state.disabled;
    let is_input = state.kind == ViewKind::Input;
    let takes_presses = state.events.contains(EventKind::Press);
    let focus_stop = state.props.focus_stop(takes_presses);
    let excluded = state.props.focusable == Some(false);
    drop(state);
    enabled && !excluded && (is_input || focus_stop) && shown(view)
}

/// Whether `view` may receive an explicit or retained keyboard focus.
/// `focusable=false` excludes Tab traversal, but does not disable Input refs.
pub(crate) fn can_programmatically_focus(view: &NshView) -> bool {
    let state = view.state();
    let enabled = !state.props.accessibility.state.disabled;
    let is_input = state.kind == ViewKind::Input;
    let takes_presses = state.events.contains(EventKind::Press);
    let focus_stop = state.props.focus_stop(takes_presses);
    drop(state);
    enabled && (is_input || focus_stop) && shown(view)
}

/// Whether view belongs to the current keyboard focus scope.
pub(crate) fn in_scope(surface: &Surface, view: &NshView) -> bool {
    is_ancestor(&crate::navigation::focus_scope(surface), view)
}

/// Focus a view using the current modal scope.
pub(crate) fn focus(surface: &Rc<Surface>, view: &NshView) -> bool {
    let scope = crate::navigation::focus_scope(surface);
    focus_scoped(surface, view, &scope)
}

/// Focus a view when navigation's scope is already available.
pub(crate) fn focus_scoped(surface: &Rc<Surface>, view: &NshView, scope: &NshView) -> bool {
    if crate::system::keyboard_modal(surface)
        || !can_programmatically_focus(view)
        || !is_ancestor(scope, view)
    {
        return false;
    }
    if view.kind() == ViewKind::Input {
        blur(surface, None);
        crate::text_input::focus(view);
        return true;
    }

    if crate::text_input::focused(surface).is_none()
        && surface.input.keyboard_focus.borrow().as_ref() == Some(view)
    {
        return true;
    }

    blur(surface, None);
    crate::text_input::blur_all(surface);
    *surface.input.keyboard_focus.borrow_mut() = Some(view.clone());
    crate::input::set_state(surface, view, FOCUSED, true);
    report(view, EventKind::Focus, surface);
    crate::scroll::reveal(surface, view);
    crate::access::keyboard_focus_changed(surface, view);
    view.changed();
    true
}

/// Clear pressable focus, optionally only when expected is current.
pub(crate) fn blur(surface: &Surface, expected: Option<&NshView>) {
    let old = {
        let mut focused = surface.input.keyboard_focus.borrow_mut();
        if expected.is_some_and(|expected| focused.as_ref() != Some(expected)) {
            return;
        }
        focused.take()
    };
    let Some(old) = old else { return };
    let cancel = surface
        .input
        .activation
        .borrow()
        .as_ref()
        .is_some_and(|(_, held)| held == &old);
    if cancel {
        cancel_activation(surface);
    }
    if old.attached() {
        crate::input::set_state(surface, &old, FOCUSED, false);
        report(&old, EventKind::Blur, surface);
        old.changed();
    }
}

/// Drop focus or activation invalidated by a completed mount batch.
pub(crate) fn end_batch(surface: &Rc<Surface>) {
    if let Some(input) = crate::text_input::focused(surface)
        && (!can_programmatically_focus(&input) || !in_scope(surface, &input))
    {
        crate::text_input::blur(&input);
    }
    let focused = surface.input.keyboard_focus.borrow().clone();
    if let Some(view) = focused
        && (!can_programmatically_focus(&view) || !in_scope(surface, &view))
    {
        blur(surface, Some(&view));
    }
    let invalid_activation = surface
        .input
        .activation
        .borrow()
        .as_ref()
        .is_some_and(|(_, view)| {
            !can_programmatically_focus(view)
                || !in_scope(surface, view)
                || crate::system::keyboard_modal(surface)
        });
    if invalid_activation {
        cancel_activation(surface);
    }
}

/// Clear all keyboard focus and held activation when the app stops.
pub(crate) fn reset(surface: &Surface) {
    cancel_activation(surface);
    if let Some(owner) = Surface::by_key(surface.key()) {
        crate::text_input::blur_all(&owner);
    }
    blur(surface, None);
    surface.input.keyboard_focus.borrow_mut().take();
    surface.input.window_focused.set(None);
}

/// Immediately clear focus or activation in a subtree being removed.
pub(crate) fn removed(surface: &Rc<Surface>, subtree: &NshView) {
    let activation = surface
        .input
        .activation
        .borrow()
        .as_ref()
        .map(|(_, view)| view.clone());
    if activation.is_some_and(|view| is_ancestor(subtree, &view)) {
        cancel_activation(surface);
    }
    let pressable = surface.input.keyboard_focus.borrow().clone();
    if pressable
        .as_ref()
        .is_some_and(|view| is_ancestor(subtree, view))
    {
        blur(surface, pressable.as_ref());
    }
    if let Some(input) = crate::text_input::focused(surface)
        && is_ancestor(subtree, &input)
    {
        crate::text_input::blur(&input);
    }
}

/// Cancel a held activation, for example when the window loses focus.
pub(crate) fn cancel_activation(surface: &Surface) {
    let Some((_, view)) = surface.input.activation.borrow_mut().take() else {
        return;
    };
    if view.attached() {
        crate::input::set_state(surface, &view, PRESSED, false);
        report(&view, EventKind::PressUp, surface);
        view.changed();
    }
}

/// Handle Return/Space key-down, like the headless driver: PressDown now,
/// then PressUp and Press on key-up.
pub(crate) fn key_down(surface: &Rc<Surface>, event: &KeyEvent) -> bool {
    if !matches!(event.vk, VK_RETURN | VK_SPACE)
        || event.modifiers.shift
        || event.modifiers.ctrl
        || event.modifiers.alt
        || event.modifiers.meta
    {
        return false;
    }
    if let Some((held, _)) = surface.input.activation.borrow().as_ref() {
        return *held == event.vk;
    }
    let Some(view) = surface.input.keyboard_focus.borrow().clone() else {
        return false;
    };
    let takes_presses = view.state().events.contains(EventKind::Press);
    if !takes_presses || !can_programmatically_focus(&view) || !in_scope(surface, &view) {
        if !can_programmatically_focus(&view) || !in_scope(surface, &view) {
            blur(surface, Some(&view));
        }
        return false;
    }
    *surface.input.activation.borrow_mut() = Some((event.vk, view.clone()));
    crate::input::set_state(surface, &view, PRESSED, true);
    report(&view, EventKind::PressDown, surface);
    view.changed();
    true
}

/// Handle key-up for an activation captured by key_down.
pub(crate) fn key_up(surface: &Surface, event: &KeyEvent) -> bool {
    if !matches!(event.vk, VK_RETURN | VK_SPACE) {
        return false;
    }
    let held = {
        let mut activation = surface.input.activation.borrow_mut();
        if activation.as_ref().is_some_and(|(key, _)| *key == event.vk) {
            activation.take()
        } else {
            None
        }
    };
    let Some((_, view)) = held else {
        return false;
    };
    if view.attached() {
        crate::input::set_state(surface, &view, PRESSED, false);
        report(&view, EventKind::PressUp, surface);
        view.changed();
    }
    let still_focused = surface.input.keyboard_focus.borrow().as_ref() == Some(&view);
    if still_focused
        && can_programmatically_focus(&view)
        && in_scope(surface, &view)
        && !crate::system::keyboard_modal(surface)
    {
        report(&view, EventKind::Press, surface);
    }
    true
}

fn report(view: &NshView, event: EventKind, surface: &Surface) {
    let (id, subscribed) = {
        let state = view.state();
        (state.id, state.events.contains(event))
    };
    if subscribed {
        #[cfg(test)]
        REPORTED.with(|events| events.borrow_mut().push((id, event)));
        surface.event(id, event, EventPayload::None);
    }
}

#[cfg(test)]
thread_local! {
    static REPORTED: std::cell::RefCell<Vec<(NodeId, EventKind)>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(crate) fn shown(view: &NshView) -> bool {
    if crate::transition::leaving(view) {
        return false;
    }
    let mut current = view.clone();
    loop {
        {
            let state = current.state();
            if state.style.hidden
                || state.concealed
                || state.props.accessibility.hidden
                || state.props.pointer_events == PointerEvents::None
            {
                return false;
            }
        }
        match current.parent_view() {
            Some(parent) => current = parent,
            None => return current.attached(),
        }
    }
}

fn is_ancestor(ancestor: &NshView, view: &NshView) -> bool {
    let mut current = Some(view.clone());
    while let Some(view) = current {
        if &view == ancestor {
            return true;
        }
        current = view.parent_view();
    }
    false
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nsh_core::{
        EventKind, NodeId, ViewKind,
        keymap::{Key, KeyBinding, Keymap, Keystroke, Modifiers as KeyModifiers, When},
        tailwind::state::{FOCUSED, PRESSED},
    };

    use super::*;

    fn take_events() -> Vec<(NodeId, EventKind)> {
        REPORTED.with(|events| std::mem::take(&mut *events.borrow_mut()))
    }

    fn pressable(parent: &NshView, id: NodeId) -> NshView {
        let view = NshView::new(id, ViewKind::View);
        {
            let mut state = view.state_mut();
            state.events.set(EventKind::Press, true);
            state.events.set(EventKind::PressDown, true);
            state.events.set(EventKind::PressUp, true);
            state.tracked = FOCUSED | PRESSED;
        }
        view.insert_before(parent, None);
        view
    }

    fn key(vk: u16, down: bool, repeat: bool, modifiers: crate::input::Modifiers) -> KeyEvent {
        KeyEvent {
            vk,
            down,
            repeat,
            modifiers,
        }
    }

    #[test]
    fn tab_and_shift_tab_traverse_pressables_in_tree_order() {
        let surface = Surface::new(Default::default());
        let first = pressable(&surface.root, 2);
        let second = pressable(&surface.root, 3);
        let third = pressable(&surface.root, 4);
        let plain = NshView::new(5, ViewKind::View);
        plain.insert_before(&surface.root, None);

        let tab = key(0x09, true, false, Default::default());
        assert!(crate::input::key(&surface, tab));
        assert_eq!(focused(&surface), Some(first.clone()));
        assert!(crate::input::key(&surface, tab));
        assert_eq!(focused(&surface), Some(second.clone()));

        let reverse = key(
            0x09,
            true,
            false,
            crate::input::Modifiers {
                shift: true,
                ..Default::default()
            },
        );
        assert!(crate::input::key(&surface, reverse));
        assert_eq!(focused(&surface), Some(first));
        assert!(crate::input::key(&surface, reverse));
        assert_eq!(focused(&surface), Some(third));
    }

    #[test]
    fn keyboard_activation_holds_pressed_state_until_release_or_cancellation() {
        let surface = Surface::new(Default::default());
        let button = pressable(&surface.root, 2);
        assert!(focus(&surface, &button));

        let enter = key(VK_RETURN, true, false, Default::default());
        assert!(key_down(&surface, &enter));
        assert_ne!(button.state().states & PRESSED, 0);
        assert_eq!(take_events(), [(button.id(), EventKind::PressDown)]);
        assert!(key_down(
            &surface,
            &key(VK_RETURN, true, true, Default::default())
        ));
        assert!(key_up(
            &surface,
            &key(VK_RETURN, false, false, Default::default())
        ));
        assert_eq!(button.state().states & PRESSED, 0);
        assert_eq!(
            take_events(),
            [
                (button.id(), EventKind::PressUp),
                (button.id(), EventKind::Press)
            ]
        );

        let space = key(VK_SPACE, true, false, Default::default());
        assert!(key_down(&surface, &space));
        assert_ne!(button.state().states & PRESSED, 0);
        assert_eq!(take_events(), [(button.id(), EventKind::PressDown)]);
        assert!(key_up(
            &surface,
            &key(VK_SPACE, false, false, Default::default())
        ));
        assert_eq!(button.state().states & PRESSED, 0);
        assert_eq!(
            take_events(),
            [
                (button.id(), EventKind::PressUp),
                (button.id(), EventKind::Press)
            ]
        );
        assert!(!key_up(
            &surface,
            &key(VK_SPACE, false, false, Default::default())
        ));

        assert!(key_down(&surface, &space));
        assert_eq!(take_events(), [(button.id(), EventKind::PressDown)]);
        crate::text_input::window_focus(&surface, false);
        assert_eq!(surface.input.window_focused.get(), Some(false));
        assert_eq!(button.state().states & PRESSED, 0);
        assert_eq!(take_events(), [(button.id(), EventKind::PressUp)]);
        assert!(!key_up(
            &surface,
            &key(VK_SPACE, false, false, Default::default())
        ));
    }

    #[test]
    fn focus_is_cleared_when_a_pressable_becomes_disabled_or_hidden() {
        let surface = Surface::new(Default::default());
        let button = pressable(&surface.root, 2);
        assert!(focus(&surface, &button));

        button.state_mut().props.accessibility.state.disabled = true;
        end_batch(&surface);
        assert_eq!(focused(&surface), None);
        assert_eq!(button.state().states & FOCUSED, 0);
        button.state_mut().props.accessibility.state.disabled = false;

        assert!(focus(&surface, &button));
        button.state_mut().style.hidden = true;
        end_batch(&surface);
        assert_eq!(focused(&surface), None);
        assert_eq!(button.state().states & FOCUSED, 0);
    }

    #[test]
    fn explicitly_focusable_non_pressable_view_is_a_stop_but_not_activated() {
        let surface = Surface::new(Default::default());
        let slider = NshView::new(2, ViewKind::View);
        slider.state_mut().props.accessibility.role = nsh_core::AccessibilityRole::Adjustable;
        slider.state_mut().props.focusable = Some(true);
        slider.insert_before(&surface.root, None);

        assert!(focus(&surface, &slider));
        assert!(!key_down(
            &surface,
            &key(VK_SPACE, true, false, Default::default())
        ));
        assert!(surface.input.activation.borrow().is_none());

        slider.state_mut().props.focusable = Some(false);
        assert!(!can_focus_stop(&slider));
    }

    #[test]
    fn focus_cannot_escape_its_modal_scope() {
        let surface = Surface::new(Default::default());
        let outside = pressable(&surface.root, 2);
        let modal = NshView::new(3, ViewKind::Modal);
        modal.insert_before(&surface.root, None);
        let inside = pressable(&modal, 4);

        assert!(!focus_scoped(&surface, &outside, &modal));
        assert!(focus_scoped(&surface, &inside, &modal));
        assert_eq!(focused(&surface), Some(inside));
    }

    #[test]
    fn hidden_or_pointerless_ancestor_excludes_descendant_focus() {
        let surface = Surface::new(Default::default());
        let parent = NshView::new(2, ViewKind::View);
        parent.insert_before(&surface.root, None);
        let button = pressable(&parent, 3);

        parent.state_mut().props.accessibility.hidden = true;
        assert!(!can_focus_stop(&button));
        parent.state_mut().props.accessibility.hidden = false;
        parent.state_mut().props.pointer_events = PointerEvents::None;
        assert!(!can_focus_stop(&button));
    }

    #[test]
    fn default_pressable_group_is_a_focus_stop() {
        let surface = Surface::new(Default::default());
        let group = pressable(&surface.root, 2);
        group.state_mut().props.accessibility.role = nsh_core::AccessibilityRole::Group;

        assert!(can_focus_stop(&group));
        assert!(focus(&surface, &group));
    }

    #[test]
    fn explicit_keymap_bindings_precede_tab_and_activation() {
        let surface = Surface::new(Default::default());
        let button = pressable(&surface.root, 2);
        let binding = |key, id| {
            KeyBinding::new(
                id,
                Keystroke {
                    modifiers: KeyModifiers::default(),
                    key,
                },
                When::Always,
                false,
            )
        };
        let bindings = vec![
            binding(Key::Tab, 10),
            binding(Key::Enter, 11),
            binding(Key::Char(' '), 12),
        ];
        crate::keymap::set(&surface, Arc::new(Keymap::new(bindings)));

        for vk in [0x09, VK_RETURN, VK_SPACE] {
            assert!(crate::input::key(
                &surface,
                key(vk, true, false, Default::default())
            ));
        }
        assert_eq!(focused(&surface), None);
        assert_eq!(button.state().states & PRESSED, 0);
        assert!(surface.input.activation.borrow().is_none());
    }

    #[test]
    fn input_refs_can_focus_a_tab_excluded_field_but_invalid_fields_blur() {
        for invalidation in 0..3 {
            let surface = Surface::new(Default::default());
            let field = NshView::new(2, ViewKind::Input);
            crate::text_input::create(&surface, &field);
            field.state_mut().props.focusable = Some(false);
            field.insert_before(&surface.root, None);

            assert!(!can_focus_stop(&field));
            assert!(can_programmatically_focus(&field));
            assert!(focus(&surface, &field));
            assert_eq!(crate::text_input::focused(&surface), Some(field.clone()));

            {
                let mut state = field.state_mut();
                match invalidation {
                    0 => state.props.accessibility.state.disabled = true,
                    1 => state.style.hidden = true,
                    _ => state.props.accessibility.hidden = true,
                }
            }
            end_batch(&surface);
            assert_eq!(crate::text_input::focused(&surface), None);
        }
    }

    #[test]
    fn reset_and_surface_stop_clear_focus_and_held_activation() {
        let surface = Surface::new(Default::default());
        let button = pressable(&surface.root, 2);
        assert!(focus(&surface, &button));
        assert!(key_down(
            &surface,
            &key(VK_SPACE, true, false, Default::default())
        ));
        crate::input::reset(&surface);
        assert!(surface.input.keyboard_focus.borrow().is_none());
        assert!(surface.input.activation.borrow().is_none());
        assert_eq!(button.state().states & PRESSED, 0);
        assert_eq!(button.state().states & FOCUSED, 0);

        assert!(focus(&surface, &button));
        assert!(key_down(
            &surface,
            &key(VK_SPACE, true, false, Default::default())
        ));
        surface.stop();
        assert!(surface.input.keyboard_focus.borrow().is_none());
        assert!(surface.input.activation.borrow().is_none());
        assert_eq!(button.state().states & PRESSED, 0);
    }

    #[test]
    fn exiting_subtree_loses_focus_and_tab_eligibility_immediately() {
        let surface = Surface::new(Default::default());
        let parent = NshView::new(2, ViewKind::View);
        parent.insert_before(&surface.root, None);
        let button = pressable(&parent, 3);
        let sibling = pressable(&surface.root, 4);
        assert!(focus(&surface, &button));
        assert!(key_down(
            &surface,
            &key(VK_RETURN, true, false, Default::default())
        ));

        let animation = nsh_core::LayoutAnimation {
            delete: Some(nsh_core::LayoutTransition::new(
                nsh_core::LayoutCurve::Linear,
                1000.0,
            )),
            ..Default::default()
        };
        assert!(crate::transition::removing(
            &surface,
            &parent,
            Some(&animation)
        ));
        removed(&surface, &parent);

        assert!(crate::transition::leaving(&button));
        assert!(!can_focus_stop(&button));
        assert_eq!(focused(&surface), None);
        assert!(surface.input.activation.borrow().is_none());
        assert!(crate::input::key(
            &surface,
            key(0x09, true, false, Default::default())
        ));
        assert_eq!(focused(&surface), Some(sibling));
    }
}
