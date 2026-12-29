//! Ordering witnesses for the Android compact Sheet migration.
//! Ordinary commands are deliberately late; the ignored explicit RED test
//! uses a normal command as an ordering marker, not a paint command. The
//! proposed prior-native admission oracle below is test-only and applies
//! to real Core mount items. No Android opcode or product hook is added.

use super::*;
use crate::{
    element::{Component, ElementRef, Props, Root},
    prelude::*,
};

const MARKER: &str = "sheet ordering ordinary command";

#[derive(Clone, Copy)]
struct PriorNativeRequest {
    modal: NodeId,
    panel: NodeId,
    scrim: NodeId,
}

impl PriorNativeRequest {
    fn ids(self) -> [NodeId; 3] {
        [self.modal, self.panel, self.scrim]
    }

    /// Test oracle only: the requested views must have appeared in a
    /// previously returned batch, not merely be marked created in this
    /// round; the settled batch must actually remove/delete the old modal.
    /// Returns the first teardown position a future capture must precede.
    /// This is not the production ancestry/identity or native paint check.
    fn candidate_cut(self, prior: &[MountItem], settled: &[MountItem]) -> Option<usize> {
        let ids = self.ids();
        if ids[0] == ids[1] || ids[0] == ids[2] || ids[1] == ids[2] {
            return None;
        }
        if ids.iter().any(|id| {
            !prior.iter().any(|item| matches!(item, MountItem::Create { id: at, .. } if at == id))
                || settled.iter().any(|item| matches!(item, MountItem::Create { id: at, .. } if at == id))
        }) {
            return None;
        }
        // A later insertion of the same modal supersedes its removal.
        let finally_removed = settled.iter().filter_map(|item| match item {
            MountItem::Remove { id } | MountItem::Delete { id } if *id == self.modal => Some(true),
            MountItem::Insert { child, .. } if *child == self.modal => Some(false),
            _ => None,
        }).next_back() == Some(true);
        if !finally_removed {
            return None;
        }
        settled.iter().position(|item| {
            matches!(item, MountItem::Remove { id } | MountItem::Delete { id } if ids.contains(id))
        })
    }
}

fn create_sheet(c: &mut Core<FakeEngine>) -> PriorNativeRequest {
    let request = PriorNativeRequest { modal: 2, panel: 3, scrim: 4 };
    apply(c, vec![
        Op::Create { id: request.modal, tag: Tag::Modal },
        Op::Create { id: request.panel, tag: Tag::View },
        Op::Create { id: request.scrim, tag: Tag::View },
        Op::Insert { parent: ROOT_ID, child: request.modal, before: None },
        Op::Insert { parent: request.modal, child: request.panel, before: None },
        Op::Insert { parent: request.modal, child: request.scrim, before: None },
    ]);
    request
}

fn ordinary_ordering() -> (usize, usize) {
    let mut c = core();
    let request = create_sheet(&mut c);
    let first = c.commit().expect("prior native host");
    assert!(request.ids().iter().all(|id| {
        first.items.iter().any(|item| matches!(item, MountItem::Create { id: at, .. } if at == id))
    }));
    // Announce is a supported ordinary platform command, on the surviving
    // root; it is just a batch-order sentinel, not a snapshot operation.
    c.apply(Op::Command { id: ROOT_ID, command: crate::Command::Announce(MARKER.into()) }).unwrap();
    c.apply(Op::Remove { parent: request.modal, child: request.panel }).unwrap();
    c.apply(Op::Release { id: request.panel }).unwrap();
    let batch = c.commit().expect("child teardown and ordinary command");
    assert!(c.key(request.modal).is_ok(), "modal owner survives");
    let teardown = batch.items.iter().position(|item| matches!(item,
        MountItem::Remove { id } | MountItem::Delete { id } if *id == request.panel
    )).expect("panel teardown");
    let ordinary = batch.items.iter().position(|item| matches!(item,
        MountItem::Command { id: ROOT_ID, command: crate::Command::Announce(text) } if text == MARKER
    )).expect("ordinary command sentinel");
    (teardown, ordinary)
}

#[test]
fn sheet_ordinary_queue_emits_after_surviving_modal_child_teardown() {
    let (teardown, ordinary) = ordinary_ordering();
    assert!(teardown < ordinary, "normal command is not a prior-pixel operation");
}

#[test]
#[ignore = "deliberate diagnostic RED: ordinary commands cannot capture prior pixels; run explicitly"]
fn sheet_prior_capture_red_with_ordinary_queue() {
    let (teardown, ordinary) = ordinary_ordering();
    // This is the *desired paint ordering*. It must fail for the ordinary
    // command lane; do NOT alter Announce to make this diagnostic pass.
    assert!(ordinary < teardown, "capture must precede Remove/Delete");
}

#[test]
fn sheet_prior_request_oracle_finds_settled_close_teardown() {
    let mut c = core();
    let request = create_sheet(&mut c);
    let prior = c.commit().expect("prior native host");
    c.apply(Op::Remove { parent: ROOT_ID, child: request.modal }).unwrap();
    c.apply(Op::Release { id: request.modal }).unwrap();
    let settled = c.commit().expect("settled modal close");
    let cut = request.candidate_cut(&prior.items, &settled.items).expect("prior modal teardown");
    assert!(matches!(settled.items[cut], MountItem::Remove { .. } | MountItem::Delete { .. }));
    assert!(c.key(request.modal).is_err());
}

// Like Flicker in views.rs, flip a region twice in one listener. A real
// modal with two live refs tests the prior owner rather than a label only.
thread_local! {
    static SHEET_REFS: Cell<Option<[ElementRef; 3]>> = const { Cell::new(None) };
}

#[derive(Clone, PartialEq, Props)]
struct SheetRegionProps {
    open: bool,
}

#[component]
#[allow(deprecated)]
fn SheetRegion(props: SheetRegionProps) -> impl IntoElement {
    let [dialog, panel, scrim] = SHEET_REFS.with(Cell::get).expect("Sheet refs");
    if props.open {
        crate::element::modal().element_ref(&dialog)
            .child(view().element_ref(&scrim).w(px(80.0)).h(px(40.0)))
            .child(view().element_ref(&panel).w(px(100.0)).h(px(60.0)))
            .into_element()
    } else {
        text("superseded closed region").into_element()
    }
}

#[component]
fn SheetCloseAndReopen() -> impl IntoElement {
    let open = signal(true);
    let refs = [element_ref(), element_ref(), element_ref()];
    SHEET_REFS.with(|slot| slot.set(Some(refs)));
    view()
        .on_press(move || {
            open.set(false);
            open.set(true);
        })
        // Both branches use the same component type with different
        // props, as in the upstream Flicker supersession regression.
        .child(when(open, || SheetRegion::element(SheetRegionProps { open: true }))
            .otherwise(|| SheetRegion::element(SheetRegionProps { open: false })))
}

fn request_of(c: &Core<FakeEngine>) -> PriorNativeRequest {
    let _entered = c.components.runtime.enter();
    let refs = SHEET_REFS.with(Cell::get).expect("live Sheet refs");
    let [modal, panel, scrim] = refs.map(|r| r.node().expect("mounted ref"));
    PriorNativeRequest { modal, panel, scrim }
}

#[test]
fn sheet_prior_request_is_not_admitted_for_close_reopen_supersession() {
    let mut c = core();
    c.mount_root(&Root::new::<SheetCloseAndReopen>(|| ()));
    let prior = c.commit().expect("prior live modal");
    let request = request_of(&c);
    let host = super::views::root_host(&prior);
    assert!(c.component_event(host, EventKind::Press, &EventPayload::None));
    let settled = c.commit().map(|batch| batch.items).unwrap_or_default();
    let now = request_of(&c);
    assert_eq!(now.ids(), request.ids(), "reopened modal retains the prior owner");
    assert!(!settled.iter().any(|item| matches!(item,
        MountItem::Remove { id } | MountItem::Delete { id } if request.ids().contains(id)
    )), "the closed branch was superseded, not a native teardown");
    assert!(request.candidate_cut(&prior.items, &settled).is_none());
}

#[test]
fn sheet_prior_request_rejects_modal_removed_and_reinserted_in_same_batch() {
    let mut c = core();
    let request = create_sheet(&mut c);
    let prior = c.commit().expect("prior native host");
    c.apply(Op::Remove { parent: ROOT_ID, child: request.modal }).unwrap();
    c.apply(Op::Insert { parent: ROOT_ID, child: request.modal, before: None }).unwrap();
    let settled = c.commit().map(|batch| batch.items).unwrap_or_default();
    let key = c.key(request.modal).expect("same surviving native owner");
    assert_eq!(c.nodes[key as usize].parent, c.root);
    assert!(request.candidate_cut(&prior.items, &settled).is_none());
}

#[test]
fn sheet_prior_request_rejects_same_batch_native_creation() {
    let mut c = core();
    let request = create_sheet(&mut c);
    // The real commit round makes views and queues MountItems, but does
    // not return a batch to the platform. created=true is not prior paint.
    c.commit_round(&mut Vec::new());
    assert!(request.ids().iter().all(|id| {
        let key = c.key(*id).unwrap();
        c.nodes[key as usize].created && c.mount.iter().any(|item| {
            matches!(item, MountItem::Create { id: at, .. } if at == id)
        })
    }));
    c.apply(Op::Remove { parent: ROOT_ID, child: request.modal }).unwrap();
    c.apply(Op::Release { id: request.modal }).unwrap();
    let batch = c.commit().expect("same batch create and teardown");
    assert!(batch.items.iter().any(|item| matches!(item,
        MountItem::Remove { id } | MountItem::Delete { id } if *id == request.modal
    )));
    assert!(request.candidate_cut(&[], &batch.items).is_none(), "no earlier returned batch");
}
