//! Optional owner-thread host integration for an existing desktop ABI view.
//! The caller borrows a live HWND, and waits on its own wait-only duplicate
//! of a per-view manual-reset event. No callbacks cross the ABI.
use super::{CLOSED, INTERNAL, INVALID, OK, guarded, owned_hwnd, view};
use windows::{
    Win32::{
        Foundation::{CloseHandle, DUPLICATE_HANDLE_OPTIONS, DuplicateHandle, HANDLE},
        System::Threading::{
            CreateEventW, GetCurrentProcess, ResetEvent, SYNCHRONIZATION_SYNCHRONIZE, SetEvent,
        },
    },
    core::PCWSTR,
};

/// An unnamed Win32 Event owned by the engine. HANDLE is an opaque process
/// value, not an address to dereference. Storing its value makes it possible
/// to signal from any host-call producer while sharing the queue mutex.
pub(super) struct WakeEvent(usize);

impl WakeEvent {
    fn handle(&self) -> HANDLE {
        HANDLE(self.0 as *mut _)
    }

    pub(super) fn new(ready: bool) -> windows::core::Result<Self> {
        // SAFETY: default non-inheritable security, manual reset, no name.
        let handle = unsafe { CreateEventW(None, true, ready, PCWSTR::null()) }?;
        Ok(Self(handle.0 as usize))
    }

    pub(super) fn signal(&self) -> windows::core::Result<()> {
        // SAFETY: the queue owns this live event and owns all state changes.
        unsafe { SetEvent(self.handle()) }
    }

    pub(super) fn reset(&self) -> windows::core::Result<()> {
        // SAFETY: same owner, serialized by the queue lock.
        unsafe { ResetEvent(self.handle()) }
    }

    fn duplicate_wait_only(&self) -> windows::core::Result<usize> {
        let mut duplicate = HANDLE::default();
        // SAFETY: same process, live source and writable result. Request ONLY
        // SYNCHRONIZE, not EVENT_MODIFY_STATE; never inherit or close source.
        unsafe {
            let process = GetCurrentProcess();
            DuplicateHandle(
                process,
                self.handle(),
                process,
                &mut duplicate,
                SYNCHRONIZATION_SYNCHRONIZE.0,
                false,
                DUPLICATE_HANDLE_OPTIONS(0),
            )
        }?;
        Ok(duplicate.0 as usize)
    }
}

impl Drop for WakeEvent {
    fn drop(&mut self) {
        // An outstanding waiter must also wake if the engine abandons a view
        // at thread teardown. Only our original handle is closed here.
        let _ = self.signal();
        // SAFETY: uniquely owned original, never published to caller.
        let _ = unsafe { CloseHandle(self.handle()) };
    }
}

unsafe extern "C" fn owner_hwnd(id: u64, out: *mut usize) -> i32 {
    guarded(|| {
        if out.is_null() || !out.is_aligned() {
            return INVALID;
        }
        // SAFETY: caller promises one aligned writable uintptr_t.
        unsafe { *out = 0 };
        let Some(view) = view(id) else {
            return CLOSED;
        };
        let Ok(queue) = view.queue.lock() else {
            return INTERNAL;
        };
        if queue.closed {
            return CLOSED;
        }
        let Some(hwnd) = owned_hwnd(&view) else {
            return CLOSED;
        };
        // SAFETY: borrowed handle value, no allocation or ownership transfer.
        unsafe { *out = hwnd.0 as usize };
        OK
    })
}

unsafe extern "C" fn duplicate_wake_event(id: u64, out: *mut usize) -> i32 {
    guarded(|| {
        if out.is_null() || !out.is_aligned() {
            return INVALID;
        }
        // SAFETY: caller promises one aligned writable uintptr_t.
        unsafe { *out = 0 };
        let Some(view) = view(id) else {
            return CLOSED;
        };
        let Ok(mut queue) = view.queue.lock() else {
            return INTERNAL;
        };
        if queue.closed || owned_hwnd(&view).is_none() {
            return CLOSED;
        }
        if queue.wake.is_none() {
            let Ok(event) = WakeEvent::new(queue.has_waiting()) else {
                return INTERNAL;
            };
            queue.wake = Some(event);
        }
        let Some(event) = &queue.wake else {
            return INTERNAL;
        };
        let Ok(duplicate) = event.duplicate_wait_only() else {
            return INTERNAL;
        };
        // SAFETY: ownership of this separate wait-only handle goes to caller.
        unsafe { *out = duplicate };
        OK
    })
}

#[repr(C)]
pub(crate) struct Table {
    version: u32,
    size: u32,
    owner_hwnd: unsafe extern "C" fn(u64, *mut usize) -> i32,
    duplicate_wake_event: unsafe extern "C" fn(u64, *mut usize) -> i32,
}

static TABLE: Table = Table {
    version: 1,
    size: std::mem::size_of::<Table>() as u32,
    owner_hwnd,
    duplicate_wake_event,
};

#[unsafe(no_mangle)]
pub(crate) extern "C" fn nsh_windows_desktop_host_query_v1(requested: u32) -> *const Table {
    if requested == 1 {
        &TABLE
    } else {
        std::ptr::null()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop_embed::{NEXT, Queue, Request, VIEWS, View, close, poll};
    use std::{
        rc::Rc,
        sync::{Arc, Mutex, atomic::Ordering},
    };
    use windows::Win32::{
        Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::WaitForSingleObject,
        UI::WindowsAndMessaging::DestroyWindow,
    };

    struct WaitHandle(HANDLE);
    impl Drop for WaitHandle {
        fn drop(&mut self) {
            // SAFETY: each test owns just this duplicate.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    impl WaitHandle {
        fn ready(&self) -> bool {
            // SAFETY: a live wait-only duplicate; non-blocking.
            let state = unsafe { WaitForSingleObject(self.0, 0) };
            assert!(state == WAIT_OBJECT_0 || state == WAIT_TIMEOUT);
            state == WAIT_OBJECT_0
        }
    }

    struct TestView(u64);
    impl Drop for TestView {
        fn drop(&mut self) {
            let _ = close(self.0);
        }
    }

    fn test_view() -> TestView {
        test_view_mode(false, false)
    }

    fn test_view_mode(owner_managed_close: bool, snapshot_allowed: bool) -> TestView {
        let app = crate::AppView::new(
            None,
            crate::AppOptions {
                skip_taskbar: true,
                notifications: false,
                login_item: false,
                ..Default::default()
            },
        )
        .unwrap();
        app.surface().owner_managed_close.set(owner_managed_close);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        VIEWS.with_borrow_mut(|views| {
            views.insert(
                id,
                Rc::new(View {
                    app,
                    queue: Arc::new(Mutex::new(Queue::default())),
                    owner_managed_close,
                    snapshot_allowed,
                }),
            )
        });
        TestView(id)
    }

    fn duplicate(id: u64) -> WaitHandle {
        let mut handle = 0;
        // SAFETY: aligned output, called on owning thread.
        assert_eq!(unsafe { duplicate_wake_event(id, &mut handle) }, OK);
        assert_ne!(handle, 0);
        WaitHandle(HANDLE(handle as *mut _))
    }

    #[test]
    fn native_v3_close_is_owner_control_not_window_destruction() {
        use super::super::{EMPTY, take_close_request};
        use windows::Win32::{
            Foundation::{LPARAM, WPARAM},
            UI::WindowsAndMessaging::{SendMessageW, WM_CLOSE},
        };
        let first = test_view_mode(true, false);
        let other = test_view();
        let first_view = view(first.0).unwrap();
        let hwnd = first_view.app.hwnd();
        // A native close before duplicate/wake creation remains pending.
        unsafe {
            SendMessageW(hwnd, WM_CLOSE, Some(WPARAM(0)), Some(LPARAM(0)));
        }
        let wake = duplicate(first.0);
        let isolated = duplicate(other.0);
        assert!(wake.ready() && !isolated.ready());
        let mut raw = 0;
        assert_eq!(unsafe { owner_hwnd(first.0, &mut raw) }, OK);
        let mut reason = 0;
        assert_eq!(unsafe { take_close_request(first.0, &mut reason) }, OK);
        assert_eq!(reason, 1);
        assert!(!wake.ready());
        // A payload and native close are independent even with one shared wake.
        {
            let mut q = first_view.queue.lock().unwrap();
            q.signal_wake().unwrap();
            q.waiting.push_back(Request {
                id: 0,
                wire: b"test".to_vec(),
                reply: None,
            });
        }
        // Direct app close also routes to owner, without a JS handler.
        crate::window_close::close(first_view.app.surface());
        assert!(wake.ready());
        let mut payload = [0u8; 4];
        let mut needed = 0;
        assert_eq!(
            unsafe { poll(first.0, payload.as_mut_ptr(), 4, &mut needed) },
            OK
        );
        assert_eq!(&payload, b"test");
        assert!(wake.ready()); // final business item cannot reset pending close
        let mut reason = 0;
        assert_eq!(unsafe { take_close_request(first.0, &mut reason) }, OK);
        assert_eq!(reason, 2);
        assert_eq!(unsafe { take_close_request(first.0, &mut reason) }, EMPTY);
        assert_eq!(reason, 0);
        assert_eq!(unsafe { owner_hwnd(first.0, &mut raw) }, OK);
        // Quit menu/Ctrl+Q must route directly to native owner even when the
        // existing JS quit listener would otherwise consume the request.
        crate::quit_request::set_listening(first_view.app.surface(), true);
        crate::chrome::test_choose_quit(first_view.app.surface());
        assert!(wake.ready());
        assert_eq!(unsafe { take_close_request(first.0, &mut reason) }, OK);
        assert_eq!(reason, 2);
        assert!(!wake.ready());
        assert_eq!(unsafe { owner_hwnd(first.0, &mut raw) }, OK);
        // V1/V2 keep the original active listener behavior.
        let other_view = view(other.0).unwrap();
        crate::quit_request::set_listening(other_view.app.surface(), true);
        crate::chrome::test_choose_quit(other_view.app.surface());
        assert!(!isolated.ready());
        assert_eq!(unsafe { owner_hwnd(other.0, &mut raw) }, OK);
        assert_eq!(unsafe { take_close_request(other.0, &mut reason) }, INVALID);
        let id = first.0;
        std::thread::spawn(move || {
            let mut reason = u32::MAX;
            assert_eq!(unsafe { take_close_request(id, &mut reason) }, CLOSED);
            assert_eq!(reason, 0);
        })
        .join()
        .unwrap();
        let (mut needed, mut w, mut h, mut stride) = (1, 1, 1, 1);
        // A v3 normal hidden view must not expose readback; owner checks alone
        // cannot grant the separately opted-in synthetic evaluation operation.
        assert_eq!(
            unsafe {
                super::super::snapshot_hidden_bgra(
                    first.0,
                    std::ptr::null_mut(),
                    0,
                    &mut needed,
                    &mut w,
                    &mut h,
                    &mut stride,
                )
            },
            INVALID
        );
        assert_eq!((needed, w, h, stride), (0, 0, 0, 0));
        assert_eq!(close(first.0), OK);
        assert!(wake.ready() && !isolated.ready());
        assert_eq!(unsafe { owner_hwnd(first.0, &mut raw) }, CLOSED);
    }

    #[test]
    fn evaluation_snapshot_refuses_any_ordinary_shared_draw() {
        use super::super::snapshot_hidden_bgra;
        let evaluation = test_view_mode(true, true);
        crate::render::test_inside_shared_draw(|| {
            assert!(crate::render::shared_draw_active());
            let (mut needed, mut w, mut h, mut stride) = (1, 1, 1, 1);
            assert_eq!(
                unsafe {
                    snapshot_hidden_bgra(
                        evaluation.0,
                        std::ptr::null_mut(),
                        0,
                        &mut needed,
                        &mut w,
                        &mut h,
                        &mut stride,
                    )
                },
                INVALID
            );
            assert_eq!((needed, w, h, stride), (0, 0, 0, 0));
            crate::render::test_inside_shared_draw(|| assert!(crate::render::shared_draw_active()));
            assert!(crate::render::shared_draw_active());
        });
        assert!(!crate::render::shared_draw_active());
    }

    #[test]
    fn query_layout_and_closed_lookup() {
        assert!(nsh_windows_desktop_host_query_v1(2).is_null());
        assert!(std::ptr::eq(nsh_windows_desktop_host_query_v1(1), &TABLE));
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<Table>(), 24);
        let mut out = usize::MAX;
        // SAFETY: aligned output and a deliberately unknown view.
        assert_eq!(unsafe { owner_hwnd(0, &mut out) }, CLOSED);
        assert_eq!(out, 0);
        assert_eq!(unsafe { duplicate_wake_event(0, &mut out) }, CLOSED);
        assert_eq!(out, 0);
    }

    #[test]
    fn live_host_window_and_view_scoped_wake() {
        let first = test_view();
        let second = test_view();
        let first_view = view(first.0).unwrap();
        let second_view = view(second.0).unwrap();
        let mut hwnd = 0;
        // SAFETY: this is the creating UI thread.
        assert_eq!(unsafe { owner_hwnd(first.0, &mut hwnd) }, OK);
        assert_eq!(hwnd, first_view.app.hwnd().0 as usize);
        assert_ne!(hwnd, second_view.app.hwnd().0 as usize);
        let first_id = first.0;
        std::thread::spawn(move || {
            let mut out = usize::MAX;
            // SAFETY: output is valid; lookup must reject the non-owner.
            assert_eq!(unsafe { owner_hwnd(first_id, &mut out) }, CLOSED);
            assert_eq!(out, 0);
            assert_eq!(unsafe { duplicate_wake_event(first_id, &mut out) }, CLOSED);
            assert_eq!(out, 0);
        })
        .join()
        .unwrap();

        // Create a queued post before the first duplicate: it starts signaled.
        let wire = b"test";
        {
            let mut q = first_view.queue.lock().unwrap();
            q.signal_wake().unwrap();
            q.waiting.push_back(Request {
                id: 0,
                wire: wire.to_vec(),
                reply: None,
            });
            q.waiting.push_back(Request {
                id: 0,
                wire: wire.to_vec(),
                reply: None,
            });
        }
        let wake = duplicate(first.0);
        let another = duplicate(first.0);
        let isolated = duplicate(second.0);
        assert!(wake.ready() && another.ready() && !isolated.ready());
        // Wait-only duplicates cannot alter the shared event, even while live.
        assert!(unsafe { ResetEvent(wake.0) }.is_err());

        let mut needed = 0;
        // SAFETY: output is valid; a zero-capacity probe never consumes the item.
        assert_eq!(
            unsafe { poll(first.0, std::ptr::null_mut(), 0, &mut needed) },
            super::super::NEED_BUFFER
        );
        assert_eq!(needed, wire.len() as u32);
        assert!(wake.ready() && another.ready());
        let mut buf = [0u8; 4];
        // SAFETY: aligned needed and a writable four-byte buffer.
        assert_eq!(
            unsafe { poll(first.0, buf.as_mut_ptr(), 4, &mut needed) },
            OK
        );
        assert_eq!(&buf, wire);
        assert!(wake.ready() && another.ready() && !isolated.ready());
        assert_eq!(
            unsafe { poll(first.0, buf.as_mut_ptr(), 4, &mut needed) },
            OK
        );
        assert_eq!(&buf, wire);
        assert!(!wake.ready() && !another.ready() && !isolated.ready());

        // A producer thread performs the same signal/publish under the shared
        // queue lock. The duplicate remains signaled until owner drain.
        let q = Arc::clone(&first_view.queue);
        std::thread::spawn(move || {
            let mut q = q.lock().unwrap();
            q.signal_wake().unwrap();
            q.waiting.push_back(Request {
                id: 0,
                wire: b"more".to_vec(),
                reply: None,
            });
        })
        .join()
        .unwrap();
        assert!(wake.ready() && !isolated.ready());
        assert_eq!(
            unsafe { poll(first.0, buf.as_mut_ptr(), 4, &mut needed) },
            OK
        );
        assert_eq!(&buf, b"more");
        assert!(!wake.ready());

        // Native close (not an ABI close call) must wake both duplicates, and
        // must not signal the other view. The borrowed HWND is no longer valid.
        unsafe { DestroyWindow(first_view.app.hwnd()) }.unwrap();
        assert!(wake.ready() && another.ready() && !isolated.ready());
        assert_eq!(unsafe { owner_hwnd(first.0, &mut hwnd) }, CLOSED);
        assert_eq!(hwnd, 0);
        assert_eq!(
            unsafe { poll(first.0, buf.as_mut_ptr(), 4, &mut needed) },
            CLOSED
        );
        assert_eq!(close(first.0), OK);
        // Explicit ABI close signals even an empty view and survives engine
        // handle retirement while the wait-only duplicate remains owned.
        assert_eq!(close(second.0), OK);
        assert!(isolated.ready());
    }
}
