//! Desktop ABI adapter. Queued JSON isolates app workers from UI ownership.
#[cfg(feature = "desktop-d3d11")]
#[path = "desktop_d3d11.rs"]
mod d3d11;
#[path = "desktop_host.rs"]
mod host;
use nsh_engine::{HostCall, HostReply, HostSender};
use serde_json::Value;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use windows::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{
        DestroyWindow, GA_ROOT, GetAncestor, IsWindowVisible, SW_SHOW, ShowWindow,
    },
};

const OK: i32 = 0;
const INVALID: i32 = 1;
const BUNDLE_REJECTED: i32 = 2;
const INTERNAL: i32 = 3;
const EMPTY: i32 = 4;
const NEED_BUFFER: i32 = 5;
const CLOSED: i32 = 6;
const MAX_BYTES: usize = 256 * 1024;
const MAX_OPTIONS_BYTES: usize = 16 * 1024;
const MAX_QUEUE: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct Bytes {
    ptr: *const u8,
    len: u32,
}

impl Bytes {
    unsafe fn text(self) -> Option<String> {
        if self.len as usize > MAX_BYTES || self.ptr.is_null() || self.len == 0 {
            return None;
        }
        // SAFETY: the ABI caller promises that this bounded range is readable.
        std::str::from_utf8(unsafe { std::slice::from_raw_parts(self.ptr, self.len as usize) })
            .ok()
            .map(str::to_owned)
    }
}

/// The optional host configuration is deliberately parsed once, before any
/// HWND, engine, queue or view ID is created. V1 keeps its released defaults.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateOptions {
    app_id: String,
    title: String,
    width: i32,
    height: i32,
    appearance: InitialAppearance,
    icon_path: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum InitialAppearance {
    System,
    Light,
    Dark,
}

impl CreateOptions {
    fn parse(text: &str) -> Option<Self> {
        if text.len() > MAX_OPTIONS_BYTES {
            return None;
        }
        let options: Self = serde_json::from_str(text).ok()?;
        if options.app_id.is_empty()
            || options.app_id.len() > 128
            || !options
                .app_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            || options.title.trim().is_empty()
            || options.title.len() > 1024
            || options.title.contains('\0')
            || !(1..=16384).contains(&options.width)
            || !(1..=16384).contains(&options.height)
        {
            return None;
        }
        if let Some(icon) = &options.icon_path {
            let path = PathBuf::from(icon);
            if icon.len() > 4096
                || icon.contains('\0')
                || !path.is_absolute()
                || !matches!(
                    path.components().next(),
                    Some(std::path::Component::Prefix(prefix))
                        if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_))
                )
                || !path
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("ico"))
                || !path.is_file()
            {
                return None;
            }
        }
        Some(options)
    }

    fn apply(self, options: &mut crate::AppOptions) {
        use nsh_core::platform::Appearance;
        options.app_id = self.app_id;
        options.title = self.title;
        options.size = (self.width, self.height);
        options.appearance = match self.appearance {
            InitialAppearance::System => Appearance::System,
            InitialAppearance::Light => Appearance::Light,
            InitialAppearance::Dark => Appearance::Dark,
        };
        options.icon = self.icon_path.map(PathBuf::from);
    }
}

struct Request {
    id: u64,
    wire: Vec<u8>,
    reply: Option<(HostReply, HostSender)>,
}

#[derive(Default)]
struct Queue {
    closed: bool,
    close_request: u32,
    waiting: VecDeque<Request>,
    pending: BTreeMap<u64, (HostReply, HostSender)>,
    wake: Option<host::WakeEvent>,
}

impl Queue {
    fn enqueue(&mut self, call: HostCall) {
        if self.closed || self.waiting.len() + self.pending.len() >= MAX_QUEUE {
            call.reject("Desktop embedding queue unavailable");
            return;
        }
        let post = call.is_post();
        // JSON numbers stay exactly representable on foreign bindings.
        let id = if post {
            0
        } else {
            let Ok(id) = NEXT_REQUEST.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_add(1).filter(|v| *v <= (1u64 << 53) - 1)
            }) else {
                call.reject("Desktop embedding request IDs exhausted");
                return;
            };
            id
        };
        #[derive(serde::Serialize)]
        struct Wire<'a> {
            id: u64,
            name: &'a str,
            data: &'a Value,
            post: bool,
        }
        struct Bounded(Vec<u8>);
        impl std::io::Write for Bounded {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if data.len() > MAX_BYTES - self.0.len() {
                    return Err(std::io::Error::other("Desktop embedding request too large"));
                }
                self.0.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut wire = Bounded(Vec::new());
        if serde_json::to_writer(
            &mut wire,
            &Wire {
                id,
                name: call.name(),
                data: call.data(),
                post,
            },
        )
        .is_err()
        {
            call.reject("Desktop embedding request too large");
            return;
        }
        // Set the event while holding the same queue lock, before publishing
        // the item. A waking consumer cannot observe an empty queue here.
        if self.signal_wake().is_err() {
            call.reject("Desktop embedding wake unavailable");
            return;
        }
        let sender = call.sender();
        let reply = call.into_reply().map(|reply| (reply, sender));
        self.waiting.push_back(Request {
            id,
            wire: wire.0,
            reply,
        });
    }

    fn signal_wake(&self) -> windows::core::Result<()> {
        self.wake.as_ref().map_or(Ok(()), host::WakeEvent::signal)
    }

    fn has_waiting(&self) -> bool {
        self.close_request != 0 || !self.waiting.is_empty()
    }

    // A single native owner control slot is independent of the business queue.
    // Keep the first request until consumed, even if the wake itself fails.
    fn request_close(&mut self, reason: u32) {
        if !self.closed && self.close_request == 0 {
            self.close_request = reason;
            let _ = self.signal_wake();
        }
    }

    fn take_close(&mut self) -> windows::core::Result<u32> {
        if self.close_request == 0 {
            return Ok(0);
        }
        if self.waiting.is_empty()
            && let Some(wake) = &self.wake
        {
            wake.reset()?;
        }
        Ok(std::mem::take(&mut self.close_request))
    }

    fn pop_front(&mut self) -> windows::core::Result<Option<Request>> {
        // Only a successfully consumed final item resets the manual event.
        // Buffer probes leave it set; enqueue and retire share this lock.
        if self.waiting.len() == 1
            && self.close_request == 0
            && let Some(wake) = &self.wake
        {
            wake.reset()?;
        }
        Ok(self.waiting.pop_front())
    }

    fn retire(&mut self) -> windows::core::Result<()> {
        self.closed = true;
        self.close_request = 0;
        // HostCall drop fails unanswered calls on their originating engine.
        self.waiting.clear();
        self.pending.clear();
        self.signal_wake()
    }
}

struct View {
    app: Rc<crate::AppView>,
    queue: Arc<Mutex<Queue>>,
    owner_managed_close: bool,
    snapshot_allowed: bool,
}

thread_local! {
    static VIEWS: RefCell<BTreeMap<u64, Rc<View>>> = const { RefCell::new(BTreeMap::new()) };
    // Gfx is shared across all views on this owner thread. A callback from
    // one view's readback cannot recursively snapshot a different view.
    static SNAPSHOT_ACTIVE: Cell<bool> = const { Cell::new(false) };
}
struct SnapshotGuard;
impl SnapshotGuard {
    fn enter() -> Option<Self> {
        SNAPSHOT_ACTIVE.with(|active| {
            if active.replace(true) {
                None
            } else {
                Some(Self)
            }
        })
    }
}
impl Drop for SnapshotGuard {
    fn drop(&mut self) {
        SNAPSHOT_ACTIVE.with(|active| active.set(false));
    }
}
static NEXT_REQUEST: AtomicU64 = AtomicU64::new(1);
static NEXT: AtomicU64 = AtomicU64::new(1);

fn guarded(f: impl FnOnce() -> i32) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(INTERNAL)
}

fn view(id: u64) -> Option<Rc<View>> {
    VIEWS.with_borrow(|views| views.get(&id).cloned())
}

unsafe extern "C" fn create(
    bundle: Bytes,
    data: Bytes,
    allowed: Bytes,
    visible: u32,
    out: *mut u64,
) -> i32 {
    // SAFETY: the v1 caller promises the same writable output and input buffers.
    unsafe { create_impl(bundle, data, allowed, visible, None, false, false, out) }
}

unsafe extern "C" fn create_v2(
    bundle: Bytes,
    data: Bytes,
    allowed: Bytes,
    visible: u32,
    options: Bytes,
    out: *mut u64,
) -> i32 {
    // SAFETY: v2 uses the same caller-owned bounded buffer and output contract.
    unsafe {
        create_impl(
            bundle,
            data,
            allowed,
            visible,
            Some(options),
            false,
            false,
            out,
        )
    }
}

/// V3 never lets UI or JS destroy the main owner window implicitly. Mode 2
/// is a separately opted-in hidden evaluation view, not a normal hidden view.
unsafe extern "C" fn create_v3(
    bundle: Bytes,
    data: Bytes,
    allowed: Bytes,
    mode: u32,
    options: Bytes,
    out: *mut u64,
) -> i32 {
    if mode > 2 {
        if !out.is_null() && out.is_aligned() {
            // SAFETY: caller guarantees a valid writable aligned scalar.
            unsafe { *out = 0 };
        }
        return INVALID;
    }
    // SAFETY: same bounded caller-owned inputs as v2.
    unsafe {
        create_impl(
            bundle,
            data,
            allowed,
            u32::from(mode == 1),
            Some(options),
            true,
            mode == 2,
            out,
        )
    }
}

unsafe fn create_impl(
    bundle: Bytes,
    data: Bytes,
    allowed: Bytes,
    visible: u32,
    options: Option<Bytes>,
    owner_managed_close: bool,
    snapshot_allowed: bool,
    out: *mut u64,
) -> i32 {
    guarded(|| {
        if out.is_null() || !out.is_aligned() || visible > 1 {
            return INVALID;
        }
        // SAFETY: valid aligned out pointer and byte slices are caller's contract.
        let inputs = unsafe {
            *out = 0;
            (bundle.text(), data.text(), allowed.text())
        };
        let (Some(bundle), Some(data), Some(allowed)) = inputs else {
            return INVALID;
        };
        let host_options = if let Some(options) = options {
            // Reject the v2-specific bound before forming or copying a slice.
            if options.len as usize > MAX_OPTIONS_BYTES {
                return INVALID;
            }
            // SAFETY: v2 caller guarantees the input range is readable.
            let Some(text) = (unsafe { options.text() }) else {
                return INVALID;
            };
            let Some(parsed) = CreateOptions::parse(&text) else {
                return INVALID;
            };
            Some(parsed)
        } else {
            None
        };
        let Ok(names) = serde_json::from_str::<Vec<String>>(&allowed) else {
            return INVALID;
        };
        if names.len() > 128
            || names
                .iter()
                .any(|n| n.is_empty() || n.len() > 128 || n.contains('\0'))
            || names.iter().collect::<BTreeSet<_>>().len() != names.len()
        {
            return INVALID;
        }
        let path = PathBuf::from(bundle);
        let data = PathBuf::from(data);
        if !path.is_absolute()
            || path.file_name().and_then(|s| s.to_str()) != Some("bundle.nshc")
            || !data.is_absolute()
            || !data.is_dir()
        {
            return INVALID;
        }
        let Some(parent) = path.parent() else {
            return INVALID;
        };
        // SAFETY: contract requires caller-verified local bytecode and assets.
        let Ok(bundle) = (unsafe { crate::Bundle::read_trusted(&path) }) else {
            return BUNDLE_REJECTED;
        };
        let Ok(id) = NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        else {
            return INTERNAL;
        };
        let mut options = crate::AppOptions {
            skip_taskbar: visible == 0,
            notifications: false,
            login_item: false,
            asset_base: Some(crate::AssetBase::Directory(parent.join("assets"))),
            data_dir: Some(data),
            ..Default::default()
        };
        if let Some(host_options) = host_options {
            host_options.apply(&mut options);
        }
        let Ok(app) = crate::AppView::new(None, options) else {
            return INTERNAL;
        };
        app.surface().owner_managed_close.set(owner_managed_close);
        let queue = Arc::new(Mutex::new(Queue::default()));
        for name in names {
            let queue = Arc::clone(&queue);
            app.host().handle(name, move |call| {
                if let Ok(mut queue) = queue.lock() {
                    queue.enqueue(call);
                }
            });
        }
        #[cfg(feature = "desktop-d3d11")]
        d3d11::register(id, &app);
        let state = Rc::new(View {
            app,
            queue,
            owner_managed_close,
            snapshot_allowed,
        });
        VIEWS.with_borrow_mut(|views| views.insert(id, state.clone()));
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            state
                .app
                .load_with_ui_sets(nsh_engine::App::Js(bundle), vec![nsh_base::registry()]);
        }))
        .is_err()
        {
            if close(id) != OK {
                // SAFETY: the caller can retry close with this retained handle.
                unsafe {
                    *out = id;
                }
            }
            return INTERNAL;
        }
        if visible != 0 {
            // SAFETY: hwnd belongs to this view and its current owner thread.
            let _ = unsafe { ShowWindow(state.app.hwnd(), SW_SHOW) };
        }
        // SAFETY: output pointer was checked above and belongs to the caller.
        unsafe {
            *out = id;
        }
        OK
    })
}

unsafe extern "C" fn poll(id: u64, buf: *mut u8, cap: u32, needed: *mut u32) -> i32 {
    guarded(|| {
        if needed.is_null() || !needed.is_aligned() || (buf.is_null() && cap != 0) {
            return INVALID;
        }
        // SAFETY: the caller guarantees this scalar output is writable.
        unsafe {
            *needed = 0;
        }
        let Some(view) = view(id) else {
            return CLOSED;
        };
        let Ok(mut queue) = view.queue.lock() else {
            return INTERNAL;
        };
        if queue.closed || !alive(&view) {
            return CLOSED;
        }
        let Some(front) = queue.waiting.front() else {
            return EMPTY;
        };
        let len = front.wire.len();
        // SAFETY: the caller guarantees this scalar output is writable.
        unsafe {
            *needed = len as u32;
        }
        if (cap as usize) < len {
            return NEED_BUFFER;
        }
        let Ok(Some(request)) = queue.pop_front() else {
            return INTERNAL;
        };
        // SAFETY: caller provides a non-overlapping writable buffer of cap bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(request.wire.as_ptr(), buf, len);
        }
        if let Some(reply) = request.reply {
            queue.pending.insert(request.id, reply);
        }
        OK
    })
}

fn owned_hwnd(view: &View) -> Option<HWND> {
    let hwnd = view.app.hwnd();
    // IsWindow alone accepts a recycled native handle. surface_of verifies
    // the process/thread/class and current WindowData before cloning its Rc.
    if hwnd.0.is_null() || view.app.surface().hwnd() != hwnd {
        return None;
    }
    let actual = crate::window::surface_of(hwnd)?;
    // SAFETY: plain top-level ancestor query on our current window.
    if !Rc::ptr_eq(&actual, view.app.surface()) || unsafe { GetAncestor(hwnd, GA_ROOT) } != hwnd {
        return None;
    }
    Some(hwnd)
}

fn alive(view: &View) -> bool {
    owned_hwnd(view).is_some()
}

// Called only on the main window owner thread, before shell/JS close policy.
// The v3 view is registered before app load or ShowWindow. Unlike an async JS
// close handler this cannot be overridden by later mounted window attributes.
pub(crate) fn host_request_close(surface: &crate::surface::Surface, reason: u32) -> bool {
    if !surface.owner_managed_close.get() {
        return false;
    }
    let state = VIEWS
        .try_with(|views| {
            views
                .try_borrow()
                .ok()?
                .values()
                .find(|v| {
                    v.owner_managed_close
                        && std::ptr::eq(v.app.surface().as_ref(), surface)
                        && v.app.hwnd() == surface.hwnd()
                })
                .cloned()
        })
        .ok()
        .flatten();
    let Some(state) = state else {
        return true;
    };
    // Fail closed: no implicit destruction, including a poisoned queue.
    if let Ok(mut q) = state.queue.lock() {
        q.request_close(reason);
    }
    true
}

unsafe extern "C" fn take_close_request(id: u64, out: *mut u32) -> i32 {
    guarded(|| {
        if out.is_null() || !out.is_aligned() {
            return INVALID;
        }
        // SAFETY: caller guarantees one aligned writable scalar.
        unsafe {
            *out = 0;
        }
        let Some(v) = view(id) else {
            return CLOSED;
        };
        if !v.owner_managed_close {
            return INVALID;
        }
        let Ok(mut q) = v.queue.lock() else {
            return INTERNAL;
        };
        if q.closed || !alive(&v) {
            return CLOSED;
        }
        let Ok(reason) = q.take_close() else {
            return INTERNAL;
        };
        if reason == 0 {
            return EMPTY;
        }
        unsafe {
            *out = reason;
        }
        OK
    })
}

const SNAPSHOT_MAX_BYTES: u32 = 16 * 1024 * 1024;
fn snapshot_layout(w: f32, h: f32) -> Option<(u32, u32, u32, u32)> {
    if !w.is_finite() || !h.is_finite() || w <= 0.0 || h <= 0.0 || w > 4096.0 || h > 4096.0 {
        return None;
    }
    let width = w.round().max(1.0) as u32;
    let height = h.round().max(1.0) as u32;
    let stride = width.checked_mul(4)?;
    let len = stride.checked_mul(height)?;
    (len <= SNAPSHOT_MAX_BYTES).then_some((width, height, stride, len))
}

unsafe extern "C" fn snapshot_hidden_bgra(
    id: u64,
    buf: *mut u8,
    cap: u32,
    needed: *mut u32,
    width: *mut u32,
    height: *mut u32,
    stride: *mut u32,
) -> i32 {
    guarded(|| {
        if [needed, width, height, stride]
            .iter()
            .any(|p| p.is_null() || !p.is_aligned())
            || (buf.is_null() && cap != 0)
        {
            return INVALID;
        }
        // SAFETY: caller guarantees distinct aligned writable scalar outputs and
        // a nonoverlapping writable byte buffer if capacity is nonzero.
        unsafe {
            *needed = 0;
            *width = 0;
            *height = 0;
            *stride = 0;
        }
        let Some(v) = view(id) else {
            return CLOSED;
        };
        if !v.snapshot_allowed
            || SNAPSHOT_ACTIVE.with(Cell::get)
            || crate::render::shared_draw_active()
        {
            return INVALID;
        }
        // A callback during ordinary visible paint must not use readback on
        // another hidden view either: it would reuse the active Gfx context.
        #[cfg(feature = "desktop-d3d11")]
        if d3d11::any_drawing() {
            return INVALID;
        }
        let Ok(q) = v.queue.lock() else {
            return INTERNAL;
        };
        let Some(hwnd) = owned_hwnd(&v) else {
            return CLOSED;
        };
        if q.closed {
            return CLOSED;
        }
        if unsafe { IsWindowVisible(hwnd).as_bool() } {
            return INVALID;
        }
        drop(q);
        let (w, h) = v.app.surface().size();
        let Some((w, h, row, needed_bytes)) = snapshot_layout(w, h) else {
            return INVALID;
        };
        unsafe {
            *needed = needed_bytes;
            *width = w;
            *height = h;
            *stride = row;
        }
        if cap < needed_bytes {
            return NEED_BUFFER;
        }
        // Probe never paints. On real readback, no nested snapshot or message
        // pumping; the D3D callback's borrowed target remains synchronous.
        let Some(_reset) = SnapshotGuard::enter() else {
            return INVALID;
        };
        let Ok(pixels) = crate::render::snapshot(v.app.surface(), 1.0, None) else {
            return INTERNAL;
        };
        if pixels.width != w
            || pixels.height != h
            || pixels.data.len() != needed_bytes as usize
            || owned_hwnd(&v) != Some(hwnd)
            || unsafe { IsWindowVisible(hwnd).as_bool() }
        {
            return INTERNAL;
        }
        // SAFETY: bounded output, actual exact dimensions and distinct caller buffer.
        unsafe {
            std::ptr::copy_nonoverlapping(pixels.data.as_ptr(), buf, needed_bytes as usize);
        }
        OK
    })
}

/// Called on the window's UI thread just before its own WindowData is detached.
/// A view's child/app windows can share a Surface: require exact host HWND and
/// Rc identity, never a foreground search. Old v1 views without a wake need
/// no extra close work here.
pub(crate) fn host_window_destroyed(hwnd: HWND, surface: &Rc<crate::surface::Surface>) {
    let queue = VIEWS
        .try_with(|views| {
            let views = views.try_borrow().ok()?;
            views.values().find_map(|view| {
                (view.app.hwnd() == hwnd && Rc::ptr_eq(view.app.surface(), surface))
                    .then(|| Arc::clone(&view.queue))
            })
        })
        .ok()
        .flatten();
    if let Some(queue) = queue {
        // A poisoned lock still permits retiring this already-destroyed view.
        // No normal operation is allowed to recover a poisoned queue.
        let mut queue = queue.lock().unwrap_or_else(|e| e.into_inner());
        if queue.wake.is_some()
            && let Err(error) = queue.retire()
        {
            log::warn!("Desktop embedding close wake failed: {error}");
        }
    }
}

unsafe extern "C" fn reply(id: u64, request: u64, ok: u32, data: Bytes) -> i32 {
    guarded(|| {
        if ok > 1 || request == 0 {
            return INVALID;
        }
        // SAFETY: caller owns and guarantees the readable input buffer.
        let Some(data) = (unsafe { data.text() }) else {
            return INVALID;
        };
        let Ok(value) = serde_json::from_str::<Value>(&data) else {
            return INVALID;
        };
        let result = if ok == 1 {
            Ok(value)
        } else {
            let Some(error) = value.as_str() else {
                return INVALID;
            };
            Err(error.to_owned())
        };
        let Some(view) = view(id) else {
            return CLOSED;
        };
        let Ok(mut queue) = view.queue.lock() else {
            return INTERNAL;
        };
        if queue.closed || !alive(&view) {
            return CLOSED;
        }
        let Some((reply, sender)) = queue.pending.remove(&request) else {
            return INVALID;
        };
        drop(queue);
        if sender.is_closed() {
            return CLOSED;
        }
        reply.reply(result);
        OK
    })
}

unsafe extern "C" fn event(id: u64, name: Bytes, data: Bytes) -> i32 {
    guarded(|| {
        // SAFETY: caller owns and guarantees both readable input buffers.
        let (Some(name), Some(data)) = (unsafe { (name.text(), data.text()) }) else {
            return INVALID;
        };
        if name.is_empty() || name.len() > 128 || name.contains('\0') {
            return INVALID;
        }
        let Ok(value) = serde_json::from_str::<Value>(&data) else {
            return INVALID;
        };
        let Some(view) = view(id) else {
            return CLOSED;
        };
        let Ok(queue) = view.queue.lock() else {
            return INTERNAL;
        };
        if queue.closed || !alive(&view) {
            return CLOSED;
        }
        drop(queue);
        if view.app.host().send(name, value).is_ok() {
            OK
        } else {
            CLOSED
        }
    })
}

extern "C" fn close(id: u64) -> i32 {
    guarded(|| {
        #[cfg(feature = "desktop-d3d11")]
        if d3d11::is_bound(id) {
            return INVALID;
        }
        let Some(view) = view(id) else {
            return CLOSED;
        };
        let Ok(mut queue) = view.queue.lock() else {
            return INTERNAL;
        };
        if SNAPSHOT_ACTIVE.with(Cell::get) {
            return INVALID;
        }
        if queue.retire().is_err() {
            return INTERNAL;
        }
        drop(queue);
        // SAFETY: only the creator thread can retrieve the view.
        if alive(&view) && (unsafe { DestroyWindow(view.app.hwnd()) }.is_err() || alive(&view)) {
            return INTERNAL;
        }
        VIEWS.with_borrow_mut(|views| views.remove(&id));
        OK
    })
}

#[repr(C)]
pub(crate) struct Table {
    version: u32,
    size: u32,
    create: unsafe extern "C" fn(Bytes, Bytes, Bytes, u32, *mut u64) -> i32,
    poll: unsafe extern "C" fn(u64, *mut u8, u32, *mut u32) -> i32,
    reply: unsafe extern "C" fn(u64, u64, u32, Bytes) -> i32,
    event: unsafe extern "C" fn(u64, Bytes, Bytes) -> i32,
    close: extern "C" fn(u64) -> i32,
}

static TABLE: Table = Table {
    version: 1,
    size: std::mem::size_of::<Table>() as u32,
    create,
    poll,
    reply,
    event,
    close,
};

#[unsafe(no_mangle)]
pub(crate) extern "C" fn nsh_desktop_embed_query_v1(requested: u32) -> *const Table {
    if requested == 1 {
        &TABLE
    } else {
        std::ptr::null()
    }
}

/// A separate table, never cast to or returned from the v1 query.
#[repr(C)]
pub(crate) struct TableV2 {
    version: u32,
    size: u32,
    create: unsafe extern "C" fn(Bytes, Bytes, Bytes, u32, Bytes, *mut u64) -> i32,
    poll: unsafe extern "C" fn(u64, *mut u8, u32, *mut u32) -> i32,
    reply: unsafe extern "C" fn(u64, u64, u32, Bytes) -> i32,
    event: unsafe extern "C" fn(u64, Bytes, Bytes) -> i32,
    close: extern "C" fn(u64) -> i32,
}

static TABLE_V2: TableV2 = TableV2 {
    version: 2,
    size: std::mem::size_of::<TableV2>() as u32,
    create: create_v2,
    poll,
    reply,
    event,
    close,
};

#[unsafe(no_mangle)]
pub(crate) extern "C" fn nsh_desktop_embed_query_v2(requested: u32) -> *const TableV2 {
    if requested == 2 {
        &TABLE_V2
    } else {
        std::ptr::null()
    }
}

/// A third table; all released v1/v2 table layouts and queries are unchanged.
#[repr(C)]
pub(crate) struct TableV3 {
    version: u32,
    size: u32,
    create: unsafe extern "C" fn(Bytes, Bytes, Bytes, u32, Bytes, *mut u64) -> i32,
    poll: unsafe extern "C" fn(u64, *mut u8, u32, *mut u32) -> i32,
    reply: unsafe extern "C" fn(u64, u64, u32, Bytes) -> i32,
    event: unsafe extern "C" fn(u64, Bytes, Bytes) -> i32,
    close: extern "C" fn(u64) -> i32,
    take_close_request: unsafe extern "C" fn(u64, *mut u32) -> i32,
    snapshot_hidden_bgra:
        unsafe extern "C" fn(u64, *mut u8, u32, *mut u32, *mut u32, *mut u32, *mut u32) -> i32,
}
static TABLE_V3: TableV3 = TableV3 {
    version: 3,
    size: std::mem::size_of::<TableV3>() as u32,
    create: create_v3,
    poll,
    reply,
    event,
    close,
    take_close_request,
    snapshot_hidden_bgra,
};
#[unsafe(no_mangle)]
pub(crate) extern "C" fn nsh_desktop_embed_query_v3(requested: u32) -> *const TableV3 {
    if requested == 3 {
        &TABLE_V3
    } else {
        std::ptr::null()
    }
}

#[cfg(test)]
mod v3_tests {
    use super::*;
    #[test]
    fn snapshot_guard_is_owner_thread_wide_and_resets() {
        let first = SnapshotGuard::enter().unwrap();
        assert!(SnapshotGuard::enter().is_none());
        assert!(SNAPSHOT_ACTIVE.with(Cell::get));
        std::thread::spawn(|| {
            let other_thread = SnapshotGuard::enter().unwrap();
            assert!(SnapshotGuard::enter().is_none());
            drop(other_thread);
            assert!(!SNAPSHOT_ACTIVE.with(Cell::get));
        })
        .join()
        .unwrap();
        assert!(SNAPSHOT_ACTIVE.with(Cell::get));
        drop(first);
        assert!(!SNAPSHOT_ACTIVE.with(Cell::get));
        assert!(SnapshotGuard::enter().is_some());
    }
    #[test]
    fn v3_separate_query_and_snapshot_bounds() {
        assert!(nsh_desktop_embed_query_v1(3).is_null());
        assert!(nsh_desktop_embed_query_v2(3).is_null());
        for n in [0, 1, 2, 4] {
            assert!(nsh_desktop_embed_query_v3(n).is_null());
        }
        assert!(std::ptr::eq(nsh_desktop_embed_query_v3(3), &TABLE_V3));
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<TableV3>(), 64);
        assert_eq!(
            snapshot_layout(1920.0, 1080.0),
            Some((1920, 1080, 7680, 8294400))
        );
        assert_eq!(
            snapshot_layout(2048.0, 2048.0),
            Some((2048, 2048, 8192, SNAPSHOT_MAX_BYTES))
        );
        for (w, h) in [
            (4096.0, 4096.0),
            (4097.0, 1.0),
            (0.0, 1.0),
            (f32::NAN, 1.0),
            (1.0, f32::INFINITY),
        ] {
            assert!(snapshot_layout(w, h).is_none());
        }
    }
    #[test]
    fn close_control_coalesces_independent_of_full_queue() {
        let mut q = Queue::default();
        for _ in 0..MAX_QUEUE {
            q.waiting.push_back(Request {
                id: 0,
                wire: vec![],
                reply: None,
            });
        }
        q.request_close(1);
        q.request_close(2);
        assert_eq!(q.take_close().unwrap(), 1);
        assert_eq!(q.take_close().unwrap(), 0);
        assert_eq!(q.waiting.len(), MAX_QUEUE);
        q.request_close(2);
        while q.pop_front().unwrap().is_some() {}
        assert!(q.has_waiting());
        assert_eq!(q.take_close().unwrap(), 2);
        assert!(!q.has_waiting());
        q.request_close(1);
        q.retire().unwrap();
        assert!(!q.has_waiting());
    }
}

#[cfg(test)]
mod options_tests {
    use super::*;

    const VALID: &str = r#"{"appId":"com.example.player","title":"Rillframe","width":1440,"height":900,"appearance":"dark"}"#;

    #[test]
    fn options_apply_only_initial_public_configuration() {
        let inputs = CreateOptions::parse(VALID).unwrap();
        let mut options = crate::AppOptions {
            skip_taskbar: true,
            notifications: false,
            login_item: false,
            ..Default::default()
        };
        inputs.apply(&mut options);
        assert_eq!(options.app_id, "com.example.player");
        assert_eq!(options.title, "Rillframe");
        assert_eq!(options.size, (1440, 900));
        assert_eq!(options.appearance, nsh_core::platform::Appearance::Dark);
        assert!(options.icon.is_none());
        assert!(options.skip_taskbar);
        assert!(!options.notifications && !options.login_item);
    }

    #[test]
    fn invalid_options_rejected_without_creation() {
        for text in [
            "{}".to_owned(),
            VALID.replace("dark", "unknown"),
            VALID.replace("1440", "0"),
            VALID.replace("1440", "16385"),
            VALID.replace("com.example.player", "bad id"),
            VALID.replace("Rillframe", " "),
            VALID.replace("Rillframe", r"bad\u0000title"),
            VALID.replace(r#""width":1440"#, r#""width":1440,"width":100"#),
            VALID.replace(
                r#""appearance":"dark""#,
                r#""appearance":"dark","notifications":true"#,
            ),
            VALID.replace(
                r#""appearance":"dark""#,
                r#""appearance":"dark","iconPath":"relative.ico""#,
            ),
            VALID.replace(
                r#""appearance":"dark""#,
                r#""appearance":"dark","iconPath":null,"iconPath":null"#,
            ),
            VALID.replace(
                r#""appearance":"dark""#,
                r#""appearance":"dark","iconPath":"C:\\invalid\u0000.ico""#,
            ),
            VALID.replace(
                r#""appearance":"dark""#,
                r#""appearance":"dark","iconPath":"\\\\server\\share\\icon.ico""#,
            ),
            VALID.replace(
                r#""appearance":"dark""#,
                r#""appearance":"dark","iconPath":"C:\\invalid.png""#,
            ),
            format!("{}{}", " ".repeat(MAX_OPTIONS_BYTES), VALID),
        ] {
            assert!(
                CreateOptions::parse(&text).is_none(),
                "accepted invalid options: {text}"
            );
        }
    }

    #[test]
    fn v2_invalid_options_leave_no_retired_handle() {
        fn bytes(text: &str) -> Bytes {
            Bytes {
                ptr: text.as_ptr(),
                len: text.len() as u32,
            }
        }
        let mut out = u64::MAX;
        let before = VIEWS.with_borrow(|views| views.len());
        // SAFETY: all string buffers and out are live for this call. Invalid
        // options must be rejected before bundle resolution or window creation.
        let rc = unsafe {
            create_v2(
                bytes("unused/bundle.nshc"),
                bytes("unused"),
                bytes("[]"),
                0,
                bytes(r#"{"appId":"invalid"}"#),
                &mut out,
            )
        };
        assert_eq!(rc, INVALID);
        assert_eq!(out, 0);
        assert_eq!(VIEWS.with_borrow(|views| views.len()), before);
    }

    #[test]
    fn v2_invalid_option_buffers_rejected_before_read_or_create() {
        fn bytes(raw: &[u8]) -> Bytes {
            Bytes {
                ptr: raw.as_ptr(),
                len: raw.len() as u32,
            }
        }
        let before = VIEWS.with_borrow(|views| views.len());
        for options in [
            // This intentionally unreadable address must never be dereferenced:
            // the length exceeds the documented v2-specific pre-read bound.
            Bytes {
                ptr: std::ptr::dangling(),
                len: MAX_OPTIONS_BYTES as u32 + 1,
            },
            Bytes {
                ptr: std::ptr::null(),
                len: 1,
            },
            bytes(&[0xff, 0xfe]),
            bytes(b""),
        ] {
            let mut out = u64::MAX;
            // SAFETY: all valid inputs and out are live. Invalid option ranges
            // are deliberately outside the accepted length/pointer contract;
            // the cases above must be rejected without any invalid dereference.
            let rc = unsafe {
                create_v2(
                    bytes(b"unused/bundle.nshc"),
                    bytes(b"unused"),
                    bytes(b"[]"),
                    0,
                    options,
                    &mut out,
                )
            };
            assert_eq!(rc, INVALID);
            assert_eq!(out, 0);
            assert_eq!(VIEWS.with_borrow(|views| views.len()), before);
        }
        // A full-size readable buffer of otherwise valid JSON is accepted.
        let padded = format!("{VALID}{}", " ".repeat(MAX_OPTIONS_BYTES - VALID.len()));
        assert_eq!(padded.len(), MAX_OPTIONS_BYTES);
        assert!(CreateOptions::parse(&padded).is_some());
    }

    #[test]
    fn version_queries_keep_v1_and_v2_separate() {
        assert!(std::ptr::eq(nsh_desktop_embed_query_v1(1), &TABLE));
        assert!(nsh_desktop_embed_query_v1(2).is_null());
        assert!(std::ptr::eq(nsh_desktop_embed_query_v2(2), &TABLE_V2));
        assert!(nsh_desktop_embed_query_v2(1).is_null());
        assert_eq!(TABLE.version, 1);
        assert_eq!(TABLE_V2.version, 2);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<Table>(), 48);
            assert_eq!(std::mem::size_of::<TableV2>(), 48);
        }
    }
}
