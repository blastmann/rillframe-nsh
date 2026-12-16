//! Opt-in GTK adapter for the common desktop ABI. No app code or foreign callbacks.
use nsh_engine::{HostCall, HostReply, HostSender};
use serde_json::Value;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use gtk4::{self as gtk, prelude::*};

const OK: i32 = 0;
const INVALID: i32 = 1;
const BUNDLE_REJECTED: i32 = 2;
const INTERNAL: i32 = 3;
const EMPTY: i32 = 4;
const NEED_BUFFER: i32 = 5;
const CLOSED: i32 = 6;
const MAX_BYTES: usize = 256 * 1024;
const MAX_QUEUE: usize = 64;
const MAX_BUNDLE: u64 = 64 * 1024 * 1024;
const MAX_METADATA: u64 = 1024 * 1024;

fn regular_local(path: &std::path::Path, max: u64) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0 && m.len() <= max)
        && std::fs::canonicalize(path).is_ok_and(|canonical| canonical == path)
}

fn local_directory(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
        && std::fs::canonicalize(path).is_ok_and(|canonical| canonical == path)
}

fn optional_local(path: &std::path::Path, present_ok: impl FnOnce(&std::path::Path) -> bool) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => present_ok(path),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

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

struct Request {
    id: u64,
    wire: Vec<u8>,
    reply: Option<(HostReply, HostSender)>,
}

#[derive(Default)]
struct Queue {
    closed: bool,
    waiting: VecDeque<Request>,
    pending: BTreeMap<u64, (HostReply, HostSender)>,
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
        // Keep the same field order and bounded stream as the candidate
        // Windows ABI, without adding a direct serde dependency to GTK.
        let mut wire = Bounded(Vec::new());
        let encode = || -> std::io::Result<()> {
            use std::io::Write as _;
            wire.write_all(b"{\"id\":")?;
            serde_json::to_writer(&mut wire, &id)?;
            wire.write_all(b",\"name\":")?;
            serde_json::to_writer(&mut wire, call.name())?;
            wire.write_all(b",\"data\":")?;
            serde_json::to_writer(&mut wire, call.data())?;
            wire.write_all(b",\"post\":")?;
            serde_json::to_writer(&mut wire, &post)?;
            wire.write_all(b"}")
        };
        let mut encode = encode;
        if encode().is_err() {
            call.reject("Desktop embedding request too large");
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

    fn retire(&mut self) {
        self.closed = true;
        // HostCall drop fails unanswered calls on their originating engine.
        self.waiting.clear();
        self.pending.clear();
    }
}

struct View {
    app: Rc<crate::AppView>,
    window: gtk::Window,
    queue: Arc<Mutex<Queue>>,
}

thread_local! {
    static VIEWS: RefCell<BTreeMap<u64, Rc<View>>> = const { RefCell::new(BTreeMap::new()) };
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
            || !local_directory(&data)
        {
            return INVALID;
        }
        let Some(parent) = path.parent() else {
            return INVALID;
        };
        // The native caller has already verified and staged the locked complete
        // input set into a private directory. Reject redirected paths and cap the
        // known resources this adapter opens. These checks are not bytecode signing.
        if !local_directory(parent)
            || !regular_local(&path, MAX_BUNDLE)
            || !regular_local(&parent.join("capabilities.json"), MAX_METADATA)
            || !regular_local(&parent.join("app.json"), MAX_METADATA)
            || !optional_local(&parent.join("bundle.js.map"), |f| regular_local(f, 16 * MAX_METADATA))
            || !optional_local(&parent.join("assets"), local_directory)
        {
            return BUNDLE_REJECTED;
        }
        // SAFETY: The desktop ABI only accepts caller-verified trusted staging,
        // never arbitrary untrusted bytecode. All directory entries are immutable
        // to untrusted code for the lifetime of this AppView by caller contract.
        let Ok(bundle) = (unsafe { crate::Bundle::read_trusted(&path) }) else {
            return BUNDLE_REJECTED;
        };
        if (gtk::is_initialized() && !gtk::is_initialized_main_thread()) || gtk::init().is_err() {
            return INTERNAL;
        }
        let Ok(id) = NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        else {
            return INTERNAL;
        };
        // The caller pumps GTK on the creator thread; do not register app-global
        // notifications, login items or a default app profile from this library.
        crate::set_ui_sets(vec![nsh_base::registry()]);
        let options = crate::AppOptions {
            app_id: bundle.app_id.clone().unwrap_or_else(|| "dev.nsh.embedded".to_owned()),
            notifications: false,
            login_item: false,
            asset_base: Some(crate::AssetBase::Directory(parent.join("assets"))),
            data_dir: Some(data),
            ..Default::default()
        };
        let window = gtk::Window::builder().default_width(960).default_height(640).build();
        let app = crate::AppView::new(options);
        window.set_child(Some(&app.widget()));
        window.connect_close_request(move |_| {
            let _ = close(id);
            gtk::glib::Propagation::Stop
        });
        let queue = Arc::new(Mutex::new(Queue::default()));
        for name in names {
            let queue = Arc::clone(&queue);
            app.host().handle(name, move |call| {
                if let Ok(mut queue) = queue.lock() {
                    queue.enqueue(call);
                }
            });
        }
        let state = Rc::new(View { app, window, queue });
        VIEWS.with_borrow_mut(|views| views.insert(id, state.clone()));
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            state.app.load(nsh_engine::App::Js(bundle));
            if visible != 0 { state.window.present(); }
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
        let Some(request) = queue.waiting.pop_front() else {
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

fn alive(view: &View) -> bool {
    // Only the view owner can access this widget. Hidden and visible are
    // both live while the owned view remains attached to its GTK window.
    view.window.child().is_some()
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
        let Some(view) = view(id) else {
            return CLOSED;
        };
        let Ok(mut queue) = view.queue.lock() else {
            return INTERNAL;
        };
        queue.retire();
        drop(queue);
        // AppView stops the engine and joins its worker before returning.
        // If cleanup panics, retain the retired handle for a close retry.
        view.app.stop();
        view.window.set_child(None::<&gtk::Widget>);
        view.window.destroy();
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
