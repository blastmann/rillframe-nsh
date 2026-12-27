//! Optional Windows D3D11 target leases for the generic desktop host.
use super::{CLOSED, INTERNAL, INVALID, OK, alive, guarded, view};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    ffi::c_void,
    rc::Rc,
};
use windows::{
    Win32::Graphics::{
        Direct2D::{
            Common::{D2D1_ALPHA_MODE_IGNORE, D2D1_PIXEL_FORMAT},
            D2D1_BITMAP_OPTIONS_NONE, D2D1_BITMAP_PROPERTIES1, D2D1_INTERPOLATION_MODE_LINEAR,
            ID2D1DeviceContext,
        },
        Direct3D11::{
            D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE, D3D11_TEXTURE2D_DESC,
            D3D11_USAGE_DEFAULT, ID3D11Device,
        },
        Dxgi::{
            Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC},
            IDXGISurface,
        },
    },
    core::Interface,
};

type Draw =
    extern "C" fn(usize, u64, u64, u64, u64, u64, u32, u32, *mut c_void, *mut c_void) -> i32;
struct Binding {
    view_id: u64,
    source: Cell<u64>,
    binding: u64,
    cookie: usize,
    draw: Draw,
    active: Cell<bool>,
    drawing: Cell<bool>,
    token: Cell<u64>,
    device_lease_allowed: bool,
    active_draw: Cell<Option<(u64, u64)>>,
    device_lease: RefCell<Option<DeviceLease>>,
}
thread_local! {
    static BINDINGS: RefCell<BTreeMap<u64,Rc<Binding>>> = const { RefCell::new(BTreeMap::new()) };
}

// Called by v3 evaluation before accessing the UI thread's shared Gfx.
// A borrow failure must refuse readback, never permit nested drawing.
pub(super) fn any_drawing() -> bool {
    BINDINGS.with(|bindings| {
        bindings
            .try_borrow()
            .map_or(true, |map| map.values().any(|b| b.drawing.get()))
    })
}

pub(super) fn is_bound(id: u64) -> bool {
    BINDINGS.with_borrow(|bindings| bindings.get(&id).is_some_and(|b| b.active.get()))
}

struct DeviceLease {
    ticket: u64,
    generation: u64,
    retiring: Option<u64>,
    _device: ID3D11Device,
}

struct Component(u64);
impl crate::native::NativeComponent for Component {
    fn set_prop(&mut self, _name: &str, _value: Option<&serde_json::Value>) {}
    fn draw(&self, dc: &ID2D1DeviceContext, (w, h): (f32, f32)) {
        let Some(state) = binding(self.0) else { return };
        if !state.active.get() || state.drawing.replace(true) {
            return;
        }
        struct Done<'a>(&'a Cell<bool>);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _done = Done(&state.drawing);
        if !(1.0..=4096.0).contains(&w)
            || !(1.0..=4096.0).contains(&h)
            || w.ceil() * h.ceil() > 8_847_360.0
        {
            return;
        }
        let Ok(gfx) = crate::gfx::get() else { return };
        if gfx.dc.as_raw() != dc.as_raw() {
            return;
        }
        let generation = crate::gfx::generation();
        if state
            .device_lease
            .borrow()
            .as_ref()
            .is_some_and(|lease| lease.retiring.is_some() || lease.generation != generation)
        {
            return;
        }
        let Some(token) = state.token.get().checked_add(1) else {
            return;
        };
        state.token.set(token);
        let desc = D3D11_TEXTURE2D_DESC {
            Width: w.ceil() as u32,
            Height: h.ceil() as u32,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        // SAFETY: callback borrows the exact live same-device interfaces. The
        // target's COM reference never leaves NSH and is not cached by app.
        unsafe {
            let mut t = None;
            if gfx.d3d.CreateTexture2D(&desc, None, Some(&mut t)).is_err() {
                return;
            }
            let Some(texture) = t else { return };
            let Ok(device) = texture.GetDevice() else {
                return;
            };
            if device.as_raw() != gfx.d3d.as_raw() {
                return;
            }
            state.active_draw.set(Some((generation, token)));
            let result = (state.draw)(
                state.cookie,
                state.view_id,
                state.binding,
                generation,
                state.source.get(),
                token,
                desc.Width,
                desc.Height,
                device.as_raw(),
                texture.as_raw(),
            );
            state.active_draw.set(None);
            if crate::gfx::generation() != generation {
                return;
            }
            if let Ok(immediate) = device.GetImmediateContext() {
                immediate.ClearState();
            }
            if result != 0 || !state.active.get() {
                return;
            }
            let Ok(surface) = texture.cast::<IDXGISurface>() else {
                return;
            };
            let Ok(bitmap) = dc.CreateBitmapFromDxgiSurface(
                &surface,
                Some(&D2D1_BITMAP_PROPERTIES1 {
                    pixelFormat: D2D1_PIXEL_FORMAT {
                        format: DXGI_FORMAT_B8G8R8A8_UNORM,
                        alphaMode: D2D1_ALPHA_MODE_IGNORE,
                    },
                    dpiX: 96.0,
                    dpiY: 96.0,
                    bitmapOptions: D2D1_BITMAP_OPTIONS_NONE,
                    colorContext: std::mem::ManuallyDrop::new(None),
                }),
            ) else {
                return;
            };
            dc.DrawBitmap(
                &bitmap,
                Some(&crate::render::rect_f(0.0, 0.0, w, h)),
                1.0,
                D2D1_INTERPOLATION_MODE_LINEAR,
                None,
                None,
            );
        }
    }
}

fn binding(id: u64) -> Option<Rc<Binding>> {
    BINDINGS.with_borrow(|map| map.get(&id).cloned())
}

static NEXT_BINDING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub(super) fn register(id: u64, app: &crate::AppView) {
    app.register_component(
        "nsh.desktop.d3d11-target",
        Rc::new(move |_| Box::new(Component(id))),
    );
}

fn exact(id: u64, expected: u64) -> Option<Rc<Binding>> {
    let view = view(id)?;
    if !alive(&view) {
        return None;
    }
    binding(id).filter(|b| b.binding == expected && b.active.get())
}

unsafe fn attach_inner(
    id: u64,
    source: u64,
    cookie: usize,
    callback: Option<Draw>,
    out: *mut u64,
    device_lease_allowed: bool,
) -> i32 {
    use std::sync::atomic::Ordering::Relaxed;
    guarded(|| {
        if out.is_null() || !out.is_aligned() {
            return INVALID;
        }
        // SAFETY: aligned output storage provided by the caller.
        unsafe {
            *out = 0;
        }
        let Some(owner) = view(id) else {
            return CLOSED;
        };
        if !alive(&owner) {
            return CLOSED;
        }
        let Some(draw) = callback else {
            return INVALID;
        };
        if source == 0 || has_binding(id) {
            return INVALID;
        }
        let Ok(binding) = NEXT_BINDING.try_update(Relaxed, Relaxed, |n| n.checked_add(1)) else {
            return INTERNAL;
        };
        BINDINGS.with_borrow_mut(|map| {
            map.insert(
                id,
                Rc::new(Binding {
                    view_id: id,
                    source: Cell::new(source),
                    binding,
                    cookie,
                    draw,
                    active: Cell::new(true),
                    drawing: Cell::new(false),
                    token: Cell::new(0),
                    device_lease_allowed,
                    active_draw: Cell::new(None),
                    device_lease: RefCell::new(None),
                }),
            )
        });
        // SAFETY: contract as above.
        unsafe {
            *out = binding;
        }
        OK
    })
}

/// Includes an unretired lease for a window the user already closed, so the
/// caller must still explicitly revoke before freeing its callback state.
fn has_binding(id: u64) -> bool {
    BINDINGS.with_borrow(|map| map.contains_key(&id))
}

extern "C" fn advance_source(id: u64, token: u64, expected: u64, next: u64) -> i32 {
    guarded(|| {
        let Some(state) = exact(id, token) else {
            return CLOSED;
        };
        if state.drawing.get()
            || state.device_lease.borrow().is_some()
            || expected != state.source.get()
            || next <= expected
        {
            return INVALID;
        }
        state.source.set(next);
        OK
    })
}

extern "C" fn request_frame(id: u64, token: u64, source: u64) -> i32 {
    use windows::Win32::Graphics::Gdi::InvalidateRect;
    guarded(|| {
        let Some(state) = exact(id, token) else {
            return CLOSED;
        };
        if state.drawing.get()
            || state.source.get() != source
            || state.device_lease.borrow().as_ref().is_some_and(|lease| {
                lease.retiring.is_some() || lease.generation != crate::gfx::generation()
            })
        {
            return INVALID;
        }
        let Some(owner) = view(id) else {
            return CLOSED;
        };
        // SAFETY: only the owner thread accesses a live owned window here.
        if unsafe { InvalidateRect(Some(owner.app.hwnd()), None, false).as_bool() } {
            OK
        } else {
            INTERNAL
        }
    })
}

extern "C" fn revoke(id: u64, token: u64) -> i32 {
    guarded(|| {
        // Revocation must work after a window is destroyed by the user.
        let Some(state) = binding(id).filter(|b| b.binding == token) else {
            return CLOSED;
        };
        if state.drawing.get() || state.device_lease.borrow().is_some() {
            return INVALID;
        }
        state.active.set(false);
        BINDINGS.with_borrow_mut(|map| map.remove(&id));
        OK
    })
}

#[repr(C)]
pub(crate) struct Table {
    version: u32,
    size: u32,
    attach: unsafe extern "C" fn(u64, u64, usize, Option<Draw>, *mut u64) -> i32,
    advance_source: extern "C" fn(u64, u64, u64, u64) -> i32,
    request_frame: extern "C" fn(u64, u64, u64) -> i32,
    revoke: extern "C" fn(u64, u64) -> i32,
}

static TABLE: Table = Table {
    version: 1,
    size: std::mem::size_of::<Table>() as u32,
    attach,
    advance_source,
    request_frame,
    revoke,
};

#[unsafe(no_mangle)]
pub(crate) extern "C" fn nsh_windows_d3d11_target_query_v1(version: u32) -> *const Table {
    if version == 1 {
        &TABLE
    } else {
        std::ptr::null()
    }
}
unsafe extern "C" fn attach(
    id: u64,
    source: u64,
    cookie: usize,
    callback: Option<Draw>,
    out: *mut u64,
) -> i32 {
    // SAFETY: forwarding the caller's ABI obligations unchanged.
    unsafe { attach_inner(id, source, cookie, callback, out, false) }
}

unsafe extern "C" fn attach_v2(
    id: u64,
    source: u64,
    cookie: usize,
    callback: Option<Draw>,
    out: *mut u64,
) -> i32 {
    // SAFETY: forwarding the caller's ABI obligations unchanged.
    unsafe { attach_inner(id, source, cookie, callback, out, true) }
}

static NEXT_LEASE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn lease_nonce() -> Option<u64> {
    use std::sync::atomic::Ordering::Relaxed;
    NEXT_LEASE
        .try_update(Relaxed, Relaxed, |n| n.checked_add(1))
        .ok()
}

unsafe extern "C" fn acquire_device(
    id: u64,
    bound: u64,
    generation: u64,
    sequence: u64,
    out_lease: *mut u64,
    out_device: *mut *mut c_void,
) -> i32 {
    guarded(|| {
        if out_lease.is_null()
            || !out_lease.is_aligned()
            || out_device.is_null()
            || !out_device.is_aligned()
            || out_lease.addr() == out_device.addr()
        {
            return INVALID;
        }
        // SAFETY: the ABI requires distinct writable aligned scalar outputs.
        unsafe {
            *out_lease = 0;
            *out_device = std::ptr::null_mut();
        }
        let Some(state) = exact(id, bound) else {
            return CLOSED;
        };
        if !state.device_lease_allowed
            || !state.drawing.get()
            || state.active_draw.get() != Some((generation, sequence))
            || crate::gfx::generation() != generation
            || state.device_lease.borrow().is_some()
        {
            return INVALID;
        }
        let Ok(gfx) = crate::gfx::get() else {
            return INTERNAL;
        };
        let Some(ticket) = lease_nonce() else {
            return INTERNAL;
        };
        let device = gfx.d3d.clone();
        let pointer = device.as_raw();
        *state.device_lease.borrow_mut() = Some(DeviceLease {
            ticket,
            generation,
            _device: device,
            retiring: None,
        });
        // SAFETY: validated outputs; the engine retains its own COM reference.
        unsafe {
            *out_lease = ticket;
            *out_device = pointer;
        }
        OK
    })
}

unsafe extern "C" fn begin_device_retire(id: u64, bound: u64, lease: u64, out: *mut u64) -> i32 {
    guarded(|| {
        if out.is_null() || !out.is_aligned() {
            return INVALID;
        }
        // SAFETY: validated writable aligned scalar output.
        unsafe {
            *out = 0;
        }
        let Some(state) = binding(id).filter(|state| state.binding == bound) else {
            return CLOSED;
        };
        if state.drawing.get() {
            return INVALID;
        }
        let mut slot = state.device_lease.borrow_mut();
        let Some(device) = slot.as_mut().filter(|device| device.ticket == lease) else {
            return INVALID;
        };
        if device.retiring.is_some() {
            return INVALID;
        }
        let Some(ack) = lease_nonce() else {
            return INTERNAL;
        };
        device.retiring = Some(ack);
        // SAFETY: validated above.
        unsafe {
            *out = ack;
        }
        OK
    })
}

extern "C" fn finish_device_retire(id: u64, bound: u64, lease: u64, acknowledgement: u64) -> i32 {
    guarded(|| {
        let Some(state) = binding(id).filter(|state| state.binding == bound) else {
            return CLOSED;
        };
        if state.drawing.get() || acknowledgement == 0 {
            return INVALID;
        }
        let mut slot = state.device_lease.borrow_mut();
        if !slot.as_ref().is_some_and(|device| {
            device.ticket == lease && device.retiring == Some(acknowledgement)
        }) {
            return INVALID;
        }
        // This proves the ordered ticket, not that trusted foreign code has
        // joined its workers. Completion is the caller's explicit assertion.
        let device = slot.take();
        drop(slot);
        drop(device);
        OK
    })
}

#[repr(C)]
pub(crate) struct TableV2 {
    common: Table,
    acquire_device: unsafe extern "C" fn(u64, u64, u64, u64, *mut u64, *mut *mut c_void) -> i32,
    begin_device_retire: unsafe extern "C" fn(u64, u64, u64, *mut u64) -> i32,
    finish_device_retire: extern "C" fn(u64, u64, u64, u64) -> i32,
}

static TABLE_V2: TableV2 = TableV2 {
    common: Table {
        version: 2,
        size: std::mem::size_of::<TableV2>() as u32,
        attach: attach_v2,
        advance_source,
        request_frame,
        revoke,
    },
    acquire_device,
    begin_device_retire,
    finish_device_retire,
};

#[unsafe(no_mangle)]
pub(crate) extern "C" fn nsh_windows_d3d11_target_query_v2(version: u32) -> *const TableV2 {
    if version == 2 {
        &TABLE_V2
    } else {
        std::ptr::null()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::RefCell,
        time::{Duration, Instant},
    };
    use windows::Win32::{
        Graphics::Direct3D11::{ID3D11Device, ID3D11Texture2D},
        UI::WindowsAndMessaging::{DispatchMessageW, MSG, PM_REMOVE, PeekMessageW},
    };

    #[derive(Default)]
    struct Seen {
        callback: u32,
        generation: u64,
        token: u64,
        expected: u64,
        valid: bool,
        want_device: bool,
        lease: u64,
        retained: Option<ID3D11Device>,
        cross_view: u64,
        cross_refused: bool,
    }
    thread_local! { static SEEN: RefCell<Seen> = RefCell::new(Seen::default()); }

    extern "C" fn paint(
        _state: usize,
        id: u64,
        binding: u64,
        generation: u64,
        source: u64,
        token: u64,
        width: u32,
        height: u32,
        device: *mut c_void,
        texture: *mut c_void,
    ) -> i32 {
        // SAFETY: these are scoped active D3D11 borrows from this ABI's callback.
        let (Some(device), Some(texture)) = (unsafe {
            (
                ID3D11Device::from_raw_borrowed(&device),
                ID3D11Texture2D::from_raw_borrowed(&texture),
            )
        }) else {
            return 1;
        };
        let Ok(actual) = (unsafe { texture.GetDevice() }) else {
            return 1;
        };
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: the texture remains borrowed through the callback.
        unsafe {
            texture.GetDesc(&mut desc);
        }
        let reentrant = revoke(id, binding) == INVALID && super::super::close(id) == INVALID;
        let cross_view = SEEN.with_borrow(|seen| seen.cross_view);
        if cross_view != 0 {
            let (mut needed, mut w, mut h, mut stride) = (1, 1, 1, 1);
            // This is a real D3D callback inside the ordinary shared draw, not
            // a nested snapshot call. The other view is a valid hidden mode 2.
            let result = unsafe {
                super::super::snapshot_hidden_bgra(
                    cross_view,
                    std::ptr::null_mut(),
                    0,
                    &mut needed,
                    &mut w,
                    &mut h,
                    &mut stride,
                )
            };
            let refused = crate::render::shared_draw_active()
                && result == INVALID
                && (needed, w, h, stride) == (0, 0, 0, 0);
            SEEN.with_borrow_mut(|seen| seen.cross_refused = refused);
            if !refused {
                return INVALID;
            }
        }
        let valid = SEEN.with_borrow_mut(|seen| {
            seen.valid = actual.as_raw() == device.as_raw()
                && width == desc.Width
                && height == desc.Height
                && generation != 0
                && source == seen.expected
                && token > seen.token
                && reentrant;
            seen.token = token;
            seen.generation = generation;
            seen.callback += 1;
            seen.valid
        });
        let want = SEEN.with_borrow(|seen| seen.want_device && seen.lease == 0);
        if want {
            let mut lease = 0;
            let mut owned = std::ptr::null_mut();
            // SAFETY: synchronous exact callback and valid scalar storage.
            if unsafe { acquire_device(id, binding, generation, token + 1, &mut lease, &mut owned) }
                != INVALID
                || unsafe { acquire_device(id, binding, generation, token, &mut lease, &mut owned) }
                    != OK
                || owned != device.as_raw()
                || lease == 0
            {
                return 1;
            }
            let mut out = 0;
            let mut wrong = std::ptr::null_mut();
            // SAFETY: valid scalar output; reject another lease while one is active.
            if unsafe { acquire_device(id, binding, generation, token, &mut out, &mut wrong) }
                != INVALID
            {
                return 1;
            }
            // SAFETY: v2 grants an explicit device lifetime. Test an app-owned
            // AddRef without retaining the callback texture or its context.
            let Some(held) = (unsafe { ID3D11Device::from_raw_borrowed(&owned) }) else {
                return 1;
            };
            SEEN.with_borrow_mut(|seen| {
                seen.lease = lease;
                seen.retained = Some(held.clone());
            });
        }
        if !valid {
            return 1;
        }
        // SAFETY: create a short-lived render view of the same borrowed texture,
        // draw immediately and relinquish all state before returning.
        unsafe {
            let mut render = None;
            if device
                .CreateRenderTargetView(texture, None, Some(&mut render))
                .is_err()
            {
                return 1;
            }
            let Some(render) = render else {
                return 1;
            };
            let Ok(immediate) = device.GetImmediateContext() else {
                return 1;
            };
            immediate.ClearRenderTargetView(&render, &[0.2, 0.9, 0.4, 1.0]);
        }
        0
    }

    fn pump(id: u64, until: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !until() && Instant::now() < deadline {
            let mut msg = MSG::default();
            // SAFETY: only the hidden fixture's owner thread is pumped.
            while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() } {
                unsafe {
                    DispatchMessageW(&msg);
                }
            }
            let app = view(id).expect("hidden app");
            let _ = app.app.d3d11_test_snapshot();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            until(),
            "hidden D3D11 native component callback not reached"
        );
    }

    #[test]
    #[ignore = "requires a trusted synthetic bytecode bundle and Windows D3D11"]
    fn d3d_owner_lease() {
        use super::super::{Bytes, close, create};
        let bundle =
            std::env::var("NSH_D3D11_FIXTURE_BUNDLE").expect("set trusted synthetic fixture path");
        let data = std::env::var("NSH_D3D11_FIXTURE_DATA").expect("set isolated data directory");
        let bytes = |s: &str| Bytes {
            ptr: s.as_ptr(),
            len: s.len() as u32,
        };
        // A separately opted-in hidden evaluation view must be unavailable
        // from the first view's real D3D callback/ordinary shared render pass.
        let evaluation_data = std::path::Path::new(&data).join("v3-cross-view-eval");
        std::fs::create_dir(&evaluation_data).expect("new synthetic evaluation data");
        let evaluation_data = evaluation_data.to_str().unwrap();
        let options = r#"{"appId":"com.example.snapshot","title":"Synthetic","width":192,"height":128,"appearance":"dark"}"#;
        let mut evaluation = 0;
        assert_eq!(
            unsafe {
                super::super::create_v3(
                    bytes(&bundle),
                    bytes(evaluation_data),
                    bytes("[]"),
                    2,
                    bytes(options),
                    &mut evaluation,
                )
            },
            OK
        );
        let (mut needed, mut w, mut h, mut stride) = (0, 0, 0, 0);
        pump(evaluation, || {
            let (mut n, mut w, mut h, mut row) = (0, 0, 0, 0);
            (unsafe {
                super::super::snapshot_hidden_bgra(
                    evaluation,
                    std::ptr::null_mut(),
                    0,
                    &mut n,
                    &mut w,
                    &mut h,
                    &mut row,
                )
            }) == super::super::NEED_BUFFER
        });
        assert_eq!(
            unsafe {
                super::super::snapshot_hidden_bgra(
                    evaluation,
                    std::ptr::null_mut(),
                    0,
                    &mut needed,
                    &mut w,
                    &mut h,
                    &mut stride,
                )
            },
            super::super::NEED_BUFFER
        );
        assert_eq!(needed, stride * h);
        let mut buffer = vec![0; needed as usize];
        assert_eq!(
            unsafe {
                super::super::snapshot_hidden_bgra(
                    evaluation,
                    buffer.as_mut_ptr(),
                    needed,
                    &mut needed,
                    &mut w,
                    &mut h,
                    &mut stride,
                )
            },
            OK
        );
        SEEN.with_borrow_mut(|seen| seen.cross_view = evaluation);
        let mut id = 0;
        // SAFETY: all caller buffers and scalar outputs live through the calls.
        assert_eq!(
            unsafe { create(bytes(&bundle), bytes(&data), bytes("[]"), 0, &mut id) },
            OK
        );
        let mut bound = 0;
        assert_eq!(unsafe { attach(id, 1, 0, Some(paint), &mut bound) }, OK);
        assert_eq!(close(id), INVALID);
        let wrong = std::thread::spawn(move || (revoke(id, bound), request_frame(id, bound, 1)))
            .join()
            .unwrap();
        assert_eq!(wrong, (CLOSED, CLOSED));
        SEEN.with_borrow_mut(|seen| seen.expected = 1);
        pump(id, || {
            SEEN.with_borrow(|seen| seen.callback > 0 && seen.valid)
        });
        assert!(SEEN.with_borrow(|seen| seen.cross_refused));
        let pixels = view(id)
            .unwrap()
            .app
            .d3d11_test_snapshot()
            .expect("fixture output");
        assert!(
            pixels
                .data
                .chunks_exact(4)
                .filter(|p| p[0].abs_diff(102) <= 4
                    && p[1].abs_diff(230) <= 4
                    && p[2].abs_diff(51) <= 4)
                .take(100)
                .count()
                == 100,
            "expected D3D paint pixels in the same hidden view"
        );
        let previous = SEEN.with_borrow(|seen| seen.callback);
        assert_eq!(advance_source(id, bound, 1, 2), OK);
        assert_eq!(advance_source(id, bound, 1, 3), INVALID);
        assert_eq!(request_frame(id, bound, 1), INVALID);
        SEEN.with_borrow_mut(|seen| seen.expected = 2);
        pump(id, || {
            SEEN.with_borrow(|seen| seen.callback > previous && seen.valid)
        });
        assert_eq!(revoke(id, bound), OK);
        assert_eq!(revoke(id, bound), CLOSED);
        let previous = SEEN.with_borrow(|seen| seen.callback);
        let _ = view(id).unwrap().app.d3d11_test_snapshot();
        assert_eq!(SEEN.with_borrow(|seen| seen.callback), previous);
        assert_eq!(close(id), OK);
        assert_eq!(request_frame(id, bound, 2), CLOSED);
        assert_eq!(close(evaluation), OK);
        SEEN.with_borrow_mut(|seen| {
            *seen = Seen {
                expected: 1,
                want_device: true,
                ..Seen::default()
            }
        });
        let mut id = 0;
        assert_eq!(
            unsafe { create(bytes(&bundle), bytes(&data), bytes("[]"), 0, &mut id) },
            OK
        );
        let mut bound = 0;
        assert_eq!(unsafe { attach_v2(id, 1, 0, Some(paint), &mut bound) }, OK);
        pump(id, || SEEN.with_borrow(|seen| seen.lease > 0 && seen.valid));
        let lease = SEEN.with_borrow(|seen| seen.lease);
        assert!(SEEN.with_borrow(|seen| seen.retained.is_some()));
        assert_eq!(revoke(id, bound), INVALID);
        assert_eq!(advance_source(id, bound, 1, 2), INVALID);
        assert_eq!(close(id), INVALID);
        assert_eq!(
            std::thread::spawn(move || finish_device_retire(id, bound, lease, 1))
                .join()
                .unwrap(),
            CLOSED
        );
        let mut receipt = 0;
        assert_eq!(
            unsafe { begin_device_retire(id, bound, lease, &mut receipt) },
            OK
        );
        assert_eq!(request_frame(id, bound, 1), INVALID);
        let mut wrong = 0;
        assert_eq!(
            unsafe { begin_device_retire(id, bound, lease, &mut wrong) },
            INVALID
        );
        assert_eq!(finish_device_retire(id, bound, lease, receipt + 1), INVALID);
        let previous = SEEN.with_borrow(|seen| seen.callback);
        let _ = view(id).unwrap().app.d3d11_test_snapshot();
        assert_eq!(SEEN.with_borrow(|seen| seen.callback), previous);
        // The trusted fixture releases its derived COM reference before ACK.
        SEEN.with_borrow_mut(|seen| {
            seen.retained.take();
        });
        assert_eq!(finish_device_retire(id, bound, lease, receipt), OK);
        assert_eq!(finish_device_retire(id, bound, lease, receipt), INVALID);
        assert_eq!(advance_source(id, bound, 1, 2), OK);
        assert_eq!(revoke(id, bound), OK);
        assert_eq!(close(id), OK);
    }
}
