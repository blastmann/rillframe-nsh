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
            D3D11_USAGE_DEFAULT,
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
}
thread_local! {
    static BINDINGS: RefCell<BTreeMap<u64,Rc<Binding>>> = const { RefCell::new(BTreeMap::new()) };
}

pub(super) fn is_bound(id: u64) -> bool {
    BINDINGS.with_borrow(|bindings| bindings.get(&id).is_some_and(|b| b.active.get()))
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

unsafe extern "C" fn attach(
    id: u64,
    source: u64,
    cookie: usize,
    callback: Option<Draw>,
    out: *mut u64,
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
        if state.drawing.get() || expected != state.source.get() || next <= expected {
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
        if state.drawing.get() || state.source.get() != source {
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
        if state.drawing.get() {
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
    }
}
