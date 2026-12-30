"""Foreign DLL test of actual known JS bundle, two hidden live v2 views and wake."""
import argparse
import ctypes as c
import ctypes.wintypes as w
import json
import os
from pathlib import Path
import runpy
import struct
import tempfile
import threading
import time

M = runpy.run_path(str(Path(__file__).with_name("test-desktop-embed.py")))
B, U8, U32, U64, FN, RET, check = (M[k] for k in ("B", "U8", "U32", "U64", "FN", "RET", "check"))
PTR = c.c_size_t


class V2(c.Structure):
    _fields_ = [("version", U32), ("size", U32),
                ("create", FN(RET, B, B, B, U32, B, c.POINTER(U64))),
                *M["Table"]._fields_[3:]]


class Host(c.Structure):
    _fields_ = [("version", U32), ("size", U32),
                ("owner_hwnd", FN(RET, U64, c.POINTER(PTR))),
                ("duplicate_wake_event", FN(RET, U64, c.POINTER(PTR)))]


def ico():
    # A small original solid-color 32-bit icon, DIB+AND mask. No external assets.
    side = 16
    pixels = bytes((0xC0, 0x78, 0x60, 0xFF)) * side * side
    mask = bytes(((side + 31) // 32) * 4 * side)
    dib = struct.pack("<IiiHHIIiiII", 40, side, side * 2, 1, 32, 0, len(pixels), 0, 0, 0, 0) + pixels + mask
    return struct.pack("<HHHBBBBHHII", 0, 1, 1, side, side, 0, 0, 1, 32, len(dib), 22) + dib


def main(*, verified_module=None, argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("bundle", type=Path)
    args = cli.parse_args(argv)
    if verified_module is None:
        # Original reviewed stable-recipe standalone entry. The separate
        # candidate-only bootstrap must always supply an already held module.
        module = c.CDLL(str(args.dll.resolve()), winmode=0x900)
    else:
        check(type(verified_module._handle) is int and verified_module._handle > 0
              and Path(verified_module._name) == args.dll.resolve(), "Verified candidate module identity mismatch")
        module = verified_module

    def query(name, shape, version):
        f = getattr(module, name)
        f.argtypes, f.restype = [U32], c.POINTER(shape)
        check(not f(0) and not f(version + 1) and (version == 1 or not f(1)),
              "Wrong query version accepted")
        api = f(version).contents
        check(api.version == version and api.size == c.sizeof(shape), "Wrong query table layout")
        return api

    api = query("nsh_desktop_embed_query_v2", V2, 2)
    host = query("nsh_windows_desktop_host_query_v1", Host, 1)
    check(c.sizeof(V2) == 48 and c.sizeof(Host) == 24, "Wrong x64 ABI layout")

    user, kernel, dwm = c.WinDLL("user32", use_last_error=True), c.WinDLL("kernel32", use_last_error=True), c.WinDLL("dwmapi")
    def signature(lib, name, args, result):
        f = getattr(lib, name)
        f.argtypes, f.restype = args, result
        return f
    peek = signature(user, "PeekMessageW", [c.POINTER(w.MSG), w.HWND, U32, U32, U32], w.BOOL)
    dispatch = signature(user, "DispatchMessageW", [c.POINTER(w.MSG)], c.c_ssize_t)
    title = signature(user, "GetWindowTextW", [w.HWND, w.LPWSTR, c.c_int], c.c_int)
    rect = signature(user, "GetClientRect", [w.HWND, c.POINTER(w.RECT)], w.BOOL)
    dpi = signature(user, "GetDpiForWindow", [w.HWND], U32)
    owner = signature(user, "GetWindowThreadProcessId", [w.HWND, c.POINTER(U32)], U32)
    ancestor = signature(user, "GetAncestor", [w.HWND, U32], w.HWND)
    destroy = signature(user, "DestroyWindow", [w.HWND], w.BOOL)
    is_visible = signature(user, "IsWindowVisible", [w.HWND], w.BOOL)
    send_message = signature(user, "SendMessageW", [w.HWND, U32, c.c_size_t, c.c_ssize_t], c.c_ssize_t)
    module_handle = signature(kernel, "GetModuleHandleW", [w.LPCWSTR], w.HMODULE)
    load_icon = signature(user, "LoadIconW", [w.HINSTANCE, c.c_void_p], w.HANDLE)
    current_thread = signature(kernel, "GetCurrentThreadId", [], U32)
    wait = signature(kernel, "WaitForSingleObject", [w.HANDLE, U32], U32)
    reset = signature(kernel, "ResetEvent", [w.HANDLE], w.BOOL)
    set_event = signature(kernel, "SetEvent", [w.HANDLE], w.BOOL)
    close_handle = signature(kernel, "CloseHandle", [w.HANDLE], w.BOOL)
    attr = signature(dwm, "DwmGetWindowAttribute", [w.HWND, U32, c.c_void_p, U32], c.c_long)

    def ready(handle):
        status = wait(handle, 0)
        check(status in (0, 258), "Wait-only handle not waitable")
        return status == 0

    def pump():
        msg = w.MSG()
        for _ in range(128):
            if not peek(c.byref(msg), None, 0, 0, 1):
                break
            dispatch(c.byref(msg))

    def read(view, event):
        deadline = time.monotonic() + 8
        needed = U32()
        while time.monotonic() < deadline:
            pump()
            if not ready(event):
                time.sleep(0.005)
                continue
            check(api.poll(view, None, 0, c.byref(needed)) == 5 and needed.value > 1,
                  "Signaled actual request not queued")
            buf = (c.c_uint8 * needed.value)()
            check(api.poll(view, buf, len(buf) - 1, c.byref(needed)) == 5 and ready(event),
                  "NEED_BUFFER cleared actual wake")
            check(api.poll(view, buf, len(buf), c.byref(needed)) == 0, "Actual queued read")
            check(api.poll(view, None, 0, c.byref(needed)) == 4 and not ready(event),
                  "Final actual drain did not reset wake")
            return json.loads(bytes(buf))
        raise RuntimeError("Actual JS wake timed out")

    def native_window(view, options):
        hwnd = PTR()
        check(host.owner_hwnd(view, c.byref(hwnd)) == 0 and hwnd.value != 0, "Missing live owner")
        pid = U32()
        check(owner(hwnd.value, c.byref(pid)) == current_thread() and pid.value == os.getpid()
              and ancestor(hwnd.value, 2) == hwnd.value and not is_visible(hwnd.value), "Wrong top-level hidden owner")
        text = c.create_unicode_buffer(1024)
        check(title(hwnd.value, text, len(text)) > 0 and text.value == options["title"], "Actual v2 HWND title")
        size = w.RECT()
        scale = dpi(hwnd.value)
        check(scale > 0 and rect(hwnd.value, c.byref(size)), "Actual client rectangle")
        check(abs((size.right - size.left) - round(options["width"] * scale / 96)) <= 2
              and abs((size.bottom - size.top) - round(options["height"] * scale / 96)) <= 2, "Actual v2 initial client size")
        dark = c.c_int(-1)
        check(attr(hwnd.value, 20, c.byref(dark), c.sizeof(dark)) == 0
              and bool(dark.value) == (options["appearance"] == "dark"), "Actual v2 title-bar appearance")
        # An executable with a resource icon intentionally keeps it. Otherwise
        # the engine loads the provided icon. Test the applicable native branch.
        if not load_icon(module_handle(None), c.c_void_p(1)):
            check(send_message(hwnd.value, 0x007F, 0, 0) and send_message(hwnd.value, 0x007F, 1, 0),
                  "Actual v2 icon assignment")
        return hwnd.value

    with tempfile.TemporaryDirectory() as data:
        base = Path(data)
        icon = base / "fixture.ico"
        icon.write_bytes(ico())
        allowed = B.text('["echo","ack"]')
        bundle = B.text(args.bundle.resolve())
        views, events = [], []
        closed = set()
        try:
            for n, app_id, app_title, width, height, appearance in (
                    (0, "com.example.r2.first", "R2 owner A", 640, 420, "dark"),
                    (1, "com.example.r2.second", "R2 owner B", 720, 480, "light")):
                directory = base / str(n)
                directory.mkdir()
                options = dict(appId=app_id, title=app_title, width=width, height=height,
                               appearance=appearance, iconPath=str(icon))
                v = U64()
                for malformed in ("{}", json.dumps({**options, "width": 0}),
                                  json.dumps({**options, "iconPath": "relative.ico"})):
                    check(api.create(bundle, B.text(directory), allowed, 0, B.text(malformed), c.byref(v)) == 1 and v.value == 0,
                          "Malformed v2 create accepted")
                check(api.create(bundle, B.text(directory), allowed, 0, B.text(json.dumps(options)), c.byref(v)) == 0,
                      "Valid v2 create")
                views.append(v.value)
                check(v.value != 0, "Missing view ID")
                hwnd = native_window(v.value, options)
                if n:
                    check(hwnd != first_hwnd, "Two views share owner HWND")
                else:
                    first_hwnd = hwnd
                event = PTR()
                check(host.duplicate_wake_event(v.value, c.byref(event)) == 0 and event.value != 0, "Missing wake duplicate")
                events.append(event.value)
                check(not reset(event.value) and not set_event(event.value), "Wake duplicate can modify engine event")
            # Both views exist at once: identities and events must not alias.
            check(views[0] != views[1] and events[0] != events[1], "Cross-view alias")
            errors = []
            def wrong_owner():
                for v in views:
                    out = PTR(123)
                    errors.append((host.owner_hwnd(v, c.byref(out)), out.value))
                    out = PTR(123)
                    errors.append((host.duplicate_wake_event(v, c.byref(out)), out.value))
            thread = threading.Thread(target=wrong_owner)
            thread.start()
            thread.join(5)
            check(not thread.is_alive() and errors == [(6, 0)] * 4, "Foreign thread got owner/wake")
            ids = []
            for v, event in zip(views, events):
                req = read(v, event)
                request = req["id"]
                check(request > 0 and req == {"id": request, "name": "echo",
                    "data": {"value": 4, "hasSelect": True}, "post": False}, "Wrong actual JS request")
                ids.append(request)
            check(ids[0] != ids[1] and not any(ready(h) for h in events), "Initial wake isolation")
            check(api.reply(views[0], ids[1], 1, B.text("null")) == 1, "Cross-view request consumed")
            for n, (v, event) in enumerate(zip(views, events)):
                result = {"value": 42 + n}
                check(api.reply(v, ids[n], 1, B.text(json.dumps(result))) == 0, "Actual reply")
                check(read(v, event) == {"id": 0, "name": "ack", "data": result, "post": True}, "Actual JS post")
                check(not ready(events[1 - n]), "Other view woke on JS post")
            check(api.event(views[1], B.text("tick"), B.text('{"generation":123}')) == 0, "Actual event")
            check(read(views[1], events[1]) == {"id": 0, "name": "ack", "data": {"generation": 123}, "post": True}
                  and not ready(events[0]), "Actual event-post wake isolation")
            # Native destruction and explicit ABI close both permanently wake.
            check(destroy(first_hwnd) and ready(events[0]) and not ready(events[1]), "Native destroy wake/isolation")
            out = PTR(123)
            check(host.owner_hwnd(views[0], c.byref(out)) == 6 and out.value == 0, "Stale native owner")
            check(api.poll(views[0], None, 0, c.byref(U32())) == 6, "Destroyed view did not close")
            check(api.close(views[0]) == 0, "Finalize native-closed view")
            closed.add(views[0])
            check(api.close(views[1]) == 0 and ready(events[1]), "Explicit close wake")
            closed.add(views[1])
            for v in views:
                out = PTR(123)
                check(api.close(v) == 6 and host.duplicate_wake_event(v, c.byref(out)) == 6 and out.value == 0,
                      "Closed view revived")
        finally:
            for v in views:
                if v not in closed:
                    api.close(v)
            for event in events:
                check(close_handle(event), "Close owned duplicate")
    print("R2 desktop ABI: real JS wake/request/post, v2 window options, owner identity and native/ABI close passed")


if __name__ == "__main__":
    main()
