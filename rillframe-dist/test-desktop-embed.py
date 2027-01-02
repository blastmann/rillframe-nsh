"""Foreign caller regression for a locally built generic desktop DLL."""
import argparse
import ctypes as c
import ctypes.wintypes as w
import json
from pathlib import Path
import tempfile
import threading
import time

U8 = c.POINTER(c.c_uint8)
U32 = c.c_uint32
U64 = c.c_uint64
FN = c.CFUNCTYPE
RET = c.c_int32


class B(c.Structure):
    _fields_ = [("ptr", c.c_char_p), ("len", U32)]

    @classmethod
    def text(cls, value):
        raw = str(value).encode("utf-8")
        return cls(raw, len(raw))


class Table(c.Structure):
    _fields_ = [
        ("version", U32), ("size", U32),
        ("create", FN(RET, B, B, B, U32, c.POINTER(U64))),
        ("poll", FN(RET, U64, U8, U32, c.POINTER(U32))),
        ("reply", FN(RET, U64, U64, U32, B)),
        ("event", FN(RET, U64, B, B)),
        ("close", FN(RET, U64)),
    ]


def check(condition, label):
    if not condition:
        raise RuntimeError(label)


def main(*, verified_module=None, argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("dll", type=Path)
    p.add_argument("bundle", type=Path)
    p.add_argument("--expect-d3d11", action="store_true")
    args = p.parse_args(argv)
    if verified_module is None:
        # Original reviewed stable-recipe standalone entry. The separate
        # candidate-only bootstrap must always supply an already held module.
        module = c.CDLL(str(args.dll.resolve()), winmode=0x900)
    else:
        check(type(verified_module._handle) is int and verified_module._handle > 0
              and Path(verified_module._name) == args.dll.resolve(), "Verified candidate module identity mismatch")
        module = verified_module
    query = module.nsh_desktop_embed_query_v1
    query.argtypes = [U32]
    query.restype = c.POINTER(Table)
    check(not query(0) and not query(2), "Unsupported versions")
    api = query(1).contents
    check(api.version == 1 and api.size == c.sizeof(Table), "ABI table size")
    try:
        getattr(module, "nsh_windows_embed_abi_version")
    except AttributeError:
        pass
    else:
        raise RuntimeError("Evaluation exports leaked into generic feature")

    class Modes(c.Structure):
        _fields_ = [("version", U32), ("size", U32),
                    ("attach", c.c_void_p), ("advance_source", c.c_void_p),
                    ("request_frame", c.c_void_p), ("revoke", c.c_void_p)]

    ext = getattr(module, "nsh_windows_d3d11_target_query_v1", None)
    check((ext is not None) == args.expect_d3d11, "Unexpected D3D11 extension export")
    if ext is not None:
        ext.argtypes = [U32]
        ext.restype = c.POINTER(Modes)
        check(not ext(0) and not ext(2), "Unsupported graphics ABI versions")
        modes = ext(1).contents
        check(modes.version == 1 and modes.size == c.sizeof(Modes), "Graphics ABI layout")
        check(all((modes.attach, modes.advance_source, modes.request_frame, modes.revoke)), "Incomplete graphics ABI")

    class DeviceModes(c.Structure):
        _fields_ = [("common", Modes), ("acquire", c.c_void_p),
                    ("begin_retire", c.c_void_p), ("finish_retire", c.c_void_p)]

    device_ext = getattr(module, "nsh_windows_d3d11_target_query_v2", None)
    check((device_ext is not None) == args.expect_d3d11, "Unexpected counted device extension export")
    if device_ext is not None:
        device_ext.argtypes = [U32]
        device_ext.restype = c.POINTER(DeviceModes)
        check(not device_ext(0) and not device_ext(1) and not device_ext(3), "Unsupported counted device ABI versions")
        dev = device_ext(2).contents
        check(dev.common.version == 2 and dev.common.size == c.sizeof(DeviceModes), "Counted device ABI layout")
        check(all((dev.acquire, dev.begin_retire, dev.finish_retire)), "Incomplete counted device ABI")

    user = c.WinDLL("user32")
    user.PeekMessageW.argtypes = [c.POINTER(w.MSG), w.HWND, U32, U32, U32]
    user.DispatchMessageW.argtypes = [c.POINTER(w.MSG)]
    user.DispatchMessageW.restype = c.c_ssize_t

    def read(handle):
        deadline = time.monotonic() + 5
        needed = U32()
        while time.monotonic() < deadline:
            msg = w.MSG()
            while user.PeekMessageW(c.byref(msg), None, 0, 0, 1):
                user.DispatchMessageW(c.byref(msg))
            status = api.poll(handle, None, 0, c.byref(needed))
            if status == 5:
                check(needed.value > 1, "Reported message size")
                buf = (c.c_uint8 * needed.value)()
                check(api.poll(handle, buf, len(buf) - 1, c.byref(needed)) == 5,
                      "Short buffer may not consume request")
                check(api.poll(handle, buf, len(buf), c.byref(needed)) == 0, "Read exact message")
                return json.loads(bytes(buf))
            check(status == 4, f"Expected empty or queued, got {status}")
            time.sleep(0.005)
        raise RuntimeError("Timed out waiting for copied request")

    with tempfile.TemporaryDirectory() as data:
        handle = U64()
        check(api.create(B.text("relative"), B.text(data), B.text("[]"), 0, c.byref(handle)) == 1,
              "Reject relative bundle")
        for n in range(2):
            check(api.create(B.text(args.bundle.resolve()), B.text(data), B.text('["echo","ack"]'),
                             0, c.byref(handle)) == 0, "Create hidden engine")
            h = handle.value
            try:
                wrong = []
                def cross_thread():
                    wrong.extend((api.close(h), api.poll(h, None, 0, c.byref(U32()))))
                t = threading.Thread(target=cross_thread)
                t.start()
                t.join()
                check(wrong == [6, 6], "Reject wrong thread")
                req = read(h)
                request = req["id"]
                check(request > 0 and req == {"id": request, "name": "echo", "data": {"value": 4, "hasSelect": True}, "post": False}, str(req))
                if n:
                    check(api.reply(h, prior_request, 1, B.text("null")) == 1, "Reject other view correlation")
                check(api.reply(h, request, 1, B.text("{broken")) == 1, "Reject malformed reply without consume")
                check(api.reply(h, request, 1, B.text('{"value":42}')) == 0, "Resolve JS promise")
                check(api.reply(h, request, 1, B.text("null")) == 1, "Reject duplicate reply")
                check(read(h) == {"id": 0, "name": "ack", "data": {"value": 42}, "post": True},
                      "Observe promise value in JS post")
                check(api.event(h, B.text("tick"), B.text('{"generation":123}')) == 0, "Send event")
                check(read(h)["data"] == {"generation": 123}, "Observe event delivery")
                if n:
                    check(api.reply(prior, 1, 1, B.text("null")) == 6, "Reject earlier view")
                prior, prior_request = h, request
            finally:
                check(api.close(h) == 0, "Close")
            check(api.close(h) == 6, "Reject repeated close")
            check(api.event(h, B.text("tick"), B.text("null")) == 6, "Reject stale event")
    print("Generic desktop ABI: packaged JS roundtrip, event, bounds and owner/close gates passed")


if __name__ == "__main__":
    main()
