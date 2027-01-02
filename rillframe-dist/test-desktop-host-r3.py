"""Foreign DLL smoke of actual v3 owner close and hidden-only readback.
Uses only the known synthetic package fixture and fresh isolated directories.
"""
import argparse
import ctypes as c
import ctypes.wintypes as w
import json
from pathlib import Path
import runpy
import tempfile
import threading
import time

M = runpy.run_path(str(Path(__file__).with_name("test-desktop-host-r2.py")))
B, U8, U32, U64, FN, RET, PTR, check, V2, Host = (M[k] for k in (
    "B", "U8", "U32", "U64", "FN", "RET", "PTR", "check", "V2", "Host"))


class V3(c.Structure):
    _fields_ = [*V2._fields_,
        ("take_close_request", FN(RET, U64, c.POINTER(U32))),
        ("snapshot_hidden_bgra", FN(RET, U64, U8, U32,
            c.POINTER(U32), c.POINTER(U32), c.POINTER(U32), c.POINTER(U32)))]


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
        check(all(not f(n) for n in range(5) if n != version), "Wrong queried version")
        t = f(version).contents
        check(t.version == version and t.size == c.sizeof(shape), "Unexpected ABI table")
        return t

    query("nsh_desktop_embed_query_v1", M["M"]["Table"], 1)
    query("nsh_desktop_embed_query_v2", V2, 2)
    api = query("nsh_desktop_embed_query_v3", V3, 3)
    host = query("nsh_windows_desktop_host_query_v1", Host, 1)
    check(c.sizeof(V3) == 64 and V3.take_close_request.offset == 48 and V3.snapshot_hidden_bgra.offset == 56,
          "Wrong native extension layout")
    user, kernel = c.WinDLL("user32"), c.WinDLL("kernel32")
    def sig(lib, name, inputs, output):
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = inputs, output
        return fn
    peek = sig(user,"PeekMessageW",[c.POINTER(w.MSG),w.HWND,U32,U32,U32],w.BOOL)
    dispatch = sig(user,"DispatchMessageW",[c.POINTER(w.MSG)],c.c_ssize_t)
    send = sig(user,"SendMessageW",[w.HWND,U32,c.c_size_t,c.c_ssize_t],c.c_ssize_t)
    visible = sig(user,"IsWindowVisible",[w.HWND],w.BOOL)
    wait = sig(kernel,"WaitForSingleObject",[w.HANDLE,U32],U32)
    close_handle = sig(kernel,"CloseHandle",[w.HANDLE],w.BOOL)

    def pump():
        msg = w.MSG()
        for _ in range(128):
            if not peek(c.byref(msg), None, 0, 0, 1):
                break
            dispatch(c.byref(msg))

    def ready(event):
        result = wait(event,0)
        check(result in (0,258),"Invalid wait-only event")
        return result == 0

    def until(predicate):
        end = time.monotonic()+8
        while time.monotonic()<end:
            pump()
            if predicate(): return
            time.sleep(0.005)
        raise RuntimeError("Native test deadline exceeded")

    def owner(view):
        handle = PTR()
        check(host.owner_hwnd(view,c.byref(handle)) == 0 and handle.value, "Live owner lost")
        return handle.value

    def pop(view):
        needed = U32()
        check(api.poll(view,None,0,c.byref(needed)) == 5 and needed.value > 0,"Expected exact queued JS call")
        buf=(c.c_uint8*needed.value)()
        check(api.poll(view,buf,len(buf),c.byref(needed)) == 0,"Queued JS call failed")
        return json.loads(bytes(buf))

    def snapshot(view, buf=None, cap=0):
        fields = [U32(1) for _ in range(4)]
        status=api.snapshot_hidden_bgra(view,buf,cap,*(c.byref(x) for x in fields))
        return status, tuple(x.value for x in fields)

    with tempfile.TemporaryDirectory() as root:
        views, events, closed = [],[],set()
        try:
            for mode in (1,0,2):
                data=Path(root)/str(mode);data.mkdir()
                options=B.text(json.dumps(dict(appId=f"com.example.v3.mode{mode}",title="Synthetic R3",
                                               width=320,height=240,appearance="dark")))
                v=U64(123)
                check(api.create(B.text(args.bundle.resolve()),B.text(data),B.text('["echo","ack"]'),
                                 3,options,c.byref(v)) == 1 and v.value == 0,"Unknown v3 mode accepted")
                check(api.create(B.text(args.bundle.resolve()),B.text(data),B.text('["echo","ack"]'),
                                 mode,options,c.byref(v)) == 0 and v.value,"Valid v3 creation rejected")
                views.append(v.value)
                hwnd=owner(v.value)
                check(bool(visible(hwnd)) == (mode==1),"Initial native visibility mismatch")
                event=PTR()
                check(host.duplicate_wake_event(v.value,c.byref(event)) == 0 and event.value,"Missing wake")
                events.append(event.value)
            first,normal,evaluation=views
            hwnd=owner(first)
            check(len({owner(v) for v in views})==3,"Owner identity alias")
            check(snapshot(first)==(1,(0,0,0,0)) and snapshot(normal)==(1,(0,0,0,0)),"Normal view exposes readback")
            until(lambda:ready(events[0])) # real synthetic JS request queued
            send(hwnd,0x0010,0,0) # WM_CLOSE on this exact owned HWND
            send(hwnd,0x0010,0,0) # duplicate coalesces
            req=pop(first)
            check(req.get("name")=="echo" and req.get("id",0)>0 and ready(events[0]),"Close wake lost after last payload")
            reason=U32(999)
            check(api.take_close_request(first,c.byref(reason)) == 0 and reason.value==1,"Wrong native close reason")
            check(api.take_close_request(first,c.byref(reason)) == 4 and reason.value==0 and not ready(events[0]),"Close coalescing/reset mismatch")
            # A visible v3 HWND remains alive beyond old 250ms automatic close.
            end=time.monotonic()+0.4
            while time.monotonic()<end: pump();time.sleep(0.005)
            check(owner(first)==hwnd and visible(hwnd),"Auto close bypassed owner retirement")
            send(hwnd,0x8000+7,0,0) # actual main-window NSH programmatic close message
            check(ready(events[0]) and api.take_close_request(first,c.byref(reason))==0 and reason.value==2,
                  "Programmatic close didn't reach native owner")
            check(owner(first)==hwnd,"Programmatic close destroyed owner")
            check(api.reply(first,req["id"],1,B.text('{"value":42}'))==0,"Actual JS reply rejected")
            until(lambda:ready(events[0]))
            check(pop(first)=={"id":0,"name":"ack","data":{"value":42},"post":True},"Wrong real JS post")
            # The actual mode2 hidden view permits bounded caller-owned bytes.
            until(lambda:snapshot(evaluation)[0]==5)
            status,(needed,width,height,stride)=snapshot(evaluation)
            check(status==5 and 0<width<=4096 and 0<height<=4096 and stride==width*4
                  and needed==stride*height and needed<=16*1024*1024,"Invalid probe geometry")
            buffer=(c.c_uint8*needed)()
            c.memset(buffer,0xA5,needed)
            check(snapshot(evaluation,buffer,needed-1)[0]==5 and bytes(buffer)==bytes([0xA5])*needed,
                  "Short buffer painted or modified bytes")
            check(snapshot(evaluation,buffer,needed)==(0,(needed,width,height,stride))
                  and bytes(buffer)!=bytes([0xA5])*needed and not visible(owner(evaluation)),"Hidden readback failed")
            wrong=[]
            def foreign():
                out=U32(1);wrong.append((api.take_close_request(first,c.byref(out)),out.value))
                wrong.append(snapshot(evaluation))
            t=threading.Thread(target=foreign);t.start();t.join(5)
            check(not t.is_alive() and wrong==[(6,0),(6,(0,0,0,0))],"Foreign thread gained owner/readback")
            for view,event in zip(views,events):
                check(api.close(view)==0 and ready(event),"Explicit close failed or failed to wake")
                closed.add(view)
                check(api.take_close_request(view,c.byref(reason))==6 and reason.value==0,"Closed owner revived")
        finally:
            for v in views:
                if v not in closed: api.close(v)
            for e in events: check(close_handle(e),"Close wait-only duplicate")
    print("R3 desktop ABI: visible owner close, independent wake, hidden evaluation readback and old queries passed")

if __name__=="__main__":main()
