"""Public neutral r4 hidden Input functional evidence, not private product or system trust proof."""
import argparse
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import runpy
import tempfile
import time
import zipfile

HERE=Path(__file__).resolve().parent
P=runpy.run_path(str(HERE/"windows-desktop-pe.py"))
A=runpy.run_path(str(HERE/"test-desktop-host-r3.py"))
CENSUS=runpy.run_path(str(HERE/"windows-r4-input-census.py"))
B,U8,U32,U64,FN,RET,PTR,V2,V3,Host=(A[n] for n in ("B","U8","U32","U64","FN","RET","PTR","V2","V3","Host"))
V1=A["M"]["M"]["Table"]
Census,sig,require=(CENSUS[k] for k in ("Census","sig","require"))
ARCHIVE_SHA="d3f329a1c28baa20de07249b0361a8197d1d30e8db6f438f3d57cd163b377a56"
DLL_SHA="3b7f2b15119c31e150b0bcbd539cfbb221d8f823573b5216b7707f1c67c492dc"
EXPORTS=tuple(sorted((*P["EXPORTS"],"nsh_desktop_embed_query_v2","nsh_desktop_embed_query_v3","nsh_windows_desktop_host_query_v1")))
CAPS={"network":{"hosts":[],"http":[]},"process":{"execute":[],"exit":False,"env":[]},"fs":{"read":[],"write":[]},
      "statusBar":False,"clipboard":False,"picker":False,"host":["ready","unexpectedFocus"],"openUrl":False}


def sha(raw):return hashlib.sha256(raw).hexdigest()


def unique_json(raw):
    def hook(pairs):
        row={}
        for k,v in pairs:
            require(k not in row,"Duplicate JSON key");row[k]=v
        return row
    return json.loads(raw,object_pairs_hook=hook)


def package_bytes(archive):
    require(archive.stat().st_size==20036722,"Wrong official package size")
    raw=archive.read_bytes();require(sha(raw)==ARCHIVE_SHA,"Wrong official package hash")
    from io import BytesIO
    with zipfile.ZipFile(BytesIO(raw)) as z:
        names=z.namelist();require(len(names)==len(set(names)) and "bin/nsh_platform_windows.dll" in names,"Wrong package closure")
        info=z.getinfo("bin/nsh_platform_windows.dll");require(info.file_size==46072832,"Wrong native image size")
        dll=z.read(info)
    require(sha(dll)==DLL_SHA,"Wrong official DLL hash")
    pe=P["inspect"](dll,expected_exports=EXPORTS)
    require(len(pe["imports"])==42 and len(pe["delayImports"])==0,"Static ABI imports differ")
    return dll,pe


def fixture(bundle):
    require(bundle.name=="bundle.nshc" and bundle.is_file() and 0<bundle.stat().st_size<=4<<20,"Wrong neutral bundle")
    raw=(bundle.parent/"capabilities.json").read_bytes()
    require(len(raw)<=16384 and json.dumps(unique_json(raw),sort_keys=True)==json.dumps(CAPS,sort_keys=True),"Neutral fixture must deny non-host capabilities")
    return {"bundleSha256":sha(bundle.read_bytes()),"capabilitiesSha256":sha(raw)}


class GraphicsV1(c.Structure):
    _fields_=[("version",U32),("size",U32),*((n,c.c_void_p) for n in ("attach","advance_source","request_frame","revoke"))]


class GraphicsV2(c.Structure):
    _fields_=[("common",GraphicsV1),*((n,c.c_void_p) for n in ("acquire","begin_retire","finish_retire"))]


def smoke(dll,bundle,data):
    require(os.name=="nt" and c.sizeof(c.c_void_p)==8,"Hosted Windows x64 required")
    system=Path(os.environ["SystemRoot"])/"System32"
    kernel=c.WinDLL(str(system/"kernel32.dll"),winmode=0x800,use_last_error=True)
    user=c.WinDLL(str(system/"user32.dll"),winmode=0x800,use_last_error=True)
    load=sig(kernel,"LoadLibraryExW",[w.LPCWSTR,w.HANDLE,w.DWORD],w.HMODULE)
    search=sig(kernel,"SetDefaultDllDirectories",[w.DWORD],w.BOOL)
    proc=sig(kernel,"GetProcAddress",[w.HMODULE,c.c_char_p],c.c_void_p)
    getmod=sig(kernel,"GetModuleHandleW",[w.LPCWSTR],w.HMODULE)
    free=sig(kernel,"FreeLibrary",[w.HMODULE],w.BOOL)
    thread=sig(kernel,"GetCurrentThreadId",[],U32)
    pid=sig(kernel,"GetCurrentProcessId",[],U32)
    close_handle=sig(kernel,"CloseHandle",[w.HANDLE],w.BOOL)
    owner=sig(user,"GetWindowThreadProcessId",[w.HWND,c.POINTER(U32)],U32)
    visible=sig(user,"IsWindowVisible",[w.HWND],w.BOOL)
    window=sig(user,"IsWindow",[w.HWND],w.BOOL)
    peek=sig(user,"PeekMessageW",[c.POINTER(w.MSG),w.HWND,U32,U32,U32],w.BOOL)
    dispatch=sig(user,"DispatchMessageW",[c.POINTER(w.MSG)],c.c_ssize_t)
    post=sig(user,"PostMessageW",[w.HWND,U32,c.c_size_t,c.c_ssize_t],w.BOOL)
    census=Census(kernel,dll)
    module=0;view=0;wake=0;hwnd=0;closed=False
    api=None;phase="before-map"
    try:
        require(search(0x800) and not getmod(dll.name),"Unsafe prior module state")
        before=census.snapshot();require(census.hold(dll)["sha256"]==DLL_SHA,"Held package image differs")
        module=load(str(dll),None,0x900);require(module and getmod(dll.name)==module,"Exact DLL map failed")
        class ModuleInfo(c.Structure):
            _fields_=[("base",c.c_void_p),("size",U32),("entry",c.c_void_p)]
        info=ModuleInfo();mi=sig(kernel,"K32GetModuleInformation",[w.HANDLE,w.HMODULE,c.POINTER(ModuleInfo),U32],w.BOOL)
        require(mi(census.process,module,c.byref(info),c.sizeof(info)) and info.base==module and info.size>0,"Mapped image bounds unknown")
        def inside(pointer):return bool(pointer and module<=pointer<module+info.size)
        def query(name,shape,version,fields):
            address=proc(module,name.encode("ascii"));require(inside(address),"ABI export outside image")
            f=FN(c.c_void_p,U32)(address)
            require(all(not f(n) for n in range(5) if n!=version),"Unexpected ABI version accepted")
            address=f(version);require(inside(address) and address+c.sizeof(shape)<=module+info.size,"ABI table outside image")
            table=shape.from_address(address);head=table.common if shape is GraphicsV2 else table
            require(head.version==version and head.size==c.sizeof(shape),"ABI record size/version differs")
            for item in fields:
                value=getattr(table,item,None) if item in {n for n,*_ in shape._fields_} else getattr(head,item)
                require(inside(c.cast(value,c.c_void_p).value),"ABI pointer outside image")
            return table
        phase="ABI"
        query("nsh_desktop_embed_query_v1",V1,1,("create","poll","reply","event","close"))
        query("nsh_desktop_embed_query_v2",V2,2,("create","poll","reply","event","close"))
        api=query("nsh_desktop_embed_query_v3",V3,3,("create","poll","reply","event","close","take_close_request","snapshot_hidden_bgra"))
        host=query("nsh_windows_desktop_host_query_v1",Host,1,("owner_hwnd","duplicate_wake_event"))
        fields=("attach","advance_source","request_frame","revoke")
        query("nsh_windows_d3d11_target_query_v1",GraphicsV1,1,fields)
        query("nsh_windows_d3d11_target_query_v2",GraphicsV2,2,(*fields,"acquire","begin_retire","finish_retire"))
        census.snapshot()
        phase="create"
        v=U64();options=B.text(json.dumps(dict(appId="dev.nsh.desktop.input.fixture",title="Neutral input fixture",width=320,height=240,appearance="dark")))
        result=api.create(B.text(bundle),B.text(data),B.text('["ready","unexpectedFocus"]'),2,options,c.byref(v))
        view=v.value;require(result==0 and view,"Mode2 creation failed")
        h=PTR();require(host.owner_hwnd(view,c.byref(h))==0 and h.value,"Missing owner HWND");hwnd=h.value
        def own():
            actual=U32();return owner(hwnd,c.byref(actual))==thread() and actual.value==pid() and window(hwnd) and not visible(hwnd)
        require(own(),"Not an owned hidden HWND")
        e=PTR();require(host.duplicate_wake_event(view,c.byref(e))==0 and e.value,"Missing wake");wake=e.value
        census.snapshot()
        phase="mount"
        def pump():
            msg=w.MSG()
            for _ in range(128):
                if not peek(c.byref(msg),None,0,0,1):break
                actual=U32()
                require(not msg.hwnd or owner(msg.hwnd,c.byref(actual))==thread() and actual.value==pid(),"Foreign message")
                require(msg.message!=0x0012,"Unexpected quit")
                dispatch(c.byref(msg))
        ready=False;since=None;deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            pump();require(own(),"Hidden HWND lost")
            n=U32();status=api.poll(view,None,0,c.byref(n))
            if status==5:
                require(0<n.value<=262144,"Host packet bound")
                buf=(c.c_uint8*n.value)();require(api.poll(view,buf,len(buf),c.byref(n))==0,"Host packet unavailable")
                require(unique_json(bytes(buf))=={"id":0,"name":"ready","data":{"inputMounted":True},"post":True} and not ready,"Unexpected host event")
                ready=True;since=time.monotonic()
            else:require(status==4 and n.value==0,"Invalid empty poll")
            if ready and time.monotonic()-since>=0.75:break
            time.sleep(.02)
        require(ready and since is not None and time.monotonic()-since>=0.75,"Fixture did not mount")
        mounted=census.snapshot()
        phase="frame"
        def snapshot(buf,capacity):
            f=[U32() for _ in range(4)]
            status=api.snapshot_hidden_bgra(view,buf,capacity,*(c.byref(x) for x in f))
            return status,tuple(x.value for x in f)
        status,(size,width,height,stride)=snapshot(None,0)
        require(status==5 and 0<width<=4096 and 0<height<=4096 and stride==width*4 and size==stride*height and size<=16<<20,"Frame bounds")
        pixels=(c.c_uint8*size)();require(snapshot(pixels,size)==(0,(size,width,height,stride)) and own(),"Actual hidden frame failed")
        raw=bytes(pixels);colors=set()
        for i in range(0,size,4):
            colors.add(raw[i:i+4])
            if len(colors)>=8:break
        swatch=bytes((0x58,0x4a,0x42,0xff))
        input_pixels=sum(1 for i in range(0,size,4) if raw[i:i+4]==swatch)
        require(len(colors)>=8 and any(raw[3::4]) and input_pixels>=64,"Degenerate frame or missing neutral Input background")
        n=U32();require(api.poll(view,None,0,c.byref(n))==4 and n.value==0,"Unexpected post-frame host event")
        frame={"sha256":sha(raw),"width":width,"height":height,"bytes":size,"distinctPixelsAtLeast8":True,"inputSwatchPixels":input_pixels}
        census.snapshot()
        phase="close"
        require(own() and post(hwnd,0x0010,0,0),"Own close notification failed")
        deadline=time.monotonic()+8
        while time.monotonic()<deadline:
            pump();reason=U32();status=api.take_close_request(view,c.byref(reason))
            if status==0:require(reason.value==1,"Wrong owner close reason");break
            require(status==4 and reason.value==0,"Invalid close queue");time.sleep(.02)
        else:raise ValueError("Owner close deadline")
        require(own() and api.close(view)==0 and not window(hwnd),"Orderly explicit view close failed")
        closed=True;view=0
        require(close_handle(wake),"Wake handle close failed");wake=0
        census.snapshot()
        phase="unload"
        require(free(module),"Explicit DLL unload failed");module=0
        require(not getmod(dll.name),"DLL still mapped after owned unload")
        after=census.snapshot()
        return {"scope":"public-neutral-hidden-input","normalFunctionalSmoke":"PASS","packageProvenance":"PINNED_OFFICIAL_BYTES",
                "strictSystemTrust":"NOT_RUN","privateProductAcceptance":"NOT_RUN","releaseReady":False,"actualInputMounted":True,
                "physicalTypingTested":False,"hiddenFrame":frame,"abiTables":list(EXPORTS),"orderlyClose":True,"moduleUnloaded":True,
                "moduleCensus":{"status":"HELD_FILE_OBSERVATION_ONLY","before":before,"mounted":mounted,"after":after,"observed":census.all()}}
    except Exception as error:
        # The native call may already have created a view. Do not unload it
        # blindly; report the last operation boundary, not arbitrary data.
        raise RuntimeError("Neutral smoke failed in "+phase) from None
    finally:
        # Only successful explicit close permits unload. Failed scope remains a
        # hosted process failure; no unconfirmed native free, OS or IME mutation.
        census.close()


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--archive",required=True,type=Path);p.add_argument("--bundle",required=True,type=Path);p.add_argument("--receipt",required=True,type=Path);args=p.parse_args()
    require(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","Only the explicitly dispatched clean hosted runner may launch")
    temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    require(not args.receipt.exists() and args.receipt.resolve().is_relative_to(temp),"Evidence receipt must be fresh in hosted temp")
    raw,pe=package_bytes(args.archive);fixture_pin=fixture(args.bundle)
    # The disposable hosted runner owns this scope. Do not attempt deletion
    # of a DLL that may still be mapped after failed native execution.
    root=Path(tempfile.mkdtemp(prefix="nsh-public-r4-input-",dir=temp));dll=root/"nsh_platform_windows.dll";dll.write_bytes(raw);data=root/"data";data.mkdir()
    failed=False
    try:result=smoke(dll,args.bundle.resolve(),data)
    except RuntimeError as error:
        result={"scope":"public-neutral-hidden-input","normalFunctionalSmoke":"NONPASS","packageProvenance":"PINNED_OFFICIAL_BYTES",
                "strictSystemTrust":"NOT_RUN","privateProductAcceptance":"NOT_RUN","releaseReady":False,
                "failureBoundary":str(error) if str(error) in {"Neutral smoke failed in "+p for p in ("before-map","ABI","create","mount","frame","close","unload")} else "unknown"}
        failed=True
    result.update(schema=1,archiveSha256=ARCHIVE_SHA,dllSha256=DLL_SHA,staticPe=pe,fixture=fixture_pin)
    with args.receipt.open("x",encoding="utf-8",newline="\n") as f:json.dump(result,f,sort_keys=True,separators=(",",":"));f.write("\n")
    if failed:raise SystemExit(1)


if __name__=="__main__":main()
