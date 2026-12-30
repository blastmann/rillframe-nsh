"""Observed hosted process image identities only; no publisher trust or OS sandbox claim."""
from contextlib import ExitStack
import ctypes as c
from ctypes import wintypes as w
import hashlib
import msvcrt
import os
from pathlib import Path
import re
import sys

MAX_IMAGES=512
MAX_IMAGE=192<<20
MAX_BYTES=768<<20


def require(ok,message):
    if not ok:raise ValueError(message)


def sig(lib,name,args,result):
    f=getattr(lib,name);f.argtypes=args;f.restype=result;return f


def key(path):
    return os.path.normcase(str(path))


class Census:
    def __init__(self,kernel,dll):
        self.kernel=kernel;self.dll=dll.resolve(strict=True);self.python=Path(sys.base_prefix).resolve(strict=True)
        self.system=Path(os.environ["SystemRoot"]).resolve(strict=True)
        self.stack=ExitStack();self.records={};self.total=0
        self.process=sig(kernel,"GetCurrentProcess",[],w.HANDLE)()
        self.enum=sig(kernel,"K32EnumProcessModulesEx",[w.HANDLE,c.POINTER(w.HMODULE),w.DWORD,c.POINTER(w.DWORD),w.DWORD],w.BOOL)
        self.filename=sig(kernel,"GetModuleFileNameW",[w.HMODULE,w.LPWSTR,w.DWORD],w.DWORD)
        self.open=sig(kernel,"CreateFileW",[w.LPCWSTR,w.DWORD,w.DWORD,c.c_void_p,w.DWORD,w.DWORD,w.HANDLE],w.HANDLE)
        self.final=sig(kernel,"GetFinalPathNameByHandleW",[w.HANDLE,w.LPWSTR,w.DWORD,w.DWORD],w.DWORD)
        self.close_handle=sig(kernel,"CloseHandle",[w.HANDLE],w.BOOL)

    def close(self):
        self.stack.close()

    def hold(self,path):
        require(path.is_absolute() and key(path.resolve(strict=True))==key(path),"Nonordinary mapped image")
        require(re.fullmatch(r"[A-Za-z0-9_.-]{1,127}\.(?:dll|exe|pyd)",path.name,re.I),"Unsafe mapped image name")
        role=("package" if key(path)==key(self.dll) else "system32" if path.is_relative_to(self.system/"System32")
              else "winsxs" if path.is_relative_to(self.system/"WinSxS") else "runner-python" if path.is_relative_to(self.python) else None)
        require(role is not None,"Mapped image outside neutral runner roots")
        handle=self.open(str(path),0x80000000,1,None,3,0x80,None)
        require(handle and handle!=c.c_void_p(-1).value,"Mapped image hold failed")
        try:
            buf=c.create_unicode_buffer(32768);n=self.final(handle,buf,len(buf),0)
            actual=buf.value.removeprefix(chr(92)*2+"?"+chr(92))
            require(0<n<len(buf) and key(Path(actual))==key(path),"Held mapped image path differs")
            fd=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY);handle=None
        finally:
            if handle:self.close_handle(handle)
        stream=self.stack.enter_context(os.fdopen(fd,"rb"))
        before=os.fstat(stream.fileno());other=path.stat()
        require((before.st_dev,before.st_ino,before.st_size)==(other.st_dev,other.st_ino,other.st_size)
                and 0<before.st_size<=MAX_IMAGE and self.total+before.st_size<=MAX_BYTES,"Mapped image identity/size bound")
        raw=stream.read(MAX_IMAGE+1)
        require(len(raw)==before.st_size,"Mapped image read differs")
        record={"basename":path.name.lower(),"role":role,"size":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
        self.total+=len(raw);self.records[key(path)]=(stream,path,record)
        return record

    def snapshot(self):
        handles=(w.HMODULE*MAX_IMAGES)();needed=w.DWORD()
        require(self.enum(self.process,handles,c.sizeof(handles),c.byref(needed),3)
                and 0<needed.value<=c.sizeof(handles) and needed.value%c.sizeof(w.HMODULE)==0,"Mapped image census bound")
        seen=set();result=[]
        for handle in handles[:needed.value//c.sizeof(w.HMODULE)]:
            buf=c.create_unicode_buffer(32768);n=self.filename(handle,buf,len(buf))
            require(0<n<len(buf),"Mapped filename unavailable")
            path=Path(buf.value);k=key(path)
            require(k not in seen,"Duplicate mapped identity");seen.add(k)
            if k not in self.records:record=self.hold(path)
            else:
                stream,held,record=self.records[k];a=os.fstat(stream.fileno());b=held.stat()
                require((a.st_dev,a.st_ino,a.st_size)==(b.st_dev,b.st_ino,b.st_size),"Held image identity changed")
            result.append(record)
        require(len(self.records)<=MAX_IMAGES,"Observed image count exceeded")
        return sorted(result,key=lambda r:(r["role"],r["basename"],r["sha256"]))

    def all(self):
        return sorted((row for _,_,row in self.records.values()),key=lambda r:(r["role"],r["basename"],r["sha256"]))
