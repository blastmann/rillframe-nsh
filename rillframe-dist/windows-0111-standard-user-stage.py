"""Owned disposable hosted runtime byte copy; no existing ACL alteration."""
import ctypes as C,hashlib,os,re,runpy
from contextlib import ExitStack,contextmanager
from ctypes import wintypes as W
from pathlib import Path,PurePosixPath
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
S=runpy.run_path(str(HERE/"windows-0111-standard-user-scope.py"))
U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
A=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
CAP=64<<20;MAX_FILES=651;MAX_DIRS=256
P=C.c_void_p;D=W.DWORD;B=W.BOOL
def need(ok):G["need"](ok,"STANDARD_USER_HOST_MATERIAL_NONPASS")
def relative(kind,name):
    need(kind in ("python","source") and type(name) is str and 0<len(name)<=220)
    parts=name.split("/")
    need(all(re.fullmatch(r"[A-Za-z0-9_.-]+",x) and x not in (".","..") and not x.endswith(".") and not re.fullmatch(r"(?i)(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?",x) for x in parts))
    if kind=="python" and parts[0].casefold()=="dlls":parts[0]="DLLs"
    need(not PurePosixPath(name).is_absolute())
    return Path(kind,*parts)
def dacl(parent,user,directory):
    need(all(type(x) is str and re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",x) for x in (parent,user)) and parent!=user and type(directory) is bool)
    flags="OICI" if directory else ""
    return f"O:{parent}D:P(A;{flags};FA;;;{parent})(A;{flags};0x1200a9;;;{user})"
class RuntimeStage:
    def __init__(self,api,probe,root,parent,user,holds):
        self.a=api;self.probe=probe;self.root=root;self.parent=parent;self.user=user;self.holds=holds;self.owned=[];self.names=set();self.dirs=set();self.bytes=0;self.files=0
        k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);bind=A["api"]
        self.mkdir=bind(k,"CreateDirectoryW",B,[W.LPCWSTR,C.POINTER(S["SA"])])
        self.write=bind(k,"WriteFile",B,[W.HANDLE,P,D,C.POINTER(D),P])
        self.flush=bind(k,"FlushFileBuffers",B,[W.HANDLE])
        self.disposition=bind(k,"SetFileInformationByHandle",B,[W.HANDLE,C.c_int,P,D])
    @contextmanager
    def descriptor(self,directory):
        sd=P();n=D();need(self.probe.sddl(dacl(self.parent,self.user,directory),1,C.byref(sd),C.byref(n)) and sd.value)
        try:
            need(0<n.value<=2048)
            yield S["SA"](C.sizeof(S["SA"]),sd,False),S["dacl_bytes"](self.probe,sd)
        finally:need(self.a.free(sd) is None)
    def identity(self,h,p,directory,expected):
        info=A["FILE_ID"]();need(self.a.ident(h,C.byref(info)) and not info.attributes&0x400 and bool(info.attributes&0x10)==directory and (directory or info.links==1))
        final=C.create_unicode_buffer(32768);need(0<self.a.final(h,final,len(final),0)<len(final) and final.value.casefold()==(chr(92)*2+"?"+chr(92)+str(p)).casefold())
        actual=P();owner=P();code=self.a.security(h,1,5,C.byref(owner),None,None,None,C.byref(actual))
        try:
            need(code==0 and actual.value and owner.value)
            with self.a.known_sid(self.parent) as parent:need(self.a.sid_hash(owner)==self.a.sid_hash(parent))
            need(S["dacl_bytes"](self.probe,actual)==expected)
        finally:
            if code==0 and actual.value:need(self.a.free(actual) is None)
        return self.a.file_identity(h,directory)
    @contextmanager
    def held_directory(self,p,expected=None):
        p=U["canonical"](p);h=self.a.open(str(p),0x20000,1,None,3,0x200000|0x2000000,None)
        need(h not in (None,P(-1).value))
        def observe():
            if expected is not None:return self.identity(h,p,True,expected)
            final=C.create_unicode_buffer(32768);need(0<self.a.final(h,final,len(final),0)<len(final) and final.value.casefold()==(chr(92)*2+"?"+chr(92)+str(p)).casefold())
            return self.a.file_identity(h,True)
        try:
            first=observe()
            yield h,A["canonical_hash"](first),None
            # Child/owner may create entries in a held directory. Bind
            # canonical path + physical identity, not mutable write time.
            need(observe()[:3]==first[:3])
        finally:need(self.a.close(h))
    def new_dir(self,p):
        need(len(self.dirs)<MAX_DIRS and not p.exists() and not p.is_symlink())
        with self.descriptor(True) as (sa,expected):
            need(self.mkdir(str(p),C.byref(sa)))
            held=self.holds.enter_context(self.held_directory(p,expected))
            identity=self.identity(held[0],p,True,expected)[:3]
            self.owned.append((p,True,identity,None,expected));self.dirs.add(p)
    def directories(self,p):
        need(p==self.root or p.is_relative_to(self.root))
        if p in self.dirs:return
        if p!=self.root:self.directories(p.parent)
        self.new_dir(p)
    def copy(self,kind,name,source,size,digest):
        p=self.root/relative(kind,name);need(G["digest"](digest) and G["uint"](size,CAP) and size>0 and self.files<MAX_FILES and self.bytes+size<=CAP and str(p).casefold() not in self.names)
        self.directories(p.parent);need(not p.exists() and not p.is_symlink())
        with self.descriptor(False) as (sa,expected):
            h=self.a.open(str(p),0xc0020000,1,C.byref(sa),1,0x200000,None)
            need(h not in (None,P(-1).value))
            try:
                identity=self.identity(h,p,False,expected)[:3];need(self.a.seek(source,0,None,0))
                remaining=size;hashing=hashlib.sha256()
                while remaining:
                    n=min(remaining,1<<20);buf=C.create_string_buffer(n);got=D();written=D()
                    need(self.a.read(source,buf,n,C.byref(got),None) and got.value==n)
                    hashing.update(buf.raw);need(self.write(h,buf,n,C.byref(written),None) and written.value==n);remaining-=n
                need(hashing.hexdigest()==digest and self.flush(h))
                actual=self.identity(h,p,False,expected);need(actual[:3]==identity and actual[3]==size and self.a.file_hash(h,size)==digest)
            finally:need(self.a.close(h))
            held=self.holds.enter_context(self.a.held(U["canonical"](p),False))
            # Last-write metadata may settle only when the write handle is
            # closed. Bind physical ID + exact size/bytes across that boundary,
            # then freeze the final full identity for drain and removal.
            final=self.identity(held[0],p,False,expected);need(final[:3]==identity and final[3]==size and held[2]==digest)
            self.owned.append((p,False,final,digest,expected))
            self.names.add(str(p).casefold());self.files+=1;self.bytes+=size
            return p,held
    def clean(self):
        # Only recorded exact file/dir identities; no recursive deletion,
        # no relabeling or cleanup of incomplete/unrecognized bytes.
        for p,directory,identity,digest,expected in reversed(self.owned):
            p=U["canonical"](p)
            h=self.a.open(str(p),0x10000|0x20000|(0 if directory else 0x80000000),1,None,3,0x200000|(0x2000000 if directory else 0),None)
            need(h not in (None,P(-1).value))
            try:
                actual=self.identity(h,p,directory,expected)
                if directory:need(actual[:3]==identity and not any(p.iterdir()))
                else:need(actual==identity and self.a.file_hash(h,actual[3])==digest)
                remove=C.c_ubyte(1);need(self.disposition(h,4,C.byref(remove),C.sizeof(remove)))
            finally:need(self.a.close(h))
            need(not p.exists() and not p.is_symlink())
@contextmanager
def runtime_stage(api,probe,resources,work,parent,user):
    G["require_preflight_admission"](os.environ)
    work=U["canonical"](work);root=work/"runtime"
    need(not root.exists() and not root.is_symlink())
    with ExitStack() as holds:
        stage=RuntimeStage(api,probe,root,parent,user,holds)
        try:
            stage.directories(root)
            yield stage
        finally:
            resources.no_launch_if_fresh();resources.child_closed()
            holds.close()
            stage.clean()
