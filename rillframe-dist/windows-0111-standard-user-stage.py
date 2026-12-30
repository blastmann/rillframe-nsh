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
EMPTY_STDLIB="Lib/urllib/__init__.py"
EMPTY_SHA=hashlib.sha256(b"").hexdigest()
def empty_stdlib(name):
    return type(name) is str and name.casefold()==EMPTY_STDLIB.casefold()
def empty_file_hash(api,h,name):
    # Exact admitted zero-byte stdlib marker only, called on an already
    # held handle: native size=0 and a real one-byte read returns EOF=0.
    need(empty_stdlib(name));before=api.file_identity(h,False);need(before[3]==0 and api.seek(h,0,None,0))
    buf=C.create_string_buffer(1);got=D();need(api.read(h,buf,1,C.byref(got),None) and got.value==0)
    need(api.file_identity(h,False)==before)
    return EMPTY_SHA
@contextmanager
def held_stdlib(api,path,pyroot,name,observe=None):
    # Scope-specific held stdlib only. Every ordinary file still uses
    # the existing nonempty file_hash policy; the named package marker
    # has its own exact empty-byte proof, no generic empty allowance.
    observing=True
    def mark(part,size=None,error=None):
        if observing and observe is not None:observe(part,size,error)
    mark("path")
    rel=relative("python",name)
    need(name.casefold().startswith("lib/") and not name.casefold().startswith("lib/site-packages/") and PurePosixPath(name).suffix.casefold() in (".py",".pyc"))
    p=U["canonical"](path);root=U["canonical"](pyroot);need(p==root/Path(*rel.parts[1:]))
    mark("open");C.set_last_error(0);h=api.open(str(p),0x80000000|0x20000,1,None,3,0x200000,None);err=C.get_last_error()&0xffffffff
    if h in (None,P(-1).value):mark("open",error=err or None)
    need(h not in (None,P(-1).value))
    def canonical_path():
        buf=C.create_unicode_buffer(32768);C.set_last_error(0);n=api.final(h,buf,len(buf),0);err=C.get_last_error()&0xffffffff
        if not n:mark("canonical",error=err or None)
        need(0<n<len(buf) and buf.value.casefold()==(chr(92)*2+"?"+chr(92)+str(p)).casefold())
    def content(size):
        if empty_stdlib(name):
            need(size==0);return empty_file_hash(api,h,name)
        need(size>0);return api.file_hash(h,size)
    try:
        mark("canonical");canonical_path()
        mark("identity");before=api.file_identity(h,False)
        mark("hash",before[3]);digest=content(before[3]);observing=False
        yield h,A["canonical_hash"](before),digest
        mark("rehash",before[3]);canonical_path();need(api.file_identity(h,False)==before and content(before[3])==digest)
    finally:
        C.set_last_error(0);ok=api.close(h);err=C.get_last_error()&0xffffffff
        if not ok:mark("close",error=err or None)
        need(ok)
def dacl(parent,user,directory):
    need(all(type(x) is str and re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",x) for x in (parent,user)) and parent!=user and type(directory) is bool)
    flags="OICI" if directory else ""
    return f"O:{parent}D:P(A;{flags};FA;;;{parent})(A;{flags};0x1200a9;;;{user})"
FILE_ID_OFFSETS=(0,4,12,20,28,32,36,40,44,48)
def bound_file_id(ident):
    # runpy creates a fresh ctypes Structure class each time. Obtain the
    # already-bound callback's exact pointee, never cast a foreign struct.
    args=tuple(ident.argtypes or ());need(len(args)==2 and args[0] is W.HANDLE and ident.restype is W.BOOL)
    pointer=args[1];record=getattr(pointer,"_type_",None);reference=A["FILE_ID"]
    need(type(record) is type(reference) and issubclass(record,C.Structure) and pointer is C.POINTER(record) and record.__name__=="FILE_ID")
    need(record._fields_==reference._fields_ and C.sizeof(record)==C.sizeof(reference)==52 and C.alignment(record)==C.alignment(reference)==4 and tuple(getattr(record,n).offset for n,_ in reference._fields_)==FILE_ID_OFFSETS)
    return record()
HOLD_PARTS=frozenset(("path","open","bound-record","file-info","file-shape","canonical-path","security-info","owner","dacl-shape","dacl-bytes","physical-identity"))
HOLD_PHASES=frozenset(("runtime-dir-hold","runtime-file-identity","runtime-file-final-hold","runtime-release","runtime-remove-directory","runtime-remove-file"))
def hold_detail(directory):
    return {"part":"path","directory":directory,"boundRecord":None,"attributes":None,"links":None,"typeMatched":None,"canonicalMatched":None,"securityStatus":None,"ownerPresent":None,"descriptorPresent":None,"ownerMatched":None,"daclProtected":None,"daclPresent":None,"daclDefaulted":None,"daclAceCount":None,"daclMatched":None,"reportedError":None}
def validate_hold_detail(row):
    need(type(row) is dict and set(row)==set(hold_detail(True)) and row["part"] in HOLD_PARTS and type(row["directory"]) is bool)
    for k in ("boundRecord","typeMatched","canonicalMatched","ownerPresent","descriptorPresent","ownerMatched","daclProtected","daclPresent","daclDefaulted","daclMatched"):
        need(row[k] is None or type(row[k]) is bool)
    for k in ("attributes","links","securityStatus","daclAceCount","reportedError"):
        need(row[k] is None or G["uint"](row[k],65535 if k=="daclAceCount" else 0xffffffff))
    need(row["reportedError"] is None or row["reportedError"]>0)
    return row
LIFECYCLE_PHASES={
 "account-ready":None,"work-scope":None,"work-descriptor":"work","work-create":"work","work-hold":"work","work-dacl":"work","work-retain":"work",
 "runtime-scope":None,"runtime-dir-descriptor":"directory","runtime-dir-create":"directory","runtime-dir-hold":"directory",
 "runtime-file-descriptor":"file","runtime-file-create":"file","runtime-file-identity":"file","runtime-file-copy":"file","runtime-file-close":"file","runtime-file-final-hold":"file",
 "material":None,"material-release":None,"profile":None,"profile-cleanup":None,"ui-cleanup":None,"profile-hold":None,"ui":None,"manifest-validate":None,"manifest-create":None,"manifest-hold":None,"job-call":None,
 "manifest-remove":None,"runtime-drain":None,"runtime-release":None,"runtime-remove-directory":"directory","runtime-remove-file":"file",
 "work-drain":None,"work-remove":"work","work-absent":"work","resources-complete":None,"account-dependent-close":None,"account-cleanup":None}
LIFECYCLE_CLEANUP={"runtime-file-close","material-release","profile-cleanup","ui-cleanup","manifest-remove","runtime-drain","runtime-release","runtime-remove-directory","runtime-remove-file","work-drain","work-remove","work-absent","account-dependent-close","account-cleanup"}
LIFECYCLE_LIMITS={"work":2,"directory":MAX_DIRS,"file":MAX_FILES}
LIFECYCLE_API_PHASES={"work-create","work-dacl","runtime-dir-create","runtime-file-create","runtime-file-copy","runtime-file-close","runtime-remove-directory","runtime-remove-file","work-remove","manifest-remove"}
def validate_lifecycle(row):
    need(G["exact"](row,"schema firstFailure cleanupFailure materialBeforeCleanup accountReady jobCalled resourcesComplete ledger knownWork removedWork knownDirectories removedDirectories knownFiles removedFiles") and type(row["schema"]) is int and row["schema"] in (1,2))
    need(all(type(row[k]) is bool for k in ("accountReady","jobCalled","resourcesComplete")) and row["accountReady"] is True and row["ledger"] in ("fresh","starting","closed") and G["uint"](row["knownWork"],2) and G["uint"](row["removedWork"],row["knownWork"]) and G["uint"](row["knownDirectories"],MAX_DIRS) and G["uint"](row["removedDirectories"],row["knownDirectories"]) and G["uint"](row["knownFiles"],MAX_FILES) and G["uint"](row["removedFiles"],row["knownFiles"]))
    need(not row["resourcesComplete"] or row["ledger"]=="closed" and row["knownWork"]==row["removedWork"] and row["knownDirectories"]==row["removedDirectories"] and row["knownFiles"]==row["removedFiles"])
    need(row["jobCalled"] or row["ledger"]!="starting")
    for key in ("firstFailure","cleanupFailure"):
        x=row[key]
        if x is None:continue
        need(G["exact"](x,"phase role index reportedError"+(" hold" if row["schema"]==2 else "")) and x["phase"] in LIFECYCLE_PHASES)
        if row["schema"]==2 and x["hold"] is not None:
            need(x["phase"] in HOLD_PHASES);validate_hold_detail(x["hold"])
        need((x["phase"] in LIFECYCLE_CLEANUP)==(key=="cleanupFailure"))
        role=LIFECYCLE_PHASES[x["phase"]];need(x["role"]==role and (x["index"] is None if role is None else G["uint"](x["index"],LIFECYCLE_LIMITS[role]-1)))
        need(x["reportedError"] is None or x["phase"] in LIFECYCLE_API_PHASES and G["uint"](x["reportedError"]) and x["reportedError"]>0)
    need(row["firstFailure"] is not None or row["cleanupFailure"] is not None)
    if row["materialBeforeCleanup"] is not None:
        R=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"));R["validate_material_diagnostic"](row["materialBeforeCleanup"]);need(row["firstFailure"] is not None and row["materialBeforeCleanup"]["stage"]!="runtime-cleanup")
    return row
class LifecycleTrace:
    def __init__(self):
        self.current=None;self.first=None;self.cleanup=None;self.first_problem=None;self.cleanup_problem=None;self.material=None;self.accountReady=False;self.jobCalled=False;self.knownWork=0;self.removedWork=0;self.knownDirectories=0;self.removedDirectories=0;self.knownFiles=0;self.removedFiles=0
        self.begin("account-ready")
    def begin(self,phase,index=None):
        self.current={"phase":phase,"role":LIFECYCLE_PHASES[phase],"index":index,"reportedError":None,"hold":None}
    def api_error(self,code):
        if self.current["phase"] in LIFECYCLE_API_PHASES and G["uint"](code) and code>0:self.current["reportedError"]=code
    def capture(self,problem,cleanup=False):
        cleanup=cleanup or self.current["phase"] in LIFECYCLE_CLEANUP
        repeated=problem is self.first_problem or problem is self.cleanup_problem
        if not repeated:
            if cleanup:
                if self.cleanup is None:self.cleanup=dict(self.current);self.cleanup_problem=problem
            elif self.first is None and self.cleanup is None:self.first=dict(self.current);self.first_problem=problem
        if not cleanup and self.material is None and type(problem).__name__=="MaterialDiagnosticFailure" and problem.materialDiagnostic["stage"]!="runtime-cleanup":
            self.material=problem.materialDiagnostic
    def report(self,resources):
        return validate_lifecycle({"schema":2,"firstFailure":self.first,"cleanupFailure":self.cleanup,"materialBeforeCleanup":self.material,"accountReady":self.accountReady,"jobCalled":self.jobCalled,"resourcesComplete":resources._complete,"ledger":resources._ledger._state,"knownWork":self.knownWork,"removedWork":self.removedWork,"knownDirectories":self.knownDirectories,"removedDirectories":self.removedDirectories,"knownFiles":self.knownFiles,"removedFiles":self.removedFiles})
class RuntimeStage:
    def __init__(self,api,probe,root,parent,user,holds,trace=None):
        self.a=api;self.probe=probe;self.root=root;self.parent=parent;self.user=user;self.holds=holds;self.trace=trace;self.owned=[];self.names=set();self.dirs=set();self.bytes=0;self.files=0
        k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);bind=A["api"]
        self.mkdir=bind(k,"CreateDirectoryW",B,[W.LPCWSTR,C.POINTER(S["SA"])])
        self.write=bind(k,"WriteFile",B,[W.HANDLE,P,D,C.POINTER(D),P])
        self.flush=bind(k,"FlushFileBuffers",B,[W.HANDLE])
        self.disposition=bind(k,"SetFileInformationByHandle",B,[W.HANDLE,C.c_int,P,D])
    def mark(self,phase,index):
        if self.trace is not None:self.trace.begin(phase,index)
    def api_result(self,ok,error):
        if not ok and self.trace is not None:self.trace.api_error(error)
        need(ok)
    @contextmanager
    def descriptor(self,directory):
        sd=P();n=D();need(self.probe.sddl(dacl(self.parent,self.user,directory),1,C.byref(sd),C.byref(n)) and sd.value)
        try:
            need(0<n.value<=2048)
            yield S["SA"](C.sizeof(S["SA"]),sd,False),S["dacl_bytes"](self.probe,sd)
        finally:need(self.a.free(sd) is None)
    def hold_detail(self,directory):
        row=hold_detail(directory)
        if self.trace is not None and self.trace.current["phase"] in HOLD_PHASES:self.trace.current["hold"]=row
        return row
    def identity(self,h,p,directory,expected):
        detail=self.hold_detail(directory);detail["part"]="bound-record"
        try:info=bound_file_id(self.a.ident)
        except Exception:
            detail["boundRecord"]=False;raise
        detail["boundRecord"]=True;detail["part"]="file-info";C.set_last_error(0);ok=self.a.ident(h,C.byref(info));err=C.get_last_error()&0xffffffff
        if not ok:detail["reportedError"]=err or None
        need(ok);detail["part"]="file-shape";detail["attributes"]=int(info.attributes);detail["links"]=int(info.links)
        detail["typeMatched"]=bool(not info.attributes&0x400 and bool(info.attributes&0x10)==directory and (directory or info.links==1));need(detail["typeMatched"])
        detail["part"]="canonical-path";final=C.create_unicode_buffer(32768);C.set_last_error(0);n=self.a.final(h,final,len(final),0);err=C.get_last_error()&0xffffffff
        if n==0:detail["reportedError"]=err or None
        detail["canonicalMatched"]=bool(0<n<len(final) and final.value.casefold()==(chr(92)*2+"?"+chr(92)+str(p)).casefold());need(detail["canonicalMatched"])
        detail["part"]="security-info";actual=P();owner=P();code=self.a.security(h,1,5,C.byref(owner),None,None,None,C.byref(actual))
        detail["securityStatus"]=int(code);detail["ownerPresent"]=bool(owner.value);detail["descriptorPresent"]=bool(actual.value)
        try:
            need(code==0 and actual.value and owner.value)
            detail["part"]="owner"
            with self.a.known_sid(self.parent) as parent:detail["ownerMatched"]=self.a.sid_hash(owner)==self.a.sid_hash(parent)
            need(detail["ownerMatched"])
            detail["part"]="dacl-shape";control=W.WORD();revision=D();present=B();defaulted=B();acl=P()
            C.set_last_error(0);ok=self.probe.sd_control(actual,C.byref(control),C.byref(revision));err=C.get_last_error()&0xffffffff
            if not ok:detail["reportedError"]=err or None
            else:detail["daclProtected"]=bool(control.value&0x1000)
            need(ok and detail["daclProtected"] is True)
            C.set_last_error(0);ok=self.probe.sd_dacl(actual,C.byref(present),C.byref(acl),C.byref(defaulted));err=C.get_last_error()&0xffffffff
            if not ok:detail["reportedError"]=err or None
            else:detail["daclPresent"]=bool(present.value);detail["daclDefaulted"]=bool(defaulted.value)
            need(ok and present.value and acl.value and not defaulted.value)
            header=C.string_at(acl,8);size=int.from_bytes(header[2:4],"little");count=int.from_bytes(header[4:6],"little");detail["daclAceCount"]=count
            # Same S.dacl_bytes predicate on this one actual descriptor;
            # no second API attempt or weaker projected DACL acceptance.
            need(8<size<=512 and count==2)
            observed=C.string_at(acl,size);detail["part"]="dacl-bytes";detail["daclMatched"]=observed==expected;need(detail["daclMatched"])
        finally:
            if code==0 and actual.value:need(self.a.free(actual) is None)
        detail["part"]="physical-identity"
        return self.a.file_identity(h,directory)
    @contextmanager
    def held_directory(self,p,expected=None):
        detail=self.hold_detail(True);p=U["canonical"](p);detail["part"]="open";C.set_last_error(0);h=self.a.open(str(p),0x20000,1,None,3,0x200000|0x2000000,None);err=C.get_last_error()&0xffffffff
        if h in (None,P(-1).value):detail["reportedError"]=err or None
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
        i=len(self.dirs);self.mark("runtime-dir-descriptor",i)
        with self.descriptor(True) as (sa,expected):
            self.mark("runtime-dir-create",i);C.set_last_error(0);ok=self.mkdir(str(p),C.byref(sa));self.api_result(ok,C.get_last_error()&0xffffffff)
            self.mark("runtime-dir-hold",i);held=self.holds.enter_context(self.held_directory(p,expected))
            identity=self.identity(held[0],p,True,expected)[:3]
            self.owned.append((p,True,identity,None,expected));self.dirs.add(p)
            if self.trace is not None:self.trace.knownDirectories=len(self.dirs)
    def directories(self,p):
        need(p==self.root or p.is_relative_to(self.root))
        if p in self.dirs:return
        if p!=self.root:self.directories(p.parent)
        self.new_dir(p)
    def copy(self,kind,name,source,size,digest):
        p=self.root/relative(kind,name);empty=kind=="python" and empty_stdlib(name);need(G["digest"](digest) and G["uint"](size,CAP) and (size==0 and digest==EMPTY_SHA if empty else size>0) and self.files<MAX_FILES and self.bytes+size<=CAP and str(p).casefold() not in self.names)
        self.directories(p.parent);need(not p.exists() and not p.is_symlink())
        i=self.files;self.mark("runtime-file-descriptor",i)
        with self.descriptor(False) as (sa,expected):
            self.mark("runtime-file-create",i);C.set_last_error(0);h=self.a.open(str(p),0xc0020000,1,C.byref(sa),1,0x200000,None)
            self.api_result(h not in (None,P(-1).value),C.get_last_error()&0xffffffff)
            try:
                self.mark("runtime-file-identity",i);identity=self.identity(h,p,False,expected)[:3]
                self.mark("runtime-file-copy",i);C.set_last_error(0);ok=self.a.seek(source,0,None,0);self.api_result(ok,C.get_last_error()&0xffffffff)
                remaining=size;hashing=hashlib.sha256()
                if empty:need(empty_file_hash(self.a,source,name)==digest)
                while remaining:
                    n=min(remaining,1<<20);buf=C.create_string_buffer(n);got=D();written=D()
                    C.set_last_error(0);ok=self.a.read(source,buf,n,C.byref(got),None);self.api_result(ok,C.get_last_error()&0xffffffff);need(got.value==n)
                    hashing.update(buf.raw);C.set_last_error(0);ok=self.write(h,buf,n,C.byref(written),None);self.api_result(ok,C.get_last_error()&0xffffffff);need(written.value==n);remaining-=n
                need(hashing.hexdigest()==digest);C.set_last_error(0);ok=self.flush(h);self.api_result(ok,C.get_last_error()&0xffffffff)
                actual=self.identity(h,p,False,expected);need(actual[:3]==identity and actual[3]==size and (empty_file_hash(self.a,h,name) if empty else self.a.file_hash(h,size))==digest)
            except Exception as problem:
                if self.trace is not None:self.trace.capture(problem)
                raise
            finally:
                try:
                    previous=dict(self.trace.current) if self.trace is not None else None
                    self.mark("runtime-file-close",i);C.set_last_error(0);ok=self.a.close(h);err=C.get_last_error()&0xffffffff
                    if not ok:self.api_result(ok,err)
                    elif previous is not None:self.trace.current=previous
                except Exception as problem:
                    if self.trace is not None:self.trace.capture(problem,cleanup=True)
                    raise
            self.mark("runtime-file-final-hold",i);held=self.holds.enter_context(held_stdlib(self.a,p,self.root/"python",name) if empty else self.a.held(U["canonical"](p),False))
            # Last-write metadata may settle only when the write handle is
            # closed. Bind physical ID + exact size/bytes across that boundary,
            # then freeze the final full identity for drain and removal.
            final=self.identity(held[0],p,False,expected);need(final[:3]==identity and final[3]==size and held[2]==digest)
            self.owned.append((p,False,final,digest,expected))
            self.names.add(str(p).casefold());self.files+=1;self.bytes+=size
            if self.trace is not None:self.trace.knownFiles=self.files
            return p,held
    def clean(self):
        # Only recorded exact file/dir identities; no recursive deletion,
        # no relabeling or cleanup of incomplete/unrecognized bytes.
        di=len(self.dirs);fi=self.files
        for p,directory,identity,digest,expected in reversed(self.owned):
            if directory:di-=1;self.mark("runtime-remove-directory",di)
            else:fi-=1;self.mark("runtime-remove-file",fi)
            p=U["canonical"](p)
            C.set_last_error(0);h=self.a.open(str(p),0x10000|0x20000|(0 if directory else 0x80000000),1,None,3,0x200000|(0x2000000 if directory else 0),None)
            self.api_result(h not in (None,P(-1).value),C.get_last_error()&0xffffffff)
            try:
                actual=self.identity(h,p,directory,expected)
                if directory:need(actual[:3]==identity and not any(p.iterdir()))
                else:
                    empty=p==self.root/"python"/Path(EMPTY_STDLIB) and actual[3]==0 and digest==EMPTY_SHA
                    need(actual==identity and (empty_file_hash(self.a,h,EMPTY_STDLIB) if empty else self.a.file_hash(h,actual[3]))==digest)
                remove=C.c_ubyte(1);C.set_last_error(0);ok=self.disposition(h,4,C.byref(remove),C.sizeof(remove));self.api_result(ok,C.get_last_error()&0xffffffff)
            finally:need(self.a.close(h))
            need(not p.exists() and not p.is_symlink())
            if self.trace is not None:
                if directory:self.trace.removedDirectories+=1
                else:self.trace.removedFiles+=1
@contextmanager
def runtime_stage(api,probe,resources,work,parent,user,trace=None):
    G["require_preflight_admission"](os.environ)
    trace=trace if trace is not None else LifecycleTrace();trace.begin("runtime-scope")
    work=U["canonical"](work);root=work/"runtime"
    need(not root.exists() and not root.is_symlink())
    with ExitStack() as holds:
        stage=RuntimeStage(api,probe,root,parent,user,holds,trace)
        try:
            stage.directories(root)
            yield stage
        except Exception as problem:
            trace.capture(problem);raise
        finally:
            previous=dict(trace.current)
            try:
                trace.begin("runtime-drain");resources.no_launch_if_fresh();resources.child_closed()
                trace.begin("runtime-release");holds.close()
                stage.clean()
            except Exception as problem:
                trace.capture(problem,cleanup=True);raise
            else:trace.current=previous
