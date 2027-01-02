"""Read-only same-Job diagnostic, never a new admitted process role."""
import ctypes as C,hashlib,json,time,runpy
from ctypes import wintypes as W
from pathlib import Path
from contextlib import ExitStack
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
A=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
H=W.HANDLE;D=W.DWORD;P=C.c_void_p;B=W.BOOL
KEY=0x52464357;CAP=32;MEMBERS=8
PHASES=("claim","token","profile-api","profile-hold","ui","runtime-path","manifest","stdlib","modules","sources","proof","result-write")
ENTRY_PHASES=("admission","userenv-pin","argv","runtime-path","api-setup","claim-path","result-path","claim-hold","claim-read","claim-parse","claim-identity","collect","result-open","result-identity","result-write","result-recheck","result-close","claim-release")
ENTRY_CODES={phase:0x60+i for i,phase in enumerate(ENTRY_PHASES)}
def entry_error(phase):
    need(phase in ENTRY_CODES);return ENTRY_CODES[phase]
def entry_diagnostic(root_exit):
    by={v:k for k,v in ENTRY_CODES.items()}
    return {"exitCode":root_exit,"phase":by[root_exit]} if type(root_exit) is int and root_exit in by else None
REASONS=("PORT_ERROR","MEMBER_CAP","EVENT_CAP","UNRESOLVED_MEMBER","DUPLICATE_NEW","FOREIGN_EVENT","INCOMPLETE_COVERAGE","DRAIN_UNPROVEN","CLEANUP_UNVERIFIED")
def need(ok):G["need"](ok,"CPWL_DIAGNOSTIC_NONPASS")
def sha(v):return hashlib.sha256(G["canonical"](v)).hexdigest()
def child_failure(nonce,phase,problem):
    error=getattr(problem,"winerror",None) if isinstance(problem,OSError) else None
    return validate_child({"schema":1,"marker":"STANDARD_USER_CPWL_CHILD_NONPASS","nonce":nonce,"phase":phase,"win32Error":error if G["uint"](error) and error>0 else None,"ctypesArgumentError":isinstance(problem,C.ArgumentError)})
def validate_child(row):
    need(G["exact"](row,"schema marker nonce phase win32Error ctypesArgumentError") and type(row["schema"]) is int and row["schema"]==1 and row["marker"]=="STANDARD_USER_CPWL_CHILD_NONPASS" and G["nonce"](row["nonce"]) and row["phase"] in PHASES and type(row["ctypesArgumentError"]) is bool and (row["win32Error"] is None or G["uint"](row["win32Error"]) and row["win32Error"]>0 and not row["ctypesArgumentError"]))
    return row
def validate_member(row):
    need(G["exact"](row,"identitySha256 role executableSha256 size ownerTokenMatched tokenSession tokenType tokenStateSha256 adminEnabled restricted exitCode newObserved") and G["digest"](row["identitySha256"]) and row["role"] in ("ROOT","SYSTEM32_CONHOST","UNKNOWN") and type(row["newObserved"]) is bool)
    need((row["executableSha256"] is None)==(row["size"] is None) and (row["executableSha256"] is None or G["digest"](row["executableSha256"]) and G["uint"](row["size"],128<<20) and row["size"]>0))
    need(row["role"]!="UNKNOWN" or row["executableSha256"] is None)
    need(row["ownerTokenMatched"] is None or type(row["ownerTokenMatched"]) is bool)
    need((row["ownerTokenMatched"] is None)==(row["tokenSession"] is None)==(row["tokenType"] is None)==(row["tokenStateSha256"] is None)==(row["adminEnabled"] is None)==(row["restricted"] is None))
    need(row["tokenStateSha256"] is None or G["digest"](row["tokenStateSha256"]) and type(row["adminEnabled"]) is bool and type(row["restricted"]) is bool)
    need(row["tokenSession"] is None or G["uint"](row["tokenSession"]) and row["tokenType"] in (1,2) and type(row["tokenType"]) is int)
    need(row["exitCode"] is None or G["uint"](row["exitCode"]))
    return row
def validate_job(row):
    need(G["exact"](row,"schema total active members reasons coverageComplete authority") and type(row["schema"]) is int and row["schema"]==1 and G["uint"](row["total"]) and G["uint"](row["active"]) and row["active"]<=row["total"] and type(row["members"]) is list and len(row["members"])<=MEMBERS and type(row["reasons"]) is list and row["reasons"]==sorted(set(row["reasons"])) and set(row["reasons"])<=set(REASONS) and type(row["coverageComplete"]) is bool and row["authority"] is False)
    for m in row["members"]:validate_member(m)
    need(len({m["identitySha256"] for m in row["members"]})==len(row["members"]) and sum(m["role"]=="ROOT" for m in row["members"])<=1)
    actual=(not row["reasons"] and row["active"]==0 and row["total"]==len(row["members"]) and sum(m["role"]=="ROOT" for m in row["members"])==1 and all(m["newObserved"] and m["exitCode"] is not None and m["executableSha256"] is not None and m["ownerTokenMatched"] is not None for m in row["members"]))
    need(row["coverageComplete"] is actual)
    return row
# Exact independently reviewed hosted observation. No global image allowlist.
CONHOST_PIN={"role":"SYSTEM32_CONHOST","executableSha256":"baba49309239d69742d8c7508d21ae2141761b4c194049e42b31c27259b5eb6b","size":1015808}
ROOT_PIN={"role":"ROOT","executableSha256":"4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a","size":104952}
def exact_two_drained(row,root_exit,session=None):
    validate_job(row)
    need(row["coverageComplete"] and row["total"]==2 and row["active"]==0 and len(row["members"])==2 and G["uint"](root_exit))
    by={m["role"]:m for m in row["members"]};need(set(by)=={"ROOT","SYSTEM32_CONHOST"})
    root=by["ROOT"];console=by["SYSTEM32_CONHOST"]
    for member,pin in ((root,ROOT_PIN),(console,CONHOST_PIN)):
        need(all(type(member[k]) is type(v) and member[k]==v for k,v in pin.items()) and member["newObserved"] is True and member["ownerTokenMatched"] is True and member["tokenType"]==1 and member["adminEnabled"] is False and member["restricted"] is False and G["digest"](member["tokenStateSha256"]))
    need(root["exitCode"]==root_exit and console["exitCode"]==0 and root["tokenStateSha256"]==console["tokenStateSha256"] and root["tokenSession"]==console["tokenSession"] and (session is None or type(session) is int and root["tokenSession"]==session))
    return row
class Associate(C.Structure):
    _fields_=[("key",P),("port",H)]
class Observer:
    def __init__(self,k,job,api,exe,owner,birth):
        G["require_cpwl_compatible_admission"](__import__("os").environ)
        self.k=k;self.job=job;self.api=api;self.exe=exe;self.owner=owner;self.birth=birth;self.entries={};self.new=set();self.exits=set();self.reasons=set();self.port=None;self.root=None;self.count=0;self.stack=ExitStack()
        bind=A["bind"]
        self.close_handle=bind(k,"CloseHandle",B,[H]);create=bind(k,"CreateIoCompletionPort",H,[H,H,C.c_size_t,D]);self.pop=bind(k,"GetQueuedCompletionStatus",B,[H,C.POINTER(D),C.POINTER(C.c_size_t),C.POINTER(P),D])
        self.open=bind(k,"OpenProcess",H,[D,B,D]);self.pid=bind(k,"GetProcessId",D,[H]);self.member=bind(k,"IsProcessInJob",B,[H,H,C.POINTER(B)]);self.image=bind(k,"QueryFullProcessImageNameW",B,[H,D,W.LPWSTR,C.POINTER(D)]);self.native_image=bind(k,"K32GetProcessImageFileNameW",D,[H,W.LPWSTR,D]);self.wait=bind(k,"WaitForSingleObject",D,[H,D]);self.exit=bind(k,"GetExitCodeProcess",B,[H,C.POINTER(D)]);self.times=bind(k,"GetProcessTimes",B,[H,*([C.POINTER(W.FILETIME)]*4)])
        setjob=bind(k,"SetInformationJobObject",B,[H,C.c_int,P,D])
        self.port=create(P(-1).value,None,0,1);need(bool(self.port))
        try:
            assoc=Associate(KEY,self.port);need(setjob(job,7,C.byref(assoc),C.sizeof(assoc)))
        except BaseException:
            self.close();raise
    def observe(self,h,pid,root):
        def identity():
            member=B();need(self.member(h,self.job,C.byref(member)) and member.value and self.pid(h)==pid)
            return self.birth(self.times,h)
        born=identity();b=C.create_unicode_buffer(32768);n=D(len(b));need(self.image(h,0,b,C.byref(n)) and 0<n.value<len(b) and n.value==len(b.value))
        path=Path(b.value);need(path.is_absolute());system=U["canonical"](self.api.a.system_root());role="ROOT" if root and path==self.exe else "SYSTEM32_CONHOST" if not root and path==system/"conhost.exe" else "UNKNOWN"
        row={"identitySha256":sha([pid,str(born)]),"role":role,"executableSha256":None,"size":None,"ownerTokenMatched":None,"tokenSession":None,"tokenType":None,"tokenStateSha256":None,"adminEnabled":None,"restricted":None,"exitCode":None,"newObserved":False}
        if role!="UNKNOWN":
            p=U["canonical"](path);held=self.stack.enter_context(self.api.a.held(p,False));nt=C.create_unicode_buffer(32768);backing=C.create_unicode_buffer(32768)
            need(0<self.native_image(h,nt,len(nt))<len(nt)-1 and 0<self.api.a.final(held[0],backing,len(backing),2)<len(backing)-1 and nt.value.casefold()==backing.value.casefold())
            row.update(executableSha256=held[2],size=self.api.a.file_identity(held[0],False)[3])
        else:self.reasons.add("UNRESOLVED_MEMBER")
        tok=H()
        if self.api.open_token(h,8,C.byref(tok)):
            try:
                data=self.api.a.token_info(tok,1);need(len(data)>=C.sizeof(R["SID_ATTR"]));sid=R["SID_ATTR"].from_buffer(data).sid
                need(self.api.a.validsid(sid));session=self.api.a.token_info(tok,12);kind=self.api.a.token_info(tok,8);need(len(session)>=4 and len(kind)>=4)
                with self.api.a.known_sid("S-1-5-32-544") as admin,self.api.a.known_sid("S-1-5-32-545") as users:
                    state=self.api.a.token_state(tok,self.api.a.sid_hash(admin),self.api.a.sid_hash(users),self.api.a.dangerous_ids())
                need(int.from_bytes(kind[:4],"little")==state["tokenType"])
                row.update(ownerTokenMatched=self.api.a.sid_hash(sid)==self.owner,tokenSession=int.from_bytes(session[:4],"little"),tokenType=state["tokenType"],tokenStateSha256=state["effectiveStateSha256"],adminEnabled=state["adminEnabled"],restricted=state["restricted"])
            finally:need(self.close_handle(tok))
        else:self.reasons.add("UNRESOLVED_MEMBER")
        n=D(len(b));need(self.image(h,0,b,C.byref(n)) and Path(b.value)==path and identity()==born)
        return validate_member(row)
    def bind_root(self,h,pid,born,expected_sha,session):
        need(self.root is None);row=self.observe(h,pid,True)
        need(row["identitySha256"]==sha([pid,str(born)]) and row["role"]=="ROOT" and row["executableSha256"]==expected_sha and row["ownerTokenMatched"] is True and row["tokenType"]==1 and row["tokenSession"]==session and row["adminEnabled"] is False and row["restricted"] is False)
        self.root=pid;self.entries[pid]=(h,False,row)
    def poll(self):
        if self.port is None or self.count>=CAP:return
        until=time.monotonic()+.05
        while self.count<CAP and time.monotonic()<until:
            msg=D();key=C.c_size_t();raw=P();C.set_last_error(0)
            if not self.pop(self.port,C.byref(msg),C.byref(key),C.byref(raw),0):
                if C.get_last_error()!=258:self.reasons.add("PORT_ERROR")
                return
            self.count+=1;pid=int(raw.value or 0);code=int(msg.value)
            if key.value!=KEY or code not in (4,6,7,8) or (code==4 and pid!=0) or (code!=4 and not 0<pid<=0xffffffff):self.reasons.add("FOREIGN_EVENT");continue
            if code==4:continue
            if code in (7,8):self.exits.add(pid);continue
            if pid in self.new:self.reasons.add("DUPLICATE_NEW");continue
            self.new.add(pid)
            if pid==self.root:continue
            if len(self.entries)>=MEMBERS:self.reasons.add("MEMBER_CAP");continue
            h=self.open(0x1000|0x100000,False,pid)
            if not h:self.reasons.add("UNRESOLVED_MEMBER");continue
            try:
                row=self.observe(h,pid,False);self.entries[pid]=(h,True,row);h=None
            except Exception:self.reasons.add("UNRESOLVED_MEMBER")
            finally:
                if h and not self.close_handle(h):self.reasons.add("CLEANUP_UNVERIFIED")
        if self.count>=CAP:self.reasons.add("EVENT_CAP")
    def finish(self,total,active):
        self.poll();rows=[]
        for pid,(h,_,row) in sorted(self.entries.items()):
            ec=D();status=int(ec.value) if self.wait(h,0)==0 and self.exit(h,C.byref(ec)) else None
            rows.append({**row,"exitCode":status,"newObserved":pid in self.new})
        if total!=len(rows) or set(self.entries)!=self.new or not self.exits<=set(self.entries):self.reasons.add("INCOMPLETE_COVERAGE")
        if active!=0 or any(r["exitCode"] is None for r in rows):self.reasons.add("DRAIN_UNPROVEN")
        if any(r["executableSha256"] is None or r["ownerTokenMatched"] is None for r in rows):self.reasons.add("UNRESOLVED_MEMBER")
        return validate_job({"schema":1,"total":total,"active":active,"members":rows,"reasons":sorted(self.reasons),"coverageComplete":not self.reasons,"authority":False})
    def close(self):
        # All observer-owned handles are released even on one close failure;
        # root handle is borrowed, never closed here.
        ok=True
        try:
            for h,owned,_ in self.entries.values():
                if owned:
                    try:ok=bool(self.close_handle(h)) and ok
                    except Exception:ok=False
        finally:
            try:self.stack.close()
            finally:
                if self.port is not None:
                    port=self.port;self.port=None
                    ok=bool(self.close_handle(port)) and ok
        need(ok)
