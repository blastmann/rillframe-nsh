"""Separate CPWL harmless backend. Actual admission requires its exact hosted CPWL-only policy.
Historical CreateProcessAsUserW 1314 is never retried or reclassified by this module.
"""
import ctypes as C,hashlib,json,os,re,runpy,subprocess,threading,time
from contextlib import ExitStack,contextmanager,nullcontext
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
A=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
S=runpy.run_path(str(HERE/"windows-0111-standard-user-scope.py"))
J=runpy.run_path(str(HERE/"windows-0111-standard-user-job.py"))
U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
H=W.HANDLE;D=W.DWORD;B=W.BOOL;P=C.c_void_p
CAP=4096;SELF_FOREIGN_RESULT_CAP=8192;DEADLINE=30;CREATE_FLAGS=0x08000404;LOGON_FLAGS=0
# Manual exact parent-owned loaded profile; no double profile loading.
CPWL_ADMISSION="EXPLICIT_CPWL_POLICY_ONLY"
CPWL_ARGS=(W.LPCWSTR,W.LPCWSTR,P,D,W.LPCWSTR,W.LPWSTR,D,P,W.LPCWSTR,C.POINTER(U["SI"]),C.POINTER(U["PI"]))
CLAIM_MASK=0x1200a9
RESULT_MASK=0x120082 # FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE; no delete
def need(ok):G["need"](ok,"STANDARD_USER_CPWL_NONPASS")
def require_admission():
    # Explicit separate shared helper admission, never old CPAS policy.
    need(CPWL_ADMISSION=="EXPLICIT_CPWL_POLICY_ONLY")
    return G["require_cpwl_compatible_admission"](os.environ)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def physical_digest(identity):return sha(G["canonical"](list(identity[:3])))
def child_token(original,actual):
    G["validate_token"](original,original["userSidSha256"]);G["validate_token"](actual,original["userSidSha256"])
    need(actual["logonSidSha256"]!=original["logonSidSha256"] and all(actual[k]==v for k,v in original.items() if k!="logonSidSha256"))
    return actual
def account_ui_sddl(parent,user,role):
    need(type(parent) is str and type(user) is str and parent!=user and all(re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",s) for s in (parent,user)) and role in S["MASKS"])
    mask=f"0x{S['MASKS'][role]:x}"
    return f"D:P(A;;{mask};;;{parent})(A;;{mask};;;{user})"
def file_sddl(parent,user,role):
    need(type(parent) is str and type(user) is str and parent!=user and all(re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",s) for s in (parent,user)) and role in ("claim","result"))
    mask=CLAIM_MASK if role=="claim" else RESULT_MASK
    return f"O:{parent}D:P(A;;FA;;;{parent})(A;;0x{mask:x};;;{user})"
class OneShotCredential:
    def __init__(self,name,buffer):
        need(re.fullmatch(r"rfstd[a-f0-9]{15}",name) and isinstance(buffer,C.Array) and buffer._type_ is C.c_wchar and len(buffer)==49 and buffer[48]=="\0")
        self.name=name;self._buffer=buffer;self._thread=threading.current_thread();self._used=False;self._accepted=False
    @property
    def wiped(self):return self._used is True and self._buffer is None
    @property
    def accepted(self):return self._accepted is True
    def wipe(self):
        need(threading.current_thread() is self._thread)
        if self._buffer is not None:
            C.memset(C.addressof(self._buffer),0,C.sizeof(self._buffer));self._buffer=None
    def invoke(self,fn,name,exe,command,env,work,si,pi):
        need(threading.current_thread() is self._thread and not self._used and self._buffer is not None)
        self._used=True
        try:
            need(name==self.name)
            # CPWL documented command-line maximum 1024 WCHAR incl NUL.
            need(isinstance(command,C.Array) and command._type_ is C.c_wchar and 1<len(command)<=1024 and isinstance(env,C.Array) and env._type_ is C.c_wchar)
            need(tuple(fn.argtypes)==CPWL_ARGS and fn.restype is B and type(si) is U["SI"] and type(pi) is U["PI"] and si.cb==C.sizeof(si)==104 and not si.flags and not any((si.stdin,si.stdout,si.stderr)) and bool(si.desktop) and all(isinstance(p,Path) and p.is_absolute() for p in (exe,work)))
            C.set_last_error(0);ok=fn(name,".",C.cast(self._buffer,P),LOGON_FLAGS,str(exe),command,CREATE_FLAGS,env,str(work),C.byref(si),C.byref(pi));error=C.get_last_error()&0xffffffff
            self._accepted=bool(ok);return self._accepted,error if not ok and error else None
        finally:self.wipe()
@contextmanager
def owned_account(api,nonce,privileges):
    require_admission()
    name=A["account_name"](nonce);need(api.get(name) is None)
    identity=token=None;created=yielded=False
    try:
        with A["password_buffer"](as_array=True) as password:
            api.create(name,C.cast(password,P));created=True;identity=api.get(name);need(identity is not None)
            need(api.provision_users_only(name,identity));token=api.logon_user(name,C.cast(password,P))
            old=api.token_row(token,identity,privileges,api.current_session(privileges));credential=OneShotCredential(name,password)
            try:yielded=True;yield name,identity,token,old,credential
            finally:credential.wipe()
    finally:
        if yielded:api.require_dependents_closed()
        if token is not None:api.close_token(token)
        if created:need(identity is not None);api.delete_exact(name,identity)

class OwnedCapture:
    """Two fixed freshly created files under retained owned work root.
    Same physical IDs/owner/DACL before and after. Result is writable only
    by exact account SID while child runs; no delete share, no ambient output.
    """
    self_foreign=False # historical default; actual constructor explicitly validates true
    def __init__(self,stage,work,parent,user,*,self_foreign=False):
        need(type(self_foreign) is bool)
        if self_foreign:runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_self_foreign"]()
        require_admission();self.self_foreign=self_foreign
        self.stage=stage;self.a=stage.a;self.probe=stage.probe;self.work=U["canonical"](work)
        self.parent=parent;self.user=user;self.rows={};self.held=None;self.claim=None
        k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);bind=A["bind"]
        self.write=bind(k,"WriteFile",B,[H,P,D,C.POINTER(D),P]);self.flush=bind(k,"FlushFileBuffers",B,[H]);self.disposition=bind(k,"SetFileInformationByHandle",B,[H,C.c_int,P,D])
    def path(self,role):
        need(role in ("claim","result"));return self.work/("cpwl-"+role+".json")
    @contextmanager
    def descriptor(self,role):
        sd=P();n=D();need(self.probe.sddl(file_sddl(self.parent,self.user,role),1,C.byref(sd),C.byref(n)) and sd.value)
        try:
            need(0<n.value<=2048);yield S["SA"](C.sizeof(S["SA"]),sd,False),S["dacl_bytes"](self.probe,sd)
        finally:need(self.a.free(sd) is None)
    def create(self,role):
        p=self.path(role);need(role not in self.rows and not p.exists() and not p.is_symlink())
        with self.descriptor(role) as (attrs,dacl):
            h=self.a.open(str(p),0xc0020000,1,C.byref(attrs),1,0x200000,None);need(h not in (None,P(-1).value))
            try:
                identity=self.stage.identity(h,p,False,dacl);need(identity[3]==0);self.rows[role]=(p,identity[:3],dacl)
            finally:need(self.a.close(h))
    def check(self,role,h):
        p,physical,dacl=self.rows[role];need(U["canonical"](p)==p)
        identity=self.stage.identity(h,p,False,dacl);need(identity[:3]==physical and 0<=identity[3]<=(SELF_FOREIGN_RESULT_CAP if self.self_foreign and role=="result" else CAP))
        return identity
    def read(self,role,h):
        before=self.check(role,h);need(0<before[3]<=(SELF_FOREIGN_RESULT_CAP if self.self_foreign and role=="result" else CAP) and self.a.seek(h,0,None,0));b=C.create_string_buffer(before[3]);n=D()
        need(self.a.read(h,b,len(b),C.byref(n),None) and n.value==len(b));need(self.check(role,h)==before)
        return b.raw
    def prepare(self):
        self.create("claim");self.create("result")
        p=self.path("result");h=self.a.open(str(p),0x80020000,3,None,3,0x200000,None);need(h not in (None,P(-1).value))
        self.held=h;need(self.check("result",h)[3]==0)
    def bind_claim(self,claim):
        need(self.held is not None and self.claim is None)
        if self.self_foreign:need(G["exact"](claim,"harmlessClaim nativeClaim") and claim["nativeClaim"]["schema"]==3)
        envelope={"schema":1,"claim":claim,"claimIdentitySha256":physical_digest(self.rows["claim"][1]),"resultIdentitySha256":physical_digest(self.rows["result"][1])}
        raw=G["canonical"](envelope);need(0<len(raw)<=CAP)
        p=self.path("claim");h=self.a.open(str(p),0xc0020000,1,None,3,0x200000,None);need(h not in (None,P(-1).value))
        try:
            need(self.check("claim",h)[3]==0);buf=C.create_string_buffer(raw);n=D();need(self.write(h,buf,len(raw),C.byref(n),None) and n.value==len(raw) and self.flush(h));need(self.read("claim",h)==raw)
        finally:need(self.a.close(h))
        h=self.a.open(str(p),0x80020000,1,None,3,0x200000,None);need(h not in (None,P(-1).value));self.claim=h
        need(self.read("claim",h)==raw);return raw
    def poll_size(self):
        need(self.held is not None);return self.check("result",self.held)[3]
    def finish(self):
        need(self.held is not None and self.claim is not None)
        first=self.read("result",self.held);claim_raw=self.read("claim",self.claim)
        need(self.a.close(self.held));self.held=None
        h=self.a.open(str(self.path("result")),0x80020000,1,None,3,0x200000,None);need(h not in (None,P(-1).value));self.held=h
        need(self.read("result",h)==first)
        return first,claim_raw
    def cleanup(self,ledger):
        ledger.require_closed()
        for key in ("held","claim"):
            h=getattr(self,key)
            if h is not None:need(self.a.close(h));setattr(self,key,None)
        for role in reversed(tuple(self.rows)):
            p,_,_=self.rows[role];h=self.a.open(str(p),0x10000|0x80020000,1,None,3,0x200000,None);need(h not in (None,P(-1).value))
            try:
                self.check(role,h);remove=C.c_ubyte(1);need(self.disposition(h,4,C.byref(remove),C.sizeof(remove)))
            finally:need(self.a.close(h))
            need(not p.exists() and not p.is_symlink());del self.rows[role]
        # Any unrecorded partial file blocks outer work cleanup (no recursive delete).

def validate_file_proof(raw,claim):
    return J["validate_proof"](raw,claim)
def locale_result(raw,claim,*,composite=False):
    record=json.loads(raw);need(raw==G["canonical"](record) and G["exact"](record,"baselineProof localeLoader"+(" directChildProof" if composite else "")))
    if composite:
        need(G["exact"](claim,"harmlessClaim directClaim"));parent=claim["directClaim"];claim=claim["harmlessClaim"]
    proof=validate_file_proof(G["canonical"](record["baselineProof"]),claim)
    L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))
    if composite:
        F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))
        current=F["locale_baseline_from_direct"](proof,record["directChildProof"],parent,claim["token"])
    else:current=proof
    L["validate_result"](record["localeLoader"],claim,current)
    return record

def validate_capture_receipt(row,raw,claim_raw,*,native_plan=None,locale=False,composite=False,self_foreign=False):
    need(G["exact"](row,"schema mode claimSize claimSha256 resultSize resultSha256 claimIdentitySha256 resultIdentitySha256 noDeleteHold noWriteFinalHold naturalDrain") and type(row["schema"]) is int and row["schema"]==1 and row["mode"]=="OWNED_FILE_CAPTURE")
    need(type(self_foreign) is bool and type(raw) is bytes and type(claim_raw) is bytes and 0<len(raw)<=(SELF_FOREIGN_RESULT_CAP if self_foreign else CAP) and 0<len(claim_raw)<=CAP)
    need(type(row["claimSize"]) is int and row["claimSize"]==len(claim_raw) and row["claimSha256"]==sha(claim_raw) and type(row["resultSize"]) is int and row["resultSize"]==len(raw) and row["resultSha256"]==sha(raw))
    need(all(row[k] is True for k in ("noDeleteHold","noWriteFinalHold","naturalDrain")) and all(G["digest"](row[k]) for k in ("claimIdentitySha256","resultIdentitySha256")) and row["claimIdentitySha256"]!=row["resultIdentitySha256"])
    env=json.loads(claim_raw);need(claim_raw==G["canonical"](env) and G["exact"](env,"schema claim claimIdentitySha256 resultIdentitySha256") and type(env["schema"]) is int and env["schema"]==1 and all(env[k]==row[k] for k in ("claimIdentitySha256","resultIdentitySha256")))
    need(type(locale) is type(composite) is type(self_foreign) is bool and (not locale or native_plan is None) and (not composite or locale) and (not self_foreign or native_plan is not None))
    if locale:locale_result(raw,env["claim"],composite=composite)
    elif native_plan is None:validate_file_proof(raw,env["claim"])
    else:
        N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));typed=env["claim"];need(G["exact"](typed,"harmlessClaim nativeClaim"))
        native=typed["nativeClaim"];N["validate_foreign_claim"](native,{k:native[k] for k in ("recipeHead","recipeTree","runId","nonce")},native_plan);need(native["schema"]==(3 if self_foreign else 2))
        result=N["foreign_result"](raw,native);validate_file_proof(G["canonical"](result["baselineProof"]),typed["harmlessClaim"])
    return row

PHASES=frozenset(("admission","account","userenv-observation","stage","material","userenv-review","profile","ui","manifest","resources","account-cleanup","capture-prepare","job-create","job-limits","process-create","job-assign","birth","claim-bind","resume","capture","result","cleanup"))
FLAGS=("ledgerStarted","jobCreated","processCreated","processHandlePresent","threadHandlePresent","processHandles","assigned","resumed","rootSignaled","cleanupDrainVerified","ledgerClosed","captureRemoved")
class Trace:
    def __init__(self):
        self.row={**dict.fromkeys(FLAGS,False),**dict.fromkeys(("rootExit","totalProcesses","activeProcesses"),None)}
        self.phase="admission";self.errorCode=None;self.first=None;self.rollback=None;self.childDiagnostic=None;self.childCapture=None;self.memberDiagnostic=None;self.entryDiagnostic=None;self.localeCapture=None;self.directClaim=None
    def begin(self,phase):need(phase in PHASES);self.phase=phase;self.errorCode=None
    def error(self,error):
        if type(error) is int and 0<error<=0xffffffff:self.errorCode=error
    def capture(self,problem,cleanup=False):
        if isinstance(problem,OSError):self.error(getattr(problem,"winerror",None))
        f={"phase":self.phase,"errorCode":self.errorCode,"ctypesArgumentError":isinstance(problem,C.ArgumentError)}
        if f["ctypesArgumentError"]:f["errorCode"]=None
        if cleanup:self.rollback=f
        elif self.first is None:self.first=f
    def report(self):return validate_trace({"schema":4,**self.row,"firstFailure":self.first,"rollbackFailure":self.rollback,"childDiagnostic":self.childDiagnostic,"childCapture":self.childCapture,"memberDiagnostic":self.memberDiagnostic,"entryDiagnostic":self.entryDiagnostic})
def validate_trace(row):
    need(type(row) is dict and type(row.get("schema")) is int and row["schema"] in (1,2,3,4) and G["exact"](row,"schema firstFailure rollbackFailure rootExit totalProcesses activeProcesses "+" ".join(FLAGS)+(" childDiagnostic childCapture memberDiagnostic" if row["schema"]>=2 else "")+(" entryDiagnostic" if row["schema"]>=3 else "")) and all(type(row[k]) is bool for k in FLAGS))
    need(all(row[k] is None or G["uint"](row[k]) for k in ("rootExit","totalProcesses","activeProcesses")) and (row["totalProcesses"] is None)==(row["activeProcesses"] is None) and (row["totalProcesses"] is None or row["totalProcesses"]>=row["activeProcesses"]))
    for k,pre in (("jobCreated","ledgerStarted"),("processCreated","jobCreated"),("processHandlePresent","processCreated"),("threadHandlePresent","processCreated"),("assigned","processHandles"),("resumed","assigned"),("rootSignaled","processHandlePresent"),("ledgerClosed","cleanupDrainVerified"),("ledgerClosed","ledgerStarted"),("captureRemoved","ledgerClosed")):need(not row[k] or row[pre])
    need(row["processHandles"]==(row["processHandlePresent"] and row["threadHandlePresent"]) and (row["rootExit"] is None or row["rootSignaled"]))
    need(not row["cleanupDrainVerified"] or not row["processCreated"] or row["rootSignaled"] and row["processHandlePresent"])
    if row["cleanupDrainVerified"] and row["assigned"]:
        if row["schema"]==4 and row["resumed"]:
            need(row["rootSignaled"] and row["memberDiagnostic"] is not None and type(row["totalProcesses"]) is int and row["totalProcesses"]==2 and type(row["activeProcesses"]) is int and row["activeProcesses"]==0)
            runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))["exact_two_drained"](row["memberDiagnostic"],row["rootExit"])
        else:need(type(row["totalProcesses"]) is int and row["totalProcesses"]==1 and type(row["activeProcesses"]) is int and row["activeProcesses"]==0)
    for key in ("firstFailure","rollbackFailure"):
        f=row[key]
        if f is not None:need(G["exact"](f,"phase errorCode ctypesArgumentError") and f["phase"] in PHASES and (f["errorCode"] is None or type(f["errorCode"]) is int and 0<f["errorCode"]<=0xffffffff) and type(f["ctypesArgumentError"]) is bool and (not f["ctypesArgumentError"] or f["errorCode"] is None))
    if row["schema"]>=2:
        M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))
        capture=row["childCapture"]
        if capture is not None:
            need(G["exact"](capture,"status size") and capture["status"] in ("EMPTY","INVALID","VALID") and (capture["size"] is None or G["uint"](capture["size"],CAP)) and row["rootSignaled"] and row["rootExit"]==2 and row["activeProcesses"]==0)
            need((capture["status"]=="EMPTY")== (capture["size"]==0) and (capture["status"]=="VALID")== (row["childDiagnostic"] is not None))
        if row["childDiagnostic"] is not None:
            need(capture is not None and capture["status"]=="VALID")
            d=row["childDiagnostic"];need(row["rootSignaled"] and row["rootExit"]==2 and row["activeProcesses"]==0 and G["exact"](d,"proof size sha256"));M["validate_child"](d["proof"])
            raw=G["canonical"](d["proof"]);need(type(d["size"]) is int and d["size"]==capture["size"]==len(raw)<=CAP and d["sha256"]==sha(raw))
        if row["memberDiagnostic"] is not None:
            m=M["validate_job"](row["memberDiagnostic"]);need(row["assigned"] and row["rootSignaled"] and m["total"]==row["totalProcesses"] and m["active"]==row["activeProcesses"])
        if row["schema"]>=3:
            diag=row["entryDiagnostic"]
            if diag is not None:
                need(row["rootSignaled"] and row["resumed"] and row["assigned"] and diag==M["entry_diagnostic"](row["rootExit"]) and row["memberDiagnostic"] is not None)
                roots=[x for x in row["memberDiagnostic"]["members"] if x["role"]=="ROOT"]
                need(len(roots)==1);root=roots[0]
                need(root["exitCode"]==row["rootExit"] and root["newObserved"] is True and root["ownerTokenMatched"] is True and root["adminEnabled"] is False and root["restricted"] is False and root["tokenType"]==1 and root["executableSha256"]=="4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a" and root["size"]==104952)
    need(row["firstFailure"] is not None or row["rollbackFailure"] is not None);return row

def run_cpwl(ledger,api,stage,credential,name,identity,old,privileges,desktop,profile,temp,work,claim,policy,parent,trace,userenv_observation=None,*,native_layout=False,native_intent=None):
    if native_intent is not None:runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_self_foreign"]()
    need(type(native_layout) is bool and (native_intent is None or native_layout))
    if os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="true":need(native_layout and native_intent is None)
    if native_layout:runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_admission"]()
    require_admission()
    runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-userenv.py"))["require_reviewed"](userenv_observation)
    try:return _run_cpwl(ledger,api,stage,credential,name,identity,old,privileges,desktop,profile,temp,work,claim,policy,parent,trace,native_layout=native_layout,native_intent=native_intent)
    except Exception as problem:
        if trace.first is None and trace.rollback is None:trace.capture(problem)
        raise
def capture_deadline(started,*,composite=False,loader_seconds=None):
    # Existing 30s CPWL budget covers all non-loader work; the composite
    # adds the separately reviewed existing 30s inner locale envelope.
    # Absolute parent cap from resume, never refreshed by child progress.
    need(type(composite) is bool and type(started) in (int,float) and 0<=started<1e20)
    need((composite and type(loader_seconds) is int and loader_seconds==30) or (not composite and loader_seconds is None))
    return started+DEADLINE+(loader_seconds if composite else 0)

def forced_drain_diagnostic(observer,wait_root,exit_root,job_counts,clock,sleep):
    # Existing cleanup wait budget only; diagnostic never a natural drain
    # proof. Preserve actual root/member events before observer.close().
    end=clock()+5;root_signaled=False;root_exit=None;member=None
    while clock()<end:
        if observer is not None:observer.poll()
        root_signaled=wait_root()==0
        if root_signaled:root_exit=exit_root()
        z=job_counts();total,active=int(z.total),int(z.active)
        if root_signaled and active==0 and observer is not None:
            complete=set(observer.entries)==observer.new==observer.exits and total==len(observer.entries)
            if member is None or complete:
                member=observer.finish(total,active)
                if not (set(observer.entries)==observer.new==observer.exits and total==len(observer.entries)):
                    member={**member,"coverageComplete":False,"reasons":sorted(set(member["reasons"])|{"DRAIN_UNPROVEN"})}
            if complete:break
        remaining=end-clock()
        if remaining>0:sleep(min(.02,remaining))
    return root_signaled,root_exit,member

def _run_cpwl(ledger,api,stage,credential,name,identity,old,privileges,desktop,profile,temp,work,claim,policy,parent,trace,*,native_layout=False,native_intent=None):
    need(type(native_layout) is bool and (native_intent is None or native_layout))
    if native_layout:runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_admission"]()
    need(type(ledger) is J["JobLedger"] and threading.current_thread() is threading.main_thread() and threading.active_count()==1 and type(credential) is OneShotCredential and credential.name==name)
    need(name==A["account_name"](claim["nonce"]) and api.get(name)==identity and stage.parent==parent and stage.user==identity[0])
    need(desktop=="RFStd_"+claim["nonce"]+"\\Desk_"+claim["nonce"] and claim["token"]==old and claim["privilegeNames"]==list(privileges))
    need(G["exact"](policy,"pythonPath pythonSha256 sourceRoot sourcePins") and G["digest"](policy["pythonSha256"]) and (set(J["SOURCES"])|{"windows-0111-standard-user-cpwl.py","windows-0111-standard-user-cpwl-child.py"})<=set(policy["sourcePins"]) and len(policy["sourcePins"])<=128 and all(G["digest"](v) for v in policy["sourcePins"].values()))
    a=api.a;exe=U["canonical"](Path(policy["pythonPath"]));source=U["canonical"](Path(policy["sourceRoot"]));work=U["canonical"](work)
    need(exe==work/"runtime"/"python"/"python.exe" and source==work/"runtime"/"source")
    entry=U["canonical"](source/("windows-0111-standard-user-native-child.py" if native_layout else "windows-0111-standard-user-cpwl-child.py"))
    locale=os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="true"
    L=None;composite=os.environ.get("RF_EXACT_SOURCE_FIRST_LAYOUT_0111","false")=="true"
    if composite:need(locale and native_layout and native_intent is None)
    if locale:
        need(native_layout and native_intent is None);L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"));L["require_admission"](os.environ,internal=True)
    env=J["child_environment"](os.environ,U["canonical"](a.system_root()).parent,U["canonical"](profile),U["canonical"](temp))
    if locale:env["RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111"]="true"
    if composite:env["RF_EXACT_SOURCE_FIRST_LAYOUT_0111"]="true"
    if os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="true":need(composite);env["RF_COMPOSITE_LAYOUT_PROBE_0111"]="true"
    cmd=C.create_unicode_buffer(subprocess.list2cmdline([str(exe),"-I","-S","-B",str(entry),*(["locale" if locale else "foreign" if native_intent else "baseline"] if native_layout else []),claim["nonce"]]))
    envbuf=C.create_unicode_buffer("\0".join(f"{k}={v}" for k,v in sorted(env.items(),key=lambda r:r[0].casefold()))+"\0\0")
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);adv=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True);bind=A["bind"]
    create=bind(adv,"CreateProcessWithLogonW",B,list(CPWL_ARGS));createjob=bind(k,"CreateJobObjectW",H,[P,W.LPCWSTR]);setjob=bind(k,"SetInformationJobObject",B,[H,C.c_int,P,D]);assign=bind(k,"AssignProcessToJobObject",B,[H,H]);query=bind(k,"QueryInformationJobObject",B,[H,C.c_int,P,D,C.POINTER(D)])
    member=bind(k,"IsProcessInJob",B,[H,H,C.POINTER(B)]);wait=bind(k,"WaitForSingleObject",D,[H,D]);resume=bind(k,"ResumeThread",D,[H]);getpid=bind(k,"GetProcessId",D,[H]);gettid=bind(k,"GetThreadId",D,[H]);thread_owner=bind(k,"GetProcessIdOfThread",D,[H]);birthp=bind(k,"GetProcessTimes",B,[H,*([C.POINTER(W.FILETIME)]*4)]);birtht=bind(k,"GetThreadTimes",B,[H,*([C.POINTER(W.FILETIME)]*4)]);image=bind(k,"QueryFullProcessImageNameW",B,[H,D,W.LPWSTR,C.POINTER(D)])
    exitcode=bind(k,"GetExitCodeProcess",B,[H,C.POINTER(D)]);close=bind(k,"CloseHandle",B,[H]);kill=bind(k,"TerminateJobObject",B,[H,W.UINT]);killroot=bind(k,"TerminateProcess",B,[H,W.UINT])
    cap=OwnedCapture(stage,work,parent,identity[0],**({"self_foreign":True} if native_intent is not None else {}));stack=ExitStack();job=proc=thread=observer=None;created=assigned=natural=False;ledger._start();trace.row["ledgerStarted"]=True
    capture_started=None
    def capture_mark(phase):
        if trace.localeCapture is not None:L["capture_mark"](trace.localeCapture,phase,time.monotonic()-capture_started)
    def locale_snapshot():
        def ec():
            value=D();return int(value.value) if exitcode(proc,C.byref(value)) else None
        def current_counts():
            z=U["JOB_ACCOUNTING"]();need(assigned and query(job,1,C.byref(z),C.sizeof(z),None));return int(z.total),int(z.active)
        return L["capture_snapshot"](lambda:int(wait(proc,0)),ec,current_counts,observer)
    def close_observer():
        nonlocal observer
        if observer is None:return
        try:observer.close()
        except Exception:
            if trace.memberDiagnostic is not None:
                row=trace.memberDiagnostic;row["reasons"]=sorted(set(row["reasons"])|{"CLEANUP_UNVERIFIED"});row["coverageComplete"]=False
            raise
        finally:observer=None
    def counts():
        z=U["JOB_ACCOUNTING"]();need(query(job,1,C.byref(z),C.sizeof(z),None));trace.row["totalProcesses"]=int(z.total);trace.row["activeProcesses"]=int(z.active);return z
    def birth(fn,h):
        ts=[W.FILETIME() for _ in range(4)];need(fn(h,*[C.byref(t) for t in ts]));value=int(ts[0].dwHighDateTime)<<32|int(ts[0].dwLowDateTime);need(value>0);return value
    def token():
        h=H();need(api.open_token(proc,8,C.byref(h)))
        try:return child_token(old,api.token_row(h,identity,privileges,old["sessionId"]))
        finally:need(close(h))
    def verify_identity(pi,pb,tb,actual):
        need(wait(proc,0)==258 and wait(thread,0)==258 and getpid(proc)==pi.pid and gettid(thread)==pi.tid and thread_owner(thread)==pi.pid and birth(birthp,proc)==pb and birth(birtht,thread)==tb)
        buf=C.create_unicode_buffer(32768);n=D(len(buf));need(image(proc,0,buf,C.byref(n)) and Path(buf.value)==exe and token()==actual)
        z=counts();m=B();need(z.total==1 and z.active==1 and member(proc,job,C.byref(m)) and m.value)
    try:
        eh=stack.enter_context(a.held(exe,False));need(eh[2]==policy["pythonSha256"])
        for filename,digest in policy["sourcePins"].items():
            p=U["canonical"](source/filename);need(p.is_relative_to(source));need(stack.enter_context(a.held(p,False))[2]==digest)
        manifest_path=U["canonical"](work/"runtime-manifest.json")
        mh=stack.enter_context(a.held(manifest_path,False));need(mh[2]==claim["runtimeManifestSha256"])
        raw=manifest_path.read_bytes();need(0<len(raw)<=128<<10 and sha(raw)==mh[2])
        runtime=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"));manifest=runtime["validate_manifest"](json.loads(raw),cpwl=True,native_layout=native_layout);need(raw==G["canonical"](manifest))
        pin=next(r for r in manifest["modules"] if r["base"]=="system32" and r["relative"]=="userenv.dll")
        uh=stack.enter_context(a.held(U["canonical"](a.system_root()/"userenv.dll"),False));need(uh[2]==pin["sha256"] and a.file_identity(uh[0],False)[3]==pin["size"])
        trace.begin("capture-prepare");cap.prepare()
        trace.begin("job-create");job=createjob(None,None);need(bool(job));trace.row["jobCreated"]=True
        trace.begin("job-limits");limits=U["EXT_LIMITS"]();limits.basic.flags=0x2000|8;limits.basic.activeLimit=1;need(setjob(job,9,C.byref(limits),C.sizeof(limits)))
        M=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"));observer=M["Observer"](k,job,api,exe,old["userSidSha256"],birth)
        si=U["SI"]();si.cb=C.sizeof(si);si.desktop=desktop;pi=U["PI"]()
        trace.begin("process-create");ok,error=credential.invoke(create,name,exe,cmd,envbuf,work,si,pi)
        if not ok:trace.error(error)
        need(ok);created=True;trace.row["processCreated"]=True;proc,thread=pi.process,pi.thread;trace.row["processHandlePresent"]=bool(proc);trace.row["threadHandlePresent"]=bool(thread);need(bool(proc) and bool(thread));trace.row["processHandles"]=True
        trace.begin("job-assign");need(assign(job,proc));assigned=True;trace.row["assigned"]=True
        trace.begin("birth");pb,tb=birth(birthp,proc),birth(birtht,thread);actual=token();verify_identity(pi,pb,tb,actual)
        observer.bind_root(proc,int(pi.pid),pb,eh[2],actual['sessionId']);observer.poll()
        trace.begin("claim-bind");bound={**claim,"token":actual}
        direct_recheck=None
        if composite:
            F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))
            trace.directClaim=F["claim_diagnostic"]();F["mark_claim"](trace.directClaim,"direct-admission");F["require"](os.environ,internal=True)
            F["mark_claim"](trace.directClaim,"primary-token-recheck");need(token()==actual)
            direct_claim,direct_recheck=F["hold_direct_parent"](a,stack,trace.directClaim,sha(G["canonical"]([int(pi.pid),str(pb)])))
            bound={"harmlessClaim":bound,"directClaim":direct_claim}
            trace.directClaim["childReadBinding"]=F["read_binding"](bound["harmlessClaim"],direct_claim)
        if native_intent is not None:
            N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));intent,expected,module_sha=native_intent
            # Only the actual still-suspended CPWL process token, never the
            # initial LogonUser token with a different authentication SID.
            N["require_self_foreign"]();need(token()==actual)
            cp=intent["plan"]["currentSameRun"]["candidatePlan"];files={"candidate-file":cp["dll"]["sha256"],"bundle-file":cp["fixtures"]["generic"]["sha256"],"plan-file":sha(G["canonical"](intent["plan"])),"source-observation-file":intent["sourceObservationSha256"]}
            root_sha=sha(G["canonical"]([int(pi.pid),str(pb)]))
            stage_parent,stage_parent_recheck,_=N["hold_stage_parent"](a,work,files,stack,root_sha)
            bound=N["bind_foreign_claim"](intent,expected,bound,manifest,root_sha,module_sha,sha(G["canonical"](stage_parent)),self_primary=True)
        if composite:F["mark_claim"](trace.directClaim,"claim-write")
        claim_raw=cap.bind_claim(bound)
        if composite:F["mark_claim"](trace.directClaim,"root-recheck")
        verify_identity(pi,pb,tb,actual)
        if composite:F["mark_claim"](trace.directClaim,"ready-to-resume");trace.directClaim["readyToResume"]=True
        trace.begin("resume");need(resume(thread)==1);trace.row["resumed"]=True
        trace.begin("capture");capture_started=time.monotonic()
        if composite:need(F["policy"]()["compositeCaptureBudget"]=={"nonLoaderSeconds":DEADLINE,"loaderSeconds":L["policy"]()["maxSeconds"],"absoluteSecondsFromResume":60,"cleanupSecondsUnchanged":5,"refreshAllowed":False})
        deadline=capture_deadline(capture_started,composite=composite,loader_seconds=L["policy"]()["maxSeconds"] if composite else None)
        if locale:trace.localeCapture=L["capture_start"](sha(G["canonical"]([int(pi.pid),str(pb)])))
        while True:
            capture_mark("deadline");need(time.monotonic()<deadline)
            capture_mark("result-size");observed_size=cap.poll_size()
            if trace.localeCapture is not None:trace.localeCapture["lastResultSize"]=observed_size
            capture_mark("completion-poll");observer.poll()
            capture_mark("root-wait")
            if wait(proc,0)==0:
                trace.row["rootSignaled"]=True;capture_mark("root-count");z=counts();ec=D();capture_mark("root-exit")
                if locale:C.set_last_error(0)
                ok=exitcode(proc,C.byref(ec))
                if locale and not ok:trace.error(C.get_last_error())
                need(ok);trace.row["rootExit"]=int(ec.value)
                if z.active==0:
                    capture_mark("completion-finish");trace.memberDiagnostic=observer.finish(int(z.total),int(z.active))
                    roots=[m for m in trace.memberDiagnostic["members"] if m["role"]=="ROOT" and m["newObserved"] and m["exitCode"]==int(ec.value)]
                    if len(roots)==1:trace.entryDiagnostic=M["entry_diagnostic"](int(ec.value))
                    if ec.value==2:
                        # Descriptive only: exact held file after signaled root and actual active=0.
                        trace.childCapture={"status":"INVALID","size":None}
                        try:
                            size=cap.poll_size();trace.childCapture={"status":"EMPTY" if size==0 else "INVALID","size":size if size<=CAP else None}
                            if 0<size<=CAP:
                                first,again=cap.finish();need(again==claim_raw and len(first)==size)
                                diag=M["validate_child"](json.loads(first));need(first==G["canonical"](diag) and diag["nonce"]==claim["nonce"])
                                trace.childDiagnostic={"proof":diag,"size":len(first),"sha256":sha(first)};trace.childCapture={"status":"VALID","size":size}
                        except Exception:pass
                    capture_mark("root-qualified");M["exact_two_drained"](trace.memberDiagnostic,int(ec.value),actual["sessionId"])
                    if composite and F["locale_boundary_code"](int(ec.value)) is not None:
                        F["mark_claim"](trace.directClaim,"child-own-locale",round="pre");F["fail_claim"](trace.directClaim,ValueError("EXACT_LOCALE_BOUNDARY_NONPASS"))
                        try:
                            again=cap.read("claim",cap.claim)
                            trace.directClaim["localeBoundaryCapture"]=F["read_locale_boundary"](int(ec.value),None,again,claim_raw,trace.directClaim["childReadBinding"],trace.row,trace.memberDiagnostic)
                            if 0<cap.poll_size()<=CAP:
                                failure_raw,again=cap.finish()
                                trace.directClaim["localeBoundaryCapture"]=F["read_locale_boundary"](int(ec.value),failure_raw,again,claim_raw,trace.directClaim["childReadBinding"],trace.row,trace.memberDiagnostic)
                        except Exception:pass # root code remains NONPASS; invalid optional result never accepted
                    if composite and (ec.value in F["SELF_EXIT"].values() or F["decode_exit_projection"](int(ec.value)) is not None):
                        phase="child-own-pre-read" if F["decode_exit_projection"](int(ec.value)) is not None else next(k for k,v in F["SELF_EXIT"].items() if v==ec.value)
                        F["mark_claim"](trace.directClaim,phase,round="post" if phase in ("child-own-post-read","child-own-close") else "pre");F["fail_claim"](trace.directClaim,ValueError("EXACT_CHILD_SELF_ACCESS_NONPASS"))
                        if F["decode_exit_projection"](int(ec.value)) is not None:
                            # Natural exact root/member drain qualified above.
                            # Claim remains held, even when result is empty.
                            try:
                                again=cap.read("claim",cap.claim)
                                trace.directClaim["childReadExitFallback"]=F["read_exit_fallback"](int(ec.value),again,claim_raw,trace.directClaim["childReadBinding"],trace.row,trace.memberDiagnostic)
                            except Exception:pass # no fallback without current held claim
                            try:
                                if trace.directClaim["childReadExitFallback"] is not None and 0<cap.poll_size()<=CAP:
                                    failure_raw,again=cap.finish()
                                    trace.directClaim["childReadCapture"]=F["read_capture"](failure_raw,again,claim_raw,trace.directClaim["childReadBinding"],trace.row,trace.memberDiagnostic,root_exit=int(ec.value))
                            except Exception:pass # finite root exit remains NONPASS
                    need(ec.value==0)
                    break
                # Diagnostic-only bounded wait for the already-owned Job to
                # become inactive; exact success still requires root0/total1.
            time.sleep(.02)
        natural=True
        # No stdout/stderr claim. Actual owned files are the only output.
        trace.begin("result");capture_mark("owned-result");raw,again=cap.finish();need(again==claim_raw and getpid(proc)==pi.pid and birth(birthp,proc)==pb)
        foreign=None;locale_row=None
        if locale:locale_row=locale_result(raw,bound,composite=composite);proof=locale_row["baselineProof"]
        elif native_intent is None:proof=validate_file_proof(raw,bound)
        else:
            foreign=N["foreign_result"](raw,bound["nativeClaim"]);proof=validate_file_proof(G["canonical"](foreign["baselineProof"]),bound["harmlessClaim"]);need(stage_parent_recheck()==stage_parent);N["validate_self_stage_access"](foreign["selfStageAccess"],bound["nativeClaim"],stage_parent)
        runtime["verify_subset"](manifest["modules"],proof["moduleSubset"],native_layout=native_layout);runtime["verify_subset"](manifest["stdlib"],proof["stdlibSubset"])
        receipt={"schema":1,"mode":"OWNED_FILE_CAPTURE","claimSize":len(claim_raw),"claimSha256":sha(claim_raw),"resultSize":len(raw),"resultSha256":sha(raw),"claimIdentitySha256":physical_digest(cap.rows["claim"][1]),"resultIdentitySha256":physical_digest(cap.rows["result"][1]),"noDeleteHold":True,"noWriteFinalHold":True,"naturalDrain":True}
        validate_capture_receipt(receipt,raw,claim_raw,locale=locale,composite=composite,**({"native_plan":intent["plan"],"self_foreign":True} if native_intent is not None else {}))
        result={"actualChildToken":actual,"childProof":proof,"fileCapture":receipt,"memberDiagnostic":trace.memberDiagnostic,"job":{"rootIdentitySha256":sha(G["canonical"]([int(pi.pid),str(pb)])),"executableSha256":eh[2],"assignedBeforeResume":True,"rootExit":0,"totalProcesses":2,"activeProcesses":0,"naturalDrain":True,"timeout":False,"forcedTermination":False}}
        if locale:result["localeLoader"]=locale_row["localeLoader"]
        if composite:
            F["mark_claim"](trace.directClaim,"post-drain-recheck",round="post");need(direct_recheck is not None);direct_recheck()
            direct_child=locale_row["directChildProof"]
            result["sourceDirectSystemProof"]=F["current_direct"]({"schema":2,"scope":"EXACT_SELF_PRIMARY_SOURCE_SYSTEM_FILES_ONLY","parentClaim":direct_claim,"childProof":direct_child,"parentPostDrainRechecked":True,"rows":direct_child["rows"]},actual,result["job"]["rootIdentitySha256"])
            F["mark_claim"](trace.directClaim,"complete",round="post");trace.directClaim["postDrainRechecked"]=True
        if foreign is not None:result["typedForeign"]={"claim":bound["nativeClaim"],"result":foreign,"stageParentClaim":stage_parent,"stageParentPostDrainVerified":True}
    except Exception as problem:
        if trace.directClaim is not None and (trace.phase=="claim-bind" or trace.phase=="result" and trace.directClaim["round"]=="post"):F["fail_claim"](trace.directClaim,problem)
        trace.capture(problem)
        if trace.localeCapture is not None:L["capture_failure"](trace.localeCapture,problem,time.monotonic()-capture_started,trace.errorCode)
        raise
    finally:
        try:
            if trace.localeCapture is not None and trace.localeCapture["firstFailure"] is not None and proc:trace.localeCapture["beforeCleanup"]=locale_snapshot()
            trace.begin("cleanup");drained=not created and proc is None
            if proc:
                forced=False
                if not natural and wait(proc,0)!=0:
                    forced=True
                    if trace.localeCapture is not None:trace.localeCapture["forcedCleanupAttempted"]=True
                    need(kill(job,125) if assigned else killroot(proc,125))
                if forced and composite and assigned and trace.row["resumed"]:
                    def forced_exit():
                        ec=D();need(exitcode(proc,C.byref(ec)));return int(ec.value)
                    signaled,actual_exit,diagnostic=forced_drain_diagnostic(observer,lambda:int(wait(proc,0)),forced_exit,counts,time.monotonic,time.sleep)
                    trace.row["rootSignaled"]=signaled
                    trace.row["rootExit"]=actual_exit
                    trace.memberDiagnostic=diagnostic
                else:
                    need(wait(proc,5000)==0);trace.row["rootSignaled"]=True
                if trace.localeCapture is not None and trace.localeCapture["firstFailure"] is not None:trace.localeCapture["afterCleanup"]=locale_snapshot()
                if assigned:
                    z=counts()
                    close_observer()
                    if trace.row["resumed"]:
                        # Even a complete observed forced drain never grants
                        # natural cleanup/account authority under this gate.
                        need(not (forced and composite))
                        need(z.total==2 and z.active==0 and trace.row["rootExit"] is not None and trace.memberDiagnostic is not None)
                        M["exact_two_drained"](trace.memberDiagnostic,trace.row["rootExit"],actual["sessionId"])
                    else:need(z.total==1 and z.active==0)
                drained=True
            close_observer()
            for h in (thread,proc,job):
                if h:need(close(h))
            need(drained);trace.row["cleanupDrainVerified"]=True;stack.close();ledger._close();trace.row["ledgerClosed"]=True
            cap.cleanup(ledger);trace.row["captureRemoved"]=True
        except Exception as problem:
            if observer is not None:
                try:close_observer()
                except Exception:pass
            trace.capture(problem,cleanup=True);raise
    return result

def require_credential_completion(credential,capture_removed):
    # Only actual accepted CPWL invocation + used and wiped native buffer
    # and independently completed owned-file cleanup can reach success.
    need(type(credential) is OneShotCredential and credential.wiped is True and credential.accepted is True and capture_removed is True)

def validate_pending(row,expected,*,native_layout=False):
    return _validate_pending_common(row,expected,native_layout=native_layout,foreign=False)
def validate_locale_pending(row,expected):
    return _validate_pending_common(row,expected,native_layout=True,locale=True)
def _validate_pending_common(row,expected,*,native_layout=False,foreign=False,locale=False,self_foreign=False):
    need(type(self_foreign) is bool and (not self_foreign or foreign))
    composite=locale and os.environ.get("RF_EXACT_SOURCE_FIRST_LAYOUT_0111","false")=="true"
    need(type(native_layout) is bool and type(foreign) is bool and type(locale) is bool and (not foreign or native_layout) and (not locale or native_layout and not foreign))
    need(G["exact"](expected,"recipeHead recipeTree runId nonce policySha256") and G["commit"](expected["recipeHead"]) and G["commit"](expected["recipeTree"]) and G["uint"](expected["runId"],10**19-1) and expected["runId"]>0 and G["nonce"](expected["nonce"]) and G["digest"](expected["policySha256"]))
    need(G["exact"](row,"schema memberDiagnostic userenvObservation status recipeHead recipeTree runId nonce policySha256 restrictedBaseline previousCpasNonpass account token actualChildToken membershipProvisioning ownedUI profileIdentitySha256 runtimeManifest job fileCapture childProof cleanup externalCallerVerified cargoInvoked candidateLoaded nativeLoadAuthorized releaseAuthorized retentionAuthorized"+(" typedForeign" if foreign else " localeLoader sourceDirectSystemProof" if composite else " localeLoader" if locale else "")) and type(row["schema"]) is int and row["schema"]==(8 if composite else 7 if locale else 9 if self_foreign else 6 if foreign else 4 if native_layout else 3) and all(type(row[k]) is type(v) and row[k]==v for k,v in expected.items()))
    need(row["status"]==("STANDARD_USER_SOURCE_FIRST_LAYOUT_PENDING_EXTERNAL_CALLER" if composite else "STANDARD_USER_LOCALE_LOADER_PENDING_EXTERNAL_CALLER" if locale else "STANDARD_USER_NATIVE_FOREIGN_PENDING_EXTERNAL_CALLER" if foreign else "STANDARD_USER_NATIVE_LAYOUT_PENDING_EXTERNAL_CALLER" if native_layout else "STANDARD_USER_CPWL_PENDING_EXTERNAL_CALLER") and row["candidateLoaded"] is foreign and all(row[k] is False for k in ("externalCallerVerified","cargoInvoked","nativeLoadAuthorized","releaseAuthorized","retentionAuthorized")))
    need(row["restrictedBaseline"]=={"status":"NOT_PASS","runId":G["RESTRICTED_RUN"],"jobId":G["RESTRICTED_JOB"],"artifactId":G["RESTRICTED_ARTIFACT"],"receiptSha256":G["RESTRICTED_RECEIPT"]})
    need(row["previousCpasNonpass"]=={"runId":52746097448,"status":"NOT_PASS","win32Error":1314,"receiptSha256":"1771d3ba6592c088359985a3837c89c2e0be3230b93ced9b2877bda25d38fde6"})
    account=row["account"];need(G["exact"](account,"newAccount createdByOwner userSidSha256 localAccount nonexistingBefore builtinUsersOnly credentialRedacted") and all(account[k] is True for k in account if k!="userSidSha256") and G["digest"](account["userSidSha256"]))
    A["validate_provisioning"](row["membershipProvisioning"],complete=True)
    old=G["validate_token"](row["token"],account["userSidSha256"]);actual=child_token(old,row["actualChildToken"])
    ui=row["ownedUI"];need(G["exact"](ui,"stationIdentitySha256 desktopIdentitySha256 stationDescriptorSha256 desktopDescriptorSha256 ownedNonceMatched noninteractive explicitDesktop originalUnchanged") and all(G["digest"](ui[k]) for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256")) and all(ui[k] is True for k in ("ownedNonceMatched","noninteractive","explicitDesktop","originalUnchanged")))
    job=row["job"];need(G["exact"](job,"rootIdentitySha256 executableSha256 assignedBeforeResume rootExit totalProcesses activeProcesses naturalDrain timeout forcedTermination") and all(G["digest"](job[k]) for k in ("rootIdentitySha256","executableSha256")) and all(job[k] is True for k in ("assignedBeforeResume","naturalDrain")) and all(job[k] is False for k in ("timeout","forcedTermination")) and all(type(job[k]) is int and job[k]==v for k,v in (("rootExit",0),("totalProcesses",2),("activeProcesses",0))))
    runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))["exact_two_drained"](row["memberDiagnostic"],0,actual["sessionId"])
    root_member=next(x for x in row["memberDiagnostic"]["members"] if x["role"]=="ROOT")
    need(job["rootIdentitySha256"]==root_member["identitySha256"] and job["executableSha256"]==root_member["executableSha256"])
    runtime=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"));manifest=runtime["validate_manifest"](row["runtimeManifest"],cpwl=True,native_layout=native_layout)
    runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-userenv.py"))["require_reviewed"](row["userenvObservation"])
    proof=row["childProof"];need(G["digest"](row["profileIdentitySha256"]))
    claim={"nonce":expected["nonce"],"token":actual,"privilegeNames":list(A["PRIVILEGE_NAMES"]),"profileIdentitySha256":row["profileIdentitySha256"],"runtimeManifestSha256":sha(G["canonical"](manifest)),**{k:ui[k] for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256")}}
    raw=G["canonical"](proof);validate_file_proof(raw,claim)
    need(proof["sourceMaterialSha256"]==sha(G["canonical"](manifest["sources"])))
    runtime["verify_subset"](manifest["stdlib"],proof["stdlibSubset"]);runtime["verify_subset"](manifest["modules"],proof["moduleSubset"],native_layout=native_layout)
    if not foreign:
        c=row["fileCapture"]
        captured_claim=claim;captured_result={"baselineProof":proof,"localeLoader":row["localeLoader"]} if locale else None
        if composite:
            direct=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))["current_direct"](row["sourceDirectSystemProof"],actual,job["rootIdentitySha256"])
            captured_claim={"harmlessClaim":claim,"directClaim":direct["parentClaim"]};captured_result["directChildProof"]=direct["childProof"]
        env={"schema":1,"claim":captured_claim,"claimIdentitySha256":c["claimIdentitySha256"],"resultIdentitySha256":c["resultIdentitySha256"]};validate_capture_receipt(c,G["canonical"](captured_result) if locale else raw,G["canonical"](env),locale=locale,composite=composite)
    clean=row["cleanup"];need(G["exact"](clean,"accountDeletedExactSid accountAbsent profileOwned profileRemoved stageOwned stageRemoved stationClosed desktopClosed originalStationRestored originalDesktopRestored allHandlesClosed captureRemoved credentialWiped") and all(v is True for v in clean.values()))
    return row
def validate_detail(row):
    need(G["exact"](row,"ownerDiagnostic materialDiagnostic profileDiagnostic uiDiagnostic membershipProvisioning userenvObservation"))
    stage=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"))
    runtime=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
    if row["ownerDiagnostic"] is not None:stage["validate_lifecycle"](row["ownerDiagnostic"])
    if row["materialDiagnostic"] is not None:runtime["validate_material_diagnostic"](row["materialDiagnostic"])
    if row["ownerDiagnostic"] is not None and row["ownerDiagnostic"]["materialBeforeCleanup"] is not None:need(row["materialDiagnostic"]==row["ownerDiagnostic"]["materialBeforeCleanup"])
    if row["profileDiagnostic"] is not None:S["validate_profile_diagnostic"](row["profileDiagnostic"])
    if row["uiDiagnostic"] is not None:S["validate_ui_diagnostic"](row["uiDiagnostic"])
    if row["membershipProvisioning"] is not None:A["validate_provisioning"](row["membershipProvisioning"],complete=row["membershipProvisioning"]["accountDeletedAbsent"])
    if row["userenvObservation"] is not None:runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-userenv.py"))["validate"](row["userenvObservation"])
    return row
def failure_detail(details,problem):
    row=dict.fromkeys(("ownerDiagnostic","materialDiagnostic","profileDiagnostic","uiDiagnostic","membershipProvisioning","userenvObservation"),None)
    row["userenvObservation"]=details.get("userenv")
    lifecycle=details.get("lifecycle");resources=details.get("resources");api=details.get("account")
    if api is not None and getattr(api,"_provisioning",None) is not None:
        row["membershipProvisioning"]=A["validate_provisioning"](api._provisioning)
    cleanup_verified=row["membershipProvisioning"] is not None and row["membershipProvisioning"]["accountDeletedAbsent"] is True
    if lifecycle is not None and lifecycle.accountReady:
        if lifecycle.first is None and lifecycle.cleanup is None:
            if resources._complete:lifecycle.begin("account-cleanup");lifecycle.capture(problem,cleanup=True)
            else:lifecycle.capture(problem)
        if not resources._complete:
            lifecycle.begin("account-dependent-close");lifecycle.capture(problem,cleanup=True)
        elif not cleanup_verified:
            lifecycle.begin("account-cleanup");lifecycle.capture(problem,cleanup=True)
        row["ownerDiagnostic"]=lifecycle.report(resources);row["materialDiagnostic"]=lifecycle.material
    if row["materialDiagnostic"] is None and type(problem).__name__=="MaterialDiagnosticFailure":row["materialDiagnostic"]=problem.materialDiagnostic
    for key,trace in (("profileDiagnostic",details.get("profile")),("uiDiagnostic",details.get("ui"))):
        if trace is not None and (trace.first is not None or trace.rollback is not None):row[key]=trace.report()
    return validate_detail(row)
def run_preflight(policy,expected,*,native_layout=False,native_intent=None):
    if native_intent is not None:runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_self_foreign"]()
    need(type(native_layout) is bool and (native_intent is None or native_layout))
    if os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="true":need(native_layout and native_intent is None)
    if native_layout:runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_admission"]()
    reviewed=require_admission()
    if native_layout:
        layout=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
        need(policy["modulePins"]==layout["layout_pins"]() and sorted(policy["sourcePins"])==layout["layout_source_names"]())
    else:need(policy["modulePins"]==reviewed["modulePins"] and len(policy["modulePins"])==79)
    need(policy["admissionSha256"]==sha(G["canonical"](reviewed)))
    cpwl_trace=Trace();details={}
    try:return _run_preflight(policy,expected,cpwl_trace,details,**({"native_layout":True,"native_intent":native_intent} if native_layout else {}))
    except Exception as problem:
        if cpwl_trace.first is None and cpwl_trace.rollback is None:cpwl_trace.capture(problem)
        # Keep the original finite material/owner/profile/UI facts even if
        # outer account cleanup refuses. No inferred cleanup from a Job flag.
        diagnostic=cpwl_trace.localeCapture
        if diagnostic is not None and diagnostic["firstFailure"] is not None:diagnostic=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"))["finish_capture_diagnostic"](diagnostic)
        else:diagnostic=None
        direct=cpwl_trace.directClaim
        if direct is not None:direct=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))["validate_claim_diagnostic"](direct)
        raise PreflightFailure(cpwl_trace.report(),failure_detail(details,problem),diagnostic,direct) from None
class PreflightFailure(Exception):
    def __init__(self,diagnostic,detail=None,locale_capture=None,direct_claim=None):
        self.diagnostic=validate_trace(diagnostic);self.localeCapture=locale_capture;self.directClaim=direct_claim
        self.detail=validate_detail(detail if detail is not None else dict.fromkeys(("ownerDiagnostic","materialDiagnostic","profileDiagnostic","uiDiagnostic","membershipProvisioning","userenvObservation"),None))
        super().__init__("STANDARD_USER_CPWL_NONPASS")
def defer_exact_failed_root(problem,cpwl_trace,resources,owner_trace,credential):
    """Defer only a witnessed nonzero root with fully closed exact owned Job.
    No suppression of enclosing manifest/UI/profile/runtime/account cleanup.
    """
    row=cpwl_trace.report()
    need(row["schema"]==4 and row["firstFailure"] is not None and row["firstFailure"]["phase"]=="capture" and row["rollbackFailure"] is None)
    need(row["processCreated"] and row["assigned"] and row["resumed"] and row["rootSignaled"] and G["uint"](row["rootExit"]) and row["rootExit"]!=0 and row["totalProcesses"]==2 and row["activeProcesses"]==0 and row["cleanupDrainVerified"] and row["ledgerClosed"] and row["captureRemoved"])
    need(type(resources._ledger) is J["JobLedger"] and not resources._complete and type(credential) is OneShotCredential and credential.accepted and credential.wiped and owner_trace.jobCalled)
    runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))["exact_two_drained"](row["memberDiagnostic"],row["rootExit"])
    resources.child_closed()
    owner_trace.capture(problem)
    need(owner_trace.first is not None and owner_trace.first["phase"]=="job-call" and owner_trace.cleanup is None)
    return problem
def _run_preflight(policy,expected,cpwl_trace,details,*,native_layout=False,native_intent=None):
    if native_layout:runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_admission"]()
    # Deliberately separate owner/mint; reusable existing stage/profile
    # operations, never an automatic CPAS fallback.
    O=runpy.run_path(str(HERE/"windows-0111-standard-user-owner.py"));R=O["RUNTIME"];STAGE=O["STAGE"]
    class Resources(O["OwnerResources"]):
        def __init__(self):
            self._ledger=J["JobLedger"](J["_MINT"]);self._complete=False;self._thread=threading.current_thread()
    class Account(A["AccountAPIs"]):
        def require_dependents_closed(self):resources.account_closed_ready()
    class Scope(S["ScopeAPIs"]):
        def require_dependents_closed(self):resources.child_closed()
    resources=Resources();api=Account();scope=Scope(api)
    trace=STAGE["LifecycleTrace"]();profile_trace=S["ProfileTrace"]();ui_trace=S["UITrace"]();details.update(lifecycle=trace,resources=resources,account=api,profile=profile_trace,ui=ui_trace)
    nonce=expected["nonce"];priv=tuple(policy["privilegeNames"]);need(priv==tuple(A["PRIVILEGE_NAMES"]) and policy["admissionSha256"]==expected["policySha256"])
    with api.a.current_token(query_only=True) as h:
        parent=U["token_user"](scope.ui,h)[0];need(re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",parent))
    cpwl_trace.begin("account");deferred_failure=None
    with owned_account(api,nonce,priv) as (name,identity,token,old,credential):
        trace.accountReady=True;trace.begin("account-ready")
        dependent_started=False;work_expected=U["canonical"](Path(os.environ["RUNNER_TEMP"]))/("rf-standard-preflight-"+nonce)
        try:
            cpwl_trace.begin("userenv-observation")
            userenv=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-userenv.py"))
            details["userenv"]=userenv["observe"](api.a,token)
            cpwl_trace.begin("stage")
            with O["owned_stage"](api.a,scope,resources,parent,identity[0],nonce,trace) as (work,temp):
                with STAGE["runtime_stage"](api.a,scope.ui,resources,work,parent,identity[0],trace) as stage:
                    trace.begin("material");cpwl_trace.begin("material")
                    with R["held_runtime"](api.a,token,policy,Path(policy["pythonPath"]).parent,api.a.system_root(),stage,cpwl=True,**({"native_layout":True} if native_layout else {})) as (stdlib,source_rows):
                        manifest={"schema":4 if native_layout else 3,"stdlib":stdlib,"modules":policy["modulePins"],"sources":source_rows,"provenance":"CURRENT_HOST_OWNED_READONLY_COPY_ONLY"}
                        cpwl_trace.begin("userenv-review")
                        userenv["require_reviewed"](details["userenv"])
                        dependent_started=True;trace.begin("profile");cpwl_trace.begin("profile")
                        with S["isolated_profile"](scope,name,identity,token,profile_trace) as (profile,physical):
                            try:
                                with O["hold_dir"](api.a,profile) as actual:
                                    need(actual==physical)
                                    trace.begin("ui");cpwl_trace.begin("ui")
                                    with S["isolated_ui"](scope,parent,identity[0],nonce,ui_trace,account_ui_sddl) as (desktop,ui):
                                        try:
                                            cpwl_trace.begin("manifest")
                                            with O["held_manifest"](api.a,resources,work,manifest,trace,cpwl=True,**({"native_layout":True} if native_layout else {})) as manifest_sha:
                                                claim={"nonce":nonce,"token":old,"privilegeNames":list(priv),"runtimeManifestSha256":manifest_sha,"profileIdentitySha256":physical_digest(physical),**{k:ui[role][sub] for k,role,sub in (("stationIdentitySha256","window-station","identitySha256"),("desktopIdentitySha256","desktop","identitySha256"),("stationDescriptorSha256","window-station","descriptorSha256"),("desktopDescriptorSha256","desktop","descriptorSha256"))}}
                                                foreign_stage=(runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["held_foreign_stage"](api.a,scope.ui,resources,work,parent,identity[0],token,native_intent,manifest) if native_intent is not None else nullcontext(None))
                                                with foreign_stage as module_sha:
                                                    trace.begin("job-call");trace.jobCalled=True
                                                    try:
                                                        job=run_cpwl(resources._ledger,api,stage,credential,name,identity,old,priv,desktop,profile,temp,work,claim,{"pythonPath":str(stage.root/"python"/"python.exe"),"pythonSha256":policy["pythonSha256"],"sourceRoot":str(stage.root/"source"),"sourcePins":policy["sourcePins"]},parent,cpwl_trace,details["userenv"],**({"native_layout":True,"native_intent":(native_intent,expected,module_sha) if native_intent is not None else None} if native_layout else {}))
                                                    except Exception as problem:
                                                        # A failed root can still have a genuinely complete exact owned drain.
                                                        # Holding this primary in memory permits normal dependent unwind only.
                                                        try:deferred_failure=defer_exact_failed_root(problem,cpwl_trace,resources,trace,credential)
                                                        except Exception:raise problem from None
                                        finally:resources.no_launch_if_fresh()
                            finally:resources.no_launch_if_fresh()
            cpwl_trace.begin("resources");resources.complete_resources();cpwl_trace.begin("account-cleanup")
        except Exception as problem:
            trace.capture(problem);raise
        finally:
            resources.no_launch_if_fresh()
            # Same narrow proven CPAS pre-profile cleanup condition: only
            # absence of the exact owned work root and no dependent profile.
            # Does not authorize cleanup after any unknown child/profile.
            if not dependent_started and not resources._complete and not work_expected.exists() and not work_expected.is_symlink():
                scope.ui.no_thread_token();trace.begin("resources-complete");resources.complete_resources()
    if deferred_failure is not None:
        # All enclosing scope managers and exact account deletion returned
        # normally. Preserve the original NONPASS, never enter success path.
        need(resources._complete and api.provisioning_receipt()["accountDeletedAbsent"] is True)
        raise deferred_failure
    require_credential_completion(credential,cpwl_trace.row["captureRemoved"])
    result={"schema":4 if native_layout else 3,"userenvObservation":details["userenv"],"status":"STANDARD_USER_NATIVE_LAYOUT_PENDING_EXTERNAL_CALLER" if native_layout else "STANDARD_USER_CPWL_PENDING_EXTERNAL_CALLER",**expected,"restrictedBaseline":{"status":"NOT_PASS","runId":G["RESTRICTED_RUN"],"jobId":G["RESTRICTED_JOB"],"artifactId":G["RESTRICTED_ARTIFACT"],"receiptSha256":G["RESTRICTED_RECEIPT"]},"previousCpasNonpass":{"runId":52746097448,"status":"NOT_PASS","win32Error":1314,"receiptSha256":"1771d3ba6592c088359985a3837c89c2e0be3230b93ced9b2877bda25d38fde6"},"account":{"newAccount":True,"createdByOwner":True,"userSidSha256":identity[1],"localAccount":True,"nonexistingBefore":True,"builtinUsersOnly":True,"credentialRedacted":True},"token":old,"membershipProvisioning":api.provisioning_receipt(),"ownedUI":{**{k:claim[k] for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256")},**dict.fromkeys(("ownedNonceMatched","noninteractive","explicitDesktop","originalUnchanged"),True)},"profileIdentitySha256":claim["profileIdentitySha256"],"runtimeManifest":manifest,**job,"cleanup":dict.fromkeys("accountDeletedExactSid accountAbsent profileOwned profileRemoved stageOwned stageRemoved stationClosed desktopClosed originalStationRestored originalDesktopRestored allHandlesClosed captureRemoved credentialWiped".split(),True),**dict.fromkeys("externalCallerVerified cargoInvoked candidateLoaded nativeLoadAuthorized releaseAuthorized retentionAuthorized".split(),False)}
    if native_intent is not None:
        result.update(schema=9,status="STANDARD_USER_NATIVE_FOREIGN_PENDING_EXTERNAL_CALLER",candidateLoaded=True)
        return validate_self_typed_foreign_pending(result,expected,native_intent)
    if os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="true":
        need(native_layout and native_intent is None);composite=os.environ.get("RF_EXACT_SOURCE_FIRST_LAYOUT_0111","false")=="true";result.update(schema=8 if composite else 7,status="STANDARD_USER_SOURCE_FIRST_LAYOUT_PENDING_EXTERNAL_CALLER" if composite else "STANDARD_USER_LOCALE_LOADER_PENDING_EXTERNAL_CALLER");return validate_locale_pending(result,expected)
    return validate_pending(result,expected,native_layout=native_layout)
def validate_typed_foreign_pending(row,expected,intent):
    N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));need("typedForeign" in row)
    typed=row["typedForeign"];need(G["exact"](typed,"claim result ordinaryStageAccess ordinaryStagePostDrainVerified") and typed["ordinaryStagePostDrainVerified"] is True);claim=typed["claim"];need(claim["sourceObservationSha256"]==intent["sourceObservationSha256"])
    access=N["validate_ordinary_stage_proof"](typed["ordinaryStageAccess"]);need(sha(G["canonical"](access))==claim["ordinaryStageAccessSha256"])
    files={r["role"]:r for r in access["rows"] if r["role"] in N["OWNED_FILES"]};need({k:v["sha256"] for k,v in files.items()}=={"candidate-file":claim["candidateSha256"],"bundle-file":claim["bundleSha256"],"plan-file":claim["nativePlanSha256"],"source-observation-file":claim["sourceObservationSha256"]})
    need(files["candidate-file"]["size"]==claim["candidateSize"] and files["bundle-file"]["size"]==claim["bundleSize"] and files["plan-file"]["size"]==len(G["canonical"](intent["plan"])) and 0<files["source-observation-file"]["size"]<=128<<10)
    roots=[r for r in row["memberDiagnostic"]["members"] if r["role"]=="ROOT"];need(len(roots)==1 and access["tokenEffectiveStateSha256"]==roots[0]["tokenStateSha256"])
    N["validate_foreign_claim"](claim,{k:expected[k] for k in ("recipeHead","recipeTree","runId","nonce")},intent["plan"])
    actual=N["foreign_result"](G["canonical"](typed["result"]),claim);need(actual["baselineProof"]==row["childProof"] and row["job"]["rootIdentitySha256"]==claim["childRootIdentitySha256"])
    harmless={"nonce":row["nonce"],"token":row["actualChildToken"],"privilegeNames":list(A["PRIVILEGE_NAMES"]),"runtimeManifestSha256":sha(G["canonical"](row["runtimeManifest"])),"profileIdentitySha256":row["profileIdentitySha256"],**{k:row["ownedUI"][k] for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256")}}
    cap=row["fileCapture"];envelope={"schema":1,"claim":{"harmlessClaim":harmless,"nativeClaim":claim},"claimIdentitySha256":cap["claimIdentitySha256"],"resultIdentitySha256":cap["resultIdentitySha256"]}
    validate_capture_receipt(cap,G["canonical"](actual),G["canonical"](envelope),native_plan=intent["plan"])
    # Same exact lifetime/account/UI/manifest/token gates; validate captures
    # separately on true actual foreign bytes (no fake harmless receipt).
    return _validate_pending_common(row,expected,native_layout=True,foreign=True)

def validate_self_typed_foreign_pending(row,expected,intent):
    N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));need(type(row.get("schema")) is int and row["schema"]==9)
    typed=row["typedForeign"];need(G["exact"](typed,"claim result stageParentClaim stageParentPostDrainVerified") and typed["stageParentPostDrainVerified"] is True)
    claim=typed["claim"];need(claim["schema"]==3 and claim["sourceObservationSha256"]==intent["sourceObservationSha256"])
    N["validate_foreign_claim"](claim,{k:expected[k] for k in ("recipeHead","recipeTree","runId","nonce")},intent["plan"])
    actual=N["foreign_result"](G["canonical"](typed["result"]),claim)
    parent=N["validate_stage_parent"](typed["stageParentClaim"]);access=N["validate_self_stage_access"](actual["selfStageAccess"],claim,parent)
    files={r["role"]:r for r in parent["rows"] if r["role"] in N["OWNED_FILES"]}
    need(files["plan-file"]["size"]==len(G["canonical"](intent["plan"])) and 0<files["source-observation-file"]["size"]<=128<<10)
    roots=[r for r in row["memberDiagnostic"]["members"] if r["role"]=="ROOT"];need(len(roots)==1 and access["tokenEffectiveStateSha256"]==roots[0]["tokenStateSha256"])
    need(actual["baselineProof"]==row["childProof"] and row["job"]["rootIdentitySha256"]==claim["childRootIdentitySha256"])
    harmless={"nonce":row["nonce"],"token":row["actualChildToken"],"privilegeNames":list(A["PRIVILEGE_NAMES"]),"runtimeManifestSha256":sha(G["canonical"](row["runtimeManifest"])),"profileIdentitySha256":row["profileIdentitySha256"],**{k:row["ownedUI"][k] for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256")}}
    cap=row["fileCapture"];envelope={"schema":1,"claim":{"harmlessClaim":harmless,"nativeClaim":claim},"claimIdentitySha256":cap["claimIdentitySha256"],"resultIdentitySha256":cap["resultIdentitySha256"]}
    validate_capture_receipt(cap,G["canonical"](actual),G["canonical"](envelope),native_plan=intent["plan"],self_foreign=True)
    return _validate_pending_common(row,expected,native_layout=True,foreign=True,self_foreign=True)

def validate_failure(row,expected):
    need(G["exact"](expected,"recipeHead recipeTree runId nonce policySha256") and G["commit"](expected["recipeHead"]) and G["commit"](expected["recipeTree"]) and G["uint"](expected["runId"],10**19-1) and expected["runId"]>0 and G["nonce"](expected["nonce"]) and G["digest"](expected["policySha256"]))
    need(type(row) is dict and type(row.get("schema")) is int and row["schema"] in (1,2))
    more=" cleanupDetail" if row["schema"]==2 else ""
    need(G["exact"](row,"schema status recipeHead recipeTree runId nonce policySha256 restrictedBaseline previousCpasNonpass jobDiagnostic accountCleanupVerified externalCallerVerified cargoInvoked candidateLoaded nativeLoadAuthorized releaseAuthorized retentionAuthorized"+more) and row["status"]=="STANDARD_USER_CPWL_NONPASS" and all(type(row[k]) is type(v) and row[k]==v for k,v in expected.items()))
    need(all(row[k] is False for k in ("externalCallerVerified","cargoInvoked","candidateLoaded","nativeLoadAuthorized","releaseAuthorized","retentionAuthorized")))
    need(row["restrictedBaseline"]=={"status":"NOT_PASS","runId":G["RESTRICTED_RUN"],"jobId":G["RESTRICTED_JOB"],"artifactId":G["RESTRICTED_ARTIFACT"],"receiptSha256":G["RESTRICTED_RECEIPT"]})
    need(row["previousCpasNonpass"]=={"runId":52746097448,"status":"NOT_PASS","win32Error":1314,"receiptSha256":"1771d3ba6592c088359985a3837c89c2e0be3230b93ced9b2877bda25d38fde6"})
    if row["jobDiagnostic"] is not None:
        diag=validate_trace(row["jobDiagnostic"])
        if diag["schema"]>=2 and diag["childDiagnostic"] is not None:need(diag["childDiagnostic"]["proof"]["nonce"]==row["nonce"])
    if row["schema"]==1:need(row["accountCleanupVerified"] is False)
    else:
        d=validate_detail(row["cleanupDetail"]);p=d["membershipProvisioning"]
        need(type(row["accountCleanupVerified"]) is bool and row["accountCleanupVerified"]==(p is not None and p["accountDeletedAbsent"] is True))
        if row["accountCleanupVerified"] and row["jobDiagnostic"] is not None and row["jobDiagnostic"]["schema"]==4 and row["jobDiagnostic"]["processCreated"]:
            job=row["jobDiagnostic"];owner=d["ownerDiagnostic"]
            need(job["cleanupDrainVerified"] and job["ledgerClosed"] and job["captureRemoved"] and owner is not None and owner["resourcesComplete"] and owner["ledger"]=="closed" and all(owner["known"+k]==owner["removed"+k] for k in ("Files","Directories","Work")))
            need(d["profileDiagnostic"] is None or d["profileDiagnostic"]["unloadSucceeded"] is True and d["profileDiagnostic"]["deleteSucceeded"] is True and d["profileDiagnostic"]["registryAbsent"] is True)
            need(d["uiDiagnostic"] is None or d["uiDiagnostic"]["desktopClosed"] is True and d["uiDiagnostic"]["stationClosed"] is True and d["uiDiagnostic"]["originalRestored"] is True)
    return row
def failure(expected,problem):
    need(G["exact"](expected,"recipeHead recipeTree runId nonce policySha256"))
    diag=validate_trace(problem.diagnostic) if type(problem) is PreflightFailure else None
    detail=validate_detail(problem.detail) if type(problem) is PreflightFailure else validate_detail(dict.fromkeys(("ownerDiagnostic","materialDiagnostic","profileDiagnostic","uiDiagnostic","membershipProvisioning","userenvObservation"),None))
    p=detail["membershipProvisioning"];cleanup_verified=p is not None and p["accountDeletedAbsent"] is True
    row={"schema":2,"status":"STANDARD_USER_CPWL_NONPASS",**expected,"restrictedBaseline":{"status":"NOT_PASS","runId":G["RESTRICTED_RUN"],"jobId":G["RESTRICTED_JOB"],"artifactId":G["RESTRICTED_ARTIFACT"],"receiptSha256":G["RESTRICTED_RECEIPT"]},"previousCpasNonpass":{"runId":52746097448,"status":"NOT_PASS","win32Error":1314,"receiptSha256":"1771d3ba6592c088359985a3837c89c2e0be3230b93ced9b2877bda25d38fde6"},"jobDiagnostic":diag,"cleanupDetail":detail,"accountCleanupVerified":cleanup_verified,"externalCallerVerified":False,"cargoInvoked":False,"candidateLoaded":False,"nativeLoadAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False}
    return validate_failure(row,expected)
if __name__=="__main__":
    try:require_admission()
    except Exception:raise SystemExit(2) from None
