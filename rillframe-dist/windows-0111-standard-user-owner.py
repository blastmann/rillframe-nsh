"""Prospective one-use owner for harmless disposable-hosted standard-user proof.

No workflow wiring, fixed immutable admission policy, or actual execution.
Both current lifecycle entry gates remain hardfalse.
"""
import ctypes as C,hashlib,os,re,runpy,threading
from contextlib import contextmanager,ExitStack
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
A=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
S=runpy.run_path(str(HERE/"windows-0111-standard-user-scope.py"))
J=runpy.run_path(str(HERE/"windows-0111-standard-user-job.py"))
U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
RUNTIME=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
STAGE=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"))
P=C.c_void_p;D=W.DWORD;B=W.BOOL
def need(ok):
    if not ok:raise ValueError("STANDARD_USER_PREFLIGHT_OWNER_NONPASS")
class OwnerResources:
    def __init__(self):
        self._ledger=J["JobLedger"](J["_MINT"]);self._complete=False;self._thread=threading.current_thread()
    def _check(self):need(self._thread is threading.current_thread())
    def child_closed(self):self._check();self._ledger.require_closed()
    def account_closed_ready(self):self.child_closed();need(self._complete)
    def no_launch_if_fresh(self):
        self._check()
        if self._ledger._state=="fresh":self._ledger._no_launch()
    def complete_resources(self):self.child_closed();need(not self._complete);self._complete=True
class AccountOwner(A["AccountAPIs"]):
    def __init__(self,resources):
        G["require_preflight_admission"](os.environ);need(type(resources) is OwnerResources)
        self._resources=resources;super().__init__()
    def require_dependents_closed(self):self._resources.account_closed_ready()
class ScopeOwner(S["ScopeAPIs"]):
    def __init__(self,api,resources):
        G["require_preflight_admission"](os.environ);need(type(resources) is OwnerResources)
        self._resources=resources;super().__init__(api)
    def require_dependents_closed(self):self._resources.child_closed()

def stage_sddl(parent_sid,user_sid,writable):
    need(re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",parent_sid) and re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",user_sid) and type(writable) is bool and parent_sid!=user_sid)
    # Exact owner can create/delete these fresh resources; new user can
    # read/traverse the scope root and modify only its disposable temp.
    mask="0x1301bf" if writable else "0x1200a9"
    inheritance="OICI"
    return f"D:P(A;OICI;FA;;;{parent_sid})(A;{inheritance};{mask};;;{user_sid})"

@contextmanager
def hold_dir(api,p):
    p=U["canonical"](p);need(p.is_dir())
    h=api.open(str(p),0x20000,3,None,3,0x200000|0x2000000,None)
    need(h not in (None,P(-1).value))
    def identity():
        b=C.create_unicode_buffer(32768)
        need(0<api.final(h,b,len(b),0)<len(b) and b.value.casefold()==("\\\\?\\"+str(p)).casefold())
        return api.file_identity(h,True)[:3]
    try:
        initial=identity();yield initial
        need(identity()==initial)
    finally:need(api.close(h))

@contextmanager
def owned_stage(api,scope,resources,parent_sid,user_sid,nonce,trace=None):
    G["require_preflight_admission"](os.environ)
    trace=trace if trace is not None else STAGE["LifecycleTrace"]();trace.begin("work-scope")
    root=U["canonical"](Path(os.environ["RUNNER_TEMP"]));need(root.is_dir() and G["nonce"](nonce))
    work=root/("rf-standard-preflight-"+nonce);temp=work/"temp"
    need(not work.exists() and not work.is_symlink())
    bind=A["bind"];k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    create=bind(k,"CreateDirectoryW",B,[W.LPCWSTR,C.POINTER(S["SA"])])
    disposition=bind(k,"SetFileInformationByHandle",B,[W.HANDLE,C.c_int,P,D])
    probe=scope.ui
    owned=[]
    def create_checked(p,writable):
        i=int(writable);trace.begin("work-descriptor",i);sd=P();n=D()
        need(probe.sddl(stage_sddl(parent_sid,user_sid,writable),1,C.byref(sd),C.byref(n)) and bool(sd.value) and 0<n.value<=2048)
        try:
            expected=S["dacl_bytes"](probe,sd)
            sa=S["SA"](C.sizeof(S["SA"]),sd,False)
            trace.begin("work-create",i);need(not p.exists() and not p.is_symlink());C.set_last_error(0);ok=create(str(p),C.byref(sa))
            if not ok:trace.api_error(C.get_last_error()&0xffffffff)
            need(ok)
            # Record only successful newly created ordinary physical dir.
            trace.begin("work-hold",i)
            with hold_dir(api,p) as identity:
                trace.begin("work-dacl",i);h=api.open(str(p),0x20000,3,None,3,0x200000|0x2000000,None)
                need(h not in (None,P(-1).value));actual=P()
                try:
                    need(api.file_identity(h,True)[:3]==identity);code=api.security(h,1,4,None,None,None,None,C.byref(actual))
                    if code:trace.api_error(code)
                    need(code==0 and bool(actual.value))
                    need(S["dacl_bytes"](probe,actual)==expected)
                finally:
                    if actual.value:need(api.free(actual) is None)
                    need(api.close(h))
                owned.append((p,identity));trace.knownWork=len(owned)
        finally:need(api.free(sd) is None)
    try:
        create_checked(work,False);create_checked(temp,True)
        with ExitStack() as held:
            for i,(p,identity) in enumerate(owned):
                trace.begin("work-retain",i);need(held.enter_context(hold_dir(api,p))==identity)
            yield work,temp
    except Exception as problem:
        trace.capture(problem);raise
    finally:
        previous=dict(trace.current)
        try:
            trace.begin("work-drain");resources.no_launch_if_fresh();resources.child_closed()
            # Only exact two owned empty directories, no recursive deletion.
            for i,(p,identity) in reversed(list(enumerate(owned))):
                trace.begin("work-remove",i);p=U["canonical"](p)
                C.set_last_error(0);h=api.open(str(p),0x10000|0x20000,3,None,3,0x200000|0x2000000,None)
                if h in (None,P(-1).value):trace.api_error(C.get_last_error()&0xffffffff)
                need(h not in (None,P(-1).value))
                try:
                    b=C.create_unicode_buffer(32768)
                    need(0<api.final(h,b,len(b),0)<len(b) and b.value.casefold()==(chr(92)*2+"?"+chr(92)+str(p)).casefold() and api.file_identity(h,True)[:3]==identity and not any(p.iterdir()))
                    remove=C.c_ubyte(1);C.set_last_error(0);ok=disposition(h,4,C.byref(remove),C.sizeof(remove))
                    if not ok:trace.api_error(C.get_last_error()&0xffffffff)
                    need(ok)
                finally:need(api.close(h))
                trace.begin("work-absent",i);need(not p.exists() and not p.is_symlink());trace.removedWork+=1
        except Exception as problem:
            trace.capture(problem,cleanup=True);raise
        else:trace.current=previous


@contextmanager
def held_manifest(api,resources,work,manifest,trace=None,cpwl=False,*,native_layout=False):
    trace=trace if trace is not None else STAGE["LifecycleTrace"]();trace.begin("manifest-validate")
    raw=G["canonical"](RUNTIME["validate_manifest"](manifest,cpwl=cpwl,native_layout=native_layout));need(0<len(raw)<=128<<10)
    path=work/"runtime-manifest.json"
    trace.begin("manifest-create");need(not path.exists() and not path.is_symlink())
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    physical=None
    try:
        trace.begin("manifest-hold")
        with api.held(U["canonical"](path),False) as h:
            physical=api.file_identity(h[0],False);need(h[2]==hashlib.sha256(raw).hexdigest())
            yield h[2]
    except Exception as problem:
        trace.capture(problem);raise
    finally:
        previous=dict(trace.current)
        try:
            trace.begin("manifest-remove")
            resources.no_launch_if_fresh();resources.child_closed();need(physical is not None)
            k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
            disposition=A["bind"](k,"SetFileInformationByHandle",B,[W.HANDLE,C.c_int,P,D])
            p=U["canonical"](path);C.set_last_error(0);h=api.open(str(p),0x10000|0xa0000000|0x20000,1,None,3,0x200000,None)
            if h in (None,P(-1).value):trace.api_error(C.get_last_error()&0xffffffff)
            need(h not in (None,P(-1).value))
            try:
                need(api.file_identity(h,False)==physical and api.file_hash(h,physical[3])==hashlib.sha256(raw).hexdigest())
                remove=C.c_ubyte(1);C.set_last_error(0);ok=disposition(h,4,C.byref(remove),C.sizeof(remove))
                if not ok:trace.api_error(C.get_last_error()&0xffffffff)
                need(ok)
            finally:need(api.close(h))
            need(not path.exists() and not path.is_symlink())
        except Exception as problem:
            trace.capture(problem,cleanup=True);raise
        else:trace.current=previous

def run_preflight(policy,expected):
    # Actual immutable activation is absent. Future reviewed successor must
    # bind canonical policy bytes, source pins, exact privilege list, hosted
    # runner temp and interpreter; no caller supplied dict can grant authority.
    G["require_cpas_admission"](os.environ)
    need(G["exact"](policy,"pythonPath pythonSha256 sourcePins privilegeNames modulePins admissionSha256") and type(policy["privilegeNames"]) is list)
    need(expected["policySha256"]==policy["admissionSha256"])
    nonce=expected["nonce"];priv=tuple(policy["privilegeNames"]);resources=OwnerResources();trace=STAGE["LifecycleTrace"]();profile_trace=S["ProfileTrace"]();ui_trace=S["UITrace"]();job_trace=J["JobTrace"]()
    api=AccountOwner(resources);scope=ScopeOwner(api,resources)
    with api.a.current_token(query_only=True) as parent:
        parent_sid=U["token_user"](scope.ui,parent)[0]
    try:
        with A["owned_account"](api,nonce,priv) as (name,identity,token,row):
            trace.accountReady=True;trace.begin("account-ready")
            dependent_started=False;work_expected=U["canonical"](Path(os.environ["RUNNER_TEMP"]))/("rf-standard-preflight-"+nonce)
            try:
                with owned_stage(api.a,scope,resources,parent_sid,identity[0],nonce,trace) as (work,temp):
                    with STAGE["runtime_stage"](api.a,scope.ui,resources,work,parent_sid,identity[0],trace) as stage:
                        trace.begin("material")
                        with RUNTIME["held_runtime"](api.a,token,policy,Path(policy["pythonPath"]).parent,api.a.system_root(),stage) as (stdlib,source_rows):
                            manifest={"schema":2,"stdlib":stdlib,"modules":policy["modulePins"],"sources":source_rows,"provenance":"CURRENT_HOST_OWNED_READONLY_COPY_ONLY"}
                            dependent_started=True;trace.begin("profile")
                            with S["isolated_profile"](scope,name,identity,token,profile_trace) as (profile,physical):
                                try:
                                    trace.begin("profile-hold")
                                    with hold_dir(api.a,profile) as actual:
                                        need(actual==physical)
                                        logon=api.logon_sid_text(token,row);trace.begin("ui")
                                        with S["isolated_ui"](scope,parent_sid,logon,nonce,ui_trace) as (desktop,ui):
                                            try:
                                                with held_manifest(api.a,resources,work,manifest,trace) as manifest_sha:
                                                    claim={"runtimeManifestSha256":manifest_sha,"nonce":nonce,"token":row,"privilegeNames":list(priv),"profileIdentitySha256":hashlib.sha256(G["canonical"](list(physical))).hexdigest(),"stationIdentitySha256":ui["window-station"]["identitySha256"],"desktopIdentitySha256":ui["desktop"]["identitySha256"],"stationDescriptorSha256":ui["window-station"]["descriptorSha256"],"desktopDescriptorSha256":ui["desktop"]["descriptorSha256"]}
                                                    trace.begin("job-call");trace.jobCalled=True
                                                    job=J["run_harmless"](resources._ledger,api,token,identity,row,priv,desktop,profile,temp,work,claim,{"pythonPath":str(stage.root/"python"/"python.exe"),"pythonSha256":policy["pythonSha256"],"sourceRoot":str(stage.root/"source"),"sourcePins":policy["sourcePins"]},job_trace)
                                            except Exception as problem:
                                                trace.capture(problem);raise
                                            finally:
                                                trace.begin("ui-cleanup");resources.no_launch_if_fresh()
                                except Exception as problem:
                                    trace.capture(problem);raise
                                finally:
                                    trace.begin("profile-cleanup");resources.no_launch_if_fresh()
                # Only reached after owned profile, UI, runtime and stage cleanups.
                trace.begin("resources-complete");resources.complete_resources()
            except Exception as problem:
                trace.capture(problem);raise
            finally:
                resources.no_launch_if_fresh()
                if not dependent_started and not work_expected.exists() and not work_expected.is_symlink():
                    scope.ui.no_thread_token();trace.begin("resources-complete");resources.complete_resources()
    except Exception as problem:
        if api._provisioning is not None:
            wrapped=A["ProvisioningFailure"](problem,api._provisioning)
            if trace.accountReady:
                if trace.first is None and trace.cleanup is None and resources._complete:
                    trace.begin("account-cleanup");trace.capture(problem,cleanup=True)
                elif trace.first is None and trace.cleanup is None:trace.capture(problem)
                if not resources._complete:
                    trace.begin("account-dependent-close");trace.capture(problem,cleanup=True)
                elif not wrapped.accountCleanupVerified:
                    trace.begin("account-cleanup");trace.capture(problem,cleanup=True)
                wrapped.ownerDiagnostic=trace.report(resources)
                if profile_trace.first is not None or profile_trace.rollback is not None:wrapped.profileDiagnostic=profile_trace.report()
                if ui_trace.first is not None or ui_trace.rollback is not None:wrapped.uiDiagnostic=ui_trace.report()
                if job_trace.first is not None or job_trace.rollback is not None:wrapped.jobDiagnostic=job_trace.report()
            raise wrapped from None
        raise
    # Account cleanup already completed: never emit pending receipt earlier.
    proof=job["childProof"]
    RUNTIME["verify_subset"](manifest["stdlib"],proof["stdlibSubset"]);RUNTIME["verify_subset"](manifest["modules"],proof["moduleSubset"])
    result={"schema":2,"status":"STANDARD_USER_PREFLIGHT_PENDING_EXTERNAL_CALLER",**expected,"restrictedBaseline":{"status":"NOT_PASS","runId":G["RESTRICTED_RUN"],"jobId":G["RESTRICTED_JOB"],"artifactId":G["RESTRICTED_ARTIFACT"],"receiptSha256":G["RESTRICTED_RECEIPT"]},"account":{"newAccount":True,"createdByOwner":True,"userSidSha256":identity[1],"localAccount":True,"nonexistingBefore":True,"builtinUsersOnly":True,"credentialRedacted":True},"token":row,"membershipProvisioning":api.provisioning_receipt(),"ownedUI":{"stationIdentitySha256":claim["stationIdentitySha256"],"desktopIdentitySha256":claim["desktopIdentitySha256"],"stationDescriptorSha256":claim["stationDescriptorSha256"],"desktopDescriptorSha256":claim["desktopDescriptorSha256"],"childStationIdentitySha256":proof["stationIdentitySha256"],"childDesktopIdentitySha256":proof["desktopIdentitySha256"],"ownedNonceMatched":True,"noninteractive":True,"explicitDesktop":True,"originalUnchanged":True},"profileIdentitySha256":claim["profileIdentitySha256"],"runtimeManifest":manifest,**job,"cleanup":dict.fromkeys("accountDeletedExactSid accountAbsent profileOwned profileRemoved stageOwned stageRemoved stationClosed desktopClosed originalStationRestored originalDesktopRestored allHandlesClosed".split(),True),**dict.fromkeys("externalCallerVerified cargoInvoked candidateLoaded nativeLoadAuthorized releaseAuthorized retentionAuthorized".split(),False)}
    return G["validate_preflight"](result,expected)
if __name__=="__main__":
    try:G["require_preflight_admission"](os.environ)
    except Exception:print("STANDARD_USER_PREFLIGHT_BACKEND_NOT_ADMITTED");raise SystemExit(2)
    raise SystemExit(2)
