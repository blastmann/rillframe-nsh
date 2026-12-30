"""Prospective hosted standard-user profile and nonce noninteractive UI.

No actual API can be reached on current admission. Does not yet implement
the owned child Job or dependent-account drain ledger.
"""
import ctypes as C,os,re,runpy,threading
from ctypes import wintypes as W
from contextlib import contextmanager
from pathlib import Path,PureWindowsPath
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
M=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
need=M["need"];bind=M["bind"]
P=C.c_void_p;H=W.HANDLE;D=W.DWORD;B=W.BOOL;S=W.LPCWSTR
class ScopeError(Exception):
    def __init__(self,stage):
        super().__init__(stage if stage in STAGES else "unverified")
STAGES=frozenset(("unverified","profile-existing","profile-load","profile-identity","profile-unload","profile-delete","profile-absent","ui-name","ui-create","ui-identity","ui-restore","ui-close","ui-drain","owner-context"))
def check(ok,stage):
    if not ok:raise ScopeError(stage)
class PROFILEINFO(C.Structure):
    _fields_=[("size",D),("flags",D),("userName",S),("profilePath",S),("defaultPath",S),("serverName",S),("policyPath",S),("profile",H)]
class SA(C.Structure):
    _fields_=[("length",D),("descriptor",P),("inherit",B)]
MASKS={"window-station":0x2016f,"desktop":0x201ff}
def ui_names(nonce):
    check(G["nonce"](nonce),"ui-name");return "RFStd_"+nonce,"Desk_"+nonce
def ui_sddl(parent_sid,logon_sid,role):
    check(type(parent_sid) is str and re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",parent_sid) and type(logon_sid) is str and re.fullmatch(r"S-1-5-5-[0-9]+-[0-9]+",logon_sid) and role in MASKS,"ui-name")
    mask=f"0x{MASKS[role]:x}"
    # Only the exact parent owner and newly authenticated logon SID. No
    # generic Users/Administrators or inherited default-object ACL change.
    return f"D:P(A;;{mask};;;{parent_sid})(A;;{mask};;;{logon_sid})"

PROFILE_PHASES=frozenset(("root-api","root-path","initial-absence","caller-privileges","caller-requirements","load-api","profile-path-api","mapping","physical-identity","profile-body","dependent-drain","unload-identity","unload-api","unloaded-registry","delete-identity","delete-api","delete-absence","registry-absence","unrecorded-profile"))
PROFILE_HOLD_STAGES=frozenset(("held-path","held-open","held-canonical","file-identity","held-changed","handle-close"))
PROFILE_PRIVILEGES=("SeBackupPrivilege","SeRestorePrivilege")
PROFILE_REGISTRY_FORMS=("ABSOLUTE_LITERAL","SYSTEM_DRIVE","SYSTEM_ROOT","OTHER")
def profile_registry_match(value,kind,expected,system_root):
    # Never expand ambient variables. Construct only the permitted exact
    # spellings from the independently obtained fresh profile and system root.
    # Compare raw text (no path normalization, aliases, traversal or separators).
    if type(value) is not str or kind not in (1,2) or len(value)>32767:return "OTHER",False
    expected=PureWindowsPath(expected);system=PureWindowsPath(system_root)
    if not expected.is_absolute() or not system.is_absolute() or "%" in str(expected) or "%" in str(system):return "OTHER",False
    def equal(a,b):return a==b or a.isascii() and b.isascii() and a.lower()==b.lower()
    if "%" not in value:
        return "ABSOLUTE_LITERAL",equal(value,str(expected))
    if kind!=2:return "OTHER",False
    if value.lower().startswith("%systemdrive%\\"):
        valid=equal(expected.drive,system.drive) and equal(value,"%SystemDrive%"+str(expected)[len(expected.drive):])
        return "SYSTEM_DRIVE",valid
    if value.lower().startswith("%systemroot%\\"):
        # The root must actually contain the exact expected profile. No
        # arbitrary expansion, even when the variable name is familiar.
        try:relative=expected.relative_to(system)
        except ValueError:return "SYSTEM_ROOT",False
        return "SYSTEM_ROOT",equal(value,"%SystemRoot%\\"+str(relative))
    return "OTHER",False

def validate_profile_diagnostic(row):
    check(G["exact"](row,"schema firstFailure rollbackFailure caller rootFacts initialFacts mappingFacts rootObserved initialAbsent loadAttempted loadSucceeded loadHandlePresent mappingVerified physicalVerified unloadAttempted unloadSucceeded deleteAttempted deleteSucceeded registryAbsent afterFailure") and type(row["schema"]) is int and row["schema"]==1,"profile-identity")
    for k in ("rootObserved","initialAbsent","loadAttempted","mappingVerified","physicalVerified","unloadAttempted","deleteAttempted","registryAbsent"):
        check(type(row[k]) is bool,"profile-identity")
    for k in ("loadSucceeded","loadHandlePresent","unloadSucceeded","deleteSucceeded"):check(row[k] is None or type(row[k]) is bool,"profile-identity")
    for attempt,result in (("loadAttempted","loadSucceeded"),("unloadAttempted","unloadSucceeded"),("deleteAttempted","deleteSucceeded")):
        check(row[attempt] or row[result] is None,"profile-identity")
    check(not row["initialAbsent"] or row["rootObserved"],"profile-identity")
    check(not row["loadAttempted"] or row["initialAbsent"],"profile-identity")
    check(row["loadHandlePresent"] is not True or row["loadSucceeded"] is True,"profile-identity")
    check(not row["mappingVerified"] or row["loadHandlePresent"] is True,"profile-identity")
    check(not row["unloadAttempted"] or row["loadHandlePresent"] is True,"profile-identity")
    check(not row["deleteAttempted"] or row["physicalVerified"] and row["unloadSucceeded"] is True,"profile-identity")
    check(not row["physicalVerified"] or row["mappingVerified"] and row["loadHandlePresent"] is True,"profile-identity")
    check(not row["registryAbsent"] or row["deleteSucceeded"] is True and row["unloadSucceeded"] is True,"profile-identity")
    caller=row["caller"]
    if caller is not None:
        check(G["exact"](caller,"adminEnabled localSystem privileges") and type(caller["adminEnabled"]) is bool and type(caller["localSystem"]) is bool and type(caller["privileges"]) is list and len(caller["privileges"])==2,"profile-identity")
        for i,item in enumerate(caller["privileges"]):
            check(G["exact"](item,"name attributes") and item["name"]==PROFILE_PRIVILEGES[i] and (item["attributes"] is None or G["uint"](item["attributes"])),"profile-identity")
    if row["loadAttempted"]:
        check(caller is not None and (caller["adminEnabled"] or caller["localSystem"]) and all(item["attributes"] is not None and not item["attributes"]&4 for item in caller["privileges"]),"profile-identity")
    for key,keys in (("rootFacts","absolute canonical directory nonreparse"),("initialFacts","pathAbsent registryPathAbsent hiveAbsent"),("mappingFacts","pathMatched parentMatched registryMatched hiveLoaded")):
        facts=row[key]
        if facts is not None:check(G["exact"](facts,keys) and all(v is None or type(v) is bool for v in facts.values()),"profile-identity")
    if row["rootObserved"]:check(row["rootFacts"] is not None and all(v is True for v in row["rootFacts"].values()),"profile-identity")
    if row["initialAbsent"]:check(row["initialFacts"] is not None and all(v is True for v in row["initialFacts"].values()),"profile-identity")
    if row["mappingVerified"]:check(row["mappingFacts"] is not None and all(v is True for v in row["mappingFacts"].values()),"profile-identity")
    for k in ("firstFailure","rollbackFailure"):
        item=row[k]
        if item is not None:
            check(G["exact"](item,"phase win32Error holdStage registry") and item["phase"] in PROFILE_PHASES and (item["win32Error"] is None or G["uint"](item["win32Error"]) and item["win32Error"]>0) and (item["holdStage"] is None or item["holdStage"] in PROFILE_HOLD_STAGES),"profile-identity")
            reg=item["registry"]
            if reg is not None:
                check((G["exact"](reg,"part keyPresent valueKind valueString exactExpansion hivePresent") or G["exact"](reg,"part keyPresent valueKind valueString exactExpansion hivePresent form") and (reg["form"] is None or reg["form"] in PROFILE_REGISTRY_FORMS)) and reg["part"] in ("key","value","expansion","hive") and (reg["valueKind"] is None or G["uint"](reg["valueKind"])) and all(reg[k] is None or type(reg[k]) is bool for k in ("keyPresent","valueString","exactExpansion","hivePresent")),"profile-identity")
    check(row["firstFailure"] is not None or row["rollbackFailure"] is not None,"profile-identity")
    after=row["afterFailure"]
    if after is not None:
        check(G["exact"](after,"expectedPathAbsent registryPathAbsent hiveAbsent") and all(type(v) is bool for v in after.values()) and row["initialAbsent"] is True and row["physicalVerified"] is False,"profile-identity")
    return row
class ProfileTrace:
    def __init__(self):
        self.current=None;self.first=None;self.rollback=None
        self.row={"schema":1,"caller":None,"rootFacts":None,"initialFacts":None,"mappingFacts":None,"rootObserved":False,"initialAbsent":False,"loadAttempted":False,"loadSucceeded":None,"loadHandlePresent":None,"mappingVerified":False,"physicalVerified":False,"unloadAttempted":False,"unloadSucceeded":None,"deleteAttempted":False,"deleteSucceeded":None,"registryAbsent":False,"afterFailure":None}
        self.begin("root-api")
    def begin(self,phase):
        check(phase in PROFILE_PHASES,"profile-identity");self.current={"phase":phase,"win32Error":None,"holdStage":None,"registry":None}
    def error(self,n):
        if G["uint"](n) and n>0:self.current["win32Error"]=n
    def capture(self,problem,cleanup=False):
        # Only numeric error on OS exceptions and exact known held-file stages.
        if isinstance(problem,OSError):self.error(getattr(problem,"winerror",None))
        if type(problem).__name__=="Stop" and getattr(problem,"stage",None) in PROFILE_HOLD_STAGES:self.current["holdStage"]=problem.stage
        if cleanup:
            if self.rollback is None:self.rollback=dict(self.current)
        elif self.first is None:self.first=dict(self.current)
    def report(self):
        return validate_profile_diagnostic({**self.row,"firstFailure":self.first,"rollbackFailure":self.rollback})
class ScopeAPIs:
    def __init__(self,account_api):
        G["require_preflight_admission"](os.environ)
        check(os.name=="nt" and threading.current_thread() is threading.main_thread() and threading.active_count()==1,"owner-context")
        self.account=account_api;self.a=account_api.a;self._profile_trace=None
        ns=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
        self.ns=ns;self.ui=ns["StartupAPIs"](self.a,account_api.A)
        u=C.WinDLL("userenv.dll",winmode=0x800,use_last_error=True)
        self.profiles=bind(u,"GetProfilesDirectoryW",B,[W.LPWSTR,C.POINTER(D)])
        self.profile_directory=bind(u,"GetUserProfileDirectoryW",B,[H,W.LPWSTR,C.POINTER(D)])
        self.load_profile=bind(u,"LoadUserProfileW",B,[H,C.POINTER(PROFILEINFO)])
        self.unload_profile=bind(u,"UnloadUserProfile",B,[H,H])
        self.delete_profile=bind(u,"DeleteProfileW",B,[S,S,S])
    def require_dependents_closed(self):
        # Private actual Job ledger not implemented. Never accept caller data
        # as proof that dependent actors have departed.
        raise ScopeError("ui-drain")
    def require_profile_caller(self,trace):
        trace.begin("caller-privileges")
        # Documented LoadUserProfile caller requirement, strictly observation
        # of this process token. Never AdjustTokenPrivileges or impersonate.
        a=self.a;ns=self.account.A
        with a.current_token(query_only=True) as parent:
            with a.known_sid("S-1-5-32-544") as admin,a.known_sid("S-1-5-18") as system:
                ah=a.sid_hash(admin);sh=a.sid_hash(system)
            groups=a.group_rows(parent,2);raw=a.token_info(parent,1);check(len(raw)>=C.sizeof(ns["SID_ATTR"]),"profile-identity")
            local_system=a.sid_hash(ns["SID_ATTR"].from_buffer(raw).sid)==sh
            admin_enabled=any(h==ah and bool(f&4) and not f&0x10 for h,f in groups)
            raw_priv=a.privilege_rows(parent);check(len({key for key,_ in raw_priv})==len(raw_priv),"profile-identity");flags=dict(raw_priv)
            rows=[]
            for name in PROFILE_PRIVILEGES:
                luid=ns["LUID"]();C.set_last_error(0);ok=a.lookup(None,name,C.byref(luid));err=C.get_last_error()&0xffffffff
                if not ok:trace.error(err)
                check(ok,"profile-load")
                rows.append({"name":name,"attributes":flags.get(ns["luid_key"](luid))})
            trace.row["caller"]={"adminEnabled":admin_enabled,"localSystem":local_system,"privileges":rows}
        trace.begin("caller-requirements")
        check((admin_enabled or local_system) and all(r["attributes"] is not None and not r["attributes"]&4 for r in rows),"profile-load")
    def profile_reg(self,identity,expected):
        import winreg
        sid=identity[0]
        check(re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",sid) is not None,"profile-identity")
        key="SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\"+sid
        path=None;trace=self._profile_trace;facts={"part":"key","keyPresent":None,"valueKind":None,"valueString":None,"exactExpansion":None,"hivePresent":None,"form":None}
        if trace is not None:trace.current["registry"]=facts
        try:handle=winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,key,0,winreg.KEY_READ|winreg.KEY_WOW64_64KEY)
        except FileNotFoundError:handle=None
        facts["keyPresent"]=handle is not None
        if handle is not None:
            with handle:
                # A present key with missing/malformed value is not absence.
                facts["part"]="value";value,kind=winreg.QueryValueEx(handle,"ProfileImagePath");facts["valueKind"]=kind;facts["valueString"]=type(value) is str
                check(type(value) is str and kind in (winreg.REG_SZ,winreg.REG_EXPAND_SZ),"profile-identity")
                facts["part"]="expansion"
                # Exact current path from the fresh ProfileDirectory API and
                # independently canonical profiles root; only registry SID key
                # and expected path may be admitted, then physical identity.
                facts["form"],facts["exactExpansion"]=profile_registry_match(value,kind,expected,self.a.system_root())
                check(facts["exactExpansion"],"profile-identity")
                path=expected
        loaded=False;facts["part"]="hive"
        try:
            with winreg.OpenKey(winreg.HKEY_USERS,sid,0,winreg.KEY_READ):loaded=True
        except FileNotFoundError:pass
        facts["hivePresent"]=loaded;return path,loaded
    def profile_root(self):
        b=C.create_unicode_buffer(32768);n=D(len(b))
        trace=self._profile_trace;C.set_last_error(0);ok=self.profiles(b,C.byref(n));err=C.get_last_error()&0xffffffff
        if not ok and trace is not None:trace.error(err)
        check(ok and 0<n.value<=len(b),"profile-identity")
        if trace is not None:trace.begin("root-path")
        p=Path(b.value);facts={"absolute":p.is_absolute(),"canonical":None,"directory":None,"nonreparse":None}
        if trace is not None:trace.row["rootFacts"]=facts
        check(facts["absolute"],"profile-identity");facts["canonical"]=p.resolve(strict=True)==p;check(facts["canonical"],"profile-identity")
        facts["directory"]=p.is_dir();check(facts["directory"],"profile-identity");facts["nonreparse"]=all(not getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (p,*p.parents));check(facts["nonreparse"],"profile-identity")
        return p
    def profile_path(self,token):
        b=C.create_unicode_buffer(32768);n=D(len(b))
        trace=self._profile_trace;C.set_last_error(0);ok=self.profile_directory(token,b,C.byref(n));err=C.get_last_error()&0xffffffff
        if not ok and trace is not None:trace.error(err)
        check(ok and 0<n.value<=len(b),"profile-identity")
        return Path(b.value)
    def profile_identity(self,p):
        # Ordinary canonical parent held identity before/after owned work.
        check(p.resolve(strict=True)==p and p.is_dir() and all(not getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (p,*p.parents)),"profile-identity")
        with self.a.held(p,True) as held:
            return self.a.file_identity(held[0],True)[:3]
    def load(self,token,name):
        pi=PROFILEINFO();pi.size=C.sizeof(pi);pi.flags=1;pi.userName=name
        trace=self._profile_trace;C.set_last_error(0);ok=self.load_profile(token,C.byref(pi));err=C.get_last_error()&0xffffffff
        if trace is not None:
            trace.row["loadSucceeded"]=bool(ok);trace.row["loadHandlePresent"]=bool(pi.profile) if ok else None
            if not ok:trace.error(err)
        check(ok and bool(pi.profile),"profile-load")
        return pi.profile
    def unload(self,token,profile):
        trace=self._profile_trace;C.set_last_error(0);ok=self.unload_profile(token,profile);err=C.get_last_error()&0xffffffff
        if trace is not None:
            trace.row["unloadSucceeded"]=bool(ok)
            if not ok:trace.error(err)
        check(ok,"profile-unload")
    def delete_exact(self,account,profile,physical):
        trace=self._profile_trace
        if trace is not None:trace.begin("delete-identity")
        check(self.profile_identity(profile)==physical,"profile-delete")
        if trace is not None:trace.begin("delete-api");trace.row["deleteAttempted"]=True
        C.set_last_error(0);ok=self.delete_profile(account[0],str(profile),None);err=C.get_last_error()&0xffffffff
        if trace is not None:
            trace.row["deleteSucceeded"]=bool(ok)
            if not ok:trace.error(err)
        check(ok,"profile-delete")
        if trace is not None:trace.begin("delete-absence")
        check(not profile.exists() and not profile.is_symlink(),"profile-absent")

@contextmanager
def isolated_profile(api,name,identity,token,trace=None):
    # Demand exact fresh account profile name; refuse fallback suffix or
    # existing path, never delete by name alone, never change privileges.
    trace=trace if trace is not None else ProfileTrace();previous=getattr(api,"_profile_trace",None);api._profile_trace=trace
    profile=None;physical=None;fresh_path=None;yielded=False;expected=None
    try:
        trace.begin("root-api");root=api.profile_root();trace.row["rootObserved"]=True;expected=root/name
        trace.begin("initial-absence");facts={"pathAbsent":not expected.exists() and not expected.is_symlink(),"registryPathAbsent":None,"hiveAbsent":None};trace.row["initialFacts"]=facts
        check(facts["pathAbsent"],"profile-existing");reg_path,loaded=api.profile_reg(identity,expected);facts.update(registryPathAbsent=reg_path is None,hiveAbsent=loaded is False)
        check(facts["registryPathAbsent"] and facts["hiveAbsent"],"profile-existing");trace.row["initialAbsent"]=True
        # Only real ScopeAPIs may reach the actual caller privilege query.
        # The dependency-injected source mock is never a hosted authority.
        if isinstance(api,ScopeAPIs):api.require_profile_caller(trace)
        try:
            trace.begin("load-api");trace.row["loadAttempted"]=True
            profile=api.load(token,name);trace.row["loadSucceeded"]=True;trace.row["loadHandlePresent"]=True
            trace.begin("profile-path-api");fresh_path=api.profile_path(token)
            trace.begin("mapping");facts={"pathMatched":fresh_path==expected,"parentMatched":fresh_path.parent==root,"registryMatched":None,"hiveLoaded":None};trace.row["mappingFacts"]=facts
            check(facts["pathMatched"] and facts["parentMatched"],"profile-identity");reg_path,loaded=api.profile_reg(identity,expected);facts.update(registryMatched=reg_path==expected,hiveLoaded=loaded is True)
            check(facts["registryMatched"] and facts["hiveLoaded"],"profile-identity");trace.row["mappingVerified"]=True
            trace.begin("physical-identity");physical=api.profile_identity(fresh_path);trace.row["physicalVerified"]=True
            yielded=True;trace.begin("profile-body")
            yield fresh_path,physical
        except Exception as problem:
            if not yielded:trace.capture(problem)
            raise
        finally:
            if profile is not None:
                try:
                    if yielded:
                        trace.begin("dependent-drain");api.require_dependents_closed()
                        trace.begin("unload-identity");check(api.profile_identity(fresh_path)==physical and api.profile_reg(identity,expected)==(fresh_path,True),"profile-unload")
                    trace.begin("unload-api");trace.row["unloadAttempted"]=True
                    api.unload(token,profile);trace.row["unloadSucceeded"]=True
                    if physical is not None:
                        trace.begin("unloaded-registry");check(api.profile_reg(identity,expected)==(fresh_path,False),"profile-unload")
                        trace.begin("delete-identity")
                        api.delete_exact(identity,fresh_path,physical);trace.row["deleteAttempted"]=True;trace.row["deleteSucceeded"]=True
                        trace.begin("registry-absence");check(api.profile_reg(identity,expected)==(None,False),"profile-absent");trace.row["registryAbsent"]=True
                    else:
                        trace.begin("unrecorded-profile");raise ScopeError("profile-identity")
                except Exception as problem:
                    trace.capture(problem,cleanup=True);raise
    except Exception as problem:
        if not yielded and trace.first is None and trace.rollback is None:trace.capture(problem)
        if trace.row["initialAbsent"] and not trace.row["physicalVerified"] and expected is not None:
            # Read-only after-failure observation. Never authorize cleanup
            # merely from this marker or remove an unrecorded profile.
            try:
                path,loaded=api.profile_reg(identity,expected)
                trace.row["afterFailure"]={"expectedPathAbsent":not expected.exists() and not expected.is_symlink(),"registryPathAbsent":path is None,"hiveAbsent":not loaded}
            except Exception:pass
        raise
    finally:api._profile_trace=previous

def dacl_bytes(probe,descriptor):
    present=B();defaulted=B();acl=P();control=W.WORD();revision=D()
    check(probe.sd_control(descriptor,C.byref(control),C.byref(revision)) and control.value&0x1000,"ui-identity")
    check(probe.sd_dacl(descriptor,C.byref(present),C.byref(acl),C.byref(defaulted)) and present.value and acl.value and not defaulted.value,"ui-identity")
    header=C.string_at(acl,8);size=int.from_bytes(header[2:4],"little");count=int.from_bytes(header[4:6],"little")
    check(8<size<=512 and count==2,"ui-identity")
    return C.string_at(acl,size)
UI_PHASES=frozenset(("context","borrow-station","borrow-desktop","borrow-descriptors","station-security","station-attributes","station-security-free","station-create","station-existing-close","station-identity","station-select","desktop-security","desktop-attributes","desktop-security-free","desktop-create","desktop-existing-close","desktop-identity","desktop-select","binding","body","post-binding","restore-station","restore-desktop","restore-identity","dependent-drain","desktop-close","station-close"))
def validate_ui_diagnostic(row):
    check(G["exact"](row,"schema firstFailure rollbackFailure stationCreated desktopCreated yielded originalRestored desktopClosed stationClosed") and type(row["schema"]) is int and row["schema"]==1,"ui-identity")
    for k in ("stationCreated","desktopCreated","yielded","originalRestored","desktopClosed","stationClosed"):check(type(row[k]) is bool,"ui-identity")
    check(not row["desktopCreated"] or row["stationCreated"],"ui-identity")
    check(not row["yielded"] or row["desktopCreated"],"ui-identity")
    check(not row["desktopClosed"] or row["desktopCreated"] and row["originalRestored"],"ui-identity")
    check(not row["stationClosed"] or row["stationCreated"] and row["originalRestored"] and (not row["desktopCreated"] or row["desktopClosed"]),"ui-identity")
    for k in ("firstFailure","rollbackFailure"):
        f=row[k]
        if f is not None:check(G["exact"](f,"phase win32Error ctypesArgumentError") and f["phase"] in UI_PHASES and (f["win32Error"] is None or G["uint"](f["win32Error"]) and f["win32Error"]>0) and type(f["ctypesArgumentError"]) is bool and (not f["ctypesArgumentError"] or f["win32Error"] is None),"ui-identity")
    check(row["firstFailure"] is not None or row["rollbackFailure"] is not None,"ui-identity")
    return row
class UITrace:
    def __init__(self):
        self.first=self.rollback=None
        self.row={"schema":1,"stationCreated":False,"desktopCreated":False,"yielded":False,"originalRestored":False,"desktopClosed":False,"stationClosed":False}
        self.begin("context")
    def begin(self,phase):check(phase in UI_PHASES,"ui-identity");self.current={"phase":phase,"win32Error":None,"ctypesArgumentError":False}
    def error(self,n):
        if G["uint"](n) and n>0:self.current["win32Error"]=n
    def capture(self,e,cleanup=False):
        if isinstance(e,C.ArgumentError):self.current["ctypesArgumentError"]=True;self.current["win32Error"]=None
        elif isinstance(e,OSError):self.error(getattr(e,"winerror",None))
        elif type(e).__name__=="StartupProbeFailure":self.error(getattr(e,"error",None))
        if cleanup:
            if self.rollback is None:self.rollback=dict(self.current)
        elif self.first is None:self.first=dict(self.current)
    def report(self):return validate_ui_diagnostic({**self.row,"firstFailure":self.first,"rollbackFailure":self.rollback})
def bound_ui_attributes(probe,descriptor):
    # Both existing API bindings must share the exact actual pointer class,
    # not a new runpy ctypes class or an unchecked cast.
    a,b=probe.create_station,probe.create_desktop
    check(a.restype is H and b.restype is H and tuple(a.argtypes[:-1])==(W.LPCWSTR,D,D) and tuple(b.argtypes[:-1])==(W.LPCWSTR,W.LPCWSTR,P,D,D) and a.argtypes[-1] is b.argtypes[-1],"ui-identity")
    pointer=a.argtypes[-1];cls=getattr(pointer,"_type_",None)
    check(isinstance(cls,type) and issubclass(cls,C.Structure) and pointer is C.POINTER(cls) and cls._fields_==SA._fields_ and C.sizeof(cls)==C.sizeof(SA)==24 and C.alignment(cls)==C.alignment(SA)==8 and [getattr(cls,k).offset for k,_ in cls._fields_]==[0,8,16],"ui-identity")
    return cls(C.sizeof(cls),descriptor,False)
@contextmanager
def ui_security(probe,parent_sid,logon_sid,role,trace=None,sddl_factory=ui_sddl):
    sd=P();size=D()
    C.set_last_error(0);ok=probe.sddl(sddl_factory(parent_sid,logon_sid,role),1,C.byref(sd),C.byref(size));error=C.get_last_error()&0xffffffff
    if not ok and trace is not None:trace.error(error)
    check(ok and bool(sd.value) and 0<size.value<=2048,"ui-create")
    try:
        if trace is not None:trace.begin(role.replace("window-station","station")+"-attributes")
        yield bound_ui_attributes(probe,sd),dacl_bytes(probe,sd)
    except Exception as problem:
        if trace is not None:trace.capture(problem)
        raise
    finally:
        previous=dict(trace.current) if trace is not None else None
        if trace is not None:trace.begin(role.replace("window-station","station")+"-security-free")
        try:check(probe.a.free(sd) is None,"ui-close")
        except Exception as problem:
            if trace is not None:trace.capture(problem,cleanup=True)
            raise
        else:
            if trace is not None:trace.current=previous

@contextmanager
def isolated_ui(api,parent_sid,logon_sid,nonce,trace=None,sddl_factory=None):
    trace=trace if trace is not None else UITrace()
    probe=api.ui
    try:
        trace.begin("context");names=ui_names(nonce);probe.no_thread_token()
        trace.begin("borrow-station");st=probe.ui_snapshot("window-station")
        trace.begin("borrow-desktop");de=probe.ui_snapshot("desktop")
        trace.begin("borrow-descriptors");descriptors=(bytes(probe.ui_dacl(st[0])),bytes(probe.ui_dacl(de[0])))
    except Exception as problem:trace.capture(problem);raise
    station=desktop=None;yielded=False
    try:
        trace.begin("station-security")
        with ui_security(probe,parent_sid,logon_sid,"window-station",trace,*([] if sddl_factory is None else [sddl_factory])) as (attrs,expected):
            trace.begin("station-create");C.set_last_error(0);h=probe.create_station(names[0],1,MASKS["window-station"],C.byref(attrs))
            error=C.get_last_error()&0xffffffff
            if not h or error==183:trace.error(error)
            if h and error==183:
                trace.begin("station-existing-close")
                check(h!=st[0] and h!=probe.station() and probe.close_station(h),"ui-close");trace.begin("station-create");trace.error(183);raise ScopeError("ui-create")
            check(bool(h),"ui-create");station=h;trace.row["stationCreated"]=True
            trace.begin("station-identity");snap=probe.ui_handle_snapshot("window-station",station)
            check(snap[1]==names[0] and not snap[3]&1 and dacl_bytes(probe,probe.ui_dacl(station))==expected,"ui-identity")
            trace.begin("station-select");check(probe.station()==st[0],"ui-create");C.set_last_error(0);ok=probe.set_station(station);error=C.get_last_error()&0xffffffff
            if not ok:trace.error(error)
            check(ok and probe.station()==station,"ui-create")
        trace.begin("desktop-security")
        with ui_security(probe,parent_sid,logon_sid,"desktop",trace,*([] if sddl_factory is None else [sddl_factory])) as (attrs,expected):
            trace.begin("desktop-create");C.set_last_error(0);h=probe.create_desktop(names[1],None,None,0,MASKS["desktop"],C.byref(attrs))
            error=C.get_last_error()&0xffffffff
            if not h or error==183:trace.error(error)
            if h and error==183:
                trace.begin("desktop-existing-close")
                check(h!=de[0] and h!=probe.desktop(probe.tid()) and probe.close_desktop(h),"ui-close");trace.begin("desktop-create");trace.error(183);raise ScopeError("ui-create")
            check(bool(h),"ui-create");desktop=h;trace.row["desktopCreated"]=True
            trace.begin("desktop-identity");snap=probe.ui_handle_snapshot("desktop",desktop)
            check(snap[1]==names[1] and dacl_bytes(probe,probe.ui_dacl(desktop))==expected,"ui-identity")
            trace.begin("desktop-select")
            if probe.desktop(probe.tid())!=desktop:
                C.set_last_error(0);ok=probe.set_desktop(desktop);error=C.get_last_error()&0xffffffff
                if not ok:trace.error(error)
                check(ok,"ui-create")
            check(probe.desktop(probe.tid())==desktop,"ui-identity")
        trace.begin("binding");snapshot=api.ns["snapshot_binding"](probe)
        yielded=True;trace.row["yielded"]=True
        trace.begin("body");yield names[0]+"\\"+names[1],snapshot
        trace.begin("post-binding");check(api.ns["snapshot_binding"](probe)==snapshot,"ui-identity")
    except Exception as problem:
        if (not yielded or trace.current["phase"]!="body") and trace.rollback is None:trace.capture(problem)
        raise
    finally:
        try:
            trace.begin("restore-station");check(probe.station() in (st[0],station),"ui-restore")
            if probe.station()!=st[0]:
                C.set_last_error(0);ok=probe.set_station(st[0]);error=C.get_last_error()&0xffffffff
                if not ok:trace.error(error)
                check(ok,"ui-restore")
            trace.begin("restore-desktop")
            if probe.desktop(probe.tid())!=de[0]:
                C.set_last_error(0);ok=probe.set_desktop(de[0]);error=C.get_last_error()&0xffffffff
                if not ok:trace.error(error)
                check(ok,"ui-restore")
            trace.begin("restore-identity");check(probe.ui_snapshot("window-station")==st and probe.ui_snapshot("desktop")==de and (bytes(probe.ui_dacl(st[0])),bytes(probe.ui_dacl(de[0])))==descriptors,"ui-restore");trace.row["originalRestored"]=True
            if yielded:trace.begin("dependent-drain");api.require_dependents_closed()
            if desktop is not None:
                trace.begin("desktop-close");check(desktop!=de[0] and desktop!=probe.desktop(probe.tid()),"ui-close");C.set_last_error(0);ok=probe.close_desktop(desktop);error=C.get_last_error()&0xffffffff
                if not ok:trace.error(error)
                check(ok,"ui-close");trace.row["desktopClosed"]=True
            if station is not None:
                trace.begin("station-close");check(station!=st[0] and station!=probe.station(),"ui-close");C.set_last_error(0);ok=probe.close_station(station);error=C.get_last_error()&0xffffffff
                if not ok:trace.error(error)
                check(ok,"ui-close");trace.row["stationClosed"]=True
        except Exception as problem:trace.capture(problem,cleanup=True);raise


def main():
    G["require_preflight_admission"](os.environ)
    raise ScopeError("owner-context")
if __name__=="__main__":
    try:main()
    except Exception:print("STANDARD_USER_PREFLIGHT_BACKEND_NOT_ADMITTED");raise SystemExit(2)
