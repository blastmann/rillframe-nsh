"""Prospective hosted standard-user profile and nonce noninteractive UI.

No actual API can be reached on current admission. Does not yet implement
the owned child Job or dependent-account drain ledger.
"""
import ctypes as C,os,re,runpy,threading
from ctypes import wintypes as W
from contextlib import contextmanager
from pathlib import Path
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

class ScopeAPIs:
    def __init__(self,account_api):
        G["require_preflight_admission"](os.environ)
        check(os.name=="nt" and threading.current_thread() is threading.main_thread() and threading.active_count()==1,"owner-context")
        self.account=account_api;self.a=account_api.a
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
    def profile_reg(self,identity):
        import winreg
        sid=identity[0]
        check(re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",sid) is not None,"profile-identity")
        key="SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\"+sid
        path=None
        try:handle=winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,key,0,winreg.KEY_READ|winreg.KEY_WOW64_64KEY)
        except FileNotFoundError:handle=None
        if handle is not None:
            with handle:
                # A present key with missing/malformed value is not absence.
                value,kind=winreg.QueryValueEx(handle,"ProfileImagePath")
                check(type(value) is str and kind in (winreg.REG_SZ,winreg.REG_EXPAND_SZ),"profile-identity")
                if kind==winreg.REG_EXPAND_SZ:
                    check(value.startswith("%SystemDrive%\\") and "%" not in value[len("%SystemDrive%"):],"profile-identity")
                    value=self.a.system_root().drive+value[len("%SystemDrive%"):]
                path=Path(value)
        loaded=False
        try:
            with winreg.OpenKey(winreg.HKEY_USERS,sid,0,winreg.KEY_READ):loaded=True
        except FileNotFoundError:pass
        return path,loaded
    def profile_root(self):
        b=C.create_unicode_buffer(32768);n=D(len(b))
        check(self.profiles(b,C.byref(n)) and 0<n.value<=len(b),"profile-identity")
        p=Path(b.value);check(p.is_absolute() and p.resolve(strict=True)==p and p.is_dir() and all(not getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (p,*p.parents)),"profile-identity")
        return p
    def profile_path(self,token):
        b=C.create_unicode_buffer(32768);n=D(len(b))
        check(self.profile_directory(token,b,C.byref(n)) and 0<n.value<=len(b),"profile-identity")
        return Path(b.value)
    def profile_identity(self,p):
        # Ordinary canonical parent held identity before/after owned work.
        check(p.resolve(strict=True)==p and p.is_dir() and all(not getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (p,*p.parents)),"profile-identity")
        with self.a.held(p,True) as held:
            return self.a.file_identity(held[0],True)[:3]
    def load(self,token,name):
        pi=PROFILEINFO();pi.size=C.sizeof(pi);pi.flags=1;pi.userName=name
        check(self.load_profile(token,C.byref(pi)) and bool(pi.profile),"profile-load")
        return pi.profile
    def unload(self,token,profile):check(self.unload_profile(token,profile),"profile-unload")
    def delete_exact(self,account,profile,physical):
        check(self.profile_identity(profile)==physical,"profile-delete")
        check(self.delete_profile(account[0],str(profile),None),"profile-delete")
        check(not profile.exists() and not profile.is_symlink(),"profile-absent")

@contextmanager
def isolated_profile(api,name,identity,token):
    # Demand exact fresh account profile name; refuse fallback suffix or
    # an existing path, and never delete by name alone. No privilege changes.
    root=api.profile_root();expected=root/name
    check(not expected.exists() and not expected.is_symlink() and api.profile_reg(identity)==(None,False),"profile-existing")
    profile=None;physical=None;fresh_path=None;yielded=False
    try:
        profile=api.load(token,name)
        fresh_path=api.profile_path(token)
        check(fresh_path==expected and fresh_path.parent==root and api.profile_reg(identity)==(expected,True),"profile-identity")
        physical=api.profile_identity(fresh_path)
        yielded=True
        yield fresh_path,physical
    finally:
        if profile is not None:
            # Actual future caller also must prove owned Job drain before
            # entering this cleanup. Until implemented, no yielded backend
            # path can be admitted.
            if yielded:
                api.require_dependents_closed()
                check(api.profile_identity(fresh_path)==physical and api.profile_reg(identity)==(fresh_path,True),"profile-unload")
            api.unload(token,profile)
            if physical is not None:
                check(api.profile_reg(identity)==(fresh_path,False),"profile-unload")
                api.delete_exact(identity,fresh_path,physical)
                check(api.profile_reg(identity)==(None,False),"profile-absent")
            else:raise ScopeError("profile-identity")

def dacl_bytes(probe,descriptor):
    present=B();defaulted=B();acl=P();control=W.WORD();revision=D()
    check(probe.sd_control(descriptor,C.byref(control),C.byref(revision)) and control.value&0x1000,"ui-identity")
    check(probe.sd_dacl(descriptor,C.byref(present),C.byref(acl),C.byref(defaulted)) and present.value and acl.value and not defaulted.value,"ui-identity")
    header=C.string_at(acl,8);size=int.from_bytes(header[2:4],"little");count=int.from_bytes(header[4:6],"little")
    check(8<size<=512 and count==2,"ui-identity")
    return C.string_at(acl,size)
@contextmanager
def ui_security(probe,parent_sid,logon_sid,role):
    sd=P();size=D()
    check(probe.sddl(ui_sddl(parent_sid,logon_sid,role),1,C.byref(sd),C.byref(size)) and bool(sd.value) and 0<size.value<=2048,"ui-create")
    try:yield SA(C.sizeof(SA),sd,False),dacl_bytes(probe,sd)
    finally:check(probe.a.free(sd) is None,"ui-close")

@contextmanager
def isolated_ui(api,parent_sid,logon_sid,nonce):
    # Only dedicated main process/thread and owned handles. The future
    # drain object must be a private actual held Job owner, not a boolean.
    probe=api.ui;names=ui_names(nonce);probe.no_thread_token()
    st=probe.ui_snapshot("window-station");de=probe.ui_snapshot("desktop")
    descriptors=(bytes(probe.ui_dacl(st[0])),bytes(probe.ui_dacl(de[0])))
    station=desktop=None;yielded=False
    try:
        with ui_security(probe,parent_sid,logon_sid,"window-station") as (attrs,expected):
            C.set_last_error(0);h=probe.create_station(names[0],1,MASKS["window-station"],C.byref(attrs))
            error=C.get_last_error()
            # Create* may return existing object. Never adopt an existing
            # name as owned, even if it happens to match the descriptor.
            if h and error==183:
                check(h!=st[0] and h!=probe.station() and probe.close_station(h),"ui-close");raise ScopeError("ui-create")
            check(bool(h),"ui-create");station=h
            snap=probe.ui_handle_snapshot("window-station",station)
            check(snap[1]==names[0] and not snap[3]&1 and dacl_bytes(probe,probe.ui_dacl(station))==expected,"ui-identity")
            check(probe.station()==st[0] and probe.set_station(station) and probe.station()==station,"ui-create")
        with ui_security(probe,parent_sid,logon_sid,"desktop") as (attrs,expected):
            C.set_last_error(0);h=probe.create_desktop(names[1],None,None,0,MASKS["desktop"],C.byref(attrs))
            error=C.get_last_error()
            if h and error==183:
                check(h!=de[0] and h!=probe.desktop(probe.tid()) and probe.close_desktop(h),"ui-close");raise ScopeError("ui-create")
            check(bool(h),"ui-create");desktop=h
            snap=probe.ui_handle_snapshot("desktop",desktop)
            check(snap[1]==names[1] and dacl_bytes(probe,probe.ui_dacl(desktop))==expected,"ui-identity")
            if probe.desktop(probe.tid())!=desktop:check(probe.set_desktop(desktop),"ui-create")
            check(probe.desktop(probe.tid())==desktop,"ui-identity")
        snapshot=api.ns["snapshot_binding"](probe)
        yielded=True
        yield names[0]+"\\"+names[1],snapshot
        check(api.ns["snapshot_binding"](probe)==snapshot,"ui-identity")
    finally:
        # Restore borrowed original association even if actual drain unknown.
        # Never close current/borrowed objects or owned objects with a possibly
        # live child. Account/profile teardown must remain blocked afterwards.
        check(probe.station() in (st[0],station),"ui-restore")
        if probe.station()!=st[0]:check(probe.set_station(st[0]),"ui-restore")
        if probe.desktop(probe.tid())!=de[0]:check(probe.set_desktop(de[0]),"ui-restore")
        check(probe.ui_snapshot("window-station")==st and probe.ui_snapshot("desktop")==de and (bytes(probe.ui_dacl(st[0])),bytes(probe.ui_dacl(de[0])))==descriptors,"ui-restore")
        if yielded:api.require_dependents_closed()
        if desktop is not None:check(desktop!=de[0] and desktop!=probe.desktop(probe.tid()) and probe.close_desktop(desktop),"ui-close")
        if station is not None:check(station!=st[0] and station!=probe.station() and probe.close_station(station),"ui-close")

def main():
    G["require_preflight_admission"](os.environ)
    raise ScopeError("owner-context")
if __name__=="__main__":
    try:main()
    except Exception:print("STANDARD_USER_PREFLIGHT_BACKEND_NOT_ADMITTED");raise SystemExit(2)
