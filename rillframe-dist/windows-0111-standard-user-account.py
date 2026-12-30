"""Prospective disposable hosted standard-user account/token owner.

This backend stays unreachable until a reviewed activation successor replaces
the contract's unconditional hard gate. No account provisioning is authorized.
Only the account/token tranche is implemented; UI/profile/Job integration is
still deliberately unavailable.
"""
import ctypes as C,hashlib,os,re,runpy,secrets,threading
from ctypes import wintypes as W
from contextlib import contextmanager
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
H=W.HANDLE;P=C.c_void_p;D=W.DWORD;B=W.BOOL;S=W.LPCWSTR
NOT_FOUND=2221
SUCCESS=0
USER_PRIV_USER=1
USER_FLAGS=0x201 # UF_SCRIPT | UF_NORMAL_ACCOUNT; no never-expires or admin flags
GROUP_USERS="S-1-5-32-545"
GROUP_ADMIN="S-1-5-32-544"
# Candidate observation scope, not a broad privilege grant. Future policy must
# pin exact allowed privileges and enabled attributes from actual hosted facts.
PRIVILEGE_NAMES=("SeChangeNotifyPrivilege","SeIncreaseWorkingSetPrivilege","SeShutdownPrivilege","SeUndockPrivilege","SeTimeZonePrivilege")
class Refusal(Exception):
    """Only finite reason codes; never format credentials, paths or SIDs."""
    def __init__(self,stage):
        if stage not in STAGES:stage="unverified"
        super().__init__(stage)
STAGES=frozenset(("unverified","name","account-existing","account-create","account-identity","account-membership","account-delete","account-absent","password","logon","token","token-close","sid","net-buffer","owner-context","not-admitted"))
def need(ok,stage):
    if not ok:raise Refusal(stage)
def account_name(nonce):
    need(G["nonce"](nonce),"name")
    return "rfstd"+nonce[:15]
def sha(raw):return hashlib.sha256(raw).hexdigest()
def bind(lib,name,ret,args):
    f=getattr(lib,name);f.restype=ret;f.argtypes=args;return f

class USER_INFO_1(C.Structure):
    _fields_=[("name",S),("password",P),("password_age",D),("priv",D),("home_dir",S),("comment",S),("flags",D),("script_path",S)]
class USER_INFO_23(C.Structure):
    _fields_=[("name",S),("full_name",S),("comment",S),("flags",D),("sid",P)]
class LOCALGROUP_USERS_INFO_0(C.Structure):
    _fields_=[("name",S)]

@contextmanager
def password_buffer():
    # The real password is never a Python string or passed on argv/env.
    # Fixed complexity classes plus cryptographic random remaining values.
    # Only this mutable native WCHAR buffer holds the full credential.
    groups=("ABCDEFGHJKLMNPQRSTUVWXYZ","abcdefghijkmnopqrstuvwxyz","23456789","!@#%+-_=")
    allowed="".join(groups);n=48
    buf=C.create_unicode_buffer(n+1)
    try:
        for i,g in enumerate(groups):buf[i]=g[secrets.randbelow(len(g))]
        for i in range(len(groups),n):buf[i]=allowed[secrets.randbelow(len(allowed))]
        for i in range(n-1,0,-1):
            j=secrets.randbelow(i+1);a,b=buf[i],buf[j];buf[i],buf[j]=b,a
        need(buf[n]=="\0","password")
        yield C.cast(buf,P)
    finally:C.memset(C.addressof(buf),0,C.sizeof(buf))

def read_token_row(a,ns,lookup_priv,sid_text,token,account,privilege_names,expected_session):
    # Every scalar from GetTokenInformation of that actual handle.
    def scalar(cls):
        raw=a.token_info(token,cls);need(len(raw)==4,"token")
        return int(D.from_buffer(raw).value)
    def sid_row(cls):
        raw=a.token_info(token,cls);need(len(raw)>=C.sizeof(ns["SID_ATTR"]),"token")
        return sid_text(ns["SID_ATTR"].from_buffer(raw).sid)
    user=sid_row(1);need(user==account,"token")
    integrity=sid_row(25);need(integrity[0]=="S-1-16-8192","token")
    groups=a.group_rows(token,2);restrictions=a.group_rows(token,11)
    need(not restrictions and not a.isRestricted(token),"token")
    with a.known_sid(GROUP_ADMIN) as admin,a.known_sid(GROUP_USERS) as users:
        ah=a.sid_hash(admin);uh=a.sid_hash(users)
    adminrows=[flags for h,flags in groups if h==ah]
    usersrows=[flags for h,flags in groups if h==uh]
    logon=[h for h,flags in groups if flags&0xc0000000==0xc0000000]
    need(len(logon)==1 and len(usersrows)==1 and usersrows[0]&4 and not usersrows[0]&0x10,"token")
    need(type(privilege_names) is tuple and privilege_names==tuple(sorted(set(privilege_names))) and set(privilege_names)<=set(PRIVILEGE_NAMES),"token")
    allowed={}
    for p in privilege_names:
        luid=ns["LUID"]();need(lookup_priv(None,p,C.byref(luid)),"token")
        allowed[ns["luid_key"](luid)]=p
    raw_priv=a.privilege_rows(token)
    need(len(raw_priv)==len(allowed) and len({key for key,_ in raw_priv})==len(raw_priv) and set(key for key,_ in raw_priv)==set(allowed) and all(flags&~3==0 for _,flags in raw_priv),"token")
    privilege_rows=sorted((allowed[key],flags) for key,flags in raw_priv)
    session=scalar(12);need(session==expected_session,"token")
    row={"userSidSha256":user[1],"logonSidSha256":logon[0],"sessionId":session,"tokenType":scalar(8),"integrityRid":8192,"elevationType":scalar(18),"elevated":bool(scalar(20)),"administratorsPresent":bool(adminrows),"administratorsEnabled":any(f&4 for f in adminrows),"administratorsDenyOnly":any(f&0x10 for f in adminrows),"builtinUsersEnabled":True,"restrictingSidCount":len(restrictions),"privilegeRowsSha256":sha(G["canonical"](privilege_rows)),"privilegePolicyVerified":True}
    return G["validate_token"](row,account[1])

class AccountAPIs:
    def __init__(self):
        # Unconditional hardfalse before even loading Win32 APIs or inspecting
        # a local account. Future activation must be separately source-reviewed.
        G["require_preflight_admission"](os.environ)
        need(os.name=="nt" and threading.current_thread() is threading.main_thread() and threading.active_count()==1,"owner-context")
        k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
        adv=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True)
        net=C.WinDLL("netapi32.dll",winmode=0x800,use_last_error=True)
        self.A=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
        self.a=self.A["APIs"]()
        self.user_get=bind(net,"NetUserGetInfo",D,[S,S,D,C.POINTER(P)])
        self.user_add=bind(net,"NetUserAdd",D,[S,D,P,C.POINTER(D)])
        self.user_del=bind(net,"NetUserDel",D,[S,S])
        self.user_groups=bind(net,"NetUserGetLocalGroups",D,[S,S,D,D,C.POINTER(P),D,C.POINTER(D),C.POINTER(D)])
        self.net_free=bind(net,"NetApiBufferFree",D,[P])
        self.local_name=bind(k,"GetComputerNameW",B,[W.LPWSTR,C.POINTER(D)])
        self.lookup_sid=bind(adv,"LookupAccountSidW",B,[S,P,W.LPWSTR,C.POINTER(D),W.LPWSTR,C.POINTER(D),C.POINTER(D)])
        self.sid_text=bind(adv,"ConvertSidToStringSidW",B,[P,C.POINTER(P)])
        self.logon=bind(adv,"LogonUserW",B,[S,S,P,D,D,C.POINTER(H)])
        self.lookup_priv=bind(adv,"LookupPrivilegeValueW",B,[S,S,C.POINTER(self.A["LUID"])])
        self.open_token=bind(adv,"OpenProcessToken",B,[H,D,C.POINTER(H)])
        self.process_session=bind(k,"ProcessIdToSessionId",B,[D,C.POINTER(D)])
    def _sid_text(self,sid):
        need(bool(sid) and self.a.validsid(sid),"sid")
        p=P();need(self.sid_text(sid,C.byref(p)) and bool(p.value),"sid")
        try:
            s=C.wstring_at(p)
            need(re.fullmatch(r"S-1-(?:[0-9]+-){1,14}[0-9]+",s) is not None and len(s)<=184,"sid")
            return s,self.a.sid_hash(sid)
        finally:need(self.a.free(p) is None,"sid")
    def computer(self):
        b=C.create_unicode_buffer(256);n=D(len(b))
        need(self.local_name(b,C.byref(n)) and 0<n.value<len(b) and re.fullmatch(r"[A-Za-z0-9-]{1,63}",b.value),"account-identity")
        return b.value
    def get(self,name):
        # A returned NetAPI buffer is freed even if shape validation fails.
        p=P();code=int(self.user_get(None,name,23,C.byref(p)))
        try:
            if code==NOT_FOUND:
                need(not p.value,"account-identity");return None
            need(code==SUCCESS and bool(p.value),"account-identity")
            r=C.cast(p,C.POINTER(USER_INFO_23)).contents
            need(r.name==name and r.flags&0x200 and not r.flags&2,"account-identity")
            sid,h=self._sid_text(r.sid);need(re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",sid),"account-identity")
            return sid,h
        finally:
            if p.value:need(self.net_free(p)==SUCCESS,"net-buffer")
    def create(self,name,password):
        need(self.get(name) is None,"account-existing")
        row=USER_INFO_1(name,password,0,USER_PRIV_USER,None,None,USER_FLAGS,None);bad=D()
        need(self.user_add(None,1,C.byref(row),C.byref(bad))==SUCCESS,"account-create")
    def users_group_name(self):
        # Localized name comes directly from the exact well-known alias SID.
        # NetUserGetLocalGroups(NULL, ...) provides local group names.
        with self.a.known_sid(GROUP_USERS) as sid:
            n=D();m=D();kind=D()
            C.set_last_error(0);ok=self.lookup_sid(None,sid,None,C.byref(n),None,C.byref(m),C.byref(kind))
            need(not ok and C.get_last_error()==122 and 0<n.value<=256 and 0<m.value<=256,"account-membership")
            name=C.create_unicode_buffer(n.value);domain=C.create_unicode_buffer(m.value)
            need(self.lookup_sid(None,sid,name,C.byref(n),domain,C.byref(m),C.byref(kind)) and kind.value==4 and bool(name.value),"account-membership")
            return name.value
    def users_only(self,name):
        p=P();read=D();total=D()
        # Include indirect membership; do not alter user/group membership.
        code=self.user_groups(None,name,0,1,C.byref(p),65536,C.byref(read),C.byref(total))
        try:
            need(code==SUCCESS and bool(p.value) and read.value==total.value==1,"account-membership")
            r=C.cast(p,C.POINTER(LOCALGROUP_USERS_INFO_0)).contents
            need(type(r.name) is str and 0<len(r.name)<=256,"account-membership")
            return r.name.casefold()==self.users_group_name().casefold()
        finally:
            if p.value:need(self.net_free(p)==SUCCESS,"net-buffer")
    def logon_user(self,name,password):
        token=H()
        need(self.logon(name,".",password,2,0,C.byref(token)) and bool(token.value),"logon")
        return token
    def close_token(self,token):need(self.a.close(token),"token-close")
    def delete_exact(self,name,identity):
        # Never delete an ambiguous name, or an account not known to have
        # been created successfully by this exact owner.
        need(self.get(name)==identity,"account-delete")
        need(self.user_del(None,name)==SUCCESS,"account-delete")
        need(self.get(name) is None,"account-absent")
    def token_row(self,token,account,privilege_names,expected_session):
        return read_token_row(self.a,self.A,self.lookup_priv,self._sid_text,token,account,privilege_names,expected_session)
    def logon_sid_text(self,token,row):
        raw=self.a.token_info(token,2);ns=self.A;n=D.from_buffer(raw).value
        need(n<=256 and len(raw)>=ns["GROUPS1"].entries.offset+n*C.sizeof(ns["SID_ATTR"]),"token")
        rows=(ns["SID_ATTR"]*n).from_buffer(raw,ns["GROUPS1"].entries.offset)
        logon=[self._sid_text(x.sid) for x in rows if x.attributes&0xc0000000==0xc0000000]
        need(len(logon)==1 and logon[0][1]==row["logonSidSha256"] and bool(re.fullmatch(r"S-1-5-5-[0-9]+-[0-9]+",logon[0][0])),"token")
        return logon[0][0]
    def require_dependents_closed(self):
        # No profile/UI/Job integration exists in this tranche. Never accept
        # a caller Boolean or a synthetic drain witness. The future exact
        # owner must replace this with its actual held resource ledger.
        raise Refusal("not-admitted")
    def current_session(self):
        d=D();need(self.process_session(os.getpid(),C.byref(d)) and d.value>0,"token")
        return int(d.value)

@contextmanager
def owned_account(api,nonce,privilege_names):
    """Single account/token scope, dependency-injected only for source tests.

    Actual caller must use AccountAPIs after independent immutable admission.
    If creation occurred yet identity cannot be observed, do not guess or
    delete by name. The disposable VM is the safety boundary.
    """
    name=account_name(nonce);need(api.get(name) is None,"account-existing")
    identity=None;token=None;created=False;yielded=False
    try:
        with password_buffer() as password:
            api.create(name,password);created=True
            identity=api.get(name);need(identity is not None,"account-identity")
            need(api.users_only(name),"account-membership")
            token=api.logon_user(name,password)
        # Password is already zeroed before yielding any owned handle.
        row=api.token_row(token,identity,privilege_names,api.current_session())
        yielded=True
        yield name,identity,token,row
    finally:
        # A failed close prevents account deletion; no guessing while a live
        # token or dependent profile/Job might remain. Orchestrator must drain
        # and close profile and UI before exiting this context in future.
        if yielded:api.require_dependents_closed()
        if token is not None:api.close_token(token)
        if created:
            need(identity is not None,"account-identity")
            api.delete_exact(name,identity)

def main():
    # No implementation or account creation by invoking this file. Full
    # orchestrator must bind own profile/UI/Job and independent source policy.
    G["require_preflight_admission"](os.environ)
    raise Refusal("not-admitted")
if __name__=="__main__":
    try:main()
    except Exception:
        print("STANDARD_USER_PREFLIGHT_BACKEND_NOT_ADMITTED")
        raise SystemExit(2)
