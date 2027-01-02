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
# Exact observed lower-privilege profile only. No privilege operation.
PRIVILEGE_ROWS=G["PRIVILEGE_ROWS"]
PRIVILEGE_NAMES=tuple(n for n,_ in PRIVILEGE_ROWS)
HISTORICAL_PRIVILEGE_NAMES=("SeChangeNotifyPrivilege","SeIncreaseWorkingSetPrivilege","SeShutdownPrivilege","SeTimeZonePrivilege","SeUndockPrivilege")
class Refusal(Exception):
    """Only finite reason codes; never format credentials, paths or SIDs."""
    def __init__(self,stage):
        if stage not in STAGES:stage="unverified"
        super().__init__(stage)
STAGES=frozenset(("unverified","name","account-existing","account-create","account-identity","account-membership","account-delete","account-absent","password","logon","token","token-close","sid","net-buffer","owner-context","not-admitted"))
def need(ok,stage):
    if not ok:raise Refusal(stage)
PROVISION_SCOPE="FRESH_OWNED_ACCOUNT_EXACT_BUILTIN_USERS_ADD_REMOVE"
GROUP_CLASSES=frozenset(("BUILTIN_USERS","BUILTIN_ADMINISTRATORS","OTHER_BUILTIN_ALIAS","OTHER_LOCAL_ALIAS","UNVERIFIED"))
MAX_GROUPS=32
def membership_report():
    return {"schema":1,"direct":None,"includingIndirect":None,"usersAliasLookup":None}
def validate_membership_report(row):
    need(G["exact"](row,"schema direct includingIndirect usersAliasLookup") and type(row["schema"]) is int and row["schema"]==1,"account-membership")
    for key,flags in (("direct",0),("includingIndirect",1)):
        q=row[key]
        if q is None:continue
        need(G["exact"](q,"flags netStatus entriesRead totalEntries bufferPresent bufferSizeStatus bufferBytes groups freed") and type(q["flags"]) is int and q["flags"]==flags and all(G["uint"](q[k]) for k in ("netStatus","entriesRead","totalEntries")) and type(q["bufferPresent"]) is bool and all(q[k] is None or G["uint"](q[k]) for k in ("bufferSizeStatus","bufferBytes")) and type(q["groups"]) is list and len(q["groups"])<=MAX_GROUPS and type(q["freed"]) is bool,"account-membership")
        need(len(q["groups"])<=q["entriesRead"] and (not q["groups"] or q["bufferPresent"] and q["bufferSizeStatus"]==0 and G["uint"](q["bufferBytes"],65536) and q["bufferBytes"]>=q["entriesRead"]*C.sizeof(P)),"account-membership")
        for g in q["groups"]:
            need(G["exact"](g,"sidClass sidUse lookupErrorCodes") and g["sidClass"] in GROUP_CLASSES and (g["sidUse"] is None or G["uint"](g["sidUse"],11)) and type(g["lookupErrorCodes"]) is list and len(g["lookupErrorCodes"])<=2 and all(G["uint"](x) and x>0 for x in g["lookupErrorCodes"]),"account-membership")
            need(g["sidClass"]=="UNVERIFIED" or g["sidClass"] in ("BUILTIN_USERS","BUILTIN_ADMINISTRATORS") and g["sidUse"] is not None or g["sidUse"]==4,"account-membership")
    a=row["usersAliasLookup"]
    if a is not None:
        need(G["exact"](a,"stage win32Error sidUse matched") and a["stage"] in ("size","resolve","complete") and (a["win32Error"] is None or G["uint"](a["win32Error"]) and a["win32Error"]>0) and (a["sidUse"] is None or G["uint"](a["sidUse"],11)) and type(a["matched"]) is bool and (not a["matched"] or a["stage"]=="complete" and a["sidUse"]==4 and a["win32Error"] is None),"account-membership")
    return row
def membership_pass(row):
    validate_membership_report(row)
    q=row["includingIndirect"];direct=row["direct"];a=row["usersAliasLookup"]
    # Original policy remains sole Users from LG_INCLUDE_INDIRECT, with
    # exact localized reverse alias and new exact forward SID proof. No
    # group additions or acceptance of implicit/unknown membership.
    return bool(direct is not None and direct["netStatus"]==0 and direct["entriesRead"]==direct["totalEntries"]==len(direct["groups"])<=1 and direct["freed"] and all(g["sidClass"]=="BUILTIN_USERS" and g["sidUse"]==4 for g in direct["groups"]) and q is not None and q["netStatus"]==0 and q["entriesRead"]==q["totalEntries"]==1 and q["bufferPresent"] and q["freed"] and len(q["groups"])==1 and q["groups"][0]["sidClass"]=="BUILTIN_USERS" and q["groups"][0]["sidUse"]==4 and a is not None and a["matched"] is True)
def empty_membership(row):
    validate_membership_report(row)
    return all(row[k] is not None and row[k]["netStatus"]==0 and row[k]["entriesRead"]==row[k]["totalEntries"]==0 and not row[k]["groups"] and row[k]["freed"] for k in ("direct","includingIndirect")) and row["usersAliasLookup"] is not None and row["usersAliasLookup"]["stage"]=="complete" and row["usersAliasLookup"]["sidUse"]==4 and row["usersAliasLookup"]["win32Error"] is None and row["usersAliasLookup"]["matched"] is False
def exact_provisioned_users(row):
    return membership_pass(row) and row["direct"]["entriesRead"]==row["direct"]["totalEntries"]==1
def provisioning_report():
    return {"schema":1,"scope":PROVISION_SCOPE,"initial":None,"addStatus":None,"post":None,"removeStatus":None,"afterRemoval":None,"accountDeletedAbsent":False}
def validate_provisioning(row,complete=False):
    need(G["exact"](row,"schema scope initial addStatus post removeStatus afterRemoval accountDeletedAbsent") and type(row["schema"]) is int and row["schema"]==1 and row["scope"]==PROVISION_SCOPE and type(row["accountDeletedAbsent"]) is bool,"account-membership")
    for key in ("initial","post","afterRemoval"):
        if row[key] is not None:validate_membership_report(row[key])
    for key in ("addStatus","removeStatus"):need(row[key] is None or G["uint"](row[key]),"account-membership")
    need(row["addStatus"] is None or row["initial"] is not None and empty_membership(row["initial"]),"account-membership")
    need(row["post"] is None or row["addStatus"] is not None,"account-membership")
    need(row["removeStatus"] is None or row["addStatus"]==0,"account-membership")
    need(row["afterRemoval"] is None or row["removeStatus"] is not None,"account-membership")
    if complete:need(row["initial"] is not None and empty_membership(row["initial"]) and row["addStatus"]==0 and row["post"] is not None and exact_provisioned_users(row["post"]) and row["removeStatus"]==0 and row["afterRemoval"] is not None and empty_membership(row["afterRemoval"]) and row["accountDeletedAbsent"] is True,"account-membership")
    return row
class MembershipFailure(Refusal):
    def __init__(self,diagnostic):
        super().__init__("account-membership")
        self.diagnostic=validate_membership_report(diagnostic)
        self.accountCleanupVerified=False
        self.cleanupStage="NOT_RUN"
        self.provisioningDiagnostic=None
class ProvisioningFailure(Exception):
    def __init__(self,problem,trace):
        self.provisioningDiagnostic=validate_provisioning(trace)
        self.accountCleanupVerified=trace["accountDeletedAbsent"]
        self.cleanupStage="EXACT_SID_DELETED_ABSENT" if self.accountCleanupVerified else "UNVERIFIED"
        self.diagnostic=problem.diagnostic if type(problem).__name__=="MembershipFailure" else None
        self.tokenDiagnostic=problem.tokenDiagnostic if type(problem).__name__=="TokenDiagnosticFailure" else None
        self.materialDiagnostic=problem.materialDiagnostic if type(problem).__name__=="MaterialDiagnosticFailure" else None
        if self.tokenDiagnostic is not None:validate_token_diagnostic(self.tokenDiagnostic)
        if self.diagnostic is not None:validate_membership_report(self.diagnostic)
        if self.materialDiagnostic is not None:runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))["validate_material_diagnostic"](self.materialDiagnostic)
        stage=problem.args[0] if type(problem).__name__ in ("Refusal","MembershipFailure","TokenDiagnosticFailure","MaterialDiagnosticFailure","ScopeError","JobError","ValueError") and len(problem.args)==1 and type(problem.args[0]) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,64}",problem.args[0]) else "UNVERIFIED"
        super().__init__(stage)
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
class LOCALGROUP_MEMBERS_INFO_0(C.Structure):
    _fields_=[("sid",P)]
class LOCALGROUP_USERS_INFO_0(C.Structure):
    _fields_=[("name",P)]

@contextmanager
def password_buffer(as_array=False):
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
        need(type(as_array) is bool,"password");yield buf if as_array else C.cast(buf,P)
    finally:C.memset(C.addressof(buf),0,C.sizeof(buf))

TOKEN_QUERY_STAGES=("parent-session","user","integrity","groups","restrictions","known-group-sids","privilege-policy","privilege-rows","session","type","elevation-type","elevation","predicate")
def token_diagnostic(expected_session,privilege_names):
    return {"schema":2,"status":"QUERY_OR_SHAPE_NONPASS","stage":"parent-session","win32Error":None,"userMatched":None,"integrityRid":None,"groupCount":None,"adminFlags":None,"usersFlags":None,"logonSidCount":None,"restrictingSidCount":None,"isRestricted":None,"expectedSession":expected_session,"actualSession":None,"tokenType":None,"elevationType":None,"elevatedRaw":None,"expectedPrivilegeNames":list(privilege_names),"privilegeRows":None,"privilegePolicyMatched":None,"failedPredicates":[]}
def derive_token_predicates(row):
    bad=[]
    pairs=(("account-sid",row["userMatched"] is True),("medium-integrity",row["integrityRid"]==8192),("ordinary-not-restricted",row["restrictingSidCount"]==0 and row["isRestricted"] is False),("administrators-absent",row["adminFlags"]==[]),("users-enabled",type(row["usersFlags"]) is list and len(row["usersFlags"])==1 and bool(row["usersFlags"][0]&4) and not row["usersFlags"][0]&0x10),("logon-sid",row["logonSidCount"]==1),("exact-privilege-policy",row["privilegePolicyMatched"] is True),("session",type(row["expectedSession"]) is int and row["expectedSession"]>0 and row["actualSession"]==row["expectedSession"]),("primary-token",row["tokenType"]==1),("default-elevation-type",row["elevationType"]==1),("not-elevated",row["elevatedRaw"]==0))
    return [key for key,ok in pairs if not ok]
def validate_token_diagnostic(row):
    need(type(row) is dict and set(row)==set(token_diagnostic(None,())) and type(row["schema"]) is int and row["schema"] in (1,2) and row["status"] in ("QUERY_OR_SHAPE_NONPASS","PREDICATE_NONPASS") and row["stage"] in TOKEN_QUERY_STAGES,"token")
    need(all(row[k] is None or G["uint"](row[k]) for k in ("win32Error","integrityRid","groupCount","logonSidCount","restrictingSidCount","expectedSession","actualSession","tokenType","elevationType","elevatedRaw")) and (row["win32Error"] is None or row["win32Error"]>0),"token")
    need(all(row[k] is None or type(row[k]) is bool for k in ("userMatched","isRestricted","privilegePolicyMatched")),"token")
    for k in ("adminFlags","usersFlags"):
        v=row[k];need(v is None or type(v) is list and len(v)<=256 and all(G["uint"](x) for x in v),"token")
    exp=row["expectedPrivilegeNames"];need(type(exp) is list and exp==list(HISTORICAL_PRIVILEGE_NAMES if row["schema"]==1 else PRIVILEGE_NAMES),"token")
    rows=row["privilegeRows"]
    if rows is not None:
        need(type(rows) is list and len(rows)<=128,"token")
        for p in rows:
            need(G["exact"](p,"name attributes lookupError") and (p["name"] is None or type(p["name"]) is str and bool(re.fullmatch(r"Se[A-Za-z0-9]{1,80}Privilege",p["name"]))) and G["uint"](p["attributes"]) and (p["lookupError"] is None or G["uint"](p["lookupError"]) and p["lookupError"]>0),"token")
    if row["status"]=="PREDICATE_NONPASS":
        need(row["stage"]=="predicate" and row["win32Error"] is None and all(row[k] is not None for k in ("userMatched","integrityRid","groupCount","adminFlags","usersFlags","logonSidCount","restrictingSidCount","isRestricted","expectedSession","actualSession","tokenType","elevationType","elevatedRaw","privilegeRows","privilegePolicyMatched")),"token")
        need(row["failedPredicates"]==derive_token_predicates(row) and bool(row["failedPredicates"]),"token")
        projected_match=sorted(p["name"] for p in rows if p["name"] is not None)==exp and len(rows)==len(exp) and all(p["lookupError"] is None and (p["attributes"]&~3==0 if row["schema"]==1 else p["attributes"]==dict(PRIVILEGE_ROWS).get(p["name"])) for p in rows)
        need(row["privilegePolicyMatched"]==projected_match,"token")
        need(row["groupCount"]<=256 and row["restrictingSidCount"]<=256 and row["logonSidCount"]+len(row["adminFlags"])+len(row["usersFlags"])<=row["groupCount"],"token")
    else:need(row["stage"]!="predicate" and row["failedPredicates"]==[],"token")
    return row
class TokenDiagnosticFailure(Refusal):
    def __init__(self,diagnostic):
        super().__init__("token");self.tokenDiagnostic=validate_token_diagnostic(diagnostic)
def privilege_diagnostic(ns,lookup_name,key,flags,known):
    if key in known:return {"name":known[key],"attributes":flags,"lookupError":None}
    # Only bounded documented privilege identifiers, never raw LUIDs.
    luid=ns["LUID"](key[1],key[0]);n=D();C.set_last_error(0)
    ok=lookup_name(None,C.byref(luid),None,C.byref(n));error=C.get_last_error()&0xffffffff
    if ok or error!=122 or not 0<n.value<=96:return {"name":None,"attributes":flags,"lookupError":error or None}
    buf=C.create_unicode_buffer(n.value+1);n=D(len(buf));C.set_last_error(0)
    ok=lookup_name(None,C.byref(luid),buf,C.byref(n));error=C.get_last_error()&0xffffffff
    name=buf.value if ok and re.fullmatch(r"Se[A-Za-z0-9]{1,80}Privilege",buf.value) else None
    return {"name":name,"attributes":flags,"lookupError":None if ok else error or None}

def read_token_row(a,ns,lookup_priv,lookup_name,sid_text,token,account,privilege_names,expected_session):
    # Collect the complete safe token facts before applying the exact current
    # predicate. No privilege mutation, no raw user/group SID, no LUID.
    trace=token_diagnostic(expected_session,privilege_names)
    def begin(stage):trace["stage"]=stage;C.set_last_error(0)
    def scalar(stage,cls):
        begin(stage);raw=a.token_info(token,cls);need(len(raw)==4,"token")
        return int(D.from_buffer(raw).value)
    def sid_row(stage,cls):
        begin(stage);raw=a.token_info(token,cls);need(len(raw)>=C.sizeof(ns["SID_ATTR"]),"token")
        return sid_text(ns["SID_ATTR"].from_buffer(raw).sid)
    try:
        user=sid_row("user",1);trace["userMatched"]=user==account
        integrity=sid_row("integrity",25);match=re.fullmatch(r"S-1-16-([0-9]+)",integrity[0]);need(match is not None,"token");trace["integrityRid"]=int(match.group(1))
        begin("groups");groups=a.group_rows(token,2);trace["groupCount"]=len(groups)
        begin("restrictions");restrictions=a.group_rows(token,11);trace["restrictingSidCount"]=len(restrictions);trace["isRestricted"]=bool(a.isRestricted(token))
        begin("known-group-sids")
        with a.known_sid(GROUP_ADMIN) as admin,a.known_sid(GROUP_USERS) as users:
            ah=a.sid_hash(admin);uh=a.sid_hash(users)
        adminrows=[flags for h,flags in groups if h==ah];usersrows=[flags for h,flags in groups if h==uh];logon=[h for h,flags in groups if flags&0xc0000000==0xc0000000]
        trace["adminFlags"]=adminrows;trace["usersFlags"]=usersrows;trace["logonSidCount"]=len(logon)
        begin("privilege-policy");need(type(privilege_names) is tuple and privilege_names==PRIVILEGE_NAMES,"token")
        allowed={}
        for p in privilege_names:
            luid=ns["LUID"]();need(lookup_priv(None,p,C.byref(luid)),"token")
            key=ns["luid_key"](luid);need(key not in allowed,"token");allowed[key]=p
        begin("privilege-rows");raw_priv=a.privilege_rows(token)
        trace["privilegePolicyMatched"]=bool(len(raw_priv)==len(allowed) and len({key for key,_ in raw_priv})==len(raw_priv) and set(key for key,_ in raw_priv)==set(allowed) and all(flags==dict(PRIVILEGE_ROWS)[allowed[key]] for key,flags in raw_priv))
        trace["privilegeRows"]=[privilege_diagnostic(ns,lookup_name,key,flags,allowed) for key,flags in raw_priv]
        trace["actualSession"]=scalar("session",12);trace["tokenType"]=scalar("type",8);trace["elevationType"]=scalar("elevation-type",18);trace["elevatedRaw"]=scalar("elevation",20)
    except Exception:
        trace["win32Error"]=(C.get_last_error()&0xffffffff) or None
        raise TokenDiagnosticFailure(trace) from None
    failed=derive_token_predicates(trace)
    if failed:
        trace.update(status="PREDICATE_NONPASS",stage="predicate",win32Error=None,failedPredicates=failed)
        raise TokenDiagnosticFailure(trace)
    privilege_rows=sorted((allowed[key],flags) for key,flags in raw_priv)
    row={"userSidSha256":user[1],"logonSidSha256":logon[0],"sessionId":trace["actualSession"],"tokenType":trace["tokenType"],"integrityRid":trace["integrityRid"],"elevationType":trace["elevationType"],"elevated":bool(trace["elevatedRaw"]),"administratorsPresent":bool(adminrows),"administratorsEnabled":any(f&4 for f in adminrows),"administratorsDenyOnly":any(f&0x10 for f in adminrows),"builtinUsersEnabled":True,"restrictingSidCount":len(restrictions),"privilegeRowsSha256":sha(G["canonical"](privilege_rows)),"privilegePolicyVerified":True}
    return G["validate_token"](row,account[1])

class AccountAPIs:
    def __init__(self):
        # Unconditional hardfalse before even loading Win32 APIs or inspecting
        # a local account. Future activation must be separately source-reviewed.
        policy=G["require_preflight_admission"](os.environ)
        need(policy.get("membershipProvisioning")=={"scope":PROVISION_SCOPE,"groupSid":GROUP_USERS,"freshAccountOnly":True,"noOtherGroups":True,"requireActualEmpty":True},"account-membership")
        self._provisioning=None;self._createdName=None;self._createdIdentity=None;self._deleted=False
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
        self.group_add=bind(net,"NetLocalGroupAddMembers",D,[S,S,D,P,D])
        self.group_remove=bind(net,"NetLocalGroupDelMembers",D,[S,S,D,P,D])
        self.net_free=bind(net,"NetApiBufferFree",D,[P])
        self.net_size=bind(net,"NetApiBufferSize",D,[P,C.POINTER(D)])
        self.local_name=bind(k,"GetComputerNameW",B,[W.LPWSTR,C.POINTER(D)])
        self.lookup_sid=bind(adv,"LookupAccountSidW",B,[S,P,W.LPWSTR,C.POINTER(D),W.LPWSTR,C.POINTER(D),C.POINTER(D)])
        self.lookup_name=bind(adv,"LookupAccountNameW",B,[S,S,P,C.POINTER(D),W.LPWSTR,C.POINTER(D),C.POINTER(D)])
        self.sid_text=bind(adv,"ConvertSidToStringSidW",B,[P,C.POINTER(P)])
        self.logon=bind(adv,"LogonUserW",B,[S,S,P,D,D,C.POINTER(H)])
        self.lookup_priv=bind(adv,"LookupPrivilegeValueW",B,[S,S,C.POINTER(self.A["LUID"])])
        self.lookup_priv_name=bind(adv,"LookupPrivilegeNameW",B,[S,C.POINTER(self.A["LUID"]),W.LPWSTR,C.POINTER(D)])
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
        need(self._createdName is None and bool(re.fullmatch(r"rfstd[a-f0-9]{15}",name)) and self.get(name) is None,"account-existing")
        row=USER_INFO_1(name,password,0,USER_PRIV_USER,None,None,USER_FLAGS,None);bad=D()
        need(self.user_add(None,1,C.byref(row),C.byref(bad))==SUCCESS,"account-create")
        self._createdName=name;self._createdIdentity=self.get(name);need(self._createdIdentity is not None,"account-identity")
    def users_alias_observation(self,returned_name):
        # Exact well-known SID reverse lookup, no locale-name assumption.
        trace={"stage":"size","win32Error":None,"sidUse":None,"matched":False}
        with self.a.known_sid(GROUP_USERS) as sid:
            n=D();m=D();kind=D();C.set_last_error(0)
            ok=self.lookup_sid(None,sid,None,C.byref(n),None,C.byref(m),C.byref(kind));err=C.get_last_error()&0xffffffff
            if ok or err!=122 or not 0<n.value<=256 or not 0<m.value<=256:
                trace["win32Error"]=err or None;return trace
            trace["stage"]="resolve";name=C.create_unicode_buffer(n.value);domain=C.create_unicode_buffer(m.value);C.set_last_error(0)
            ok=self.lookup_sid(None,sid,name,C.byref(n),domain,C.byref(m),C.byref(kind));err=C.get_last_error()&0xffffffff
            if not ok:trace["win32Error"]=err or None;return trace
            trace["stage"]="complete";trace["sidUse"]=int(kind.value)
            trace["matched"]=bool(kind.value==4 and name.value and returned_name is not None and name.value.casefold()==returned_name.casefold())
            return trace
    def local_group_class(self,name):
        # Only names returned by NetUserGetLocalGroups on the exact local
        # disposable account. Qualify explicitly to BUILTIN or this machine,
        # never pass arbitrary domain/user names or emit raw identifiers.
        errors=[]
        fail=lambda:{"sidClass":"UNVERIFIED","sidUse":None,"lookupErrorCodes":errors}
        if type(name) is not str or not 0<len(name)<=256 or any(ch in name for ch in ("\\","/","\0")):return fail()
        machine=self.computer()
        for domain in ("BUILTIN",machine):
            q=domain+"\\"+name;n=D();m=D();kind=D();C.set_last_error(0)
            ok=self.lookup_name(machine,q,None,C.byref(n),None,C.byref(m),C.byref(kind));err=C.get_last_error()&0xffffffff
            if ok or err!=122 or not 8<=n.value<=68 or not 0<m.value<=256:
                if err:errors.append(err)
                if err==1332:continue
                return fail()
            sid=C.create_string_buffer(n.value);d=C.create_unicode_buffer(m.value);C.set_last_error(0)
            ok=self.lookup_name(machine,q,sid,C.byref(n),d,C.byref(m),C.byref(kind));err=C.get_last_error()&0xffffffff
            if not ok:
                if err:errors.append(err)
                if err==1332:continue
                return fail()
            text,_=self._sid_text(sid);use=int(kind.value)
            cls="UNVERIFIED"
            if text==GROUP_USERS:cls="BUILTIN_USERS"
            elif text==GROUP_ADMIN:cls="BUILTIN_ADMINISTRATORS"
            elif use==4:
                if re.fullmatch(r"S-1-5-32-[0-9]+",text):cls="OTHER_BUILTIN_ALIAS"
                elif d.value.casefold()==machine.casefold() and re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+",text):cls="OTHER_LOCAL_ALIAS"
            return {"sidClass":cls,"sidUse":use if 0<=use<=11 else None,"lookupErrorCodes":errors}
        return fail()
    def group_observation(self,name,flags):
        p=P();read=D();total=D()
        code=int(self.user_groups(None,name,0,flags,C.byref(p),65536,C.byref(read),C.byref(total)))
        q={"flags":flags,"netStatus":code,"entriesRead":int(read.value),"totalEntries":int(total.value),"bufferPresent":bool(p.value),"bufferSizeStatus":None,"bufferBytes":None,"groups":[],"freed":not bool(p.value)}
        names=[]
        try:
            if p.value:
                size=D();status=int(self.net_size(p,C.byref(size)));q["bufferSizeStatus"]=status;q["bufferBytes"]=int(size.value) if status==0 else None
                if code==0 and status==0 and read.value==total.value<=MAX_GROUPS and read.value*C.sizeof(LOCALGROUP_USERS_INFO_0)<=size.value<=65536:
                    arr=C.cast(p,C.POINTER(LOCALGROUP_USERS_INFO_0*read.value)).contents
                    for r in arr:
                        ptr=r.name;unit=C.sizeof(C.c_wchar)
                        name=None
                        if ptr and p.value<=ptr<p.value+size.value and ptr%unit==0:
                            max_units=min(257,(p.value+size.value-ptr)//unit)
                            chars=(C.c_wchar*max_units).from_address(ptr)
                            for i,ch in enumerate(chars):
                                if ch=="\0":
                                    if 0<i<=256:name="".join(chars[:i])
                                    break
                        names.append(name)
                        try:q["groups"].append(self.local_group_class(name))
                        except Exception:q["groups"].append({"sidClass":"UNVERIFIED","sidUse":None,"lookupErrorCodes":[]})
        finally:
            if p.value:q["freed"]=self.net_free(p)==0
        return q,names
    def membership_observation(self,name):
        report=membership_report()
        # Direct and original LG_INCLUDE_INDIRECT queries are both bounded
        # read-only. Neither is permission to add a membership.
        report["direct"],_=self.group_observation(name,0)
        report["includingIndirect"],names=self.group_observation(name,1)
        try:report["usersAliasLookup"]=self.users_alias_observation(names[0] if len(names)==1 else None)
        except Exception:report["usersAliasLookup"]={"stage":"size","win32Error":None,"sidUse":None,"matched":False}
        validate_membership_report(report)
        return report
    def users_only(self,name):
        report=self.membership_observation(name)
        if not membership_pass(report):raise MembershipFailure(report)
        return True
    def exact_users_alias(self):
        with self.a.known_sid(GROUP_USERS) as sid:
            n=D();m=D();kind=D();C.set_last_error(0)
            ok=self.lookup_sid(None,sid,None,C.byref(n),None,C.byref(m),C.byref(kind))
            need(not ok and C.get_last_error()==122 and 0<n.value<=256 and 0<m.value<=256,"account-membership")
            name=C.create_unicode_buffer(n.value);domain=C.create_unicode_buffer(m.value)
            need(self.lookup_sid(None,sid,name,C.byref(n),domain,C.byref(m),C.byref(kind)) and kind.value==4 and bool(name.value),"account-membership")
            alias=name.value
        observed=self.local_group_class(alias)
        need(observed["sidClass"]=="BUILTIN_USERS" and observed["sidUse"]==4,"account-membership")
        return alias
    def change_own_users_membership(self,name,identity,add):
        # Identity is the fresh nonce account created by this owner, not a
        # foreign/local/real user. Recheck the same SID before each mutation.
        need(type(add) is bool and not self._deleted and self._createdName==name and self._createdIdentity==identity and self.get(name)==identity,"account-identity")
        trace=self._provisioning
        need(trace is not None and trace["initial"] is not None and empty_membership(trace["initial"]),"account-membership")
        if add:need(trace["addStatus"] is None,"account-membership")
        else:need(trace["addStatus"]==0 and trace["removeStatus"] is None,"account-membership")
        alias=self.exact_users_alias()
        with self.a.known_sid(identity[0]) as sid:
            need(self.a.sid_hash(sid)==identity[1] and self.get(name)==identity,"account-identity")
            member=LOCALGROUP_MEMBERS_INFO_0(sid)
            call=self.group_add if add else self.group_remove
            return int(call(None,alias,0,C.byref(member),1))
    def provision_users_only(self,name,identity):
        need(self._provisioning is None and not self._deleted and self._createdName==name and self._createdIdentity==identity and self.get(name)==identity,"account-identity")
        trace=provisioning_report();self._provisioning=trace
        trace["initial"]=self.membership_observation(name)
        if not empty_membership(trace["initial"]):
            problem=MembershipFailure(trace["initial"]);problem.provisioningDiagnostic=trace;raise problem
        try:
            trace["addStatus"]=self.change_own_users_membership(name,identity,True)
            trace["post"]=self.membership_observation(name)
            if trace["addStatus"]!=0 or not exact_provisioned_users(trace["post"]):
                raise MembershipFailure(trace["post"])
        except MembershipFailure as problem:problem.provisioningDiagnostic=trace;raise
        return True
    def provisioning_receipt(self):
        return validate_provisioning(self._provisioning,complete=True)
    def logon_user(self,name,password):
        token=H()
        need(self.logon(name,".",password,2,0,C.byref(token)) and bool(token.value),"logon")
        return token
    def close_token(self,token):need(self.a.close(token),"token-close")
    def delete_exact(self,name,identity):
        # Exact owned SID only. Remove the sole membership we added before
        # deleting our account, never enumerate or touch other members.
        need(not self._deleted and self._createdName==name and self._createdIdentity==identity and self.get(name)==identity,"account-delete")
        trace=self._provisioning;membership_error=None
        if trace is not None and trace["addStatus"]==0:
            try:
                trace["removeStatus"]=self.change_own_users_membership(name,identity,False)
                trace["afterRemoval"]=self.membership_observation(name)
                need(trace["removeStatus"]==0 and empty_membership(trace["afterRemoval"]),"account-membership")
            except Exception as problem:membership_error=problem
        need(self.get(name)==identity and self.user_del(None,name)==SUCCESS,"account-delete")
        need(self.get(name) is None,"account-absent");self._deleted=True
        if trace is not None:trace["accountDeletedAbsent"]=True
        if membership_error is not None:
            problem=MembershipFailure(trace["afterRemoval"] if trace["afterRemoval"] is not None else trace["post"] if trace["post"] is not None else trace["initial"])
            problem.provisioningDiagnostic=trace;problem.accountCleanupVerified=True;problem.cleanupStage="EXACT_SID_DELETED_ABSENT"
            raise problem from None
    def token_row(self,token,account,privilege_names,expected_session):
        return read_token_row(self.a,self.A,self.lookup_priv,self.lookup_priv_name,self._sid_text,token,account,privilege_names,expected_session)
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
    def current_session(self,privilege_names):
        d=D();C.set_last_error(0);ok=self.process_session(os.getpid(),C.byref(d));error=C.get_last_error()&0xffffffff
        if not ok or not d.value:
            trace=token_diagnostic(int(d.value) if ok else None,privilege_names);trace["win32Error"]=error or None
            raise TokenDiagnosticFailure(trace)
        return int(d.value)

@contextmanager
def owned_account(api,nonce,privilege_names):
    """Single account/token scope, dependency-injected only for source tests.

    Actual caller must use AccountAPIs after independent immutable admission.
    If creation occurred yet identity cannot be observed, do not guess or
    delete by name. The disposable VM is the safety boundary.
    """
    if isinstance(api,AccountAPIs):G["require_cpas_admission"](os.environ)
    name=account_name(nonce);need(api.get(name) is None,"account-existing")
    identity=None;token=None;created=False;yielded=False;membership_failure=None
    try:
        with password_buffer() as password:
            api.create(name,password);created=True
            identity=api.get(name);need(identity is not None,"account-identity")
            try:need(api.provision_users_only(name,identity),"account-membership")
            except MembershipFailure as problem:membership_failure=problem;raise
            token=api.logon_user(name,password)
        # Password is already zeroed before yielding any owned handle.
        row=api.token_row(token,identity,privilege_names,api.current_session(privilege_names))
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
            try:api.delete_exact(name,identity)
            except Exception:
                if membership_failure is not None:
                    trace=getattr(api,"_provisioning",None)
                    if trace is not None:membership_failure.provisioningDiagnostic=trace
                    membership_failure.accountCleanupVerified=bool(trace is not None and trace["accountDeletedAbsent"])
                    membership_failure.cleanupStage="EXACT_SID_DELETED_ABSENT" if membership_failure.accountCleanupVerified else "UNVERIFIED"
                    raise membership_failure from None
                raise
            if membership_failure is not None:
                membership_failure.accountCleanupVerified=True
                membership_failure.cleanupStage="EXACT_SID_DELETED_ABSENT"
                if getattr(api,"_provisioning",None) is not None:membership_failure.provisioningDiagnostic=api._provisioning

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
