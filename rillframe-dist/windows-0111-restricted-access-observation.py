"""Candidate-only restricted-token file access and child-search observation.
No NSH DLL or runtime is loaded; no ACL, process, or token on the caller is
modified. The separate child_search function is for an independently reviewed
trusted helper already running with the restricted token, never the producer.
"""
import ctypes as C
from ctypes import wintypes as W
from contextlib import contextmanager
from pathlib import Path
import hashlib,json,re

D=W.DWORD;B=W.BOOL;P=C.c_void_p;H=W.HANDLE;S=W.LPCWSTR
RUNTIME_SHA="a14b4a42a2c6df04d6d53a8340816023d953406f7f3d94996c7cab30c414ff63"
PRIVILEGES=("SeTakeOwnershipPrivilege","SeRestorePrivilege","SeBackupPrivilege","SeDebugPrivilege","SeImpersonatePrivilege","SeCreateTokenPrivilege","SeAssignPrimaryTokenPrivilege","SeTcbPrivilege","SeLoadDriverPrivilege","SeSecurityPrivilege")
DANGEROUS=0x10000|0x40000|0x80000|0x2|0x4|0x10|0x40|0x100|0xF0000000|0x01000000
REQUIRED=0x1|0x80|0x20000|0x20
READONLY_ALLOWED=0x1200a9
ROLES=("runtime-file","system32-directory","windows-directory","candidate-file","candidate-directory")
MAX_SD=65536;MAX_FILE=128<<20
HEX=re.compile(r"[0-9a-f]{64}\Z")
class Stop(Exception):
    def __init__(self,stage):self.stage=stage
def need(ok,stage):
    if not ok:raise Stop(stage)
def api(lib,name,ret,args):
    f=getattr(lib,name);f.restype=ret;f.argtypes=args;return f
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical_hash(obj):return sha(json.dumps(obj,sort_keys=True,separators=(",",":")).encode("ascii"))
class LUID(C.Structure):
    _fields_=[("low",D),("high",W.LONG)]
class LUID_ATTR(C.Structure):
    _fields_=[("id",LUID),("attributes",D)]
class SID_ATTR(C.Structure):
    _fields_=[("sid",P),("attributes",D)]
class GROUPS1(C.Structure):
    _fields_=[("count",D),("entries",SID_ATTR*1)]
class PRIVS1(C.Structure):
    _fields_=[("count",D),("entries",LUID_ATTR*1)]
class TOKEN_STATS(C.Structure):
    _fields_=[("tokenId",LUID),("authId",LUID),("expiry",C.c_longlong),("tokenType",D),("impersonationLevel",D),
              ("dynamicCharged",D),("dynamicAvailable",D),("groupCount",D),("privilegeCount",D),("modifiedId",LUID)]
class MAPPING(C.Structure):
    _fields_=[("read",D),("write",D),("execute",D),("all",D)]
class FILE_ID(C.Structure):
    _fields_=[("attributes",D),("creation",W.FILETIME),("access",W.FILETIME),("write",W.FILETIME),("volume",D),("sizeHigh",D),("sizeLow",D),("links",D),("indexHigh",D),("indexLow",D)]

def luid_key(x):return (int(x.high),int(x.low))
def sole_users_restriction(rows,users_hash):
    return len(rows)==1 and rows[0][0]==users_hash
def mapped_readonly(mask):return type(mask) is int and 0<=mask<=0xffffffff and mask&DANGEROUS==0 and mask&~READONLY_ALLOWED==0 and mask&REQUIRED==REQUIRED
def role_plan(runtime,candidate):
    need(runtime.is_absolute() and candidate.is_absolute() and runtime.name.casefold()=="vcruntime140_1.dll" and runtime.parent.name.casefold()=="system32"
         and candidate.suffix.casefold()==".dll" and runtime!=candidate and runtime.parent!=candidate.parent and ".." not in candidate.parts,"role-paths")
    return dict(zip(ROLES,(runtime,runtime.parent,runtime.parent.parent,candidate,candidate.parent)))

class APIs:
    def __init__(self):
        k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);a=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True)
        self.process=api(k,"GetCurrentProcess",H,[])
        self.close=api(k,"CloseHandle",B,[H])
        self.free=api(k,"LocalFree",H,[H])
        self.openToken=api(a,"OpenProcessToken",B,[H,D,C.POINTER(H)])
        self.info=api(a,"GetTokenInformation",B,[H,D,P,D,C.POINTER(D)])
        self.restricted=api(a,"CreateRestrictedToken",B,[H,D,D,C.POINTER(SID_ATTR),D,C.POINTER(LUID_ATTR),D,C.POINTER(SID_ATTR),C.POINTER(H)])
        self.duplicate=api(a,"DuplicateTokenEx",B,[H,D,P,D,D,C.POINTER(H)])
        self.isRestricted=api(a,"IsTokenRestricted",B,[H])
        self.sid=api(a,"ConvertStringSidToSidW",B,[S,C.POINTER(P)])
        self.sidlen=api(a,"GetLengthSid",D,[P])
        self.validsid=api(a,"IsValidSid",B,[P])
        self.lookup=api(a,"LookupPrivilegeValueW",B,[S,S,C.POINTER(LUID)])
        self.security=api(a,"GetSecurityInfo",D,[H,D,D,P,P,P,P,C.POINTER(P)])
        self.sdlen=api(a,"GetSecurityDescriptorLength",D,[P])
        self.validsd=api(a,"IsValidSecurityDescriptor",B,[P])
        self.access=api(a,"AccessCheck",B,[P,H,D,C.POINTER(MAPPING),P,C.POINTER(D),C.POINTER(D),C.POINTER(B)])
        self.open=api(k,"CreateFileW",H,[S,D,D,P,D,D,H])
        self.ident=api(k,"GetFileInformationByHandle",B,[H,C.POINTER(FILE_ID)])
        self.final=api(k,"GetFinalPathNameByHandleW",D,[H,W.LPWSTR,D,D])
        self.seek=api(k,"SetFilePointerEx",B,[H,C.c_longlong,P,D])
        self.read=api(k,"ReadFile",B,[H,P,D,C.POINTER(D),P])
        self.sysdir=api(k,"GetSystemDirectoryW",W.UINT,[W.LPWSTR,W.UINT])
    @contextmanager
    def current_token(self,query_only=False):
        h=H();need(self.openToken(self.process(),0x0008 if query_only else 0x0008|0x0002|0x0001,C.byref(h)),"open-token")
        try:yield h
        finally:need(self.close(h),"handle-close")
    @contextmanager
    def known_sid(self,name):
        p=P();need(self.sid(name,C.byref(p)),"known-sid")
        try:yield p
        finally:need(self.free(p) is None,"sid-free")
    def token_info(self,h,cls):
        n=D();self.info(h,cls,None,0,C.byref(n))
        need(0<n.value<=65536,"token-info-size")
        buf=C.create_string_buffer(n.value)
        need(self.info(h,cls,buf,n,C.byref(n)),"token-info")
        return buf
    def sid_hash(self,p):
        need(bool(p) and self.validsid(p),"sid-state")
        n=self.sidlen(p);need(8<=n<=68,"sid-size")
        return sha(C.string_at(p,n))
    def group_rows(self,h,cls):
        buf=self.token_info(h,cls);n=D.from_buffer(buf).value
        need(n<=256 and len(buf)>=GROUPS1.entries.offset+n*C.sizeof(SID_ATTR),"group-count")
        arr=(SID_ATTR*n).from_buffer(buf,GROUPS1.entries.offset)
        return sorted((self.sid_hash(row.sid),int(row.attributes)) for row in arr)
    def privilege_rows(self,h):
        buf=self.token_info(h,3);n=D.from_buffer(buf).value
        need(n<=128 and len(buf)>=PRIVS1.entries.offset+n*C.sizeof(LUID_ATTR),"privilege-count")
        arr=(LUID_ATTR*n).from_buffer(buf,PRIVS1.entries.offset)
        return [((luid_key(row.id)),int(row.attributes)) for row in arr]
    def dangerous_ids(self):
        out={}
        for name in PRIVILEGES:
            id=LUID();need(self.lookup(None,name,C.byref(id)),"privilege-lookup")
            out[name]=luid_key(id)
        need(len(set(out.values()))==len(out),"privilege-identity")
        return out
    def token_state(self,h,admin_hash,users_hash,dangerous):
        groups=self.group_rows(h,2);restricted=self.group_rows(h,11);priv=self.privilege_rows(h)
        stats=TOKEN_STATS.from_buffer_copy(self.token_info(h,10))
        # Capture raw identifiers only hashed; no SID/name/handle values escape.
        facts={"groups":groups,"restrictingSids":restricted,"privileges":sorted(priv),"authentication":luid_key(stats.authId)}
        enabled=any(x==admin_hash and flags&4 for x,flags in groups)
        absent=sorted(name for name,lid in dangerous.items() if all(lid!=row[0] for row in priv))
        return {"identitySha256":canonical_hash({"state":facts,"tokenId":luid_key(stats.tokenId),"modifiedId":luid_key(stats.modifiedId)}),
                "effectiveStateSha256":canonical_hash(facts),"tokenType":int(stats.tokenType),"restricted":bool(self.isRestricted(h)),
                "adminEnabled":enabled,"soleBuiltinUsersRestrictingSid":sole_users_restriction(restricted,users_hash),"dangerousPrivilegesAbsent":absent}
    @contextmanager
    def create_candidate_tokens(self):
        dangerous=self.dangerous_ids()
        with self.current_token() as parent,self.known_sid("S-1-5-32-544") as admin,self.known_sid("S-1-5-32-545") as users:
            admin_hash=self.sid_hash(admin);users_hash=self.sid_hash(users);actual=self.privilege_rows(parent)
            present=[lid for lid in dangerous.values() if any(lid==row[0] for row in actual)]
            deletes=(LUID_ATTR*len(present))(*(LUID_ATTR(LUID(low,high),0) for high,low in present))
            primary=H()
            # Restricted SID Builtin Users: access must also be allowed to this
            # restricting SID. No pretend privilege deletion via disable-only flags.
            disable=SID_ATTR(admin,0);restrict=SID_ATTR(users,0)
            need(self.restricted(parent,0,1,C.byref(disable),len(present),deletes,1,C.byref(restrict),C.byref(primary)),"create-restricted-token")
            try:
                state=self.token_state(primary,admin_hash,users_hash,dangerous)
                need(state["restricted"] and state["soleBuiltinUsersRestrictingSid"] and state["tokenType"]==1 and not state["adminEnabled"] and set(state["dangerousPrivilegesAbsent"])==set(PRIVILEGES),"restricted-token-state")
                imp=H()
                need(self.duplicate(primary,0x0008|0x0004,None,2,2,C.byref(imp)),"duplicate-impersonation")
                try:
                    impstate=self.token_state(imp,admin_hash,users_hash,dangerous)
                    need(impstate["tokenType"]==2 and impstate["restricted"] and impstate["soleBuiltinUsersRestrictingSid"] and not impstate["adminEnabled"]
                         and impstate["effectiveStateSha256"]==state["effectiveStateSha256"],"impersonation-state")
                    yield primary,imp,state,impstate
                finally:need(self.close(imp),"impersonation-close")
            finally:need(self.close(primary),"primary-close")
    def system_root(self):
        buf=C.create_unicode_buffer(32768);need(0<self.sysdir(buf,len(buf))<len(buf),"system-dir")
        path=Path(buf.value);need(path.is_absolute() and path.name.casefold()=="system32","system-dir")
        return path
    def file_identity(self,h,directory):
        i=FILE_ID();need(self.ident(h,C.byref(i)) and not i.attributes&0x400 and bool(i.attributes&0x10)==directory,"file-identity")
        return i.volume,i.indexHigh,i.indexLow,i.sizeHigh<<32|i.sizeLow,i.write.dwHighDateTime,i.write.dwLowDateTime
    def file_hash(self,h,size):
        need(0<size<=MAX_FILE and self.seek(h,0,None,0),"file-read")
        out=hashlib.sha256();left=size
        while left:
            n=min(left,1<<20);buf=C.create_string_buffer(n);got=D()
            need(self.read(h,buf,n,C.byref(got),None) and got.value==n,"file-read")
            out.update(buf.raw);left-=n
        return out.hexdigest()
    @contextmanager
    def held(self,path,directory):
        need(path.is_absolute() and all(not getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (path,*path.parents)),"held-path")
        h=self.open(str(path),0x20000|(0 if directory else 0x80000000),1,None,3,0x200000|(0x2000000 if directory else 0),None)
        need(h not in (None,P(-1).value),"held-open")
        try:
            buf=C.create_unicode_buffer(32768)
            def samepath():return 0<self.final(h,buf,len(buf),0)<len(buf) and buf.value.casefold()==("\\\\?\\"+str(path)).casefold()
            need(samepath(),"held-canonical")
            before=self.file_identity(h,directory)
            digest=None if directory else self.file_hash(h,before[3])
            yield h,canonical_hash(before),digest
            need(samepath() and self.file_identity(h,directory)==before and (directory or self.file_hash(h,before[3])==digest),"held-changed")
        finally:need(self.close(h),"handle-close")
    def effective_access(self,file_handle,impersonation):
        sd=P()
        # OWNER|GROUP|DACL_SECURITY_INFORMATION; no SACL mutation or reading.
        need(self.security(file_handle,1,7,None,None,None,None,C.byref(sd))==0 and bool(sd),"security-descriptor")
        try:
            size=self.sdlen(sd);need(self.validsd(sd) and 0<size<=MAX_SD,"security-descriptor")
            policy_hash=sha(C.string_at(sd,size))
            mapping=MAPPING(0x120089,0x120116,0x1200a0,0x1f01ff)
            plen=D(16384);priv=C.create_string_buffer(plen.value);allowed=D();ok=B()
            # Privilege buffer bounded; failure is explicit, no optimistic retry.
            result=self.access(sd,impersonation,0x02000000,C.byref(mapping),priv,C.byref(plen),C.byref(allowed),C.byref(ok))
            return {"securityDescriptorSha256":policy_hash,"accessCheckApiSuccess":bool(result),"accessStatus":bool(ok) if result else False,
                    "maximumAllowedMappedAccess":int(allowed.value) if result else 0,"readOnlyCandidate":bool(result and ok and mapped_readonly(int(allowed.value)))}
        finally:need(self.free(sd) is None,"descriptor-free")
def observe_access(candidate_path,candidate_sha,recipe,run_id,apis_factory=APIs,*,parent_observer=None):
    valid=(all(type(x) is str for x in (recipe,run_id,candidate_sha)) and re.fullmatch(r"[0-9a-f]{40}",recipe) and re.fullmatch(r"[1-9][0-9]{0,18}",run_id) and HEX.fullmatch(candidate_sha))
    receipt={"schema":"windows-0111-restricted-access-observation-v1","recipe":recipe if valid else None,"runId":run_id if valid else None,"candidateSha256":candidate_sha if valid else None,"runtimeSha256":None,
             "nativeLoadAuthorized":False,"completeTrustVerified":False,"actualChildCreated":False,"childSearch":"NOT_RUN","postLoadModule":"NOT_RUN","status":"REVIEW_REQUIRED","stage":"identity","token":None,"access":[]}
    try:
        need(valid,"identity")
        receipt["stage"]="api-open";a=apis_factory();runtime=a.system_root()/"vcruntime140_1.dll";roles=role_plan(runtime,Path(candidate_path))
        from contextlib import ExitStack
        with ExitStack() as stack:
            receipt["stage"]="held-roles"
            held={role:stack.enter_context(a.held(path,role.endswith("directory"))) for role,path in roles.items()}
            receipt["runtimeSha256"]=held["runtime-file"][2]
            need(receipt["runtimeSha256"]==RUNTIME_SHA and held["candidate-file"][2]==candidate_sha,"held-hash")
            receipt["stage"]="restricted-token"
            _,imp,state,impstate=stack.enter_context(a.create_candidate_tokens())
            validate_token(state,1);validate_token(impstate,2)
            need(token_candidate(state) and token_candidate(impstate) and state["effectiveStateSha256"]==impstate["effectiveStateSha256"],"restricted-token-state")
            receipt["token"]={"primary":state,"impersonation":impstate}
            receipt["stage"]="effective-access"
            for role,(handle,fingerprint,_) in held.items():
                row=a.effective_access(handle,imp)
                receipt["access"].append({"role":role,"heldIdentitySha256":fingerprint,"impersonationIdentitySha256":impstate["identitySha256"],**row})
            if parent_observer is not None:parent_observer(Path(candidate_path),a,imp,impstate,mapped_readonly)
        receipt["stage"]="complete"
    except Stop as ex:receipt["stage"]=ex.stage
    except (OSError,ValueError,TypeError,AttributeError,UnicodeError):receipt["stage"]="api-failure"
    return receipt

def child_search(candidate_path,candidate_sha,expected_effective_state_sha,recipe,run_id,*,trusted_helper_process=False,apis_factory=APIs):
    """Intentionally unavailable: a caller boolean/factory cannot attest a
    dedicated helper's actual PID, creation identity, image, and parent nonce.
    No process or loader search API is called, even with those arguments.
    A future independently reviewed launcher must provide that evidence.
    """
    valid=(all(type(x) is str for x in (candidate_sha,expected_effective_state_sha,recipe,run_id))
           and HEX.fullmatch(candidate_sha) and HEX.fullmatch(expected_effective_state_sha)
           and re.fullmatch(r"[0-9a-f]{40}",recipe) and re.fullmatch(r"[1-9][0-9]{0,18}",run_id))
    return {"schema":"windows-0111-restricted-child-search-observation-v1","recipe":recipe if valid else None,"runId":run_id if valid else None,
            "candidateSha256":candidate_sha if valid else None,"runtimeSha256":None,"nativeLoadAuthorized":False,"completeTrustVerified":False,
            "postLoadModule":"NOT_RUN","status":"REVIEW_REQUIRED","stage":"helper-context","token":None,"system32OnlySet":False,
            "candidateDirCollision":None,"preexistingRuntimeDisposition":"NOT_RUN","preexistingRuntimeFileSha256":None}

COMMON_STAGES={"identity","api-open","api-failure","role-paths","system-dir","held-path","held-open","held-canonical","held-changed",
               "held-hash","file-identity","file-read","open-token","known-sid","sid-state","sid-size","sid-free","token-info","token-info-size",
               "group-count","privilege-count","privilege-lookup","privilege-identity","handle-close","complete"}
ACCESS_STAGES=COMMON_STAGES|{"held-roles","restricted-token","effective-access","create-restricted-token","restricted-token-state","duplicate-impersonation","impersonation-state",
                              "impersonation-close","primary-close","security-descriptor","descriptor-free"}
SEARCH_STAGES=COMMON_STAGES|{"helper-context","helper-token","candidate-dir-collision","candidate-dir-changed","candidate-directory-bound","set-default-search","module-path",
                              "module-file-identity","module-not-found-unverified"}
def shape(obj,keys):need(type(obj) is dict and set(obj)==set(keys.split()),"receipt-shape")
def h(value):return type(value) is str and HEX.fullmatch(value)
def boolean(value):return type(value) is bool
def validate_token(row,token_type):
    shape(row,"identitySha256 effectiveStateSha256 tokenType restricted adminEnabled soleBuiltinUsersRestrictingSid dangerousPrivilegesAbsent")
    need(h(row["identitySha256"]) and h(row["effectiveStateSha256"]) and type(row["tokenType"]) is int and row["tokenType"]==token_type
         and boolean(row["restricted"]) and boolean(row["adminEnabled"]) and boolean(row["soleBuiltinUsersRestrictingSid"]) and type(row["dangerousPrivilegesAbsent"]) is list
         and row["dangerousPrivilegesAbsent"]==sorted(set(row["dangerousPrivilegesAbsent"])) and set(row["dangerousPrivilegesAbsent"])<=set(PRIVILEGES),"receipt-token")
def token_candidate(row):
    return row["restricted"] is True and row["soleBuiltinUsersRestrictingSid"] is True and row["adminEnabled"] is False and set(row["dangerousPrivilegesAbsent"])==set(PRIVILEGES)
def receipt_identity(doc,schema,recipe,runid,candidate):
    need(doc["schema"]==schema and doc["recipe"]==recipe and doc["runId"]==runid and h(candidate) and doc["candidateSha256"]==candidate
         and (doc["runtimeSha256"] is None or h(doc["runtimeSha256"])) and doc["nativeLoadAuthorized"] is False
         and doc["completeTrustVerified"] is False and doc["status"]=="REVIEW_REQUIRED" and doc["postLoadModule"]=="NOT_RUN","receipt-identity")
def validate_access_observation(doc,recipe,runid,candidate):
    shape(doc,"schema recipe runId candidateSha256 runtimeSha256 nativeLoadAuthorized completeTrustVerified actualChildCreated childSearch postLoadModule status stage token access")
    receipt_identity(doc,"windows-0111-restricted-access-observation-v1",recipe,runid,candidate)
    need(doc["actualChildCreated"] is False and doc["childSearch"]=="NOT_RUN" and doc["stage"] in ACCESS_STAGES,"receipt-access-scope")
    token=doc["token"]; rows=doc["access"]
    need(type(rows) is list and len(rows)<=len(ROLES),"receipt-access-rows")
    if doc["stage"] in ("identity","api-open","role-paths","system-dir","held-roles","held-hash","restricted-token","create-restricted-token","restricted-token-state","duplicate-impersonation","impersonation-state"):
        need(token is None and not rows,"receipt-access-early")
    if token is not None:
        shape(token,"primary impersonation")
        validate_token(token["primary"],1);validate_token(token["impersonation"],2)
        need(token_candidate(token["primary"]) and token_candidate(token["impersonation"])
             and token["primary"]["effectiveStateSha256"]==token["impersonation"]["effectiveStateSha256"],"receipt-access-token")
    if rows:
        need(token is not None and doc["runtimeSha256"]==RUNTIME_SHA,"receipt-access-scope")
    for i,row in enumerate(rows):
        shape(row,"role heldIdentitySha256 impersonationIdentitySha256 securityDescriptorSha256 accessCheckApiSuccess accessStatus maximumAllowedMappedAccess readOnlyCandidate")
        m=row["maximumAllowedMappedAccess"]
        need(row["role"]==ROLES[i] and h(row["heldIdentitySha256"]) and h(row["securityDescriptorSha256"])
             and row["impersonationIdentitySha256"]==token["impersonation"]["identitySha256"] and all(boolean(row[k]) for k in ("accessCheckApiSuccess","accessStatus","readOnlyCandidate"))
             and type(m) is int and 0<=m<=0xffffffff and (row["accessCheckApiSuccess"] or (row["accessStatus"] is False and m==0))
             and row["readOnlyCandidate"]==bool(row["accessCheckApiSuccess"] and row["accessStatus"] and mapped_readonly(m)),"receipt-access-row")
    if doc["stage"]=="complete":need(doc["runtimeSha256"]==RUNTIME_SHA and len(rows)==len(ROLES),"receipt-access-complete")
    return "REVIEW_REQUIRED"
def validate_search_observation(doc,recipe,runid,candidate,expected_state):
    shape(doc,"schema recipe runId candidateSha256 runtimeSha256 nativeLoadAuthorized completeTrustVerified postLoadModule status stage token system32OnlySet candidateDirCollision preexistingRuntimeDisposition preexistingRuntimeFileSha256")
    receipt_identity(doc,"windows-0111-restricted-child-search-observation-v1",recipe,runid,candidate)
    need(doc["stage"] in SEARCH_STAGES and h(expected_state) and boolean(doc["system32OnlySet"])
         and (doc["candidateDirCollision"] is None or boolean(doc["candidateDirCollision"]))
         and doc["preexistingRuntimeDisposition"] in ("NOT_RUN","absent","exact-held-system32-file"),"receipt-search-shape")
    token=doc["token"]
    if token is not None:validate_token(token,1)
    if doc["stage"] in ("helper-context","api-open","system-dir","role-paths","helper-token","held-hash","candidate-dir-collision","set-default-search"):
        need(doc["system32OnlySet"] is False and doc["preexistingRuntimeDisposition"]=="NOT_RUN","receipt-search-early")
    if doc["system32OnlySet"]:need(token is not None and token_candidate(token) and token["effectiveStateSha256"]==expected_state and doc["runtimeSha256"]==RUNTIME_SHA and doc["candidateDirCollision"] is False,"receipt-search-preconditions")
    if doc["preexistingRuntimeDisposition"]=="exact-held-system32-file":need(doc["preexistingRuntimeFileSha256"]==RUNTIME_SHA and doc["system32OnlySet"],"receipt-search-module")
    else:need(doc["preexistingRuntimeFileSha256"] is None,"receipt-search-module")
    # This revision cannot produce real child-search evidence. Fail closed;
    # only a new independently reviewed schema/launcher can admit a later receipt.
    need(doc["stage"]=="helper-context" and token is None and doc["runtimeSha256"] is None
         and doc["system32OnlySet"] is False and doc["candidateDirCollision"] is None
         and doc["preexistingRuntimeDisposition"]=="NOT_RUN" and doc["preexistingRuntimeFileSha256"] is None,"receipt-search-unavailable")
    return "REVIEW_REQUIRED"
