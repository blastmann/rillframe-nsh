"""Read-only WinTrust candidate receipt. No DLL under test is loaded.
Integration requires the enclosing observer's already-held canonical System32
file handle (read share only, identity + bytes checked before and after).
This module never grants trust or execution authority. On any anomaly it
returns finite review diagnostics. No raw paths or certificate bytes emitted.
"""
import ctypes as C
from ctypes import wintypes as W
from contextlib import contextmanager
import hashlib
import re
import uuid

D=W.DWORD
H=W.HANDLE
P=C.c_void_p
B=W.BOOL
S=W.LPCWSTR
BY=C.POINTER(C.c_ubyte)
ACTION="00AAC56B-CD44-11d0-8CC2-00C04FC295EE"
NOSIG=0x800b0100
REVOCATION_FLAGS=0x80|0x2000 # chain excluding trust anchor; reject weak digest
MAX_CERT=65536
MAX_CAT=32<<20
SHA="a14b4a42a2c6df04d6d53a8340816023d953406f7f3d94996c7cab30c414ff63"

class GUID(C.Structure):
    _fields_=[("Data1",D),("Data2",W.WORD),("Data3",W.WORD),("Data4",C.c_ubyte*8)]
class FILE_INFO(C.Structure):
    _fields_=[("cbStruct",D),("path",S),("file",H),("subject",P)]
class CAT_INFO(C.Structure):
    _fields_=[("cbStruct",D),("version",D),("path",S),("tag",S),("member",S),("file",H),("digest",BY),("digestLen",D),("catalogContext",P),("admin",H)]
class TRUST_DATA(C.Structure):
    _fields_=[("cbStruct",D),("policy",P),("sip",P),("ui",D),("revocation",D),("choice",D),("subject",P),("stateAction",D),("state",H),("url",S),("flags",D),("uiContext",D),("signatureSettings",P)]
class CATALOG_INFO(C.Structure):
    _fields_=[("size",D),("path",C.c_wchar*260)]
class BLOB(C.Structure):
    _fields_=[("size",D),("data",BY)]
class ALG(C.Structure):
    _fields_=[("oid",C.c_char_p),("params",BLOB)]
class CERT_INFO(C.Structure):
    # SDK prefix through Subject, used only for CertNameToStrW.
    _fields_=[("version",D),("serial",BLOB),("algorithm",ALG),("issuer",BLOB),("notBefore",W.FILETIME),("notAfter",W.FILETIME),("subject",BLOB)]
class CERT_CONTEXT(C.Structure):
    _fields_=[("encoding",D),("encoded",BY),("encodedLen",D),("info",C.POINTER(CERT_INFO)),("store",H)]
class CHAIN_CONTEXT(C.Structure):
    # SDK prefix; remainder is OS-owned and never accessed.
    _fields_=[("size",D),("errorStatus",D),("infoStatus",D),("count",D),("chains",P)]
class CHAIN_ELEMENT(C.Structure):
    _fields_=[("size",D),("cert",C.POINTER(CERT_CONTEXT)),("errorStatus",D),("infoStatus",D)]
class SIMPLE_CHAIN(C.Structure):
    _fields_=[("size",D),("errorStatus",D),("infoStatus",D),("count",D),("elements",C.POINTER(C.POINTER(CHAIN_ELEMENT)))]
class PROVIDER_SIGNER(C.Structure):
    _fields_=[("size",D),("asOf",W.FILETIME),("certCount",D),("certChain",P),("signerType",D),("signerInfo",P),("error",D),("counterCount",D),("counters",P),("context",C.POINTER(CHAIN_CONTEXT))]
class PROVIDER_CERT(C.Structure):
    # SDK prefix; indexing goes through WTHelperGetProvCertFromChain.
    _fields_=[("size",D),("cert",C.POINTER(CERT_CONTEXT)),("commercial",B),("trustedRoot",B),("selfSigned",B),("testCert",B),("revokedReason",D),("confidence",D),("error",D)]
class EKU(C.Structure):
    _fields_=[("count",D),("oids",C.POINTER(C.c_char_p))]
class POLICY_PARA(C.Structure):
    _fields_=[("size",D),("flags",D),("extra",P)]
class POLICY_STATUS(C.Structure):
    _fields_=[("size",D),("error",D),("chain",W.LONG),("element",W.LONG),("extra",P)]
class FILE_ID(C.Structure):
    _fields_=[("attributes",D),("creation",W.FILETIME),("access",W.FILETIME),("write",W.FILETIME),("volume",D),("sizeHigh",D),("sizeLow",D),("links",D),("indexHigh",D),("indexLow",D)]

class Stop(Exception):
    def __init__(self,stage): self.stage=stage
def need(ok,stage):
    if not ok: raise Stop(stage)
def api(dll,name,restype,args):
    f=getattr(dll,name); f.restype=restype; f.argtypes=args; return f
def u32(value): return value & 0xffffffff
def digest(raw): return hashlib.sha256(raw).hexdigest()
def flags(choice,subject):
    return TRUST_DATA(C.sizeof(TRUST_DATA),None,None,2,1,choice,C.cast(C.pointer(subject),P),1,None,None,REVOCATION_FLAGS,0,None)
def action_guid():return GUID.from_buffer_copy(uuid.UUID(ACTION).bytes_le)

class APIs:
    def __init__(self):
        # These are Windows inbox API libraries only, explicit System32 search.
        k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
        t=C.WinDLL("wintrust.dll",winmode=0x800,use_last_error=True)
        c=C.WinDLL("crypt32.dll",winmode=0x800,use_last_error=True)
        self.wvt=api(t,"WinVerifyTrust",W.LONG,[W.HWND,C.POINTER(GUID),C.POINTER(TRUST_DATA)])
        self.prov=api(t,"WTHelperProvDataFromStateData",P,[H])
        self.signer=api(t,"WTHelperGetProvSignerFromChain",C.POINTER(PROVIDER_SIGNER),[P,D,B,D])
        self.cert=api(t,"WTHelperGetProvCertFromChain",C.POINTER(PROVIDER_CERT),[C.POINTER(PROVIDER_SIGNER),D])
        self.acquire=api(t,"CryptCATAdminAcquireContext2",B,[C.POINTER(H),C.POINTER(GUID),S,P,D])
        self.hash=api(t,"CryptCATAdminCalcHashFromFileHandle2",B,[H,H,C.POINTER(D),BY,D])
        self.enum=api(t,"CryptCATAdminEnumCatalogFromHash",H,[H,BY,D,D,C.POINTER(H)])
        self.catinfo=api(t,"CryptCATCatalogInfoFromContext",B,[H,C.POINTER(CATALOG_INFO),D])
        self.releasecat=api(t,"CryptCATAdminReleaseCatalogContext",B,[H,H,D])
        self.releaseadmin=api(t,"CryptCATAdminReleaseContext",B,[H,D])
        self.name=api(c,"CertNameToStrW",D,[D,C.POINTER(BLOB),D,W.LPWSTR,D])
        self.eku=api(c,"CertGetEnhancedKeyUsage",B,[C.POINTER(CERT_CONTEXT),D,P,C.POINTER(D)])
        self.chainPolicy=api(c,"CertVerifyCertificateChainPolicy",B,[P,C.POINTER(CHAIN_CONTEXT),C.POINTER(POLICY_PARA),C.POINTER(POLICY_STATUS)])
        self.open=api(k,"CreateFileW",H,[S,D,D,P,D,D,H])
        self.close=api(k,"CloseHandle",B,[H])
        self.ident=api(k,"GetFileInformationByHandle",B,[H,C.POINTER(FILE_ID)])
        self.final=api(k,"GetFinalPathNameByHandleW",D,[H,W.LPWSTR,D,D])
        self.seek=api(k,"SetFilePointerEx",B,[H,C.c_longlong,P,D])
        self.read=api(k,"ReadFile",B,[H,P,D,C.POINTER(D),P])
    def file_identity(self,h):
        i=FILE_ID()
        need(self.ident(h,C.byref(i)) and not i.attributes&(0x10|0x400),"catalog-identity")
        return (i.volume,i.indexHigh,i.indexLow,i.sizeHigh<<32|i.sizeLow,i.write.dwHighDateTime,i.write.dwLowDateTime)
    def snapshot(self,h,size):
        need(0<size<=MAX_CAT and self.seek(h,0,None,0),"catalog-read")
        b=C.create_string_buffer(size); got=D()
        need(self.read(h,b,size,C.byref(got),None) and got.value==size,"catalog-read")
        return digest(b.raw)
    @contextmanager
    def held_catalog(self,path,runtime_path):
        from pathlib import Path
        p=Path(path); system=Path(runtime_path).parent
        need(p.is_absolute() and system.is_absolute() and system.name.casefold()=="system32" and p.suffix.casefold()==".cat","catalog-path")
        # Only Windows catalog-store paths are candidates; no ambient path or private catalog.
        rel=p.relative_to(system) if p.is_relative_to(system) else None
        need(rel is not None and len(rel.parts)>=3 and rel.parts[0].casefold()=="catroot" and ".." not in rel.parts
             and all(not getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (p,*p.parents)),"catalog-path")
        h=self.open(path,0x80000000,1,None,3,0x200000,None)
        need(h not in (None,P(-1).value),"catalog-open")
        try:
            buf=C.create_unicode_buffer(32768)
            def samepath(): return 0<self.final(h,buf,len(buf),0)<len(buf) and buf.value.casefold()==("\\\\?\\"+str(p)).casefold()
            need(samepath(),"catalog-path")
            before=self.file_identity(h); sha=self.snapshot(h,before[3])
            yield sha
            need(samepath() and self.file_identity(h)==before and self.snapshot(h,before[3])==sha,"catalog-changed")
        finally:need(self.close(h),"catalog-close")
    def cert_name(self,encoded,blob):
        # X500 order + reverse: compare actual names later, never substitute expected.
        n=self.name(encoded,C.byref(blob),3|0x02000000,None,0)
        need(1<n<=2048,"cert-name")
        buf=C.create_unicode_buffer(n)
        need(self.name(encoded,C.byref(blob),3|0x02000000,buf,n)==n,"cert-name")
        return buf.value
    def cert_row(self,p,include_eku):
        need(bool(p) and bool(p.contents.cert),"cert-chain")
        cc=p.contents.cert; c=cc.contents
        need(bool(c.encoded) and bool(c.info) and 0<c.encodedLen<=MAX_CERT,"cert-der")
        raw=C.string_at(c.encoded,c.encodedLen); info=c.info.contents
        names=[self.cert_name(c.encoding,i) for i in (info.subject,info.issuer)]
        allowed={"CN=Microsoft Windows Software Compatibility Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
                 "CN=Microsoft Windows Third Party Component CA 2013, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
                 "CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"}
        # Unexpected identities are retained only as hashes; no arbitrary names escape.
        names=[i if i in allowed else "UNREVIEWED_NAME_SHA256:"+digest(i.encode("utf-8")) for i in names]
        row={"derSha256":digest(raw),"sha1":hashlib.sha1(raw).hexdigest().upper(),
             "subject":names[0],"issuer":names[1],
             "providerError":int(p.contents.error),"revokedReason":int(p.contents.revokedReason),"trustedRoot":bool(p.contents.trustedRoot)}
        if include_eku:
            n=D()
            need(self.eku(cc,0,None,C.byref(n)) and C.sizeof(EKU)<=n.value<=16384,"cert-eku")
            buf=C.create_string_buffer(n.value)
            need(self.eku(cc,0,buf,C.byref(n)),"cert-eku")
            eku=C.cast(buf,C.POINTER(EKU)).contents
            need(0<eku.count<=64 and bool(eku.oids),"cert-eku")
            row["eku"]=sorted(set(eku.oids[i].decode("ascii") for i in range(eku.count)))
            need(all(re.fullmatch(r"[0-9]+(?:\.[0-9]+)+",i) for i in row["eku"]),"cert-eku")
        return row
    def signer_row(self,sg,policy):
        need(bool(sg) and sg.contents.size>=C.sizeof(PROVIDER_SIGNER),"signer")
        s=sg.contents
        need(0<s.certCount<=8 and bool(s.context),"cert-chain")
        chain=s.context.contents
        para=POLICY_PARA(C.sizeof(POLICY_PARA),0,None); status=POLICY_STATUS(C.sizeof(POLICY_STATUS))
        ok=self.chainPolicy(P(policy),s.context,C.byref(para),C.byref(status))
        rows=[self.cert_row(self.cert(sg,i),i==0) for i in range(s.certCount)]
        need(chain.count==1 and bool(chain.chains),"simple-chain")
        simple=C.cast(chain.chains,C.POINTER(C.POINTER(SIMPLE_CHAIN)))[0]
        need(bool(simple) and simple.contents.count==s.certCount and bool(simple.contents.elements),"simple-chain")
        for i in range(s.certCount):
            el=simple.contents.elements[i]
            need(bool(el) and bool(el.contents.cert),"simple-chain")
            cc=el.contents.cert.contents
            need(bool(cc.encoded) and 0<cc.encodedLen<=MAX_CERT
                 and digest(C.string_at(cc.encoded,cc.encodedLen))==rows[i]["derSha256"],"simple-chain-der")
            rows[i]["chainElementErrorStatus"]=int(el.contents.errorStatus)
            rows[i]["chainElementInfoStatus"]=int(el.contents.infoStatus)
        return {"providerError":int(s.error),"signerType":int(s.signerType),"asOfFiletime":s.asOf.dwHighDateTime<<32|s.asOf.dwLowDateTime,
                "chainErrorStatus":int(chain.errorStatus),"chainInfoStatus":int(chain.infoStatus),"simpleChainCount":int(chain.count),
                "policyApiSuccess":bool(ok),"policyError":int(status.error),"counterSignerCount":int(s.counterCount),
                "certs":rows}
    def verify(self,choice,subject):
        data=flags(choice,subject); action=action_guid()
        try:
            result=u32(self.wvt(None,C.byref(action),C.byref(data)))
            row={"winVerifyTrustStatus":result,"subjectMode":"embedded" if choice==1 else "catalog",
                 "wholeChainRevocationRequested":True,"providerFlags":REVOCATION_FLAGS,"noUI":True,"signer":None,"counterSigners":[]}
            if result==0:
                prov=self.prov(data.state); need(bool(prov),"provider-state")
                signer=self.signer(prov,0,False,0); row["signer"]=self.signer_row(signer,1) # BASE, no ignore flags
                need(not bool(self.signer(prov,1,False,0)),"multiple-signers")
                n=row["signer"]["counterSignerCount"]; need(0<=n<=4,"counter-signer-count")
                row["counterSigners"]=[self.signer_row(self.signer(prov,0,True,i),1) for i in range(n)]
            return row
        finally:
            if data.state:
                data.stateAction=2
                need(self.wvt(None,C.byref(action),C.byref(data))==0,"state-close")
    def catalog(self,path,handle):
        admin=H();need(self.acquire(C.byref(admin),None,"SHA256",None,0),"catalog-admin")
        try:
            size=D(); need(self.hash(admin,handle,C.byref(size),None,0) and size.value==32,"catalog-member-hash")
            raw=(C.c_ubyte*32)(); need(self.hash(admin,handle,C.byref(size),raw,0) and size.value==32,"catalog-member-hash")
            tag=bytes(raw).hex().upper()
            cat=self.enum(admin,raw,32,0,None)
            need(bool(cat),"catalog-not-found")
            try:
                # Do not choose silently among catalogs; enumerate only one candidate
                # and require exact same member and explicit policy. Further catalog
                # results require review, not automatic fallback.
                info=CATALOG_INFO(); info.size=C.sizeof(info)
                need(self.catinfo(cat,C.byref(info),0),"catalog-info")
                with self.held_catalog(info.path,path) as sha:
                    subject=CAT_INFO(C.sizeof(CAT_INFO),0,info.path,tag,str(path),handle,raw,32,None,admin)
                    row=self.verify(2,subject)
                row["catalog"]={"sha256":sha,"memberHashSha256":tag.lower(),"memberTag":tag,"firstCatalogOnly":True}
                return row
            finally:need(self.releasecat(admin,cat,0),"catalog-release-context")
        finally:need(self.releaseadmin(admin,0),"catalog-release-admin")

def observe_held(path,handle,raw,recipe,run_id,apis_factory=APIs):
    """Caller must embed this in its unchanged held-file before/after checks.
    Return only raw observations/finite diagnostic. Not a policy PASS.
    """
    valid_identity=(type(recipe) is str and re.fullmatch(r"[0-9a-f]{40}",recipe) and type(run_id) is str and re.fullmatch(r"[1-9][0-9]{0,18}",run_id))
    receipt={"schema":"windows-0111-held-signature-observation-v1","recipe":recipe if valid_identity else None,"runId":run_id if valid_identity else None,
             "runtimeSha256":digest(raw),"runtimeSize":len(raw),"nativeLoadAuthorized":False,
             "completeTrustVerified":False,"status":"REVIEW_REQUIRED","stage":"runtime-identity","signature":None}
    if (receipt["runtimeSha256"]!=SHA or len(raw)!=50544):return receipt
    try:
        need(valid_identity,"recipe-identity")
        receipt["stage"]="wintrust-open"
        apis=apis_factory()
        receipt["stage"]="embedded"
        got=apis.verify(1,FILE_INFO(C.sizeof(FILE_INFO),str(path),handle,None))
        if got["winVerifyTrustStatus"]==NOSIG:
            receipt["stage"]="catalog"
            receipt["embeddedNoSignature"]=NOSIG
            got=apis.catalog(path,handle)
        receipt["signature"]=got;receipt["stage"]="complete"
    except Stop as ex:receipt["stage"]=ex.stage
    except (OSError,ValueError,TypeError,AttributeError,UnicodeError):receipt["stage"]="api-failure"
    return receipt

STAGES={"runtime-identity","recipe-identity","wintrust-open","embedded","catalog","complete","api-failure",
        "catalog-identity","catalog-read","catalog-path","catalog-open","catalog-changed","catalog-admin","catalog-member-hash","catalog-not-found","catalog-info","catalog-close","catalog-release-context","catalog-release-admin",
        "cert-name","cert-chain","cert-der","cert-eku","signer","simple-chain","simple-chain-der","provider-state","multiple-signers","counter-signer-count","state-close"}
HEX=re.compile(r"[0-9a-f]{64}\Z")
NAME=re.compile(r"UNREVIEWED_NAME_SHA256:[0-9a-f]{64}\Z")
NAMES={"CN=Microsoft Windows Software Compatibility Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
       "CN=Microsoft Windows Third Party Component CA 2013, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
       "CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"}
def shape(obj,keys):
    need(type(obj) is dict and set(obj)==set(keys.split()),"receipt-shape")
def h(x):return type(x) is str and HEX.fullmatch(x)
def n(x,maxv=0xffffffff):return type(x) is int and 0<=x<=maxv
def boolean(x):return type(x) is bool
def validate_signer(row):
    shape(row,"providerError signerType asOfFiletime chainErrorStatus chainInfoStatus simpleChainCount policyApiSuccess policyError counterSignerCount certs")
    need(all(n(row[k]) for k in ("providerError","signerType","chainErrorStatus","chainInfoStatus","policyError"))
         and n(row["asOfFiletime"],2**64-1) and type(row["simpleChainCount"]) is int and row["simpleChainCount"]==1 and boolean(row["policyApiSuccess"])
         and n(row["counterSignerCount"],4) and type(row["certs"]) is list and 1<=len(row["certs"])<=8,"receipt-signer")
    hashes=set()
    for i,cert in enumerate(row["certs"]):
        shape(cert,"derSha256 sha1 subject issuer providerError revokedReason trustedRoot chainElementErrorStatus chainElementInfoStatus"+(" eku" if i==0 else ""))
        need(h(cert["derSha256"]) and cert["derSha256"] not in hashes and type(cert["sha1"]) is str and re.fullmatch(r"[0-9A-F]{40}",cert["sha1"])
             and all(type(cert[k]) is str and (cert[k] in NAMES or NAME.fullmatch(cert[k])) for k in ("subject","issuer"))
             and all(n(cert[k]) for k in ("providerError","revokedReason","chainElementErrorStatus","chainElementInfoStatus"))
             and boolean(cert["trustedRoot"]),"receipt-cert")
        hashes.add(cert["derSha256"])
        if i==0:
            eku=cert["eku"];need(type(eku) is list and 1<=len(eku)<=64 and eku==sorted(set(eku)) and all(type(x) is str and len(x)<=128 and re.fullmatch(r"[0-9]+(?:\.[0-9]+)+",x) for x in eku),"receipt-eku")
def validate_observation(doc,recipe,run_id,runtime_sha,runtime_size):
    keys="schema recipe runId runtimeSha256 runtimeSize nativeLoadAuthorized completeTrustVerified status stage signature"
    if type(doc) is dict and "embeddedNoSignature" in doc:keys+=" embeddedNoSignature"
    shape(doc,keys)
    need(doc["schema"]=="windows-0111-held-signature-observation-v1" and doc["recipe"]==recipe and doc["runId"]==run_id
         and doc["runtimeSha256"]==runtime_sha and h(runtime_sha) and doc["runtimeSize"]==runtime_size and n(runtime_size,16<<20)
         and doc["nativeLoadAuthorized"] is False and doc["completeTrustVerified"] is False and doc["status"]=="REVIEW_REQUIRED"
         and doc["stage"] in STAGES,"receipt-identity")
    sig=doc["signature"]
    if runtime_sha!=SHA or runtime_size!=50544:
        need(doc["stage"]=="runtime-identity" and sig is None and "embeddedNoSignature" not in doc,"receipt-mismatched-runtime")
    if "embeddedNoSignature" in doc:
        need(type(doc["embeddedNoSignature"]) is int and doc["embeddedNoSignature"]==NOSIG
             and doc["stage"] not in ("runtime-identity","recipe-identity","wintrust-open","embedded"),"receipt-catalog-trigger")
    else:need(not doc["stage"].startswith("catalog"),"receipt-catalog-trigger")
    if doc["stage"]=="complete":
        need(type(sig) is dict,"receipt-signature")
        cat="embeddedNoSignature" in doc
        shape(sig,"winVerifyTrustStatus subjectMode wholeChainRevocationRequested providerFlags noUI signer counterSigners"+(" catalog" if cat else ""))
        need(sig["subjectMode"]==("catalog" if cat else "embedded") and n(sig["winVerifyTrustStatus"])
             and (cat or sig["winVerifyTrustStatus"]!=NOSIG) and sig["wholeChainRevocationRequested"] is True and sig["providerFlags"]==REVOCATION_FLAGS and sig["noUI"] is True,"receipt-signature")
        if sig["winVerifyTrustStatus"]==0:
            validate_signer(sig["signer"]);cs=sig["counterSigners"]
            need(type(cs) is list and len(cs)==sig["signer"]["counterSignerCount"],"receipt-countersigners")
            for c in cs:validate_signer(c)
        else:need(sig["signer"] is None and sig["counterSigners"]==[],"receipt-failed-signature")
        if cat:
            c=sig["catalog"];shape(c,"sha256 memberHashSha256 memberTag firstCatalogOnly")
            need(h(c["sha256"]) and h(c["memberHashSha256"]) and c["memberTag"]==c["memberHashSha256"].upper() and c["firstCatalogOnly"] is True,"receipt-catalog")
    else:need(sig is None,"receipt-incomplete-signature")
    return "REVIEW_REQUIRED"
