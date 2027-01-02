"""Exact hosted metadata-only source import candidate observation, no target load."""
from contextlib import ExitStack
import ctypes as C,ctypes.wintypes as W,hashlib,json,os,runpy,struct,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
A=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
T=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"))
H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
F=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"))
N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
U=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-userenv.py"))
HELPER_CONTRACT="api-ms-win-core-apiquery-l2-1-1"
LOCALE_CONTRACT="api-ms-win-crt-locale-l1-1-0.dll"
DIRECT=("oleacc.dll","propsys.dll")
KNOWN=("kernelbase.dll","ucrtbase.dll")
HISTORICAL_FILE="windows-0111-source-system-module-actual-nonpass-52867662481.json"
HISTORICAL_SHA256="af5fdb5c0a0d1202403bee59389445149d41448718b120aae45285f190563c6f"
STATIC_STATUS="STATIC_DIAGNOSTIC_ONLY_APISET_NOT_IMPLEMENTED"
E_NOTIMPL=0x80004001
DIRECT_PINS={'oleacc.dll': {'relative': 'oleacc.dll', 'size': 491520, 'sha256': '957915a0b89517a6b5ccac4aaa1b1305b0d525917fa57e2ca6f56b8037628d78', 'signatureSha256': '9aa104c677b88e894fc1fd0fd60be0a4c9e445bc6fa799378f61b17a664c231a'}, 'propsys.dll': {'relative': 'propsys.dll', 'size': 1095384, 'sha256': 'ddc4ec5f2915efbbbccd8e3c47c790bde2a214977b55bd6e5a26630cd4d57368', 'signatureSha256': 'e342353786eed68afeb1aa326360a71496934f9a80b9cc1cb03a9810bd2b8c04'}}
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return H["canonical"](x)
def need(ok):
    if not ok:raise ValueError("SOURCE_SYSTEM_MODULE_OBSERVATION_NONPASS")
def policy():
    pins={r["relative"]:r for r in N["layout_pins"]() if r["base"]=="system32" and r["relative"] in KNOWN}
    need(set(pins)==set(KNOWN))
    return {"schema":2,"scope":"EXACT_SOURCE_IMPORT_CANDIDATE_METADATA_ONLY","directNames":list(DIRECT),"knownHostPins":pins,"directCandidatePins":DIRECT_PINS,"historicalQueryReceiptSha256":HISTORICAL_SHA256,"historicalQueryRunId":52867662481,"historicalQueryExpectedHresult":E_NOTIMPL,"repeatApiQuery":False,"isolatedStaticContinuationOnly":True,"queryHelperContract":HELPER_CONTRACT,"queryHelperExpectedHost":"kernelbase.dll","localeContract":LOCALE_CONTRACT,"currentLocaleHost":None,"queryBufferWideChars":260,"observationBoundarySeconds":180,"helperLoadFlags":0x800,"targetModuleLoaded":False,"runtimeTrustAuthorized":False,"newStandardTokenAccessVerified":False,"nativeLoadAuthorized":False}
def direct_export_rva(raw,wanted):
    # Inspect only two documented metadata helper exports of the held
    # already mapped kernelbase image; never inspect the target DLL exports.
    need(type(raw) is bytes and 256<=len(raw)<=32<<20 and wanted in ("IsApiSetImplemented","GetApiSetModuleBaseName") and raw[:2]==b"MZ")
    def rd(fmt,o):need(0<=o<=len(raw)-struct.calcsize(fmt));return struct.unpack_from(fmt,raw,o)
    pe=rd("<I",60)[0];need(raw[pe:pe+4]==b"PE\0\0")
    machine,count,_,_,_,optlen,_=rd("<HHIIIHH",pe+4);opt=pe+24
    need(machine==0x8664 and 0<count<=96 and optlen>=120 and rd("<H",opt)[0]==0x20b and rd("<I",opt+108)[0]>=1)
    sections=[]
    for i in range(count):
        off=opt+optlen+i*40;vs,va,ps,po=rd("<IIII",off+8);ch=rd("<I",off+36)[0];need(not ps or 0<po<=len(raw)-ps);sections.append((va,max(vs,ps),po,ps,ch))
    def loc(addr,n,exec_only=False):
        hits=[po+addr-va for va,span,po,ps,ch in sections if va<=addr and addr+n<=va+span and addr+n-va<=ps and (not exec_only or ch&0x20000000)]
        need(len(hits)==1);return hits[0]
    er,esz=rd("<II",opt+112);need(40<=esz<=8<<20);ed=loc(er,40)
    _,_,_,_,_,_,nf,nn,fr,nr,orr=rd("<IIHHIIIIIII",ed);need(0<nn<=nf<=65536)
    fo=loc(fr,nf*4);no=loc(nr,nn*4);oo=loc(orr,nn*2);matches=[]
    for i in range(nn):
        addr=rd("<I",no+i*4)[0];name=bytearray()
        for j in range(257):
            v=raw[loc(addr+j,1)]
            if not v:break
            name.append(v)
        else:raise ValueError("SOURCE_SYSTEM_MODULE_OBSERVATION_NONPASS")
        if bytes(name)==wanted.encode("ascii"):
            ordinal=rd("<H",oo+i*2)[0];need(ordinal<nf);rva=rd("<I",fo+ordinal*4)[0];need(rva>0 and not er<=rva<er+esz);loc(rva,1,True);matches.append(rva)
    need(len(matches)==1);return matches[0]
class Win:
    def __init__(self,api):
        k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);b=A["api"];self.api=api
        self.get=b(k,"GetModuleHandleW",W.HANDLE,[W.LPCWSTR]);self.file=b(k,"GetModuleFileNameW",W.DWORD,[W.HANDLE,W.LPWSTR,W.DWORD]);self.mapped=b(k,"K32GetMappedFileNameW",W.DWORD,[W.HANDLE,C.c_void_p,W.LPWSTR,W.DWORD])
        self.proc=b(k,"GetProcAddress",C.c_void_p,[W.HANDLE,C.c_char_p]);self.load=b(k,"LoadLibraryExW",W.HANDLE,[W.LPCWSTR,W.HANDLE,W.DWORD]);self.release=b(k,"FreeLibrary",W.BOOL,[W.HANDLE])
    def verify_backing(self,module,path,held):
        b=C.create_unicode_buffer(32768);nt=C.create_unicode_buffer(32768);h=C.create_unicode_buffer(32768)
        need(0<self.file(module,b,len(b))<len(b)-1 and F["canonical"](Path(b.value))==path and 0<self.mapped(self.api.process(),C.c_void_p(module),nt,len(nt))<len(nt)-1 and 0<self.api.final(held["handle"],h,len(h),2)<len(h)-1 and nt.value.casefold()==h.value.casefold())
    def direct_proc(self,module,name,rva):
        addr=self.proc(module,name.encode("ascii"));need(addr and int(addr)==int(module)+rva);return addr
    def implemented(self,module,rva):
        f=C.WINFUNCTYPE(W.BOOL,C.c_char_p)(self.direct_proc(module,"IsApiSetImplemented",rva));return bool(f(HELPER_CONTRACT.encode("ascii")))
    def query(self,module,rva):
        f=C.WINFUNCTYPE(C.c_long,C.c_char_p,C.c_uint32,W.LPWSTR,C.POINTER(C.c_uint32))(self.direct_proc(module,"GetApiSetModuleBaseName",rva))
        buf=C.create_unicode_buffer(260);n=C.c_uint32();hr=int(f(LOCALE_CONTRACT.encode("ascii"),len(buf),buf,C.byref(n)))&0xffffffff
        result=buf.value if hr==0 else None
        need(hr!=0 or (result is not None and len(result)+1==n.value and 1<n.value<=len(buf)))
        return hr,n.value,result
def query_metadata(win,kernel,path,held,raw):
    # Exactly known pinned physical kernelbase already mapped. Check direct
    # exports statically before GetProcAddress to preclude forwarder loads.
    result={"stage":"kernelbase-backing","availability":None,"helperContract":HELPER_CONTRACT,"helperMappedKnownKernelbase":False,"queryHelperReleased":False,"queryHresult":None,"actualNameLength":None,"localeContract":LOCALE_CONTRACT,"observedHost":None,"unexpectedHostSha256":None}
    try:
        win.verify_backing(kernel,path,held)
        result["stage"]="direct-availability-export";avail=direct_export_rva(raw,"IsApiSetImplemented")
        result["stage"]="helper-contract-availability";result["availability"]=win.implemented(kernel,avail);need(result["availability"] is True)
        result["stage"]="direct-query-export";query=direct_export_rva(raw,"GetApiSetModuleBaseName")
        result["stage"]="helper-load-system32";helper=win.load(HELPER_CONTRACT+".dll",None,0x800);need(bool(helper))
        try:
            result["stage"]="helper-known-backing";need(helper==kernel);win.verify_backing(helper,path,held);result["helperMappedKnownKernelbase"]=True
            result["stage"]="locale-schema-query";hr,n,name=win.query(helper,query);result["queryHresult"]=hr;result["actualNameLength"]=n
            if hr==0 and type(name) is str and name.casefold()=="ucrtbase.dll":result["observedHost"]="ucrtbase.dll"
            elif name is not None:result["unexpectedHostSha256"]=sha(name.encode("utf8"))
        finally:
            released=win.release(helper);result["queryHelperReleased"]=bool(released)
            if not released:result["stage"]="helper-release";need(False)
        if result["observedHost"]=="ucrtbase.dll" and result["queryHresult"]==0:result["stage"]="complete"
    except (OSError,ValueError,RuntimeError,TypeError,AttributeError,UnicodeError):pass
    return result
def held_module(api,trust,stack,system,name,expected=None):
    need(name in DIRECT+KNOWN);p=F["canonical"](system/name);need(p.parent==system and p.name.casefold()==name)
    h=stack.enter_context(F["held_identity"](api,p,limit=32<<20));raw=b"".join(h["chunks"]());need({"bytes":len(raw),"sha256":sha(raw)}==h["meta"] and len(raw)>=256 and raw[:2]==b"MZ")
    off=int.from_bytes(raw[60:64],"little");need(off+26<=len(raw) and raw[off:off+4]==b"PE\0\0" and raw[off+4:off+6]==b"d\x86" and raw[off+24:off+26]==b"\x0b\x02")
    it=T["FILE_INFO"](C.sizeof(T["FILE_INFO"]),str(p),h["handle"],None);s=trust.verify(1,it)
    if s["winVerifyTrustStatus"]==T["NOSIG"]:s=trust.catalog(p,h["handle"])
    sig=U["validate_signature"](H["signature_projection"](s));need(H["coherent_signature"](sig))
    row={"relative":name,"size":len(raw),"sha256":sha(raw),"identitySha256":sha(canonical(list(h["identity"]))),"signature":sig,"signatureSha256":sha(canonical(sig)),"amd64":True,"canonicalSystem32":True,"heldRawRead":True,"standardChildAccessVerified":False,"runtimeTrustAuthorized":False}
    if expected is not None:need(all(row[k]==expected[k] for k in ("relative","size","sha256","signatureSha256")))
    return row,p,h,raw
def historical_query():
    # The documented running-schema query returned E_NOTIMPL in actual
    # run 52867662481. Never retry it here or treat this prior observation
    # as current runtime mapping. Exact retained immutable sanitized bytes.
    raw=(HERE/HISTORICAL_FILE).read_bytes();need(sha(raw)==HISTORICAL_SHA256)
    x=json.loads(raw);prior=x["sourceSystemModuleObservation"];q=prior["query"]
    need(x["runId"]==52867662481 and x["runAttempt"]==1 and x["status"]=="NONPASS" and x["failedStage"]=="source-system-module-observation" and x["graphSha256"] is x["capture"] is x["compile"] is None)
    need(prior["status"]=="NONPASS" and prior["moduleIdentityCandidate"] is False and prior["stage"]=="api-set-schema-query" and all(prior[k] is False for k in ("targetModuleLoaded","newStandardTokenAccessVerified","runtimeTrustAuthorized","nativeLoadAuthorized")))
    need(q=={"actualNameLength":0,"availability":True,"helperContract":HELPER_CONTRACT,"helperMappedKnownKernelbase":True,"localeContract":LOCALE_CONTRACT,"observedHost":None,"queryHelperReleased":True,"queryHresult":E_NOTIMPL,"stage":"locale-schema-query","unexpectedHostSha256":None})
    return q

def observe(env):
    D=runpy.run_path(str(HERE/"windows-0111-source-compile-diagnostic.py"));D["require_admission"](env)
    result={"schema":2,"scope":"EXACT_SOURCE_IMPORT_CANDIDATE_METADATA_ONLY","status":"NONPASS","stage":"known-host","modules":[],"query":None,"queryEvidenceScope":None,"queryEvidenceSha256":None,"moduleIdentityCandidate":False,"targetModuleLoaded":False,"newStandardTokenAccessVerified":False,"runtimeTrustAuthorized":False,"nativeLoadAuthorized":False}
    try:
        p=policy();deadline=time.monotonic()+180;api=A["APIs"]();trust=T["APIs"]();system=F["canonical"](api.system_root());need(system.name.casefold()=="system32")
        with ExitStack() as stack:
            known={}
            for name in KNOWN:
                need(time.monotonic()<deadline);row,path,h,raw=held_module(api,trust,stack,system,name,p["knownHostPins"][name]);known[name]=(row,path,h,raw);result["modules"].append(row)
            result["stage"]="direct-system-candidate"
            roots={known[n][0]["signature"]["signer"]["derSha256"][-1] for n in KNOWN}
            for name in DIRECT:
                need(time.monotonic()<deadline);row,*_=held_module(api,trust,stack,system,name,p["directCandidatePins"][name]);result["modules"].append(row)
                need(row["signature"]["signer"]["derSha256"][-1] in roots)
            result["stage"]="api-set-schema-query"
            need(time.monotonic()<deadline);result["query"]=historical_query()
            result["queryEvidenceScope"]="HISTORICAL_NOT_IMPLEMENTED_NO_CURRENT_MAPPING";result["queryEvidenceSha256"]=HISTORICAL_SHA256
            result["stage"]="held-release";need(time.monotonic()<deadline)
        need(time.monotonic()<deadline);result["stage"]="complete";result["status"]=STATIC_STATUS
    except (OSError,ValueError,RuntimeError,TypeError,KeyError,AttributeError,UnicodeError,A["Stop"],T["Stop"]):pass
    return result

def validate(result):
    need(type(result) is dict and set(result)=={"schema","scope","status","stage","modules","query","queryEvidenceScope","queryEvidenceSha256","moduleIdentityCandidate","targetModuleLoaded","newStandardTokenAccessVerified","runtimeTrustAuthorized","nativeLoadAuthorized"} and type(result["schema"]) is int and result["schema"]==2 and result["scope"]=="EXACT_SOURCE_IMPORT_CANDIDATE_METADATA_ONLY" and result["status"] in ("NONPASS",STATIC_STATUS) and result["stage"] in ("known-host","direct-system-candidate","api-set-schema-query","held-release","complete"))
    need(all(result[k] is False for k in ("targetModuleLoaded","newStandardTokenAccessVerified","runtimeTrustAuthorized","nativeLoadAuthorized")) and type(result["moduleIdentityCandidate"]) is bool)
    p=policy();pins=p["knownHostPins"]|p["directCandidatePins"];modules=result["modules"];names=[]
    need(type(modules) is list and len(modules)<=4)
    for r in modules:
        need(type(r) is dict and set(r)=={"relative","size","sha256","identitySha256","signature","signatureSha256","amd64","canonicalSystem32","heldRawRead","standardChildAccessVerified","runtimeTrustAuthorized"} and r["relative"] in DIRECT+KNOWN and r["relative"] not in names and type(r["size"]) is int and 0<r["size"]<=32<<20 and all(H["digest"](r[k]) for k in ("sha256","identitySha256","signatureSha256")) and all(r[k] is True for k in ("amd64","canonicalSystem32","heldRawRead")) and r["standardChildAccessVerified"] is r["runtimeTrustAuthorized"] is False)
        U["validate_signature"](r["signature"]);need(H["coherent_signature"](r["signature"]) and sha(canonical(r["signature"]))==r["signatureSha256"])
        if r["relative"] in pins:need(all(r[k]==pins[r["relative"]][k] for k in ("relative","size","sha256","signatureSha256")))
        names.append(r["relative"])
    q=result["query"]
    if q is not None:
        need(type(q) is dict and set(q)=={"stage","availability","helperContract","helperMappedKnownKernelbase","queryHelperReleased","queryHresult","actualNameLength","localeContract","observedHost","unexpectedHostSha256"} and q["stage"] in ("kernelbase-backing","direct-availability-export","helper-contract-availability","direct-query-export","helper-load-system32","helper-known-backing","locale-schema-query","helper-release","complete") and q["helperContract"]==HELPER_CONTRACT and q["localeContract"]==LOCALE_CONTRACT and (q["availability"] is None or type(q["availability"]) is bool) and all(type(q[k]) is bool for k in ("helperMappedKnownKernelbase","queryHelperReleased")) and all(q[k] is None or type(q[k]) is int and 0<=q[k]<=2**32-1 for k in ("queryHresult","actualNameLength")) and q["observedHost"] in (None,"ucrtbase.dll") and (q["unexpectedHostSha256"] is None or H["digest"](q["unexpectedHostSha256"])))
    need(result["moduleIdentityCandidate"] is False)
    if q is None:need(result["queryEvidenceScope"] is result["queryEvidenceSha256"] is None)
    else:need(q==historical_query() and result["queryEvidenceScope"]=="HISTORICAL_NOT_IMPLEMENTED_NO_CURRENT_MAPPING" and result["queryEvidenceSha256"]==HISTORICAL_SHA256)
    if result["status"]==STATIC_STATUS:
        need(result["stage"]=="complete" and names==list(KNOWN+DIRECT) and q is not None)
        roots={r["signature"]["signer"]["derSha256"][-1] for r in modules if r["relative"] in KNOWN}
        need(all(r["signature"]["signer"]["derSha256"][-1] in roots for r in modules if r["relative"] in DIRECT))
    else:need(result["status"]=="NONPASS" and result["stage"]!="complete")
    return result
