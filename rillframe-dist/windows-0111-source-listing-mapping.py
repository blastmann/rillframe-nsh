"""Optional discovery on the admitted listing root. No body, token grant or runtime approval."""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
from pathlib import Path
import runpy

HERE=Path(__file__).resolve().parent
MODE="RF_SOURCE_MAPPING_ONLY_0111"
IMPORTS="b5d157bbc44396ac7bf74db09acc51e0a189fc4d47d3f81c0ece82184b80a34c"

def need(ok):
    if not ok:raise ValueError("source listing mapping guard")

def load(name):
    return runpy.run_path(str(HERE/("windows-0111-"+name+".py")))

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()+b"\n").hexdigest()

def selected(env):
    flag=env.get(MODE,"false")
    need(flag in ("true","false"))
    if flag=="false":return False
    need(load("listing-only")["selected"](env))
    return True

def inventory():
    projection=load("source-import-exact-acceptance")["historical_projection"]()
    imports=sorted({r["knownAllowedName"] for r in projection["rows"] if r["knownAllowedName"]}
                   |{r["publicName"] for r in projection["candidateNames"]})
    need(len(imports)==47 and digest(imports)==IMPORTS)
    pins={p["relative"]:p for p in load("standard-user-native-runtime")["layout_pins"]() if p["base"]=="system32"}
    pins.update(load("source-first-composite")["DIRECT_PINS"])
    direct={n for n in imports if not n.startswith("api-ms-")}
    need(len(pins)==70 and len(direct)==36 and direct|{"ucrtbase.dll"}<=set(pins))
    return imports,pins,direct

def final(api,handle):
    buf=C.create_unicode_buffer(32768)
    need(0<api.final(handle,buf,len(buf),2)<len(buf)-1)
    return buf.value.casefold()

def token(api,process):
    handle=W.HANDLE()
    need(api.openToken(process,8,C.byref(handle)))
    try:
        with api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
            state=api.token_state(handle,api.sid_hash(admin),api.sid_hash(users),api.dangerous_ids())
        need(state["tokenType"]==1)
        return dict(identitySha256=state["identitySha256"],adminEnabled=state["adminEnabled"],
                    elevated=bool(W.DWORD.from_buffer_copy(api.token_info(handle,20)).value))
    finally:need(api.close(handle))

def sampler(bind):
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    enum=bind(k,"K32EnumProcessModulesEx",W.BOOL,[W.HANDLE,C.POINTER(W.HANDLE),W.DWORD,C.POINTER(W.DWORD),W.DWORD])
    mapped=bind(k,"K32GetMappedFileNameW",W.DWORD,[W.HANDLE,C.c_void_p,W.LPWSTR,W.DWORD])
    modules=(W.HANDLE*256)()
    buf=C.create_unicode_buffer(32768)
    def snapshot(process):
        count=W.DWORD()
        if not enum(process,modules,C.sizeof(modules),C.byref(count),3):return None
        need(count.value<=C.sizeof(modules) and count.value%C.sizeof(W.HANDLE)==0)
        result=[]
        for h in modules[:count.value//C.sizeof(W.HANDLE)]:
            if not h or not 0<mapped(process,h,buf,len(buf))<len(buf)-1:return None
            result.append(buf.value.casefold())
        return result
    return snapshot

def project(paths,image,known):
    need(0<len(paths)<=256 and paths.count(image)==1 and len(paths)==len(set(paths)))
    # Retain indexes into a pinned sorted inventory. No raw path or arbitrary basename.
    return sorted(known[p] for p in paths if p in known),sorted(digest(p) for p in paths if p!=image and p not in known)

class Probe:
    def __init__(self,stack,imports,progress):
        approved,pins,direct=inventory()
        need(imports==approved)
        R=load("restricted-access-observation")
        self.api=api=R["APIs"]()
        self.read=sampler(R["api"])
        self.known={}
        self.required=set()
        self.best=[]
        self.unknown=set()
        self.subject=None
        self.samples=0
        self.ids=[]
        system=api.system_root()
        for i,name in enumerate(sorted(pins)):
            progress[0]=f"mapping-pin-{i}"
            h,ident,sha=stack.enter_context(api.held(system/name,False))
            need(sha==pins[name]["sha256"] and api.file_identity(h,False)[3]==pins[name]["size"])
            self.known[final(api,h)]=i
            self.ids.append(ident)
            if name in direct or name=="ucrtbase.dll":self.required.add(i)
        need(len(self.known)==70)

    def suspended(self,process,pid,creation,exe_handle):
        need(self.subject is None)
        self.image=final(self.api,exe_handle)
        self.subject=digest([pid,creation])
        self.token=token(self.api,process)

    def sample(self,process,pid,creation):
        need(self.subject==digest([pid,creation]))
        if self.samples>=512:return
        self.samples+=1
        paths=self.read(process)
        if not paths or self.image not in paths:return
        indexes,unknown=project(paths,self.image,self.known)
        self.unknown.update(unknown)
        need(len(self.unknown)<=255)
        if len(self.required.intersection(indexes))>len(self.required.intersection(self.best)) or (
                len(self.required.intersection(indexes))==len(self.required.intersection(self.best)) and len(indexes)>len(self.best)):
            self.best=indexes

    def finish(self,capture):
        need(self.subject==digest([capture["rootPid"],capture["rootCreation"]]))
        ix,unknown=self.best,sorted(self.unknown)
        return dict(scope="LISTING_ONLY_MAPPING_SAMPLE",importsSha256=IMPORTS,rootIdentitySha256=self.subject,
                    primaryToken=self.token,systemIdentitySha256=self.ids,attempts=self.samples,
                    mappedIndexes=ix,unknownPathDigests=unknown,missingRequiredIndexes=sorted(self.required-set(ix)),
                    completeInventoryClaimed=False,standardUserVerified=False,runtimeTrustAuthorized=False,
                    testExecutionAuthorized=False)

def validate(row,capture):
    _,pins,direct=inventory()
    need(type(row) is dict and set(row)==set("scope importsSha256 rootIdentitySha256 primaryToken systemIdentitySha256 attempts mappedIndexes unknownPathDigests missingRequiredIndexes completeInventoryClaimed standardUserVerified runtimeTrustAuthorized testExecutionAuthorized".split()))
    need(row["scope"]=="LISTING_ONLY_MAPPING_SAMPLE" and row["importsSha256"]==IMPORTS and
         row["rootIdentitySha256"]==digest([capture["rootPid"],capture["rootCreation"]]))
    need(all(row[k] is False for k in ("completeInventoryClaimed","standardUserVerified","runtimeTrustAuthorized","testExecutionAuthorized")))
    token=row["primaryToken"]
    need(type(token) is dict and set(token)=={"identitySha256","adminEnabled","elevated"} and
         type(token["adminEnabled"]) is type(token["elevated"]) is bool)
    ix=row["mappedIndexes"];ids=row["systemIdentitySha256"];unknown=row["unknownPathDigests"]
    need(type(row["attempts"]) is int and 0<=row["attempts"]<=512 and type(ids) is list and len(ids)==70)
    need(type(ix) is list and all(type(i) is int and 0<=i<70 for i in ix) and ix==sorted(set(ix)))
    need(type(unknown) is list and len(unknown)<=255 and all(type(s) is str and len(s)==64 and
         all(c in "0123456789abcdef" for c in s) for s in [*ids,*unknown,token["identitySha256"]]))
    need(unknown==sorted(set(unknown)) and len(set(ids))==70)
    missing=[i for i,n in enumerate(sorted(pins)) if n in direct|{"ucrtbase.dll"} and i not in ix]
    need(type(row["missingRequiredIndexes"]) is list and all(type(i) is int for i in row["missingRequiredIndexes"])
         and row["missingRequiredIndexes"]==missing)
    need(row["attempts"]>0 or (not ix and not unknown))
