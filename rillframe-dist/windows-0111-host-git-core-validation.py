"""Shared exact Git core role and embedded signature validators; no admission."""
import ctypes,hashlib,json,re,stat
from pathlib import Path
NEGATIVE=("sourceFirstCompileAuthorized","sourceFirstCompileInvoked","graphVerified","gitExecuted","productBuildAuthorized","rightsApproved","releaseAuthorized")
CORE_ROLES=("mingw64/bin/git.exe","ucrt64/bin/git.exe")
def need(ok):
    if not ok:raise ValueError("HOST_GIT_CORE_OBSERVATION_NONPASS")
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def digest(v):return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None
def choose_core(program,F):
    root=Path(program)/"Git"
    need(root.is_absolute() and F["canonical"](root)==root and root.is_dir())
    found=[]
    for role in CORE_ROLES:
        p=root.joinpath(*role.split("/"))
        # Missing components are the only permitted reason to skip a role;
        # reject reparse points including dangling links, nonordinary objects,
        # permission errors and ambiguous installed core paths.
        for q in (p,*p.parents):
            try:st=q.lstat()
            except FileNotFoundError:continue
            need(not stat.S_ISLNK(st.st_mode) and not getattr(st,"st_file_attributes",0)&0x400)
        try:st=p.lstat()
        except FileNotFoundError:continue
        need(stat.S_ISREG(st.st_mode) and F["canonical"](p)==p)
        found.append((role,p))
    need(len(found)==1)
    return found[0]
def observe_signature(W,N,p,h):
    info=W["FILE_INFO"](ctypes.sizeof(W["FILE_INFO"]),str(p),h["handle"],None)
    sig=N["signature_projection"](W["APIs"]().verify(1,info))
    need(N["coherent_signature"](sig) and valid_signature(sig))
    return sig
def valid_signature(sig):
    keys="status winVerifyTrustStatus subjectMode wholeChainRevocationRequested noUI signer timestamps catalog"
    if type(sig) is not dict or set(sig)!=set(keys.split()):return False
    if not (sig["status"]=="OBSERVED" and type(sig["winVerifyTrustStatus"]) is int and sig["winVerifyTrustStatus"]==0 and sig["subjectMode"]=="embedded" and sig["wholeChainRevocationRequested"] is sig["noUI"] is True and sig["catalog"] is None and type(sig["timestamps"]) is list and len(sig["timestamps"])<=4):return False
    for c in [sig["signer"],*sig["timestamps"]]:
        if type(c) is not dict or set(c)!=set("derSha256 trustedRoot chainErrorStatus policyError providerError policyApiSuccess elementErrors".split()):return False
        if not (type(c["derSha256"]) is list and 1<=len(c["derSha256"])<=16 and all(digest(x) for x in c["derSha256"]) and c["trustedRoot"] is c["policyApiSuccess"] is True and all(type(c[k]) is int and c[k]==0 for k in ("chainErrorStatus","policyError","providerError")) and type(c["elementErrors"]) is list and len(c["elementErrors"])==len(c["derSha256"]) and all(type(v) is list and len(v)==3 and all(type(n) is int and n==0 for n in v) for v in c["elementErrors"])):return False
    return True
