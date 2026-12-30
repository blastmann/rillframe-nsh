"""Source-only CPWL child, exact owned file capture rather than inherited std handles."""
import ctypes as C,json,os,runpy,sys
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
P=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl.py"))
G=P["G"];A=P["A"];CAP=P["CAP"];need=P["need"]
def held_identity(api,h,path):
    b=C.create_unicode_buffer(32768);n=api.final(h,b,len(b),0)
    need(0<n<len(b) and b.value.casefold()==("\\\\?\\"+str(path)).casefold())
    stage=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"))
    info=stage["bound_file_id"](api.ident);need(api.ident(h,C.byref(info)) and info.links==1 and not info.attributes&(0x10|0x400))
    return api.file_identity(h,False)
def read_claim(api,path):
    with api.held(path,False) as h:
        before=held_identity(api,h[0],path);need(0<before[3]<=CAP and api.seek(h[0],0,None,0))
        buf=C.create_string_buffer(before[3]);n=W.DWORD();need(api.read(h[0],buf,len(buf),C.byref(n),None) and n.value==len(buf))
        need(held_identity(api,h[0],path)==before and P["sha"](buf.raw)==h[2])
        env=json.loads(buf.raw);need(buf.raw==G["canonical"](env) and G["exact"](env,"schema claim claimIdentitySha256 resultIdentitySha256") and type(env["schema"]) is int and env["schema"]==1 and P["physical_digest"](before)==env["claimIdentitySha256"] and G["digest"](env["resultIdentitySha256"]))
        yield env
def collect_bound(env,nonce,collect):
    claim=env["claim"]
    need(G["exact"](claim,"nonce token privilegeNames profileIdentitySha256 stationIdentitySha256 desktopIdentitySha256 stationDescriptorSha256 desktopDescriptorSha256 runtimeManifestSha256") and claim["nonce"]==nonce and claim["privilegeNames"]==list(A["PRIVILEGE_NAMES"]) and all(G["digest"](claim[k]) for k in ("profileIdentitySha256","stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256","runtimeManifestSha256")))
    G["validate_token"](claim["token"],claim["token"]["userSidSha256"])
    diagnostic=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-diagnostic.py"))
    phase=["claim"];failed=False
    def mark(s):
        need(s in diagnostic["PHASES"]);phase[0]=s
    try:raw=collect(G["canonical"](claim),nonce,verify_profile=True,diagnostic=mark)
    except Exception as problem:
        raw=G["canonical"](diagnostic["child_failure"](nonce,phase[0],problem));failed=True
    need(0<len(raw)<=CAP)
    return raw,failed
def main():
    P["require_admission"]()
    need(runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-userenv.py"))["REVIEWED_USERENV_PIN"] is not None)
    need(len(sys.argv)==2 and G["nonce"](sys.argv[1]))
    work=Path.cwd();need(HERE==work/"runtime"/"source" and Path(sys.executable)==work/"runtime"/"python"/"python.exe")
    R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));api=R["APIs"]()
    c=runpy.run_path(str(HERE/"windows-0111-standard-user-child.py"))
    # Both exact fixed paths under parent-owned scope; no arbitrary child path argument.
    claim=P["U"]["canonical"](work/"cpwl-claim.json");result=P["U"]["canonical"](work/"cpwl-result.json")
    from contextlib import contextmanager
    with contextmanager(read_claim)(api,claim) as env:
        raw,failed=collect_bound(env,sys.argv[1],c["collect_proof"])
        h=api.open(str(result),P["RESULT_MASK"],3,None,3,0x200000,None);need(h not in (None,C.c_void_p(-1).value))
        try:
            before=held_identity(api,h,result);need(before[3]==0 and P["physical_digest"](before)==env["resultIdentitySha256"])
            k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
            write=A["bind"](k,"WriteFile",W.BOOL,[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p])
            b=C.create_string_buffer(raw);n=W.DWORD();need(write(h,b,len(raw),C.byref(n),None) and n.value==len(raw))
            after=held_identity(api,h,result);need(after[:3]==before[:3] and after[3]==len(raw))
        finally:need(api.close(h))
        if failed:raise SystemExit(2)
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit(2) from None
