"""Read-only harmless child of the prospective standard-user preflight."""
import ctypes as C,hashlib,json,os,runpy,sys
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
A=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
def main():
    G["require_preflight_admission"](os.environ)
    G["need"](len(sys.argv)==2 and G["nonce"](sys.argv[1]),"exact harmless child invocation")
    raw=sys.stdin.buffer.read(4097)
    G["need"](0<len(raw)<=4096,"bounded private child claim")
    claim=json.loads(raw)
    G["need"](raw==G["canonical"](claim) and G["exact"](claim,"nonce token privilegeNames profileIdentitySha256 stationIdentitySha256 desktopIdentitySha256 stationDescriptorSha256 desktopDescriptorSha256") and claim["nonce"]==sys.argv[1] and type(claim["privilegeNames"]) is list,"exact private child claim")
    expected=G["validate_token"](claim["token"],claim["token"]["userSidSha256"])
    R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
    U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
    api=R["APIs"]();bind=A["bind"];adv=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True)
    userenv=C.WinDLL("userenv.dll",winmode=0x800,use_last_error=True)
    ss=bind(adv,"ConvertSidToStringSidW",W.BOOL,[C.c_void_p,C.POINTER(C.c_void_p)])
    lookup=bind(adv,"LookupPrivilegeValueW",W.BOOL,[W.LPCWSTR,W.LPCWSTR,C.POINTER(R["LUID"])])
    profile=bind(userenv,"GetUserProfileDirectoryW",W.BOOL,[W.HANDLE,W.LPWSTR,C.POINTER(W.DWORD)])
    def sid_text(sid):
        p=C.c_void_p();G["need"](api.validsid(sid) and ss(sid,C.byref(p)) and bool(p.value),"child SID")
        try:return C.wstring_at(p),api.sid_hash(sid)
        finally:G["need"](api.free(p) is None,"child SID cleanup")
    with api.current_token(query_only=True) as tok:
        t=api.token_info(tok,1);G["need"](len(t)>=C.sizeof(R["SID_ATTR"]),"child token user")
        own=sid_text(R["SID_ATTR"].from_buffer(t).sid)
        G["need"](own[1]==expected["userSidSha256"],"actual child account")
        actual=A["read_token_row"](api,R,lookup,sid_text,tok,own,tuple(claim["privilegeNames"]),expected["sessionId"])
        G["need"](actual==expected,"actual child token differs")
        buf=C.create_unicode_buffer(32768);n=W.DWORD(len(buf))
        G["need"](profile(tok,buf,C.byref(n)) and 0<n.value<=len(buf),"actual child profile")
        p=Path(buf.value)
        G["need"](p.is_absolute() and p.resolve(strict=True)==p and p==Path(os.environ["USERPROFILE"]),"exact child profile environment")
        with api.held(p,True) as h:
            identity=hashlib.sha256(G["canonical"](list(api.file_identity(h[0],True)[:3]))).hexdigest()
        G["need"](identity==claim["profileIdentitySha256"],"child profile physical identity")
        probe=U["StartupAPIs"](api,R);probe.no_thread_token()
        ui=U["snapshot_binding"](probe)
    proof={"marker":"STANDARD_USER_PREFLIGHT_CHILD","nonce":claim["nonce"],"token":actual,"stationIdentitySha256":ui["window-station"]["identitySha256"],"desktopIdentitySha256":ui["desktop"]["identitySha256"],"stationDescriptorSha256":ui["window-station"]["descriptorSha256"],"desktopDescriptorSha256":ui["desktop"]["descriptorSha256"],"profileIdentitySha256":identity,"profileEnvironmentMatched":True}
    for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256"):
        G["need"](proof[k]==claim[k],"exact child own UI")
    result=G["canonical"](proof);G["need"](len(result)<=4096,"bounded child proof")
    sys.stdout.buffer.write(result);sys.stdout.buffer.flush()
if __name__=="__main__":
    try:main()
    except Exception:
        print("STANDARD_USER_PREFLIGHT_CHILD_NONPASS",file=sys.stderr);raise SystemExit(2)
