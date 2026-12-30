"""Read-only harmless child of the prospective standard-user preflight."""
import ctypes as C,hashlib,json,os,runpy,sys
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
A=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
RUNTIME=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
def collect_proof(raw,nonce,verify_profile=False,diagnostic=None,*,native_layout=False):
    if native_layout:runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_admission"]()
    mark=diagnostic if diagnostic is not None else lambda phase:None
    mark("claim")
    G["require_preflight_admission"](os.environ)
    G["need"](type(verify_profile) is bool and verify_profile==(os.environ.get("RF_STANDARD_USER_CPWL_0111")=="true") and G["nonce"](nonce),"exact harmless child invocation")
    G["need"](0<len(raw)<=4096,"bounded private child claim")
    claim=json.loads(raw)
    G["need"](raw==G["canonical"](claim) and G["exact"](claim,"nonce token privilegeNames profileIdentitySha256 stationIdentitySha256 desktopIdentitySha256 stationDescriptorSha256 desktopDescriptorSha256 runtimeManifestSha256") and claim["nonce"]==nonce and type(claim["privilegeNames"]) is list,"exact private child claim")
    expected=G["validate_token"](claim["token"],claim["token"]["userSidSha256"])
    mark("token")
    R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
    U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
    api=R["APIs"]();bind=A["bind"];adv=C.WinDLL("advapi32.dll",winmode=0x800,use_last_error=True)
    ss=bind(adv,"ConvertSidToStringSidW",W.BOOL,[C.c_void_p,C.POINTER(C.c_void_p)])
    lookup=bind(adv,"LookupPrivilegeValueW",W.BOOL,[W.LPCWSTR,W.LPCWSTR,C.POINTER(R["LUID"])])
    lookup_name=bind(adv,"LookupPrivilegeNameW",W.BOOL,[W.LPCWSTR,C.POINTER(R["LUID"]),W.LPWSTR,C.POINTER(W.DWORD)])
    def sid_text(sid):
        p=C.c_void_p();G["need"](api.validsid(sid) and ss(sid,C.byref(p)) and bool(p.value),"child SID")
        try:return C.wstring_at(p),api.sid_hash(sid)
        finally:G["need"](api.free(p) is None,"child SID cleanup")
    with api.current_token(query_only=True) as tok:
        t=api.token_info(tok,1);G["need"](len(t)>=C.sizeof(R["SID_ATTR"]),"child token user")
        own=sid_text(R["SID_ATTR"].from_buffer(t).sid)
        G["need"](own[1]==expected["userSidSha256"],"actual child account")
        actual=A["read_token_row"](api,R,lookup,lookup_name,sid_text,tok,own,tuple(claim["privilegeNames"]),expected["sessionId"])
        G["need"](actual==expected,"actual child token differs")
        # Parent already verified GetUserProfileDirectoryW + ProfileList
        # for this actual token. Child independently verifies the same held
        # physical directory from the explicitly passed USERPROFILE.
        p=Path(os.environ["USERPROFILE"])
        G["need"](type(verify_profile) is bool,"exact profile mode")
        if verify_profile:
            # CPWL fresh logon token must see the same independently parent-
            # loaded profile, not merely inherited USERPROFILE text.
            mark("profile-api")
            import winreg
            module_pins=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["layout_pins"]() if native_layout else RUNTIME["cpwl_module_pins"]();pin=next(r for r in module_pins if r["base"]=="system32" and r["relative"]=="userenv.dll")
            userenv_path=U["canonical"](api.system_root()/"userenv.dll")
            with api.held(userenv_path,False) as held:
                G["need"](held[2]==pin["sha256"] and api.file_identity(held[0],False)[3]==pin["size"],"exact held CPWL profile helper")
                userenv=C.WinDLL(str(userenv_path),winmode=0x800,use_last_error=True)
                profile_dir=bind(userenv,"GetUserProfileDirectoryW",W.BOOL,[W.HANDLE,W.LPWSTR,C.POINTER(W.DWORD)])
                text=C.create_unicode_buffer(32768);count=W.DWORD(len(text))
                G["need"](profile_dir(tok,text,C.byref(count)) and 0<count.value<=len(text) and Path(text.value)==p,"actual child profile directory")
            with winreg.OpenKey(winreg.HKEY_USERS,own[0],0,winreg.KEY_READ):pass
        mark("profile-hold")
        G["need"](p.is_absolute() and p.resolve(strict=True)==p and p==Path(os.environ["USERPROFILE"]),"exact child profile environment")
        with api.held(p,True) as h:
            identity=hashlib.sha256(G["canonical"](list(api.file_identity(h[0],True)[:3]))).hexdigest()
        G["need"](identity==claim["profileIdentitySha256"],"child profile physical identity")
        mark("ui")
        probe=U["StartupAPIs"](api,R);probe.no_thread_token()
        ui=U["snapshot_binding"](probe)
    mark("runtime-path")
    pyroot=Path(sys.executable).parent
    work=Path.cwd();G["need"](HERE==work/"runtime"/"source" and pyroot==work/"runtime"/"python" and Path(sys.executable)==pyroot/"python.exe","exact staged child source and executable")
    RUNTIME["path_scope"](pyroot,sys.path)
    runtime_path=Path.cwd()/"runtime-manifest.json"
    mark("manifest")
    with api.held(U["canonical"](runtime_path),False) as h:
        size=api.file_identity(h[0],False)[3]
        G["need"](0<size<=128<<10 and h[2]==claim["runtimeManifestSha256"],"held runtime manifest")
        raw=runtime_path.read_bytes()
        G["need"](hashlib.sha256(raw).hexdigest()==h[2],"held runtime manifest bytes")
        manifest=json.loads(raw);G["need"](raw==G["canonical"](manifest),"canonical runtime manifest")
        RUNTIME["validate_manifest"](manifest,cpwl=verify_profile,native_layout=native_layout)
        mark("stdlib")
        stdlib=RUNTIME["actual_child_stdlib"](pyroot,api,manifest["stdlib"],sys.modules,native_layout=native_layout)
        mark("modules")
        modules=RUNTIME["module_subset"](api,pyroot,api.system_root(),manifest["modules"],native_layout=native_layout)
        mark("sources")
        source_sha=RUNTIME["actual_child_sources"](api,manifest["sources"],native_layout=native_layout)
    mark("proof")
    proof={"runtimeManifestSha256":claim["runtimeManifestSha256"],"sourceMaterialSha256":source_sha,"stdlibSubset":stdlib,"moduleSubset":modules,"marker":"STANDARD_USER_PREFLIGHT_CHILD","nonce":claim["nonce"],"token":actual,"stationIdentitySha256":ui["window-station"]["identitySha256"],"desktopIdentitySha256":ui["desktop"]["identitySha256"],"stationDescriptorSha256":ui["window-station"]["descriptorSha256"],"desktopDescriptorSha256":ui["desktop"]["descriptorSha256"],"profileIdentitySha256":identity,"profileEnvironmentMatched":True}
    for k in ("stationIdentitySha256","desktopIdentitySha256","stationDescriptorSha256","desktopDescriptorSha256"):
        G["need"](proof[k]==claim[k],"exact child own UI")
    result=G["canonical"](proof);G["need"](len(result)<=4096,"bounded child proof")
    return result
def main():
    G["require_cpas_admission"](os.environ)
    G["need"](len(sys.argv)==2 and G["nonce"](sys.argv[1]),"exact harmless child invocation")
    result=collect_proof(sys.stdin.buffer.read(4097),sys.argv[1])
    sys.stdout.buffer.write(result);sys.stdout.buffer.flush()
if __name__=="__main__":
    try:main()
    except Exception:
        print("STANDARD_USER_PREFLIGHT_CHILD_NONPASS",file=sys.stderr);raise SystemExit(2)
