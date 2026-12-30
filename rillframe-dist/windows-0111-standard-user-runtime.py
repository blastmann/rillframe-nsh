"""Prospective current hosted Python material observation, never release provenance."""
import ctypes as C,hashlib,json,os,re,runpy,sys,time
from contextlib import ExitStack,contextmanager
from pathlib import Path,PurePosixPath
from ctypes import wintypes as W
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
MAX_ROWS=512;MAX_BYTES=32<<20
REQUIRED_STARTUP=U["STARTUP_FILES"]
OPTIONAL_STARTUP=U["STARTUP_OPTIONAL"]
def need(ok):G["need"](ok,"STANDARD_USER_HOST_MATERIAL_NONPASS")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def safe_relative(s):
    need(type(s) is str and 0<len(s)<=180 and all(re.fullmatch(r"[A-Za-z0-9_.-]+",p) and p not in (".","..") for p in s.split("/")))
    need(not PurePosixPath(s).is_absolute());return s
def stdlib_relative(path,pyroot):
    p=U["canonical"](Path(path));rel=p.relative_to(pyroot).as_posix()
    need(rel.casefold().startswith("lib/") and not rel.casefold().startswith("lib/site-packages/") and p.suffix.casefold() in (".py",".pyc"))
    return safe_relative(rel)
def path_scope(pyroot,paths):
    expected=[pyroot/"python312.zip",pyroot/"DLLs",pyroot/"Lib",pyroot]
    need([Path(x) for x in paths]==expected and sys.flags.isolated==1 and sys.flags.no_site==1 and sys.flags.dont_write_bytecode==1 and sys.version_info[:2]==(3,12))
    need(not any((pyroot/name).exists() or (pyroot/name).is_symlink() for name in OPTIONAL_STARTUP))
def imported_stdlib(pyroot,modules):
    # Current actual Python modules, not a guessed transitive import list.
    files=set(REQUIRED_STARTUP)
    for module in list(modules.values()):
        file=getattr(module,"__file__",None)
        if file is None:continue
        p=Path(file)
        # __main__ is owned source, runpy private helpers do not appear in
        # sys.modules except this explicit exact entry source.
        if p in (HERE/"windows-0111-standard-user-child.py",HERE/"windows-0111-standard-user-caller.py"):continue
        need(p.is_absolute())
        if p.suffix.casefold()==".pyd":
            need(p.is_relative_to(pyroot/"DLLs"));continue
        files.add(stdlib_relative(p,pyroot))
        cached=getattr(module,"__cached__",None)
        if cached is not None:
            q=Path(cached)
            if q.exists() or q.is_symlink():files.add(stdlib_relative(q,pyroot))
    need(0<len(files)<=MAX_ROWS)
    return sorted(files,key=str.casefold)
def validate_rows(rows):
    need(type(rows) is list and 0<len(rows)<=MAX_ROWS)
    keys=[];total=0
    for r in rows:
        need(G["exact"](r,"relative sha256 size") and G["digest"](r["sha256"]) and G["uint"](r["size"],MAX_BYTES) and r["size"]>0)
        key=safe_relative(r["relative"]);need(key.casefold().startswith("lib/") and not key.casefold().startswith("lib/site-packages/") and PurePosixPath(key).suffix.casefold() in (".py",".pyc"))
        keys.append(key.casefold());total+=r["size"]
    need(keys==sorted(set(keys)) and total<=MAX_BYTES and {x.casefold() for x in REQUIRED_STARTUP}<=set(keys))
    return rows
def actual_child_stdlib(pyroot,api,rows,modules):
    expected={r["relative"].casefold():r for r in validate_rows(rows)}
    actual=[]
    for rel in imported_stdlib(pyroot,modules):
        r=expected.get(rel.casefold());need(r is not None)
        p=U["canonical"](pyroot/Path(rel))
        with api.held(p,False) as h:
            need(h[2]==r["sha256"] and api.file_identity(h[0],False)[3]==r["size"])
        actual.append(r)
    need(len(actual)>0)
    return {"indexes":[rows.index(r) for r in actual],"count":len(actual),"sha256":sha(G["canonical"](actual))}
def module_subset(api,pyroot,system,pins):
    # Read only current-process mapped inventory and exact held backing.
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True)
    A=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));bind=A["api"]
    enum=bind(k,"K32EnumProcessModules",W.BOOL,[W.HANDLE,C.POINTER(W.HANDLE),W.DWORD,C.POINTER(W.DWORD)])
    file=bind(k,"GetModuleFileNameW",W.DWORD,[W.HANDLE,W.LPWSTR,W.DWORD])
    mapped=bind(k,"K32GetMappedFileNameW",W.DWORD,[W.HANDLE,C.c_void_p,W.LPWSTR,W.DWORD])
    handles=(W.HANDLE*192)();n=W.DWORD()
    need(enum(api.process(),handles,C.sizeof(handles),C.byref(n)) and 0<n.value<=C.sizeof(handles) and n.value%C.sizeof(W.HANDLE)==0)
    by={(r["base"],r["relative"]):r for r in pins};seen=set();rows=[]
    for h in handles[:n.value//C.sizeof(W.HANDLE)]:
        b=C.create_unicode_buffer(32768);nt=C.create_unicode_buffer(32768)
        need(0<file(h,b,len(b))<len(b)-1 and 0<mapped(api.process(),C.c_void_p(h),nt,len(nt))<len(nt)-1)
        p=U["canonical"](Path(b.value))
        if p.parent==system:key=("system32",p.name.casefold())
        elif p.is_relative_to(pyroot):key=("python",p.relative_to(pyroot).as_posix().casefold())
        else:need(False)
        need(key in by and key not in seen);seen.add(key);r=by[key]
        with api.held(p,False) as held:
            final=C.create_unicode_buffer(32768);need(0<api.final(held[0],final,len(final),2)<len(final)-1 and final.value.casefold()==nt.value.casefold() and held[2]==r["sha256"] and api.file_identity(held[0],False)[3]==r["size"])
        rows.append(r)
    need(("python","python.exe") in seen and ("python","python312.dll") in seen)
    rows.sort(key=lambda r:(r["base"],r["relative"]))
    # For harmless child only, historical app-local VC may exist; no
    # candidate DLL is loaded, so no native basename collision waiver.
    return {"indexes":[pins.index(r) for r in rows],"count":len(rows),"sha256":sha(G["canonical"](rows))}
def verify_subset(rows,proof):
    need(G["exact"](proof,"indexes count sha256") and type(proof["indexes"]) is list and type(proof["count"]) is int and 0<proof["count"]==len(proof["indexes"]) and G["digest"](proof["sha256"]))
    ix=proof["indexes"];need(all(type(i) is int and 0<=i<len(rows) for i in ix) and ix==sorted(set(ix)))
    selected=[rows[i] for i in ix]
    need(sha(G["canonical"](selected))==proof["sha256"])
    if "base" in rows[0]:
        need({("python","python.exe"),("python","python312.dll")}<={(r["base"],r["relative"]) for r in selected})
    else:need({r.casefold() for r in REQUIRED_STARTUP}<={r["relative"].casefold() for r in selected})
    return proof
def historical_module_pins():
    raw=(HERE/"windows-0111-native-owner-policy-proposal.json").read_bytes()
    need(sha(raw)=="39d0e8c4b1df67e4ef11391ea1187233a7d1d8bb1cb51d544a2b63d0cc879a51")
    doc=json.loads(raw);need(raw==G["canonical"](doc) and len(doc["staticModulePins"])==78)
    return [{k:r[k] for k in ("base","relative","sha256","size","signatureSha256")} for r in doc["staticModulePins"]]
def validate_manifest(doc):
    need(G["exact"](doc,"schema stdlib modules provenance") and type(doc["schema"]) is int and doc["schema"]==1 and doc["provenance"]=="CURRENT_HOST_MATERIAL_OBSERVATION_ONLY")
    validate_rows(doc["stdlib"])
    pins=doc["modules"];need(type(pins) is list and len(pins)==78)
    keys=[]
    for r in pins:
        need(G["exact"](r,"base relative sha256 size signatureSha256") and r["base"] in ("python","system32") and G["digest"](r["sha256"]) and G["digest"](r["signatureSha256"]) and G["uint"](r["size"],128<<20) and r["size"]>0)
        keys.append((r["base"],safe_relative(r["relative"]).casefold()))
    need(keys==sorted(set(keys)) and ("python","python.exe") in keys and ("python","python312.dll") in keys and pins==historical_module_pins())
    return doc
def read_only_mask(row,directory):
    minimum=0x120089|(0x20 if directory else 0)
    m=row.get("maximumAllowedMappedAccess")
    return row.get("accessCheckApiSuccess") is True and row.get("accessStatus") is True and G["uint"](m) and m&minimum==minimum and m&~0x1200a9==0
@contextmanager
def held_runtime(api,primary,policy,pyroot,system):
    G["require_preflight_admission"](os.environ)
    path_scope(pyroot,sys.path);need(sys.executable==str(pyroot/"python.exe"))
    R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
    T=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"))
    H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
    trust=T["APIs"]();imp=W.HANDLE()
    need(api.duplicate(primary,0x8|0x4,None,2,2,C.byref(imp)))
    stack=ExitStack()
    try:
        rows=[];module_paths=set();held_files={};deadline=time.monotonic()+180
        for pin in policy["modulePins"]:
            need(time.monotonic()<deadline)
            base=pyroot if pin["base"]=="python" else system
            p=U["canonical"](base/Path(safe_relative(pin["relative"])))
            need(p not in module_paths);module_paths.add(p)
            h=stack.enter_context(api.held(p,False));held_files[p]=h
            need(h[2]==pin["sha256"] and api.file_identity(h[0],False)[3]==pin["size"] and read_only_mask(api.effective_access(h[0],imp),False))
            it=T["FILE_INFO"](C.sizeof(T["FILE_INFO"]),str(p),h[0],None)
            sig=trust.verify(1,it)
            if sig["winVerifyTrustStatus"]==T["NOSIG"] and pin["base"]=="system32":sig=trust.catalog(p,h[0])
            projected=H["signature_projection"](sig)
            need(H["coherent_signature"](projected) and sha(H["canonical"](projected))==pin["signatureSha256"])
        # Capture the finite actual stdlib source/bytecode closure present
        # in the parent, not entire installation or future release provenance.
        for rel in imported_stdlib(pyroot,sys.modules):
            need(time.monotonic()<deadline)
            p=U["canonical"](pyroot/Path(rel));h=stack.enter_context(api.held(p,False));held_files[p]=h
            size=api.file_identity(h[0],False)[3];need(read_only_mask(api.effective_access(h[0],imp),False))
            rows.append({"relative":rel,"sha256":h[2],"size":size})
        validate_rows(rows)
        for name,pin in policy["sourcePins"].items():
            p=U["canonical"](HERE/name);h=stack.enter_context(api.held(p,False));held_files[p]=h
            need(h[2]==pin and read_only_mask(api.effective_access(h[0],imp),False))
        ancestors={p for file in held_files for p in file.parents}
        need(len(ancestors)<=128)
        for p in sorted(ancestors,key=lambda p:str(p).casefold()):
            need(time.monotonic()<deadline)
            h=stack.enter_context(api.held(U["canonical"](p),True));held_files[p]=h
            # Ancestor traverse must be real; ordinary Users may have
            # unrelated create-directory permission at a root, not on files.
            access=api.effective_access(h[0],imp);need(access["accessCheckApiSuccess"] is True and access["accessStatus"] is True and access["maximumAllowedMappedAccess"]&0x20)
        probe=U["StartupAPIs"](api,R)
        with api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
            ah=api.sid_hash(admin);uh=api.sid_hash(users);dangerous=api.dangerous_ids()
            state=api.token_state(primary,ah,uh,dangerous);impstate=api.token_state(imp,ah,uh,dangerous)
        need(state["restricted"] is False and impstate["restricted"] is False and state["adminEnabled"] is False and impstate["adminEnabled"] is False and state["tokenType"]==1 and impstate["tokenType"]==2 and state["effectiveStateSha256"]==impstate["effectiveStateSha256"])
        trace=U["empty_token_trace"]();opened=[]
        try:
            with probe.same_impersonation(imp,impstate,trace):
                for p,h in held_files.items():
                    need(time.monotonic()<deadline)
                    directory=p in ancestors
                    actual=probe.restricted_file_open(p,directory,0x1000a0 if directory else 0x80000000)
                    opened.append((p,h,directory,actual))
                    if not directory:probe.restricted_file_read(actual)
                    probe.restricted_file_identity(actual,h,directory)
            need(trace["verified"] is True and trace["restoreStage"]=="restored")
            for p,h,directory,actual in opened:probe.normalized_file_after_restore(actual,p,h,directory)
        finally:
            for _,_,_,actual in reversed(opened):probe.close_restricted_file(actual)
        yield rows
    finally:
        # All file pins stay held across the actual child; no release claim.
        stack.close();need(api.close(imp))
