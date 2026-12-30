"""Prospective current hosted Python material observation, never release provenance."""
import ctypes as C,hashlib,json,os,re,runpy,sys,time
from contextlib import ExitStack,contextmanager
from pathlib import Path,PurePosixPath
from ctypes import wintypes as W
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
STAGE=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"))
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
def imported_stdlib(pyroot,modules,*,native_layout=False):
    # Current actual Python modules, not a guessed transitive import list.
    files=set(REQUIRED_STARTUP)
    for module_name,module in list(modules.items()):
        file=getattr(module,"__file__",None)
        if file is None:continue
        p=Path(file)
        # Only the exact admitted entry is owned source rather than stdlib.
        # Other modules, even ones claiming the same path, are not excluded.
        # The entry remains independently pinned/copied/held in source rows.
        entry_names=("windows-0111-standard-user-child.py","windows-0111-standard-user-caller.py","windows-0111-standard-user-cpwl-caller.py","windows-0111-standard-user-cpwl-child.py")+(("windows-0111-standard-user-native-child.py","windows-0111-standard-user-native-caller.py",) if native_layout else ())
        if module_name=="__main__" and p in tuple(HERE/n for n in entry_names):
            names=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["layout_source_names"]() if native_layout else source_inventory_names()
            need(U["canonical"](p)==HERE/p.name and p.name in names);continue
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
        need(G["exact"](r,"relative sha256 size") and G["digest"](r["sha256"]) and G["uint"](r["size"],MAX_BYTES))
        key=safe_relative(r["relative"]);empty=STAGE["empty_stdlib"](key);need((r["size"]==0 and r["sha256"]==STAGE["EMPTY_SHA"]) if empty else r["size"]>0);need(key.casefold().startswith("lib/") and not key.casefold().startswith("lib/site-packages/") and PurePosixPath(key).suffix.casefold() in (".py",".pyc"))
        keys.append(key.casefold());total+=r["size"]
    need(keys==sorted(set(keys)) and total<=MAX_BYTES and {x.casefold() for x in REQUIRED_STARTUP}<=set(keys))
    return rows
def actual_child_stdlib(pyroot,api,rows,modules,*,native_layout=False):
    expected={r["relative"].casefold():r for r in validate_rows(rows)}
    actual=[]
    for rel in (imported_stdlib(pyroot,modules,native_layout=True) if native_layout else imported_stdlib(pyroot,modules)):
        r=expected.get(rel.casefold());need(r is not None)
        p=U["canonical"](pyroot/Path(rel))
        with STAGE["held_stdlib"](api,p,pyroot,rel) as h:
            need(h[2]==r["sha256"] and api.file_identity(h[0],False)[3]==r["size"])
        actual.append(r)
    need(len(actual)>0)
    return {"indexes":[rows.index(r) for r in actual],"count":len(actual),"sha256":sha(G["canonical"](actual))}
def module_subset(api,pyroot,system,pins,*,native_layout=False):
    need(type(native_layout) is bool)
    if native_layout:
        native=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));native["require_admission"]();need(pins==native["layout_pins"]())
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
    if any(r["relative"]=="userenv.dll" for r in pins):need(pins==(native["layout_pins"]() if native_layout else cpwl_module_pins()) and ("system32","userenv.dll") in seen)
    rows.sort(key=lambda r:(r["base"],r["relative"]))
    # For harmless child only, historical app-local VC may exist; no
    # candidate DLL is loaded, so no native basename collision waiver.
    proof={"indexes":[pins.index(r) for r in rows],"count":len(rows),"sha256":sha(G["canonical"](rows))}
    if native_layout:native["validate_collision_free_baseline"](pins,proof)
    return proof
def verify_subset(rows,proof,*,native_layout=False):
    need(type(native_layout) is bool)
    if native_layout and rows and "base" in rows[0]:
        runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["validate_collision_free_baseline"](rows,proof);return proof
    need(G["exact"](proof,"indexes count sha256") and type(proof["indexes"]) is list and type(proof["count"]) is int and 0<proof["count"]==len(proof["indexes"]) and G["digest"](proof["sha256"]))
    ix=proof["indexes"];need(all(type(i) is int and 0<=i<len(rows) for i in ix) and ix==sorted(set(ix)))
    selected=[rows[i] for i in ix]
    need(sha(G["canonical"](selected))==proof["sha256"])
    if "base" in rows[0]:
        need({("python","python.exe"),("python","python312.dll")}<={(r["base"],r["relative"]) for r in selected})
        if any(r["relative"]=="userenv.dll" for r in rows):need(rows==cpwl_module_pins() and ("system32","userenv.dll") in {(r["base"],r["relative"]) for r in selected})
    else:need({r.casefold() for r in REQUIRED_STARTUP}<={r["relative"].casefold() for r in selected})
    return proof
def historical_module_pins():
    raw=(HERE/"windows-0111-native-owner-policy-proposal.json").read_bytes()
    need(sha(raw)=="39d0e8c4b1df67e4ef11391ea1187233a7d1d8bb1cb51d544a2b63d0cc879a51")
    doc=json.loads(raw);need(raw==G["canonical"](doc) and len(doc["staticModulePins"])==78)
    return [{k:r[k] for k in ("base","relative","sha256","size","signatureSha256")} for r in doc["staticModulePins"]]
def cpwl_module_pins():
    # Single separately reviewed CPWL-only extra System32 module.
    p=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-userenv.py"))["REVIEWED_USERENV_PIN"];need(p is not None and p["relative"]=="userenv.dll")
    pins=historical_module_pins();need(not any(r["relative"]==p["relative"] for r in pins))
    return sorted(pins+[{"base":"system32",**p}],key=lambda r:(r["base"],r["relative"]))
def source_inventory_names():
    admission=runpy.run_path(str(HERE/"windows-0111-standard-user-admission.py"))
    caller=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
    return sorted(admission["SOURCE_NAMES"]|set(caller["DYNAMIC_SOURCE_NAMES"]))
def validate_source_rows(rows,*,native_layout=False):
    need(type(native_layout) is bool)
    names_expected=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["layout_source_names"]() if native_layout else source_inventory_names()
    need(type(rows) is list and 0<len(rows)<=128)
    total=0;names=[]
    for row in rows:
        need(G["exact"](row,"relative sha256 size") and G["digest"](row["sha256"]) and G["uint"](row["size"],1<<20) and row["size"]>0)
        names.append(safe_relative(row["relative"]));total+=row["size"]
    need(names==names_expected and len({n.casefold() for n in names})==len(names) and total<=32<<20)
    # Bind the retained exact current checkout/staged source, not merely a
    # hash-shaped, self-resealed inventory. Actual child additionally holds it.
    for row in rows:
        path=U["canonical"](HERE/row["relative"]);need(path.stat().st_size==row["size"]);raw=path.read_bytes()
        need(0<len(raw)<=1<<20 and len(raw)==row["size"] and sha(raw)==row["sha256"])
    return rows
def actual_child_sources(api,rows,*,native_layout=False):
    if native_layout:runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["require_admission"]()
    for row in validate_source_rows(rows,native_layout=native_layout):
        with api.held(U["canonical"](HERE/row["relative"]),False) as h:
            need(h[2]==row["sha256"] and api.file_identity(h[0],False)[3]==row["size"])
    return sha(G["canonical"](rows))
def validate_manifest(doc,cpwl=False,*,native_layout=False):
    need(type(cpwl) is bool and type(native_layout) is bool and (not native_layout or cpwl))
    expected=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))["layout_pins"]() if native_layout else (cpwl_module_pins() if cpwl else historical_module_pins())
    need(G["exact"](doc,"schema stdlib modules sources provenance") and type(doc["schema"]) is int and doc["schema"]==(4 if native_layout else (3 if cpwl else 2)) and doc["provenance"]=="CURRENT_HOST_OWNED_READONLY_COPY_ONLY")
    validate_rows(doc["stdlib"]);validate_source_rows(doc["sources"],native_layout=native_layout)
    pins=doc["modules"];need(type(pins) is list and len(pins)==len(expected))
    keys=[]
    for r in pins:
        need(G["exact"](r,"base relative sha256 size signatureSha256") and r["base"] in ("python","system32") and G["digest"](r["sha256"]) and G["digest"](r["signatureSha256"]) and G["uint"](r["size"],128<<20) and r["size"]>0)
        keys.append((r["base"],safe_relative(r["relative"]).casefold()))
    need(keys==sorted(set(keys)) and ("python","python.exe") in keys and ("python","python312.dll") in keys and pins==expected)
    python=[r for r in pins if r["base"]=="python"]
    staged=python+doc["stdlib"]+doc["sources"]
    need(len(python)==(10 if native_layout else 11) and len(staged)<=651 and sum(r["size"] for r in staged)<=64<<20)
    return doc
def read_only_mask(row,directory):
    minimum=0x120089|(0x20 if directory else 0)
    m=row.get("maximumAllowedMappedAccess")
    return row.get("accessCheckApiSuccess") is True and row.get("accessStatus") is True and G["uint"](m) and m&minimum==minimum and m&~0x1200a9==0
# Finite stage vocabulary. No path, SID, credential, raw exception or data bytes.
MATERIAL_STAGES={
    "path-scope":None,"python-executable":None,"api-setup":None,"duplicate-token":None,
    "module-path":"module","module-hold":"module","module-hash":"module","module-size":"module","module-access":"module","module-signature":"module","module-copy":"module","module-staged-signature":"module",
    "stdlib-inventory":None,"stdlib-path":"stdlib","stdlib-hold":"stdlib","stdlib-size":"stdlib","stdlib-access":"stdlib","stdlib-copy":"stdlib","stdlib-validation":None,
    "source-path":"source","source-hold":"source","source-hash":"source","source-access":"source","source-copy":"source",
    "original-ancestor-hold":"ancestor","ancestor-inventory":None,"ancestor-hold":"ancestor","ancestor-access":"ancestor",
    "probe-setup":None,"token-state":None,"impersonation":None,"file-open":"held","file-read":"held","file-identity":"held","restore":None,"normalized":"held","file-close":"held","runtime-cleanup":None}
ACCESS_STAGES={"module-access","stdlib-access","source-access","ancestor-access"}
PIN_STAGES={"module-hash","module-size","module-signature","module-staged-signature","source-hash"}
MATERIAL_LIMITS={"module":78,"stdlib":MAX_ROWS,"source":128,"ancestor":256,"held":974}
def material_trace(stage="path-scope",index=None,cpwl=False):
    return {"schema":3 if cpwl else 2,"stage":stage,"rowKind":MATERIAL_STAGES[stage],"rowIndex":index,"relativeSha256":None,"stdlibHoldStage":None,"expectedSha256":None,"observedSha256":None,"expectedSize":None,"observedSize":None,"access":None,"reportedError":None,"openDenied":False}
def validate_material_diagnostic(row):
    need(type(row) is dict and type(row.get("schema")) is int and row["schema"] in (1,2,3) and G["exact"](row,"schema stage rowKind rowIndex expectedSha256 observedSha256 expectedSize observedSize access reportedError openDenied"+(" relativeSha256 stdlibHoldStage" if row["schema"]>=2 else "")) and row["stage"] in MATERIAL_STAGES)
    kind=MATERIAL_STAGES[row["stage"]];need(row["rowKind"]==kind and (row["rowIndex"] is None if kind is None else G["uint"](row["rowIndex"],MATERIAL_LIMITS[kind]-1+(1 if row["schema"]==3 and kind in ("module","held") else 0))))
    for k in ("expectedSha256","observedSha256"):need(row[k] is None or row["stage"] in PIN_STAGES and G["digest"](row[k]))
    for k in ("expectedSize","observedSize"):
        allowed=row["stage"] in ("module-size","stdlib-size") or (row["schema"]>=2 and k=="observedSize" and row["stage"]=="stdlib-hold")
        need(row[k] is None or allowed and G["uint"](row[k],1<<34))
    if row["schema"]>=2:
        need(G["digest"](row["relativeSha256"]) if row["rowKind"]=="stdlib" else row["relativeSha256"] is None)
        need(row["stdlibHoldStage"] is None or row["stage"]=="stdlib-hold" and row["stdlibHoldStage"] in ("path","open","canonical","identity","hash","rehash","close"))
    x=row["access"]
    need(x is None or row["stage"] in ACCESS_STAGES and G["exact"](x,"accessCheckApiSuccess accessStatus maximumAllowedMappedAccess") and type(x["accessCheckApiSuccess"]) is bool and type(x["accessStatus"]) is bool and G["uint"](x["maximumAllowedMappedAccess"]) and (x["accessCheckApiSuccess"] or (not x["accessStatus"] and x["maximumAllowedMappedAccess"]==0)))
    need(row["reportedError"] is None or row["stage"] in ("duplicate-token","impersonation","file-open","file-read","file-identity","restore","normalized","file-close","stdlib-hold") and G["uint"](row["reportedError"]) and row["reportedError"]>0)
    if row["stage"]=="stdlib-hold" and row["reportedError"] is not None:need(row["schema"]>=2 and row["stdlibHoldStage"] in ("open","canonical","close"))
    need(type(row["openDenied"]) is bool and (not row["openDenied"] or row["stage"]=="file-open" and row["reportedError"]==5))
    return row
class MaterialDiagnosticFailure(ValueError):
    def __init__(self,row):
        super().__init__("STANDARD_USER_HOST_MATERIAL_NONPASS")
        self.materialDiagnostic=validate_material_diagnostic(row)
def access_projection(row):
    return {k:row[k] for k in ("accessCheckApiSuccess","accessStatus","maximumAllowedMappedAccess")}
@contextmanager
def held_runtime(api,primary,policy,pyroot,system,stage=None,cpwl=False,*,native_layout=False):
    need(type(native_layout) is bool and (not native_layout or cpwl is True))
    if native_layout:
        # Separate future candidate-layout owner; existing harmless CPWL
        # must never infer native admission from ordinary mode.
        native=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));native["require_admission"]()
        need(policy["modulePins"]==native["layout_pins"]() and sorted(policy["sourcePins"])==native["layout_source_names"]())
    G["require_preflight_admission"](os.environ)
    need(type(cpwl) is bool);trace=material_trace(cpwl=cpwl);imp=W.HANDLE();stack=ExitStack();entered=False;duplicated=False;stage_owner=stage
    def begin(stage,index=None,**fields):
        trace.clear();trace.update(material_trace(stage,index,cpwl));trace.update(fields)
        lifecycle=getattr(stage_owner,"trace",None)
        if lifecycle is not None:lifecycle.begin("material")
    def access(h,directory,strict=True):
        row=api.effective_access(h,imp);trace["access"]=access_projection(row)
        if directory and not strict:need(row["accessCheckApiSuccess"] is True and row["accessStatus"] is True and row["maximumAllowedMappedAccess"]&0x20)
        else:need(read_only_mask(row,directory))
    def note_error(error):
        if type(error).__name__=="StartupProbeFailure" and trace["stage"] in ("impersonation","file-open","file-read","file-identity","restore","normalized","file-close"):
            trace["reportedError"]=error.error
            trace["openDenied"]=trace["stage"]=="file-open" and error.open_denied is True
    try:
        path_scope(pyroot,sys.path);need(not cpwl or policy["modulePins"]==(native["layout_pins"]() if native_layout else cpwl_module_pins()));begin("python-executable");need(sys.executable==str(pyroot/"python.exe"))
        begin("api-setup");need(stage is not None)
        R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
        T=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"))
        H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
        trust=T["APIs"]()
        begin("duplicate-token");C.set_last_error(0)
        ok=api.duplicate(primary,0x8|0x4,None,2,2,C.byref(imp));e=C.get_last_error()&0xffffffff
        if not ok:trace["reportedError"]=e or None
        need(ok and bool(imp.value));duplicated=True
        rows=[];source_rows=[];module_paths=set();held_files={};original_dirs={};empty_paths=set();deadline=time.monotonic()+180
        def hold_original_ancestors(p):
            for q in reversed(p.parents):
                if q not in original_dirs:
                    begin("ancestor-inventory");need(len(original_dirs)<256 and time.monotonic()<deadline)
                    begin("original-ancestor-hold",len(original_dirs))
                    original_dirs[q]=stack.enter_context(api.held(U["canonical"](q),True))
        for i,pin in enumerate(policy["modulePins"]):
            begin("module-path",i);need(time.monotonic()<deadline)
            base=pyroot if pin["base"]=="python" else system
            p=U["canonical"](base/Path(safe_relative(pin["relative"])))
            need(p not in module_paths);module_paths.add(p)
            hold_original_ancestors(p)
            begin("module-hold",i);h=stack.enter_context(api.held(p,False))
            begin("module-hash",i,expectedSha256=pin["sha256"],observedSha256=h[2]);need(h[2]==pin["sha256"])
            begin("module-size",i,expectedSize=pin["size"]);size=api.file_identity(h[0],False)[3];trace["observedSize"]=size;need(size==pin["size"])
            begin("module-signature",i,expectedSha256=pin["signatureSha256"])
            it=T["FILE_INFO"](C.sizeof(T["FILE_INFO"]),str(p),h[0],None)
            sig=trust.verify(1,it)
            if sig["winVerifyTrustStatus"]==T["NOSIG"] and pin["base"]=="system32":sig=trust.catalog(p,h[0])
            projected=H["signature_projection"](sig);trace["observedSha256"]=sha(H["canonical"](projected))
            need(H["coherent_signature"](projected) and trace["observedSha256"]==pin["signatureSha256"])
            if pin["base"]=="python":
                begin("module-copy",i);p,h=stage.copy("python",pin["relative"],h[0],size,pin["sha256"])
                begin("module-staged-signature",i,expectedSha256=pin["signatureSha256"])
                it=T["FILE_INFO"](C.sizeof(T["FILE_INFO"]),str(p),h[0],None)
                projected=H["signature_projection"](trust.verify(1,it));trace["observedSha256"]=sha(H["canonical"](projected))
                need(H["coherent_signature"](projected) and trace["observedSha256"]==pin["signatureSha256"])
            held_files[p]=h
            begin("module-access",i);access(h[0],False)
        # Capture the finite actual stdlib source/bytecode closure present
        # in the parent, not entire installation or future release provenance.
        if native_layout:
            # Only the app-local VC file is absent. Never stage/copy a
            # replacement System32 runtime or waive an existing collision.
            for p in (stage.root/"python"/"vcruntime140.dll",stage.root/"python"/"vcruntime140_1.dll"):
                need(not p.exists() and not p.is_symlink())
        begin("stdlib-inventory")
        for i,rel in enumerate(imported_stdlib(pyroot,sys.modules,native_layout=native_layout)):
            key=sha(rel.encode("ascii"));begin("stdlib-path",i,relativeSha256=key);need(time.monotonic()<deadline)
            p=U["canonical"](pyroot/Path(rel));hold_original_ancestors(p);begin("stdlib-hold",i,relativeSha256=key)
            def observe_hold(part,size,error):
                trace["stdlibHoldStage"]=part
                if size is not None:trace["observedSize"]=size
                if error is not None:trace["reportedError"]=error
            h=stack.enter_context(STAGE["held_stdlib"](api,p,pyroot,rel,observe_hold))
            begin("stdlib-size",i,relativeSha256=key);size=api.file_identity(h[0],False)[3];trace["observedSize"]=size
            begin("stdlib-copy",i,relativeSha256=key);p,h=stage.copy("python",rel,h[0],size,h[2]);held_files[p]=h
            if STAGE["empty_stdlib"](rel):need(size==0 and h[2]==STAGE["EMPTY_SHA"]);empty_paths.add(p)
            begin("stdlib-access",i,relativeSha256=key);access(h[0],False)
            rows.append({"relative":rel,"sha256":h[2],"size":size})
        begin("stdlib-validation");validate_rows(rows)
        for i,(name,pin) in enumerate(policy["sourcePins"].items()):
            begin("source-path",i);p=U["canonical"](HERE/name);hold_original_ancestors(p)
            begin("source-hold",i);h=stack.enter_context(api.held(p,False))
            begin("source-hash",i,expectedSha256=pin,observedSha256=h[2]);need(h[2]==pin)
            size=api.file_identity(h[0],False)[3];begin("source-copy",i);p,h=stage.copy("source",name,h[0],size,pin);held_files[p]=h
            begin("source-access",i);access(h[0],False)
            source_rows.append({"relative":name,"sha256":pin,"size":size})
        begin("ancestor-inventory");ancestors={p for file in held_files for p in file.parents}
        need(len(ancestors)<=256)
        for i,p in enumerate(sorted(ancestors,key=lambda p:str(p).casefold())):
            begin("ancestor-hold",i);need(time.monotonic()<deadline)
            h=stack.enter_context(stage.held_directory(p) if p==stage.root.parent or p.is_relative_to(stage.root) else api.held(U["canonical"](p),True));held_files[p]=h
            begin("ancestor-access",i);access(h[0],True,p==stage.root or p.is_relative_to(stage.root))
        begin("probe-setup");probe=U["StartupAPIs"](api,R)
        begin("token-state")
        with api.known_sid("S-1-5-32-544") as admin,api.known_sid("S-1-5-32-545") as users:
            ah=api.sid_hash(admin);uh=api.sid_hash(users);dangerous=api.dangerous_ids()
            state=api.token_state(primary,ah,uh,dangerous);impstate=api.token_state(imp,ah,uh,dangerous)
        need(state["restricted"] is False and impstate["restricted"] is False and state["adminEnabled"] is False and impstate["adminEnabled"] is False and state["tokenType"]==1 and impstate["tokenType"]==2 and state["effectiveStateSha256"]==impstate["effectiveStateSha256"])
        thread_trace=U["empty_token_trace"]();opened=[]
        try:
            begin("impersonation")
            try:
                with probe.same_impersonation(imp,impstate,thread_trace):
                    for i,(p,h) in enumerate(held_files.items()):
                        begin("file-open",i);need(time.monotonic()<deadline)
                        directory=p in ancestors
                        actual=probe.restricted_file_open(p,directory,0x1000a0 if directory else 0x80000000)
                        opened.append((i,p,h,directory,actual))
                        if not directory:
                            begin("file-read",i)
                            if p in empty_paths:need(STAGE["empty_file_hash"](api,actual,STAGE["EMPTY_STDLIB"])==STAGE["EMPTY_SHA"])
                            else:probe.restricted_file_read(actual)
                        begin("file-identity",i);probe.restricted_file_identity(actual,h,directory)
                    begin("restore")
            except Exception:
                if thread_trace.get("restoreErrorCode") is not None:begin("restore")
                raise
            need(thread_trace["verified"] is True and thread_trace["restoreStage"]=="restored")
            for i,p,h,directory,actual in opened:
                begin("normalized",i);probe.normalized_file_after_restore(actual,p,h,directory)
        finally:
            # Successful close must not erase a prior failure stage.
            for i,_,_,_,actual in reversed(opened):
                try:probe.close_restricted_file(actual)
                except Exception:
                    begin("file-close",i);raise
        entered=True
        yield rows,sorted(source_rows,key=lambda r:r["relative"])
    except Exception as e:
        if entered:raise
        note_error(e)
        problem=MaterialDiagnosticFailure(dict(trace))
        lifecycle=getattr(stage,"trace",None)
        if lifecycle is not None:lifecycle.capture(problem)
        raise problem from None
    finally:
        # Cleanup failure must not be presented as original material success.
        try:
            stack.close()
            if duplicated:need(api.close(imp))
        except Exception:
            problem=MaterialDiagnosticFailure(material_trace("runtime-cleanup",cpwl=cpwl))
            lifecycle=getattr(stage,"trace",None)
            if lifecycle is not None:
                lifecycle.begin("material-release");lifecycle.capture(problem,cleanup=True)
            raise problem from None
