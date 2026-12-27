"""Disconnected, ephemeral Windows candidate-material assembler.
Call only from a future independently reviewed, full fresh hosted build after
native regression. No CLI, workflow upload, legal approval, or release path.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import stat
import subprocess
import tempfile
from contextlib import contextmanager

HERE=Path(__file__).resolve().parent
SOURCE="a8ebc845274f0780a5138e8e693568ec8ee54648"
TREE="49ce52c51225badedced905e53923f578915b071"
LOCK="1c2566cf97a4ee28fde21e17cc8461d9d18a587c6f323d21852e2f507f884042"
GRAPH="71dbaaefab205e1ff615c4cb4cb48c7d4b75ff8b76eebc35464524810d087b2e"
INVENTORY="5040991411b34008e364d0ee4cb3c49f62ee7c19b2e9cd49bb6a31ee46d86377"
PLAN="3077bac247737b3d38afdf76865672430d847c7aeb394f73dab3fdbd73dd1be1"
TARGET="x86_64-pc-windows-msvc"
WORKFLOW=".github/workflows/rillframe-windows-desktop-release-build.yml"
FEATURES="desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib".split(",")
DLL=f"cargo/{TARGET}/release/nsh_platform_windows.dll"
HEADERS=("nsh_desktop_embed_v1.h","nsh_windows_d3d11_target_v1.h","nsh_windows_d3d11_target_v2.h")
EXPORTS={"nsh_desktop_embed_query_v1","nsh_windows_d3d11_target_query_v1","nsh_windows_d3d11_target_query_v2"}
NEGATIVE=("publishEligible","noticePolicyApproved","linkedBomVerified","releaseAuthorized","sourceCompletenessVerified","sourceCorrespondenceVerified","relinkVerified","promotionAuthorized","completeToolchainIdentityVerified")
HEX=re.compile(r"[0-9a-f]{64}\Z");SHA1=re.compile(r"[0-9a-f]{40}\Z");KEY=re.compile(r"[0-9A-Za-z_.+-]{1,120}\Z")
MAX_RAW=96*1024**2;MAX_NOTICE=16*1024**2;MAX_DLL=64*1024**2;MAX_META=4*1024**2;MAX_ALL=184*1024**2

def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(x):return (json.dumps(x,ensure_ascii=True,sort_keys=True,indent=2)+"\n").encode("ascii")
def pairs(rows):
    d={}
    for k,v in rows:need(k not in d,"duplicate metadata key");d[k]=v
    return d
def bad_constant(_):raise ValueError("nonfinite metadata")
def parse(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_META,"metadata bound")
    return json.loads(raw.decode("utf8"),object_pairs_hook=pairs,parse_constant=bad_constant)
def exact(row,fields):need(type(row) is dict and all(k in row and type(row[k]) is type(v) and row[k]==v for k,v in fields.items()),"exact candidate metadata mismatch")
def hash_ok(x):return type(x) is str and HEX.fullmatch(x) is not None
def material(raw):return dict(bytes=len(raw),sha256=sha(raw))
def safe_relative(name):
    return type(name) is str and 0<len(name)<=512 and not PurePosixPath(name).is_absolute() and PurePosixPath(name).as_posix()==name and all(KEY.fullmatch(x) and x not in (".","..") and not x.endswith(".") and not re.fullmatch(r"(?i)(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?",x) for x in name.split("/"))
def regular_root(root):
    root=Path(root);need(root.is_absolute() and ".." not in root.parts,"absolute owned root")
    for d in reversed((root,*root.parents)):
        info=d.lstat();need(stat.S_ISDIR(info.st_mode) and not getattr(info,"st_file_attributes",0)&1024,"redirected root")
    return root

def read(root,relative,cap):
    need(safe_relative(relative),"unsafe material path");root=regular_root(root);path=root/relative
    regular_root(path.parent);i=path.lstat()
    need(stat.S_ISREG(i.st_mode) and i.st_nlink==1 and not getattr(i,"st_file_attributes",0)&1024 and 0<i.st_size<=cap,"ordinary bounded material required")
    identity=lambda i:(i.st_dev,i.st_ino,i.st_mode,i.st_nlink,i.st_size,i.st_mtime_ns)
    with path.open("rb") as f:
        need(identity(os.fstat(f.fileno()))==identity(i),"material replaced")
        raw=f.read(cap+1)
        need(len(raw)==i.st_size and identity(os.fstat(f.fileno()))==identity(i) and identity(path.lstat())==identity(i),"material changed")
    return raw

# Narrow exception for the exact Cargo cdylib output only. Cargo commonly
# hardlinks the top-level target filename to its exact deps counterpart.
# No generic read() rule is relaxed, and any two-name assumption is tested.
DLL_DEPS=f"cargo/{TARGET}/release/deps/nsh_platform_windows.dll"

@contextmanager
def held_tested_dll(work,expected):
    """Hold exact NTFS directory/file identities until candidate snapshot completes."""
    need(os.name=="nt","tested DLL Windows identity required")
    need(type(expected) is dict and set(expected)=={"bytes","sha256"} and
         type(expected["bytes"]) is int and 0<expected["bytes"]<=MAX_DLL and hash_ok(expected["sha256"]),"tested DLL expected identity")
    import ctypes
    from ctypes import wintypes
    import msvcrt

    class FileId(ctypes.Structure):
        _fields_=[("volume",ctypes.c_ulonglong),("identifier",ctypes.c_ubyte*16)]
    class Basic(ctypes.Structure):
        _fields_=[("creation",ctypes.c_longlong),("access",ctypes.c_longlong),
                  ("write",ctypes.c_longlong),("change",ctypes.c_longlong),("attributes",wintypes.DWORD)]
    class Standard(ctypes.Structure):
        _fields_=[("allocation",ctypes.c_longlong),("size",ctypes.c_longlong),("links",wintypes.DWORD),
                  ("delete_pending",ctypes.c_ubyte),("directory",ctypes.c_ubyte)]

    kernel=ctypes.WinDLL("kernel32",use_last_error=True,winmode=0x800)
    create=kernel.CreateFileW
    create.argtypes=(wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,wintypes.LPVOID,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE)
    create.restype=wintypes.HANDLE
    query=kernel.GetFileInformationByHandleEx
    query.argtypes=(wintypes.HANDLE,ctypes.c_int,wintypes.LPVOID,wintypes.DWORD);query.restype=wintypes.BOOL
    close=kernel.CloseHandle;close.argtypes=(wintypes.HANDLE,);close.restype=wintypes.BOOL
    file_type=kernel.GetFileType;file_type.argtypes=(wintypes.HANDLE,);file_type.restype=wintypes.DWORD
    invalid=ctypes.c_void_p(-1).value
    REPARSE=0x400;DIRECTORY=0x10

    def info(handle,kind,cls):
        out=cls()
        need(query(handle,kind,ctypes.byref(out),ctypes.sizeof(out)),"tested DLL physical identity unavailable")
        return out

    def identity(handle,*,directory):
        need(file_type(handle)==1,"tested DLL disk object required")
        f=info(handle,18,FileId);b=info(handle,0,Basic);s=info(handle,1,Standard)
        ident=(f.volume,bytes(f.identifier))
        need(f.volume!=0 and any(f.identifier),"tested DLL physical identity unavailable")
        need(not b.attributes&REPARSE and bool(b.attributes&DIRECTORY)==directory and
             bool(s.directory)==directory and not s.delete_pending,"tested DLL reparse/type refused")
        # Directories can legitimately gain children under the held work root
        # while assembling, so only physical identity/type are stable there.
        if directory:return ident
        need(0<s.size<=MAX_DLL,"tested DLL size refused")
        need(s.links in (1,2),"tested DLL link count refused")
        return (ident,b.attributes,b.creation,b.write,b.change,s.size,s.links)

    def open_name(path,*,directory):
        # OPEN_REPARSE_POINT prevents following the leaf. Hold parents before
        # opening children, denying directory deletion/rename throughout.
        # Directory writes are allowed because owned assembly creates files;
        # file handles allow ONLY shared reads, never write or delete.
        h=create(str(path),0x80 if directory else 0x80000000,3 if directory else 1,None,3,
                 0x00200000|(0x02000000 if directory else 0),None)
        need(h not in (None,invalid),"tested DLL directory hold refused" if directory else "tested DLL file hold refused")
        return h

    work=regular_root(work);target=work/DLL;alias=work/DLL_DEPS
    getdrive=kernel.GetDriveTypeW;getdrive.argtypes=(wintypes.LPCWSTR,);getdrive.restype=wintypes.UINT
    need(getdrive(work.anchor)==3,"tested DLL local fixed volume required")
    dirs={};files={}
    @contextmanager
    def probe(path,directory):
        h=open_name(path,directory=directory)
        try:yield identity(h,directory=directory)
        finally:close(h)

    def named_info(path):
        try:return path.lstat()
        except OSError:raise ValueError("tested DLL named object unavailable") from None

    def hold_dirs(path):
        for d in reversed((path,*path.parents)):
            if d in dirs:continue
            i=named_info(d)
            need(stat.S_ISDIR(i.st_mode) and not getattr(i,"st_file_attributes",0)&REPARSE,"tested DLL redirected directory")
            h=open_name(d,directory=True)
            try:
                v=identity(h,directory=True)
                with probe(d,True) as named:need(v==named,"tested DLL directory identity changed")
            except BaseException:
                close(h);raise
            dirs[d]=(h,v)

    def hold_file(path):
        # A non-link regular name is required even when its inode has the
        # expected second hardlink name. Never accept a symlink/junction.
        i=named_info(path)
        need(stat.S_ISREG(i.st_mode) and not getattr(i,"st_file_attributes",0)&REPARSE,"tested DLL reparse/type refused")
        h=open_name(path,directory=False)
        try:
            v=identity(h,directory=False)
            need(i.st_size==v[-2] and i.st_nlink==v[-1],"tested DLL named size/link count changed")
            with probe(path,False) as named:need(v==named,"tested DLL named identity changed")
        except BaseException:
            close(h);raise
        files[path]=(h,v)
        return h,v

    try:
        hold_dirs(target.parent)
        h,v=hold_file(target)
        volume=kernel.GetVolumeInformationByHandleW
        volume.argtypes=(wintypes.HANDLE,wintypes.LPWSTR,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),ctypes.POINTER(wintypes.DWORD),ctypes.POINTER(wintypes.DWORD),wintypes.LPWSTR,wintypes.DWORD);volume.restype=wintypes.BOOL
        fs=ctypes.create_unicode_buffer(32)
        need(volume(h,None,0,None,None,None,fs,len(fs)) and fs.value=="NTFS","tested DLL local NTFS identity required")
        need(v[-2]==expected["bytes"],"tested DLL expected size mismatch")
        if v[-1]==2:
            # Prove BOTH names of the two-link inode: exact same target
            # release/deps DLL, not an unrelated match or a glob search.
            need(alias.exists(),"tested DLL expected Cargo alias absent")
            hold_dirs(alias.parent)
            _,av=hold_file(alias)
            need(v==av,"tested DLL Cargo alias identity differs")

        def recheck():
            for d,(handle,witness) in dirs.items():
                need(identity(handle,directory=True)==witness,"tested DLL held directory changed")
                with probe(d,True) as named:need(named==witness,"tested DLL named directory changed")
            for path,(handle,witness) in files.items():
                need(identity(handle,directory=False)==witness,"tested DLL held file changed")
                with probe(path,False) as named:need(named==witness,"tested DLL named file changed")

        # Duplicate this exact handle; no pathname reopen as a byte source.
        duplicate=kernel.DuplicateHandle
        duplicate.argtypes=(wintypes.HANDLE,wintypes.HANDLE,wintypes.HANDLE,ctypes.POINTER(wintypes.HANDLE),
                            wintypes.DWORD,wintypes.BOOL,wintypes.DWORD);duplicate.restype=wintypes.BOOL
        current=kernel.GetCurrentProcess;current.argtypes=();current.restype=wintypes.HANDLE
        copied=wintypes.HANDLE()
        need(duplicate(current(),h,current(),ctypes.byref(copied),0,False,2),"tested DLL duplicate hold refused")
        try:fd=msvcrt.open_osfhandle(copied.value,os.O_RDONLY|os.O_BINARY)
        except BaseException:
            close(copied);raise
        with os.fdopen(fd,"rb") as stream:
            def bytes_now():
                recheck()
                try:
                    stream.seek(0)
                    b=stream.read(expected["bytes"]+1)
                except OSError:raise ValueError("tested DLL held read refused") from None
                need(material(b)==expected,"tested DLL expected bytes mismatch")
                recheck()
                return b
            raw=bytes_now()
            def verify():
                need(bytes_now()==raw,"tested DLL bytes changed")
            # Keep all held handles and source bytes through snapshot and
            # final map/native/PE validation; the source is never writable.
            yield raw,verify,v[-1]
            verify()
    finally:
        for h,_ in reversed(tuple(files.values())):close(h)
        for h,_ in reversed(tuple(dirs.values())):close(h)


PE_FIELDS={"sha256","size","machine","exports","imports","delayImports"}

def validate_pe_shape(pe,dll,*,map_digest=None):
    need(type(pe) is dict and set(pe)==PE_FIELDS|({"linkMapSha256"} if map_digest is not None else set()),"exact PE receipt fields")
    exact(pe,{"machine":"AMD64","size":len(dll),"sha256":sha(dll)})
    need(type(pe["exports"]) is list and pe["exports"]==sorted(EXPORTS),"exact PE exports")
    imports=pe["imports"]
    need(type(imports) is list and len(imports)==42 and all(type(x) is str and re.fullmatch(r"[a-z0-9_.-]+\.dll",x) for x in imports) and imports==sorted(set(imports)),"exact PE import rows")
    need(type(pe["delayImports"]) is list and not pe["delayImports"],"exact PE delay imports")
    if map_digest is not None:need(hash_ok(map_digest) and pe["linkMapSha256"]==map_digest,"exact link map digest")
    return pe


def validate_pe_binding(actual,dll,review_raw,link_raw,map_digest):
    link=parse(link_raw);review=parse(review_raw)
    need(hash_ok(map_digest) and link.get("linkMapSha256")==map_digest,"actual link map changed")
    validate_pe_shape(actual,dll)
    validate_pe_shape(review,dll,map_digest=map_digest)
    validate_pe_shape(link.get("peReview"),dll,map_digest=map_digest)
    expected={**actual,"linkMapSha256":map_digest}
    need(review==expected==link["peReview"] and review_raw==canonical(review),"actual PE/review/link witness mismatch")
    return review


class WriteBudget:
    """Reserve exact known bytes before materialization; charge each write."""
    def __init__(self,cap=MAX_ALL):
        need(type(cap) is int and 0<cap<=MAX_ALL,"quarantine bound")
        self.cap=cap;self.used=0
    def ensure(self,n):
        need(type(n) is int and 0<=n<=self.cap-self.used,"quarantine aggregate pre-write cap")
    def charge(self,n):
        self.ensure(n);self.used+=n


def known_preflight(budget,registry,notice_bytes,fixed):
    sizes=[r.get("compressedBytes") for r in registry.values()]
    need(all(type(n) is int and 0<n<=16*1024**2 for n in sizes) and sum(sizes)<=MAX_RAW,"registry planned bytes")
    need(type(notice_bytes) is int and 0<notice_bytes<=MAX_NOTICE,"notice planned bytes")
    need(all(type(raw) is bytes and 0<len(raw)<=limit for raw,limit in fixed.values()),"known material bound")
    # The notice index, material manifest and receipt are bounded unknown-size
    # metadata. Hold their full allowance so the known corpus cannot consume it.
    budget.ensure(sum(sizes)+notice_bytes+sum(len(raw) for raw,_ in fixed.values())+3*MAX_META)
    budget.charge(notice_bytes)  # stage writes exactly preflighted notice data


def validate_inputs(plan_raw,inventory_raw,link_raw,dll,identity,*,plan_sha=PLAN,inventory_sha=INVENTORY):
    need(sha(plan_raw)==plan_sha and sha(inventory_raw)==inventory_sha,"reviewed source plan/inventory changed")
    plan,inv,link=map(parse,(plan_raw,inventory_raw,link_raw))
    common=dict(sourceRevision=SOURCE,sourceTree=TREE,cargoLockSha256=LOCK)
    exact(identity,{**common,"repository":"blastmann/rillframe-nsh","workflowPath":WORKFLOW,"sourceRef":"refs/heads/main","runAttempt":1})
    need(type(identity.get("runId")) is int and 0<identity["runId"]<10**19 and type(identity.get("recipeHeadSha")) is str and SHA1.fullmatch(identity["recipeHeadSha"]),"fresh hosted identity")
    exact(plan,{**common,"schemaVersion":1,"purpose":"windows-desktop-candidate-material-plan-metadata-only","target":TARGET,"features":FEATURES,**{k:False for k in NEGATIVE}})
    exact(inv,{**common,"schemaVersion":1,"purpose":"windows-desktop-cargo-notice-review-only","normalAndBuildCount":443,"normalCount":418,"originalAuditSha256":GRAPH})
    exact(link,{**identity,"schemaVersion":1,"purpose":"windows-desktop-actual-link-review-metadata-only","cargoGraphSha256":GRAPH,"unboundCargoEvents":0,
                "outsideGraphCompilerArtifactPackageCount":0,"rawMapIncluded":False,"rawCargoEventsIncluded":False,"binaryIncluded":False,
                "actualLinkClosureVerified":False,"linkedBomVerified":False,"noticePolicyApproved":False,"publishEligible":False,"releaseAuthorized":False})
    need(type(dll) is bytes and 0<len(dll)<=MAX_DLL,"candidate DLL bound")
    need(hash_ok(link.get("linkMapSha256")),"link map digest")
    validate_pe_shape(link.get("peReview"),dll,map_digest=link["linkMapSha256"])
    pre=link["explicitPrelinkWitness"];exact(pre,{"linkExitCode":0,"archiveListComplete":False,"librarySearchResolved":False,"completeLtoMembershipProven":False,"noticePolicyApproved":False})
    need("unresolvedArchiveArgumentRows" in pre and "unresolvedArchiveArguments" in pre,
         "fresh unresolved projection required")
    # Require the same complete privacy-safe schema that the producer emits,
    # not merely a count and a false resolution flag.
    runpy.run_path(str(HERE/"observe-windows-desktop-prelink.py"))["validate_unresolved_projection"](pre)
    keys=lambda rows:{(r["name"],r["version"]) for r in rows}
    need(len(plan["packages"])==len(inv["packages"])==443 and len(keys(plan["packages"]))==443 and keys(plan["packages"])==keys(inv["packages"]) and
         type(link.get("cargoGraphPackagesWithCompilerArtifactEvent")) is list and len(link["cargoGraphPackagesWithCompilerArtifactEvent"])==443 and set(map(tuple,link["cargoGraphPackagesWithCompilerArtifactEvent"]))==keys(plan["packages"]),"actual locked graph differs")
    roles={r["name"]+"-"+r["version"]:r for r in plan["packages"]}
    need(len(roles)==443 and sum(r["scope"]=="normal" for r in roles.values())==418 and all(r["policyReviewed"] is False and r["actualLinkedMembershipProven"] is False for r in roles.values()),"conservative scope changed")
    registry={k:r["source"] for k,r in roles.items() if r["source"]["kind"]=="locked_registry_archive"}
    need(len(registry)==433 and all(hash_ok(r["archiveSha256"]) for r in registry.values()),"registry plan identity")
    exact(plan["stage"],{"files":844,"bytes":4468294,"actualRawStageRetained":False})
    need(hash_ok(plan["stage"]["inventorySha256"]),"exact stage digest required")
    return plan,roles,registry

class ArchiveSink:
    def __init__(self,root,registry,budget):self.root=regular_root(root);self.registry=registry;self.files={};self.total=0;self.budget=budget
    def __call__(self,key,raw,observed):
        need(type(key) is str and KEY.fullmatch(key) and key in self.registry and key not in self.files,"unexpected registry archive")
        expected=self.registry[key];exact(observed,{"sha256":expected["archiveSha256"],"compressedBytes":expected["compressedBytes"],"plainBytes":expected["plainBytes"]})
        need(type(raw) is bytes and 0<len(raw)<=16*1024**2 and len(raw)==observed["compressedBytes"] and sha(raw)==observed["sha256"],"registry raw bytes differ")
        self.total+=len(raw);need(self.total<=MAX_RAW,"registry quarantine cap")
        name=key+".crate";need(safe_relative(name),"unsafe archive name")
        self.budget.charge(len(raw))
        with (self.root/name).open("xb") as f:f.write(raw)
        self.files[key]=material(raw)
    def verify(self):
        need(set(self.files)==set(self.registry) and {p.name for p in self.root.iterdir()}=={k+".crate" for k in self.registry},"registry material absent or extra")
        for k,val in self.files.items():need(material(read(self.root,k+".crate",16*1024**2))==val,"registry quarantine changed")
        return self.files

def put(root,name,raw,limit,budget):
    need(safe_relative(name) and type(raw) is bytes and 0<len(raw)<=limit,"quarantine write bound")
    budget.charge(len(raw))
    path=root/name;path.parent.mkdir(parents=True,exist_ok=True);regular_root(path.parent)
    with path.open("xb") as f:f.write(raw)
    return material(raw)

def verify_material_set(root,declared):
    root=regular_root(root);seen=set();directories=set();parents={p.as_posix() for key in declared for p in PurePosixPath(key).parents if p.as_posix()!="."};total=0
    def fail(exc):raise exc
    for parent,dirs,files in os.walk(root,followlinks=False,onerror=fail):
        for name in dirs:
            d=Path(parent)/name;regular_root(d);n=d.relative_to(root).as_posix();need(n in parents and n not in directories,"unaccounted material directory");directories.add(n)
        for name in files:
            n=(Path(parent)/name).relative_to(root).as_posix();need(n in declared and n not in seen,"unaccounted material file")
            d=declared[n];need(material(read(root,n,min(d["bytes"],MAX_DLL)))==d,"quarantine material mismatch");seen.add(n);total+=d["bytes"]
            need(total<=MAX_ALL,"quarantine aggregate bound")
    need(seen==set(declared) and directories==parents,"quarantine material absent")
    return total

def assemble(work,plan_raw,*,native_gate):
    """Future internal call only; no public output or activation is present."""
    builder=runpy.run_path(str(HERE/"build-windows-desktop-release.py"));identity=builder["hosted_identity"]()
    work=regular_root(work);runner=regular_root(Path(os.environ["RUNNER_TEMP"]))
    need(work==runner/"nsh-windows-stable-work","owned hosted build scratch required")
    dest=work/"candidate-quarantine";need(not dest.exists() and not dest.is_symlink(),"quarantine exists")
    audit=read(work,"cargo-review.json",MAX_META);need(sha(audit)==GRAPH,"actual locked audit differs")
    projection=runpy.run_path(str(HERE/"project-windows-desktop-notice-inventory.py"))["projection"]
    inventory_raw=canonical(projection(audit));link_raw=read(work,"link-review-only.json",MAX_META)
    # Native observation already bounded and hashed the exact tested output.
    # Require its size/digest to agree with the same-run linked PE before any
    # special file intake, then validate all original metadata again below.
    expected={"bytes":native_gate.get("candidateDllBytes"),"sha256":native_gate.get("candidateDllSha256")}
    pe=parse(link_raw).get("peReview")
    exact(pe,{"size":expected["bytes"],"sha256":expected["sha256"]})
    with held_tested_dll(work,expected) as (dll,recheck_dll,link_count):
        # Only fixed non-sensitive reason/count, never paths or identities.
        print("tested DLL intake: fixed physical identity verified; source link count="+str(link_count))
        return assemble_held(work,plan_raw,native_gate,identity,audit,inventory_raw,link_raw,dll,recheck_dll,dest)


def assemble_held(work,plan_raw,native_gate,identity,audit,inventory_raw,link_raw,dll,recheck_dll,dest):
    plan,roles,registry=validate_inputs(plan_raw,inventory_raw,link_raw,dll,identity)
    lane=runpy.run_path(str(HERE/"windows-desktop-candidate-quarantine-lane.py"));lane["verify_native_gate"](native_gate,identity,dll)
    native_raw=canonical(native_gate)
    prelink=runpy.run_path(str(HERE/"observe-windows-desktop-prelink.py"));prelink["validate_unresolved_projection"](parse(link_raw)["explicitPrelinkWitness"])
    # Native build helper checked exact PE and passed ABI/regressions before its
    # link receipt. This assembler does not independently execute them.
    actual_pe=runpy.run_path(str(HERE/"windows-desktop-pe.py"))["inspect"](dll)
    review_raw=read(work,"pe-review.json",MAX_META);map_digest=sha(read(work,"desktop-link.map",64*1024**2))
    validate_pe_binding(actual_pe,dll,review_raw,link_raw,map_digest)
    source=regular_root(work/"source")
    def git(*args):return subprocess.check_output(["git","-C",str(source),*args],timeout=30)
    need(git("rev-parse","HEAD").strip().decode()==SOURCE and git("rev-parse","HEAD^{tree}").strip().decode()==TREE and not git("status","--porcelain"),"workspace source identity")
    lock=read(source,"Cargo.lock",MAX_META);need(sha(lock)==LOCK and lock==git("show","HEAD:Cargo.lock"),"workspace lock differs")
    notice_stage=runpy.run_path(str(HERE/"project-windows-desktop-notice-stage.py"));report,workspace_rows,registry_rows,refs=notice_stage["all_rows"](inventory_raw)
    notice_bytes=notice_stage["preflight_stage"](workspace_rows,registry_rows,refs);need(notice_bytes==4468294,"stage preflight size")
    # Pre-read all exact fixed-size workspace/reference/PE material before any
    # quarantine writes and check the known archive + notice + fixed totals.
    workspace_reader=runpy.run_path(str(HERE/"observe-windows-desktop-quarantine-workspace.py"))
    workspace_inventory,workspace_content,workspace_archive,workspace_archive_evidence=workspace_reader["pinned_observe_archive"](source)
    fixed={"workspace/Cargo.lock":(lock,MAX_META),"candidate/nsh_platform_windows.dll":(dll,MAX_DLL),
           "evidence/workspace-tracked-content.json":(workspace_inventory,MAX_META),
           "workspace/source.tar.gz":(workspace_archive,workspace_reader["MAX_ARCHIVE"])}
    for k,r in workspace_rows.items():
        name=f'crates/{r["name"]}/Cargo.toml';raw=read(source,name,MAX_META)
        need(raw==git("show","HEAD:"+name) and sha(raw)==r["manifestSha256"],"workspace manifest differs")
        fixed["workspace/"+name]=(raw,MAX_META)
    for name in HEADERS:
        raw=read(source,"rillframe-dist/"+name,MAX_META);need(raw==git("show","HEAD:rillframe-dist/"+name),"ABI header differs")
        fixed["include/"+name]=(raw,MAX_META)
    for name,raw in (("plan.json",plan_raw),("source-inventory.json",inventory_raw),("cargo-audit.json",audit),("link-review.json",link_raw),("pe-review.json",review_raw),("native-regression.json",native_raw)):
        fixed["evidence/"+name]=(raw,MAX_META)
    budget=WriteBudget();known_preflight(budget,registry,notice_bytes,fixed)
    with tempfile.TemporaryDirectory(prefix="nsh-candidate-owned-",dir=work) as tmp:
        root=Path(tmp)/"payload";root.mkdir();archives=root/"registry";archives.mkdir();notices=root/"notices";notices.mkdir()
        sink=ArchiveSink(archives,registry,budget);normal={k:[] for k in workspace_rows|registry_rows};specials={}
        fetch=notice_stage["SequentialFetch"]();notice_stage["SUP"]["check_lock"](fetch,registry_rows)
        notice_stage["workspace_stage"](fetch,workspace_rows,notices,normal)
        archives_meta,compressed,plain=notice_stage["stage_registry"](fetch,registry_rows,refs,notices,normal,specials,archive_sink=sink)
        size,stage_sha,package_receipts=notice_stage["validate_private_stage"](notices,normal,specials)
        need(size==4468294 and stage_sha==plan["stage"]["inventorySha256"] and package_receipts=={k:r["stageReceipt"] for k,r in roles.items()},"reacquired notice stage differs")
        need(set(archives_meta)==set(registry) and compressed==sink.total,"reacquired registry population differs")
        declared={"registry/"+k+".crate":v for k,v in sink.verify().items()}
        for table in (normal,specials):
            for rows in table.values():
                for row in rows:
                    name="notices/"+row["reviewPath"];need(name not in declared,"duplicate notice path");declared[name]=dict(bytes=row["size"],sha256=row["sha256"])
        need(len(declared)==433+844,"raw material population")
        for name,(raw,limit) in fixed.items():declared[name]=put(root,name,raw,limit,budget)
        notice_index=canonical(dict(schemaVersion=1,normal=normal,specificReview=specials,stagedInventorySha256=stage_sha,noticePolicyApproved=False))
        declared["evidence/notice-material-index.json"]=put(root,"evidence/notice-material-index.json",notice_index,MAX_META,budget)
        need(workspace_reader["pinned_observe"](source)==(workspace_inventory,workspace_content) and
             git("rev-parse","HEAD").strip().decode()==SOURCE and git("rev-parse","HEAD^{tree}").strip().decode()==TREE and
             not git("status","--porcelain"),"workspace tracked content changed during staging")
        recheck_dll()
        total=verify_material_set(root,declared);need(total==budget.used and read(work,"link-review-only.json",MAX_META)==link_raw and read(work,"cargo-review.json",MAX_META)==audit and read(work,"pe-review.json",MAX_META)==review_raw and sha(read(work,"desktop-link.map",64*1024**2))==map_digest,"actual build evidence or quota changed")
        manifest=dict(schemaVersion=2,purpose="ephemeral-windows-candidate-material-quarantine-not-release",**identity,target=TARGET,features=FEATURES,
                      graphPackageCount=443,registryArchiveCount=433,noticeFileCount=844,workspaceManifestCount=10,stageInventorySha256=stage_sha,
                      files=declared,materialBytes=total,workspaceSourceTreeVerified=True,fullWorkspaceSourceArchiveIncluded=True,
                      workspaceTrackedContent=workspace_content,workspaceSourceArchive=workspace_archive_evidence,
                      rawRegistryArchivesStaged=True,rawNoticeReviewFilesStaged=True,candidateDllStaged=True,actualNativeRegressionIndependentlyExecuted=False,
                      nativeRegressionWitnessSha256=sha(native_raw),
                      actualLinkClosureVerified=False,staticSdkAndCrtRightsReviewed=False,referenceOnlyRowsStillUnresolved=True,rawPayloadUploadAuthorized=False,**{k:False for k in NEGATIVE})
        manifest_raw=canonical(manifest);declared2={**declared,"material-manifest.json":put(root,"material-manifest.json",manifest_raw,MAX_META,budget)}
        receipt=dict(schemaVersion=2,purpose="ephemeral-quarantine-receipt-no-upload",**identity,materialManifestSha256=sha(manifest_raw),candidateDllSha256=sha(dll),
                     nativeRegressionWitnessSha256=sha(native_raw),graphPackageCount=443,registryArchiveCount=433,noticeFileCount=844,workspaceManifestCount=10,
                     materialBytes=total,workspaceTrackedContent=workspace_content,workspaceSourceArchive=workspace_archive_evidence,rawPayloadUploadAuthorized=False,distributionRightsReviewed=False,**{k:False for k in NEGATIVE})
        declared2["receipt.json"]=put(root,"receipt.json",canonical(receipt),MAX_META,budget);need(verify_material_set(root,declared2)==budget.used,"quarantine final quota mismatch")
        recheck_dll()  # exclusive ordinary snapshot already verified by generic read()
        need(not dest.exists() and not dest.is_symlink(),"quarantine appeared");root.rename(dest)
    return receipt
