"""Raw linked-material candidate observations; never legal or complete closure."""
import hashlib
from pathlib import Path
import re,stat
MAX_LOG=64<<20
MAX_ARCHIVE=256<<20
MAX_TOTAL=2<<30
MAX_EVENTS=8192
MAX_UNIQUE=512
HEX=re.compile(r"[0-9a-f]{64}\Z")
# Explicit LINK /VERBOSE:LIB Loaded observations only; Searching is never proof.
LOADED=re.compile(r'^\s*Loaded\s+(.+?\.(?:rlib|lib|a)"?)\(([^()\r\n]{1,512})\)\s*$',re.I)
LOADED_PREFIX=re.compile(r"^\s*Loaded\b",re.I)
MAP_TOKEN=re.compile(rb"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,180}\.(?:lib|rlib|a)):[A-Za-z0-9_.-]{1,180}\.(?:obj|o)(?![A-Za-z0-9_.-])",re.I)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def need(x,msg):
    if not x:raise ValueError(msg)
ROOT_STATES={"ORDINARY","NOT_ABSOLUTE","REPARSE_ANCESTOR","NONCANONICAL","PATH_UNAVAILABLE","NOT_DIRECTORY"}
def ordinary_status(path):
    # Exactly the original ordinary-path predicate, with finite diagnostics.
    if not path.is_absolute():return "NOT_ABSOLUTE"
    try:
        for p in (path,*path.parents):
            if getattr(p.lstat(),"st_file_attributes",0)&0x400 or p.is_symlink():return "REPARSE_ANCESTOR"
        if path.resolve(strict=True)!=path:return "NONCANONICAL"
    except OSError:return "PATH_UNAVAILABLE"
    return "ORDINARY"
def ordinary(path):
    return ordinary_status(path)=="ORDINARY"
def identity(s):return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)
def archive_hash(path,limit):
    before=path.stat();need(stat.S_ISREG(before.st_mode) and 0<before.st_size<=limit,"archive-size")
    h=hashlib.sha256();size=0
    with path.open("rb") as f:
        start=f.read(8);need(start==b"!<arch>\n","archive-format");h.update(start);size=len(start)
        while part:=f.read(1<<20):
            size+=len(part);need(size<=limit,"archive-size");h.update(part)
        need(identity(before)==identity(__import__("os").fstat(f.fileno())),"archive-changed")
    need(identity(before)==identity(path.stat()) and size==before.st_size,"archive-changed")
    return {"sha256":h.hexdigest(),"size":size}
def graph_candidates(path,packages):
    # A cargo artifact basename is at best a candidate, never version proof.
    m=re.fullmatch(r"lib([A-Za-z0-9_]+)-[0-9a-f]{16}\.rlib",path.name,re.I)
    if not m:return []
    name=m.group(1).casefold()
    return sorted([{"name":row["name"],"version":row["version"],"scope":row["scope"]} for row in packages
                   if row["name"].replace("-","_").casefold()==name],key=lambda x:(x["name"],x["version"],x["scope"]))
def observation(log,map_raw,dll_sha,packages,roots,archive_reader=archive_hash):
    need(type(log) is bytes and 0<len(log)<=MAX_LOG and type(map_raw) is bytes and 0<len(map_raw)<=MAX_LOG and type(dll_sha) is str and HEX.fullmatch(dll_sha),"input")
    need(type(roots) is dict and set(roots)<={"build-target","msvc-x64-libraries","rust-target-libraries"} and len(roots)<=3,"roots")
    # Do not follow any user-controlled path or resolve arbitrary selected strings.
    vetted={};root_observations={}
    for role,root in roots.items():
        status=ordinary_status(root)
        if status=="ORDINARY":
            try:
                if root.is_dir():vetted[role]=root
                else:status="NOT_DIRECTORY"
            except OSError:status="PATH_UNAVAILABLE"
        root_observations[role]=status
    loaded=0;unknown=0;dupes=0;truncated=False;rows=[];seen=set();archive_meta={};archive_ids={};total=0
    for line in log.decode("ascii",errors="replace").splitlines():
        if not LOADED_PREFIX.match(line):continue
        loaded+=1
        if loaded>MAX_EVENTS:truncated=True;break
        m=LOADED.fullmatch(line) if len(line)<=4096 else None
        if not m or "\ufffd" in line:unknown+=1;continue
        name=m.group(1).strip();name=name[1:-1] if len(name)>1 and name[0]==name[-1]=='"' else name
        if '"' in name:unknown+=1;continue
        path=Path(name); path_id=sha(name.casefold().encode("utf-8")); member=sha(m.group(2).encode("utf-8"))
        key=(path_id,member)
        if key in seen:dupes+=1;continue
        seen.add(key)
        if len(rows)>=MAX_UNIQUE:truncated=True;break
        row={"archiveIdentitySha256":path_id,"memberNameSha256":member,"archive":None,"rootRole":None,"packageCandidates":[],"status":"UNRESOLVED_PATH"}
        if path.is_absolute() and ".." not in path.parts:
            matches=[(role,root) for role,root in vetted.items() if path.is_relative_to(root)]
            if len(matches)==1:
                role,root=matches[0];row["rootRole"]=role
                try:
                    need(ordinary(path) and path.is_file(),"archive-path")
                    if path_id not in archive_meta:
                        limit=min(MAX_ARCHIVE,MAX_TOTAL-total)
                        if limit<=0:raise ValueError("archive-budget")
                        before=identity(path.stat());meta=archive_reader(path,limit);need(identity(path.stat())==before,"archive-changed")
                        total+=meta["size"];archive_meta[path_id]=meta;archive_ids[path_id]=before
                    else:need(identity(path.stat())==archive_ids[path_id],"archive-changed")
                    row["archive"]=archive_meta[path_id]
                    row["packageCandidates"]=graph_candidates(path,packages) if role=="build-target" else []
                    row["status"]="ARCHIVE_BYTES_OBSERVED"
                except (OSError,ValueError):
                    need(path_id not in archive_meta,"observed archive changed")
                    row["status"]="UNRESOLVED_ARCHIVE"
        rows.append(row)
    # Map candidates are hash-only textual hints, not loaded assertions.
    map_tokens=set();map_truncated=False
    for m in MAP_TOKEN.finditer(map_raw):
        map_tokens.add(sha(m.group(0).lower()))
        if len(map_tokens)>MAX_UNIQUE:map_truncated=True;break
    return {"schema":"windows-0111-linked-material-observation-v2","rootObservations":root_observations,"dllSha256":dll_sha,"linkLogSha256":sha(log),"linkLogSize":len(log),"mapSha256":sha(map_raw),"mapSize":len(map_raw),
            "nativeLoadAuthorized":False,"completeLinkedClosureVerified":False,"rightsApproved":False,"loadedRows":loaded,"unparsedLoadedRows":unknown,"duplicateLoadedRows":dupes,
            "truncated":truncated,"hashedArchiveBytes":total,"records":rows,"mapTokenHashes":sorted(map_tokens)[:MAX_UNIQUE],"mapTokensTruncated":map_truncated}
def h(x):return type(x) is str and HEX.fullmatch(x)
def n(x,limit):return type(x) is int and 0<=x<=limit
def validate(doc,dll_sha,packages):
    need(type(doc) is dict and set(doc)==set("schema rootObservations dllSha256 linkLogSha256 linkLogSize mapSha256 mapSize nativeLoadAuthorized completeLinkedClosureVerified rightsApproved loadedRows unparsedLoadedRows duplicateLoadedRows truncated hashedArchiveBytes records mapTokenHashes mapTokensTruncated".split()),"receipt-shape")
    need(doc["schema"]=="windows-0111-linked-material-observation-v2" and doc["dllSha256"]==dll_sha and h(dll_sha)
         and h(doc["linkLogSha256"]) and h(doc["mapSha256"]) and n(doc["linkLogSize"],MAX_LOG) and doc["linkLogSize"]>0 and n(doc["mapSize"],MAX_LOG) and doc["mapSize"]>0
         and all(doc[x] is False for x in ("nativeLoadAuthorized","completeLinkedClosureVerified","rightsApproved"))
         and all(type(doc[x]) is bool for x in ("truncated","mapTokensTruncated")),"receipt-identity")
    roots=doc["rootObservations"]
    need(type(roots) is dict and set(roots)<={"build-target","msvc-x64-libraries","rust-target-libraries"}
         and all(type(v) is str and v in ROOT_STATES for v in roots.values()),"receipt-root-observations")
    rows=doc["records"];tokens=doc["mapTokenHashes"]
    need(type(rows) is list and len(rows)<=MAX_UNIQUE and type(tokens) is list and len(tokens)<=MAX_UNIQUE and tokens==sorted(set(tokens)) and all(h(x) for x in tokens),"receipt-inventory")
    need(all(n(doc[x],MAX_EVENTS+1) for x in ("loadedRows","unparsedLoadedRows","duplicateLoadedRows")) and n(doc["hashedArchiveBytes"],MAX_TOTAL),"receipt-count")
    observed=len(rows)+doc["unparsedLoadedRows"]+doc["duplicateLoadedRows"]
    need(doc["loadedRows"]==observed+(1 if doc["truncated"] else 0),"receipt-count")
    seen=set();meta={};selected={(x["name"],x["version"],x["scope"]) for x in packages}
    for row in rows:
        need(type(row) is dict and set(row)==set("archiveIdentitySha256 memberNameSha256 archive rootRole packageCandidates status".split()),"receipt-row")
        key=(row["archiveIdentitySha256"],row["memberNameSha256"])
        need(all(h(x) for x in key) and key not in seen and row["status"] in ("UNRESOLVED_PATH","UNRESOLVED_ARCHIVE","ARCHIVE_BYTES_OBSERVED"),"receipt-row");seen.add(key)
        role=row["rootRole"];candidates=row["packageCandidates"];a=row["archive"]
        need((role is None or roots.get(role)=="ORDINARY") and type(candidates) is list and len(candidates)<=64,"receipt-root")
        for c in candidates:
            need(type(c) is dict and set(c)=={"name","version","scope"} and (c["name"],c["version"],c["scope"]) in selected,"receipt-package")
        need(candidates==sorted(candidates,key=lambda x:(x["name"],x["version"],x["scope"])) and len({(c["name"],c["version"],c["scope"]) for c in candidates})==len(candidates),"receipt-package")
        if row["status"]=="ARCHIVE_BYTES_OBSERVED":
            need(role is not None and type(a) is dict and set(a)=={"sha256","size"} and h(a["sha256"]) and n(a["size"],MAX_ARCHIVE) and a["size"]>0 and (role=="build-target" or not candidates),"receipt-archive")
            need(key[0] not in meta or meta[key[0]]==a,"receipt-archive-identity");meta[key[0]]=a
        else:need(a is None and not candidates and (role is None)==(row["status"]=="UNRESOLVED_PATH"),"receipt-unresolved")
    need(sum(a["size"] for a in meta.values())==doc["hashedArchiveBytes"],"receipt-total")
    return "REVIEW_REQUIRED"
