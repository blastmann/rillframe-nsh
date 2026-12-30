"""Bounded actual MSVC map / Cargo event witness (not a complete linked BOM)."""
import hashlib
import io
import json
import ntpath
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import tomllib

CAP=64*1024**2
LINE_CAP=2*1024**2
FILE_CAP=512*1024**2
HASH_CAP=2*1024**3
EVENT_CAP=20_000
STATIC_DIRECTORY_CAP=4096
STATIC_ALL_ENTRIES_CAP=100_000
IDENT=re.compile(r"[A-Za-z0-9_.+-]{1,150}\Z")
VERSION=re.compile(r"[0-9][A-Za-z0-9.+-]{0,99}\Z")
REGISTRY="registry+https://github.com/rust-lang/crates.io-index"
PUBLIC_ROW=re.compile(rb"^\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8,16}\s+")
ORIGIN=re.compile(rb"^\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8,16}\s+\S+\s+[0-9A-Fa-f]{8,16}\s+(?:(?:f|i)\s+)*(\S.*)$")
ARCHIVE=re.compile(r"[A-Za-z0-9_.+-]{1,180}\.(?:rlib|lib)\Z",re.I)


def need(ok,msg):
    if not ok: raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def duplicate(rows):
    d={}
    for k,v in rows:
        need(k not in d,"Duplicate Cargo JSON key")
        d[k]=v
    return d
def no_constant(_):raise ValueError("Non-finite Cargo JSON")
def parse_line(raw):
    return json.loads(raw,object_pairs_hook=duplicate,parse_constant=no_constant)


def capture(command,cwd,env):
    # No raw Cargo JSON/diagnostics written to a file or forwarded. Cargo's
    # ordinary progress/error stderr remains as in the existing hosted build.
    digest=hashlib.sha256();size=0;events=[];success=0
    with subprocess.Popen(command,cwd=cwd,env=env,stdout=subprocess.PIPE) as child:
        try:
            while True:
                row=child.stdout.readline(LINE_CAP+1)
                if not row: break
                size+=len(row)
                need(len(row)<=LINE_CAP and size<=CAP and row.endswith(b"\n"),"Cargo event stream bound")
                digest.update(row)
                value=parse_line(row)
                reason=value.get("reason")
                if reason in ("compiler-artifact","build-script-executed"):
                    events.append(value);need(len(events)<=EVENT_CAP,"Cargo event count bound")
                if reason=="build-finished":
                    need(value.get("success") is True,"Cargo reported failure");success+=1
            need(child.wait()==0 and success==1,"Cargo build not successful")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
    return events,digest.hexdigest(),size


def path_identity(info):
    return (info.st_dev,info.st_ino,info.st_mode,getattr(info,"st_file_attributes",0))


def checked_chain(path):
    """Check the literal name before any canonicalization can hide a link."""
    path=Path(path)
    need(path.is_absolute() and ".." not in path.parts,"Artifact path outside bound")
    if os.name=="nt":
        # Only ordinary local drive syntax, not UNC/device or alternate streams.
        need(re.fullmatch(r"[A-Za-z]:",path.drive) and all(":" not in part for part in path.parts[1:]),
             "Unsupported artifact path")
    for current in reversed((path,*path.parents)):
        info=current.lstat()
        need(not stat.S_ISLNK(info.st_mode) and not getattr(info,"st_file_attributes",0)&1024,
             "Linked artifact path")
        if current!=path:
            need(stat.S_ISDIR(info.st_mode),"Non-directory artifact ancestor")
    return path,info


def canonical_owned_name(path):
    original,before=checked_chain(path)
    resolved=original.resolve(strict=True)
    if os.name=="nt":
        need(original.drive.lower()==resolved.drive.lower(),"Cross-drive alias refused")
    resolved,after=checked_chain(resolved)
    # NTFS 8.3 short names are ordinary same-volume aliases. Resolve both
    # names, but reject junctions/symlinks in either chain and reject a changed
    # named file/directory identity. Do not compare one canonicalized spelling
    # against an unresolved spelling (e.g. hosted RUNNER~1 temporary directory).
    _,current=checked_chain(original)
    need(before.st_ino>0 and path_identity(before)==path_identity(after)==path_identity(current),
         "Artifact changed at canonicalization")
    return resolved


def held_path(root,path):
    root=canonical_owned_name(root)
    candidate=canonical_owned_name(path)
    try:relative=candidate.relative_to(root)
    except ValueError:raise ValueError("Artifact outside owned root") from None
    # WindowsPath.relative_to is case-insensitive even on a Windows directory
    # with case sensitivity enabled. An apparent sibling spelling is not
    # containment unless the candidate's ancestor at precisely root depth
    # has the same physical identity as the canonical owned root.
    ancestor=candidate
    for _ in relative.parts:
        ancestor=ancestor.parent
    _,root_info=checked_chain(root)
    _,ancestor_info=checked_chain(ancestor)
    need(stat.S_ISDIR(root_info.st_mode),"Artifact root is not a directory")
    need(root_info.st_ino>0 and path_identity(root_info)==path_identity(ancestor_info),
         "Artifact ancestor is not the owned root")
    return candidate

def file_hash(root,path,maximum,deadline,expected_identity=None):
    path=held_path(root,path);before=path.lstat()
    if expected_identity is not None:
        need(path_identity(before)==expected_identity,"Artifact candidate identity changed")
    need(stat.S_ISREG(before.st_mode) and 0<before.st_size<=maximum,"Artifact size/type")
    identity=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_size,v.st_mtime_ns)
    with path.open("rb") as stream:
        need(identity(os.fstat(stream.fileno()))==identity(before),"Artifact identity changed")
        digest=hashlib.sha256();length=0
        while True:
            need(time.monotonic()<deadline,"Artifact hashing deadline")
            b=stream.read(1024**2)
            if not b:break
            length+=len(b);need(length<=maximum,"Artifact read limit");digest.update(b)
        need(length==before.st_size and identity(os.fstat(stream.fileno()))==identity(path.lstat())==identity(before),"Artifact identity changed")
    return {"bytes":length,"sha256":digest.hexdigest()}


def map_rows(raw):
    need(type(raw) is bytes and 0<len(raw)<=CAP,"MSVC map size")
    public=False;static=False;in_rows=False;rows=0;unparsed=0;no_archive=0;archives={}
    for line in io.BytesIO(raw):
        need(len(line)<=LINE_CAP,"Map line bound")
        if b"Publics by Value" in line and b"Lib:Object" in line:
            public=True;in_rows=True;continue
        if b"Static symbols" in line:
            static=True;in_rows=True;continue
        if not in_rows or not PUBLIC_ROW.match(line):continue
        rows+=1;need(rows<=1_000_000,"Map row count")
        match=ORIGIN.match(line)
        if not match:unparsed+=1;continue
        origin=match.group(1).strip()
        # Only a trailing archive:object location qualifies; never infer from
        # symbol names. Raw origin, path and object/symbol names never emitted.
        archive,sep,member=origin.rpartition(b":")
        if not sep or not member or any(x in member for x in (b"/",b"\\",b" ")):
            no_archive+=1;continue
        try:name=ntpath.basename(archive.decode("ascii")).lower()
        except UnicodeError:no_archive+=1;continue
        if not ARCHIVE.fullmatch(name):no_archive+=1;continue
        archives[name]=archives.get(name,0)+1
    need(public and rows>0,"No recognized MSVC map public rows")
    return {"publicSectionObserved":public,"staticSectionObserved":static,"addressRows":rows,
            "unparsedAddressRows":unparsed,"rowsWithoutArchiveOrigin":no_archive,"archiveRows":archives}


def package_key(event,source):
    pid=event.get("package_id","")
    if not isinstance(pid,str) or "#" not in pid:return None
    prefix,fragment=pid.rsplit("#",1)
    if prefix==REGISTRY:
        name,sep,version=fragment.rpartition("@")
        return (name,version) if sep and IDENT.fullmatch(name) and VERSION.fullmatch(version) else None
    if prefix.startswith("path+file://"):
        name,sep,version=fragment.rpartition("@")
        if not sep:version=fragment
        if not VERSION.fullmatch(version):return None
        try:
            manifest=held_path(source,event["manifest_path"])
            if manifest.name!="Cargo.toml" or manifest.stat().st_size>1024**2:return None
            real=tomllib.loads(manifest.read_text(encoding="utf8"))["package"]["name"]
        except (OSError,ValueError,KeyError,TypeError):return None
        if not IDENT.fullmatch(real) or (sep and real!=name):return None
        return real,version
    return None


def add_candidate(candidates,name,key,path,origin):
    # WindowsPath equality case-folds even in a case-sensitive directory.
    # Use physical identity plus package/provenance instead. True short-name
    # aliases (and ordinary hardlinks) of the same candidate deduplicate;
    # physically different files with matching case-folded basenames remain
    # ambiguous, never silently selecting one of them.
    info=path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_ino>0
         and not getattr(info,"st_file_attributes",0)&1024,"Invalid archive candidate identity")
    identity=path_identity(info)
    candidates.setdefault(name,{}).setdefault((key,identity,origin),str(path))


def direct_static_candidates(target,root,name,remaining):
    """Enumerate only the exact owned direct directory, not recursive paths.

    Lowercase lookup alone can miss a second physical case variant on a
    case-sensitive Windows directory. If the directory is not safely or
    completely enumerable within the fixed bounds, refuse this witness.
    """
    root=held_path(target,root)
    _,before=checked_chain(root)
    need(stat.S_ISDIR(before.st_mode),"Static archive search root not a directory")
    count=0;matches=[]
    with os.scandir(root) as entries:
        for entry in entries:
            count+=1
            need(count<=min(STATIC_DIRECTORY_CAP,remaining),"Static archive directory scan bound")
            if entry.name.lower()!=name:continue
            need(ARCHIVE.fullmatch(entry.name),"Invalid static archive basename")
            matches.append(held_path(target,root/entry.name))
    _,after=checked_chain(root)
    fingerprint=lambda info:(path_identity(info),info.st_mtime_ns,info.st_ctime_ns)
    need(fingerprint(before)==fingerprint(after),"Static archive directory changed")
    return matches,count


def snapshot(events,map_raw,source,target):
    """Correlate map-observed archive basenames to this exact cargo run only."""
    parsed=map_rows(map_raw);observed=parsed.pop("archiveRows")
    candidates={};compiled=set();unbound=0;static_scanned=0
    for event in events:
        key=package_key(event,source)
        if key is None:
            unbound+=1;continue
        kind=event["reason"]
        if kind=="compiler-artifact":
            compiled.add(key)
            filenames=event.get("filenames",[])
            need(type(filenames) is list and len(filenames)<=128,"Cargo artifact filename count")
            for file in filenames:
                path=Path(file);name=path.name.lower()
                if name in observed and name.endswith(".rlib"):
                    add_candidate(candidates,name,key,held_path(target,path),"cargo-compiler-artifact")
        elif kind=="build-script-executed":
            libs=event.get("linked_libs",[]);paths=event.get("linked_paths",[])
            need(type(libs) is list and type(paths) is list and len(libs)<=128 and len(paths)<=128,"Cargo build-script event bound")
            for directive in libs:
                match=re.fullmatch(r"static(?::[+-A-Za-z_,]+)?=([A-Za-z0-9_.+-]{1,150})",directive)
                if not match:continue
                name=match[1].lower()+".lib"
                if name not in observed:continue
                for value in paths:
                    path=Path(value.removeprefix("native="))
                    try:root=held_path(target,path)
                    except (ValueError,OSError):continue
                    files,count=direct_static_candidates(target,root,name,STATIC_ALL_ENTRIES_CAP-static_scanned)
                    static_scanned+=count
                    for file in files:
                        add_candidate(candidates,name,key,file,"cargo-static-link-directive")
    deadline=time.monotonic()+120;total=0;matches=[];ambiguous=0;missing=0
    for name,count in sorted(observed.items()):
        possible=candidates.get(name,{})
        if len(possible)!=1:
            if possible:ambiguous+=count
            else:missing+=count
            continue
        (key,identity,origin),path=next(iter(possible.items()))
        info=file_hash(target,path,min(FILE_CAP,HASH_CAP-total),deadline,expected_identity=identity);total+=info["bytes"]
        matches.append({"packageName":key[0],"packageVersion":key[1],"archiveBasename":name,
                        "mapAddressRows":count,"correlation":origin,**info})
    # Archive basename is not a complete membership proof; if LTO erases all
    # identities, retain only aggregate counts and explicit incomplete status.
    expected_native=("quickjs.lib","ring_core_0_17_14_.lib","ring_core_0_17_14__test.lib","zstd.lib")
    return {"mapRows":parsed,"cargoArtifactPackages":sorted(compiled),"unboundCargoEvents":unbound,
            "knownNativeArchiveMapRows":{name:observed.get(name,0) for name in expected_native},
            "mapArchiveMatchedRows":sum(x["mapAddressRows"] for x in matches),"mapArchiveUnmatchedRows":missing,
            "mapArchiveAmbiguousRows":ambiguous,"matchedArchiveCandidates":matches}


def report(hosted,details,event_sha,event_bytes,map_sha,pe,graph_raw,toolchain):
    need(type(graph_raw) is bytes and 0<len(graph_raw)<=4*1024**2,"Graph witness bound")
    graph=json.loads(graph_raw,object_pairs_hook=duplicate,parse_constant=no_constant)
    need(all(graph[k]==hosted[k] for k in ("sourceRevision","sourceTree","cargoLockSha256"))
         and graph["normalAndBuildCount"]==443 and len(graph["packages"])==443,"Wrong graph witness")
    keys={(p["name"],p["version"]) for p in graph["packages"]}
    need(len(keys)==443,"Duplicate graph package")
    candidates=details["matchedArchiveCandidates"]
    # No map-matched package outside the reviewed graph can be classified.
    need(all((p["packageName"],p["packageVersion"]) in keys for p in candidates),"Map candidate outside graph")
    compiled=[list(k) for k in details["cargoArtifactPackages"] if k in keys]
    result={"schemaVersion":1,"purpose":"windows-desktop-actual-link-review-metadata-only",**hosted,
            "cargoGraphSha256":sha(graph_raw),"cargoEventStreamSha256":event_sha,
            "cargoEventStreamBytes":event_bytes,"linkMapSha256":map_sha,"peReview":pe,
            "toolchainVersionObservations":toolchain,
            **{k:v for k,v in details.items() if k!="cargoArtifactPackages"},
            "cargoGraphPackagesWithCompilerArtifactEvent":compiled,
            "outsideGraphCompilerArtifactPackageCount":len(details["cargoArtifactPackages"])-len(compiled),
            "cargoGraphIsLinkMembership":False,"fatLtoPerCrateMembershipComplete":False,
            "archiveBasenameCorrelationOnly":True,"archiveBasenameProvesExactLinkerInputIdentity":False,
            "actualLinkClosureVerified":False,"completeToolchainIdentityVerified":False,
            "linkedBomVerified":False,"noticePolicyApproved":False,"publishEligible":False,"releaseAuthorized":False,
            "rawMapIncluded":False,"rawCargoEventsIncluded":False,"binaryIncluded":False}
    return result
