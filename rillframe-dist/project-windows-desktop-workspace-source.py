"""Disconnected exact Git workspace/source-companion observation.

Pure bytes/callback interface only. No checkout, file creation, Git process,
network, raw archive return/upload or build. A future reviewed hosted caller
must acquire exact same-run raw Git objects through a bounded trusted reader.
"""
from dataclasses import dataclass
import hashlib
import json
import re
import tarfile

MIB=1024**2
CAP=128*MIB
MAX_BLOB=4*MIB
MAX_LISTING=2*MIB
MAX_COMMIT=64*1024
MAX_ENTRIES=6000
HEX=re.compile(r"[0-9a-f]{40}\Z")
PATH_COMPONENT=re.compile(r"[A-Za-z0-9_.+@ \[\]-]{1,100}\Z")
ROW=re.compile(rb"(100644|100755) blob ([0-9a-f]{40}) +([0-9]{1,8})\t([^\x00]+)\Z")
SOURCE="a8ebc845274f0780a5138e8e693568ec8ee54648"
TREE="49ce52c51225badedced905e53923f578915b071"
LOCK_SHA="1c2566cf97a4ee28fde21e17cc8461d9d18a587c6f323d21852e2f507f884042"

# Explicit high-value generator/manifest inputs in addition to the full tree.
# These are known exact public Git blob identities from the pinned tree.
REQUIRED={
 ".gitattributes":"3d508e6bc7b4fea9d6a089c4b5af3f65415b99dc",
 "Cargo.lock":"0b90f4df819765e0759f6c1023074856b572f8af",
 "Cargo.toml":"cbb8946958f43bf2d7eb1fb45d75fba76d7ef983",
 "LICENSE-APACHE":"abbb0695da8ff8f9e963098c0dc756f31d231234",
 "crates/nsh-base/Cargo.toml":"01f0edec94fd0eaae9bb0b64477a05b9dec67e0a",
 "crates/nsh-core/Cargo.toml":"0a930a2565f073a02b37a664243a0d93b0b1585f",
 "crates/nsh-engine/Cargo.toml":"eb468bbea520f51655ad40c10f5a4754fd147142",
 "crates/nsh-gpu/Cargo.toml":"d8e230501f8ed3f538926eb44a75e0d7ceb5626a",
 "crates/nsh-i18n/Cargo.toml":"b60fda34bf57edeb3cb3f0e724ef53c21175e202",
 "crates/nsh-js/Cargo.toml":"4dc69e3f46785ff4c8e011127702cf3b656892c8",
 "crates/nsh-macros/Cargo.toml":"da97d6d220a2c3635419ddf9d1a62ae3aa4d1723",
 "crates/nsh-package/Cargo.toml":"7f6a4e5c29733b47b0142926e5e469f6bcb4b0bc",
 "crates/nsh-platform-windows/Cargo.toml":"d6811e7838279e514440c61a7b919c4c9b747237",
 "crates/nsh-updater/Cargo.toml":"58f5b5fdaa67b3a05aa2201edff9c584c7ee86fe",
 "crates/nsh-js/third_party/llrt-types/LICENSE":"7a4a3ea2424c09fbe48d455aed1eaa94d9124835",
 "crates/nsh-js/third_party/llrt-types/SOURCE.json":"8059f3ddf2730de25a2623da57565f24e32a4dc8",
 "crates/nsh-js/third_party/llrt-types/refresh.py":"8dceff856317cbdd0ed71dd6d99bbfd20f06f16f",
}


def need(ok,msg):
    if not ok:raise ValueError(msg)


def sha(raw):return hashlib.sha256(raw).hexdigest()


def git_oid(kind,raw):
    return hashlib.sha1(f"{kind} {len(raw)}\0".encode("ascii")+raw,usedforsecurity=False).hexdigest()


def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")


@dataclass(frozen=True)
class Profile:
    commit:str
    tree:str
    lock_sha256:str
    files:int
    directories:int
    regular:int
    executable:int
    payload:int
    unique_blobs:int
    required:dict


PINNED=Profile(SOURCE,TREE,LOCK_SHA,3906,503,3896,10,81574825,3850,REQUIRED)


def validate_path(raw):
    need(type(raw) is bytes and 0<len(raw)<=100,"source path bound")
    path=raw.decode("ascii","strict")
    parts=path.split("/")
    for part in parts:
        need(PATH_COMPONENT.fullmatch(part) and part not in (".","..") and part.casefold()!=".git" and
             not part.endswith(("."," ")) and not re.fullmatch(r"(?i)(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?",part),
             "source path refused")
    return path


def parse_listing(raw,pin):
    """Exact Git `ls-tree -r -l -z --full-tree <tree>` regular rows only."""
    need(type(raw) is bytes and 0<len(raw)<=MAX_LISTING and raw.endswith(b"\0"),"tree listing bound")
    records=raw[:-1].split(b"\0")
    need(len(records)==pin.files<=MAX_ENTRIES,"source file count")
    files=[];seen={};directories=set();paths=set();modes={};by_oid={};total=0
    for record in records:
        m=ROW.fullmatch(record)
        need(m is not None,"nonregular or malformed tree entry")
        mode,oid,size_raw,name=m.groups();path=validate_path(name);parts=path.split("/")
        size=int(size_raw)
        need(size_raw==str(size).encode() and 0<=size<=MAX_BLOB,"source blob bound")
        for i in range(1,len(parts)+1):
            spelling="/".join(parts[:i]);key=spelling.casefold()
            need(key not in seen or seen[key]==spelling,"source path alias")
            seen[key]=spelling
            if i<len(parts):directories.add(spelling)
        need(path not in paths,"duplicate source path");paths.add(path)
        mode=mode.decode();oid=oid.decode()
        need(oid not in by_oid or by_oid[oid]==size,"inconsistent source blob size")
        by_oid[oid]=size;modes[mode]=modes.get(mode,0)+1;total+=size
        need(total<=CAP,"source payload cap")
        files.append((path,mode,oid,size))
    need(not paths&directories and len(directories)==pin.directories,"source file/directory collision or count")
    need(modes.get("100644",0)==pin.regular and modes.get("100755",0)==pin.executable and total==pin.payload and
         len(by_oid)==pin.unique_blobs,"source inventory counts")
    need({path:oid for path,_,oid,_ in files if path in pin.required}==pin.required,"source required input identity")
    # Files ordered by actual path bytes, not caller ordering or locale.
    return sorted(files,key=lambda x:x[0].encode("ascii"))


def tree_oid(files):
    """Reconstruct canonical Git tree bytes (directory names sort with '/')."""
    root={}
    for path,mode,oid,_ in files:
        parts=path.split("/");node=root
        for part in parts[:-1]:
            node=node.setdefault(part,{})
            need(type(node) is dict,"source tree collision")
        need(parts[-1] not in node,"source tree duplicate")
        node[parts[-1]]=(mode,oid)
    def walk(node):
        body=bytearray()
        for name,value in sorted(node.items(),key=lambda item:item[0].encode("ascii")+(b"/" if type(item[1]) is dict else b"")):
            if type(value) is dict:mode,oid="40000",walk(value)
            else:mode,oid=value
            body.extend(mode.encode()+b" "+name.encode("ascii")+b"\0"+bytes.fromhex(oid))
        return git_oid("tree",bytes(body))
    return walk(root)


def tar_size(files):
    # Deterministic USTAR, 512B headers, zero file padding, two end markers
    # and final 10KiB logical record padding (standard tarfile convention).
    n=sum(512+((size+511)//512)*512 for _,_,_,size in files)+1024
    return ((n+10239)//10240)*10240


def _observe(pin,commit_body,listing,get_blob):
    need(type(commit_body) is bytes and 0<len(commit_body)<=MAX_COMMIT and HEX.fullmatch(pin.commit) and
         HEX.fullmatch(pin.tree) and git_oid("commit",commit_body)==pin.commit,"source commit object identity")
    headers=commit_body.partition(b"\n\n")[0].splitlines()
    need(headers and headers[0]==b"tree "+pin.tree.encode() and sum(x.startswith(b"tree ") for x in headers)==1,
         "source commit tree binding")
    files=parse_listing(listing,pin)
    need(tree_oid(files)==pin.tree,"reconstructed source tree differs")
    maximum=tar_size(files);need(maximum<=CAP,"source companion cap")
    h=hashlib.sha256();count=0;inventory=[];required={};seen_blobs={}
    def write(data):
        nonlocal count
        need(type(data) is bytes and count+len(data)<=maximum,"source companion write bound")
        h.update(data);count+=len(data)
    for path,mode,oid,size in files:
        # The future caller owns/trusts this bounded raw object reader.
        # The interface returns no raw object or archive bytes to a caller.
        raw=get_blob(oid,size)
        need(type(raw) is bytes and len(raw)==size and git_oid("blob",raw)==oid,"source blob identity")
        # Preserve conservative prefix rejection (even suffix/whitespace),
        # including the historical LFS URI and optional BOM/leading space.
        first_line=raw.lstrip(b" \t\r\n").removeprefix(b"\xef\xbb\xbf").lstrip(b" \t\r\n")
        need(not first_line.startswith((b"version https://git-lfs.github.com/spec/v1",b"version https://hawser.github.com/spec/v1")),"unresolved LFS pointer")
        digest=sha(raw)
        need(oid not in seen_blobs or seen_blobs[oid]==digest,"repeated Git blob bytes differ")
        seen_blobs[oid]=digest
        if path=="Cargo.lock":need(digest==pin.lock_sha256,"source lock identity")
        row={"path":path,"gitMode":mode,"gitBlob":oid,"bytes":size,"sha256":digest}
        inventory.append(row)
        if path in pin.required:required[path]=row
        info=tarfile.TarInfo(path);info.mode=0o755 if mode=="100755" else 0o644
        info.size=size;info.mtime=0;info.uid=0;info.gid=0;info.uname="";info.gname=""
        write(info.tobuf(format=tarfile.USTAR_FORMAT,encoding="ascii",errors="strict"))
        write(raw);write(bytes((-size)%512))
    need("Cargo.lock" in required,"source lock not observed")
    write(bytes(maximum-count));need(count==maximum,"source companion size")
    return {"schema":"windows-desktop-workspace-source-companion-v1","sourceRevision":pin.commit,"sourceTree":pin.tree,
            "cargoLockSha256":pin.lock_sha256,"commitBodySha256":sha(commit_body),"blobInventorySha256":sha(canonical(inventory)),
            "trackedRegularFileCount":pin.files,"trackedDirectoryCount":pin.directories,"regularModeCount":pin.regular,
            "executableModeCount":pin.executable,"uniqueGitBlobCount":pin.unique_blobs,"trackedPayloadBytes":pin.payload,
            "requiredSourceInputs":required,"companionFormat":"deterministic-uncompressed-ustar-v1",
            "companionProjectedBytes":count,"companionProjectedSha256":h.hexdigest(),"companionCapBytes":CAP,
            "workspaceTrackedTreeBytesVerified":True,"actualSourceCompanionRetained":False,
            "rawSourceUploaded":False,"actualLinkClosureVerified":False,"completeSourceVerified":False,
            "noticePolicyApproved":False,"distributionRightsReviewed":False,"relinkVerified":False,"releaseAuthorized":False}


def observe(commit_body,listing,get_blob):
    """Only the exact locked public source tree; no selectable production profile."""
    return _observe(PINNED,commit_body,listing,get_blob)
