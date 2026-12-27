"""Post-build, exact tracked-byte inventory inside the existing owned quarantine.
Optional bounded private source archive; no Git invocation, network, raw upload or approval.

The fixed metadata listing reconstructs the pinned Git tree; it is not itself
source evidence. Every expected working-copy file must match its original blob
bytes, with no newline normalization. Modes are Git metadata, not a claim about
Windows executable mode. This does not establish which bytes the compiler read.
"""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import tarfile
import zlib

HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"project-windows-desktop-workspace-source.py"))
LISTING_NAME="windows-desktop-pinned-workspace-tree.jsonl"
LISTING_BYTES=402951
LISTING_SHA="c4681ba6da47adf48db0adc3cb9ce58c9530f6fa68e0f14764ec80184de09034"
MAX_INVENTORY=4*1024**2
MAX_ARCHIVE=64*1024**2
need=M["need"]
sha=M["sha"]


def ordinary(info, directory):
    return (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink==1) and not getattr(info,"st_file_attributes",0)&1024


def fingerprint(info,directory):
    common=(info.st_dev,info.st_ino,info.st_mode,getattr(info,"st_file_attributes",0))
    return common if directory else common+(info.st_nlink,info.st_size,info.st_mtime_ns)


def read_exact(root,relative,size):
    """Trusted, exclusively owned hosted scratch; reject aliases and drift."""
    M["validate_path"](relative.encode("ascii"))
    need(type(size) is int and 0<=size<=M["MAX_BLOB"],"workspace file size bound")
    root=Path(root);need(root.is_absolute() and ".." not in root.parts,"workspace absolute root required")
    path=root/relative
    dirs=list(reversed(path.parent.parents))+[path.parent]
    before=[]
    for directory in dirs:
        info=directory.lstat();need(ordinary(info,True),"workspace redirected directory")
        before.append(fingerprint(info,True))
    info=path.lstat();need(ordinary(info,False) and info.st_size==size,"workspace ordinary file differs")
    key=fingerprint(info,False)
    with path.open("rb") as stream:
        need(fingerprint(os.fstat(stream.fileno()),False)==key,"workspace file replaced")
        raw=stream.read(size+1)
        need(len(raw)==size and fingerprint(os.fstat(stream.fileno()),False)==key and fingerprint(path.lstat(),False)==key,"workspace file changed")
    for directory,expected in zip(dirs,before):
        current=directory.lstat();need(ordinary(current,True) and fingerprint(current,True)==expected,"workspace directory changed")
    return raw


def rows_from_metadata(raw,pin):
    need(type(raw) is bytes and 0<len(raw)<=M["MAX_LISTING"] and raw.endswith(b"\n"),"workspace listing bound")
    lines=raw.splitlines();need(len(lines)==pin.files,"workspace listing count")
    records=[]
    for line in lines:
        row=json.loads(line.decode("ascii","strict"));need(type(row) is list and len(row)==4,"workspace listing row")
        path,mode,oid,size=row
        need(type(path) is str and type(mode) is str and type(oid) is str and type(size) is int and 0<=size<=M["MAX_BLOB"],"workspace listing types")
        M["validate_path"](path.encode("ascii"))
        need(mode in ("100644","100755") and M["HEX"].fullmatch(oid),"workspace listing mode/object")
        records.append(f"{mode} blob {oid} {size}\t{path}\0".encode("ascii"))
    files=M["parse_listing"](b"".join(records),pin)
    need(M["tree_oid"](files)==pin.tree,"workspace tree differs")
    return files


def observe(root,raw,pin,write_tar=None):
    files=rows_from_metadata(raw,pin)
    rows=[];seen={};total=0;tar_bytes=0
    for path,mode,oid,size in files:
        body=read_exact(root,path,size)
        need(M["git_oid"]("blob",body)==oid,"workspace tracked bytes differ")
        first_line=body.lstrip(b" \t\r\n").removeprefix(b"\xef\xbb\xbf").lstrip(b" \t\r\n")
        need(not first_line.startswith((b"version https://git-lfs.github.com/spec/v1",b"version https://hawser.github.com/spec/v1")),"workspace unresolved LFS pointer")
        digest=sha(body);need(oid not in seen or seen[oid]==digest,"workspace repeated object bytes differ");seen[oid]=digest
        if path=="Cargo.lock":need(digest==pin.lock_sha256,"workspace lock differs")
        rows.append(dict(path=path,gitMode=mode,gitBlob=oid,bytes=size,sha256=digest));total+=size
        if write_tar is not None:
            # Same normalized USTAR representation as the independent source
            # projection; here retain the verified raw tracked bytes privately.
            info=tarfile.TarInfo(path);info.mode=0o755 if mode=="100755" else 0o644
            info.size=size;info.mtime=0;info.uid=0;info.gid=0;info.uname="";info.gname=""
            padding=bytes((-size)%512)
            write_tar(info.tobuf(format=tarfile.USTAR_FORMAT,encoding="ascii",errors="strict"))
            write_tar(body);write_tar(padding);tar_bytes+=512+size+len(padding)
    need(total==pin.payload and len(rows)==pin.files,"workspace content counts differ")
    if write_tar is not None:
        maximum=M["tar_size"](files);need(tar_bytes+1024<=maximum<=M["CAP"],"workspace archive plain size")
        write_tar(bytes(maximum-tar_bytes))
    inventory=M["canonical"](dict(schemaVersion=1,sourceRevision=pin.commit,sourceTree=pin.tree,
        cargoLockSha256=pin.lock_sha256,readMode="post-build-worktree-raw-bytes",files=rows))
    need(len(inventory)<=MAX_INVENTORY,"workspace inventory cap")
    summary=dict(schemaVersion=1,readMode="post-build-worktree-raw-bytes",trackedFileCount=pin.files,
        trackedPayloadBytes=total,inventoryBytes=len(inventory),inventorySha256=sha(inventory),
        sourceArchiveIncluded=False,sourceCorrespondenceVerified=False,completeSourceVerified=False)
    return inventory,summary


def pinned_observe(root):
    raw=read_exact(HERE,LISTING_NAME,LISTING_BYTES)
    need(sha(raw)==LISTING_SHA,"fixed workspace listing digest")
    return observe(root,raw,M["PINNED"])


class BoundedArchive(io.BytesIO):
    def write(self,raw):
        need(self.tell()+len(raw)<=MAX_ARCHIVE,"workspace compressed archive cap")
        return super().write(raw)


def verify_archive_stream(raw,plain_bytes,plain_sha):
    """One complete gzip member; reject truncation, extra members and expansion."""
    need(type(raw) is bytes and 0<len(raw)<=MAX_ARCHIVE and 0<plain_bytes<=M["CAP"],"workspace archive bound")
    decoder=zlib.decompressobj(31);digest=hashlib.sha256();count=0
    for start in range(0,len(raw),64*1024):
        chunk=raw[start:start+64*1024]
        while chunk:
            out=decoder.decompress(chunk,64*1024);count+=len(out)
            need(count<=plain_bytes and not decoder.unused_data,"workspace archive expansion or trailing data")
            digest.update(out);chunk=decoder.unconsumed_tail
    need(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail and count==plain_bytes and digest.hexdigest()==plain_sha,
         "workspace archive decompression identity")


def observe_archive(root,raw,pin):
    """Generate a private, bounded deterministic gzip of the exact observed tree."""
    digest=hashlib.sha256();count=0
    with BoundedArchive() as output:
        with gzip.GzipFile(fileobj=output,filename="",mode="wb",mtime=0,compresslevel=9) as compressed:
            def write_tar(data):
                nonlocal count
                count+=len(data);need(count<=M["CAP"],"workspace archive plain cap")
                digest.update(data);compressed.write(data)
            inventory,summary=observe(root,raw,pin,write_tar)
        archive=output.getvalue()
    plain_sha=digest.hexdigest()
    verify_archive_stream(archive,count,plain_sha)
    evidence=dict(schemaVersion=1,format="deterministic-gzip-ustar-v1",sourceArchiveStaged=True,
        compressedBytes=len(archive),compressedSha256=sha(archive),plainBytes=count,plainSha256=plain_sha,
        inventorySha256=summary["inventorySha256"],rawArchiveUploaded=False)
    return inventory,summary,archive,evidence


def pinned_observe_archive(root):
    raw=read_exact(HERE,LISTING_NAME,LISTING_BYTES)
    need(sha(raw)==LISTING_SHA,"fixed workspace listing digest")
    return observe_archive(root,raw,M["PINNED"])
