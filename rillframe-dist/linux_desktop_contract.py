"""Exact metadata shared by the GTK candidate producer and verifier."""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import zipfile

VERSION="0.9.0-gtk-abi-v1-candidate-r2"
KIND="desktop-abi-candidate"
ABI=1
TARGET="x86_64-unknown-linux-gnu"
RUST="1.99.1"
GLIBC=(2,39)
FEATURES=["desktop-embed-abi"]
REPO="blastmann/rillframe-nsh"
WORKFLOW=".github/workflows/rillframe-linux-desktop-candidate.yml"
HEADER="include/nsh_desktop_embed_v1.h"
BINARY="lib/libnsh_platform_linux.so"
ESCAPE_PACKAGES={
    "json-escape-simd-3.1.3":"d302fe9761f19c4123edfe82b66be55a08e54012403cd7e27f8a176538737954",
    "escape-simd-0.1.1":"f0440157235aa4badd45ea073af8de2ba44ffead74bf8a7833b215533c36f08e",
}
NOTICE_ROOTS={
    "LICENSE":"954a942f9846ed16e113c7f8fea4a3134d245cb5c40a70dd6aae45ff3a743973",
    "LICENSE-APACHE":"c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
    "NOTICE":"4dd596e085d863cefb558a9338e38cbf94663e1c1235fba9c05579d1536c76ac",
}
NOTICES={f"licenses/escape-simd/{name}":digest for name,digest in NOTICE_ROOTS.items()}
LICENSE_EVIDENCE={"scope":"NSH plus these exact supplemental notices only",
    "fullThirdPartyNoticeBundle":False,"registryArchives":ESCAPE_PACKAGES}
FILES={BINARY, HEADER, "LICENSE-APACHE", *NOTICES}
ARCHIVE=f"nsh-linux-x64-{VERSION}.zip"
ARTIFACT=f"nsh-linux-x64-{VERSION}"
CLI_SHA="4e163b962dd8783ed3366a5bb1681566329b500cf3efb967e37c369c743231e7"
CLI_ARCHIVE_SHA="7ac03b5f60452af3740139bf5c8b3c20f9b7d9204aa8bfaec51fe11b66db4bd1"
SHA_RE=re.compile(r"[a-f0-9]{64}")
GIT_RE=re.compile(r"[a-f0-9]{40}")
MAX_ZIP=128*1024**2
MAX_BIN=192*1024**2
MAX_META=64*1024


def digest(path):
    with Path(path).open("rb") as data:
        return hashlib.file_digest(data,"sha256").hexdigest()


def run(*args, **kwargs):
    return subprocess.check_output(args,text=True,**kwargs).strip()


def elf_receipt(path):
    env=dict(os.environ,LC_ALL="C")
    headers=run("readelf","-hW",str(path),env=env)
    if not all(re.search(p,headers,re.M) for p in [
            r"^\s*Class:\s+ELF64\s*$",r"^\s*Data:.*little endian",r"^\s*Type:\s+DYN ",
            r"^\s*Machine:\s+Advanced Micro Devices X86-64\s*$"]):
        raise ValueError("not the pinned Linux x86_64 shared-library format")
    versions=run("readelf","--version-info",str(path),env=env)
    required={tuple(map(int,v.split("."))) for v in re.findall(r"GLIBC_([0-9]+\.[0-9]+(?:\.[0-9]+)?)",versions)}
    if not required or max(required)>GLIBC:
        raise ValueError("desktop ABI exceeds the Ubuntu 24.04 GLIBC floor")
    exports=run("nm","-D","--defined-only","--format=posix",str(path),env=env).splitlines()
    if [line.split()[0] for line in exports] != ["nsh_desktop_embed_query_v1"]:
        raise ValueError("unexpected dynamic export")
    dynamic=run("readelf","-dW",str(path),env=env)
    if "(RPATH)" in dynamic or "(RUNPATH)" in dynamic:
        raise ValueError("candidate binary embeds a nonportable library search path")
    return {"machine":"x86-64","elfClass":64,"maxGlibc":".".join(map(str,max(required))),
            "exports":["nsh_desktop_embed_query_v1"]}


def exact_entry(zipper, name, maximum):
    info=zipper.getinfo(name)
    if not 0<info.file_size<=maximum or not stat.S_ISREG(info.external_attr>>16):
        raise ValueError(f"wrong archive object type/size: {name}")
    return info


def put(zipper, name, src, executable=False):
    info=zipfile.ZipInfo(name,date_time=(2000,1,1,0,0,0))
    info.create_system=3
    info.external_attr=(stat.S_IFREG | (0o500 if executable else 0o400))<<16
    info.compress_type=zipfile.ZIP_DEFLATED
    if isinstance(src,bytes):
        zipper.writestr(info,src)
    else:
        import shutil
        with Path(src).open("rb") as data,zipper.open(info,"w") as out:
            shutil.copyfileobj(data,out)


def acknowledged_notices(cache):
    """Extract exactly the shared audited published attribution inputs, not app or owner data."""
    canonical = {}
    for crate, expected_archive in ESCAPE_PACKAGES.items():
        archives = sorted(cache.glob(f"*/{crate}.crate"))
        if not archives:
            raise ValueError(f"missing exact registry notice source: {crate}")
        for path in archives:
            if not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size <= 4 * 1024**2:
                raise ValueError(f"invalid cached registry archive: {crate}")
            # Use the same immutable read bytes for digest and notice parsing.
            with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as handle:
                archive = handle.read(4 * 1024**2 + 1)
            if hashlib.sha256(archive).hexdigest() != expected_archive:
                raise ValueError(f"wrong pinned registry archive: {crate}")
            import io
            with tarfile.open(fileobj=io.BytesIO(archive),mode="r:gz") as packed:
                members = packed.getmembers()
                for title, expected_file in NOTICE_ROOTS.items():
                    exact = [m for m in members if m.name == f"{crate}/{title}"]
                    if len(exact)!=1 or not exact[0].isfile() or not 0<exact[0].size<=16_384:
                        raise ValueError(f"missing or ambiguous attribution: {crate}/{title}")
                    payload = packed.extractfile(exact[0]).read(16_385)
                    if len(payload)!=exact[0].size or hashlib.sha256(payload).hexdigest()!=expected_file:
                        raise ValueError(f"attribution mismatch: {crate}/{title}")
                    previous = canonical.setdefault(f"licenses/escape-simd/{title}",payload)
                    if previous!=payload:
                        raise ValueError("shared notice payloads differ between exact archives")
    return canonical
