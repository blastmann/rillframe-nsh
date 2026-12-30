"""Read-only exact observed Linux CRT package provenance; never builds or authorizes release."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import time

from android_0111_root_link_witness import Held, need, pack, sha
from linux_0111_driver_discovery import identity, query

MATERIAL = "87291acfa42974ec8fdfe0d7341593100fa4f8972ee619767dd51c8e2baf0609"
RUN = 52742764379
IMAGE = "20261129.29.1"
DPKG = Path("/usr/bin/dpkg-query")
DPKG_SHA = "cc2a19017c37132e4ad46c1fbddea6472262d0a62a0b8585c383706c20005ea1"
PINS = {
    "/usr/lib/gcc/x86_64-linux-gnu/13/crtbeginS.o": (2752, "667ff5f1edc931d44d1f2bb44d313907aa274bcc207c0beff71a398335f0d29f"),
    "/usr/lib/gcc/x86_64-linux-gnu/13/crtendS.o": (1168, "9c8b2caad195193301ef072895dc89bea1d23371d4c19accd821debe27773063"),
    "/usr/lib/x86_64-linux-gnu/Scrt1.o": (1656, "9438d15c4bac893a0e3aad2c2c86ccbceb59d5872bd07101949f237ee1c92a8b"),
    "/usr/lib/x86_64-linux-gnu/crti.o": (1192, "077ccb6c68db1794da3ee262c4a16a3c6f8e902845dd0829110ad4b7065e5aa3"),
    "/usr/lib/x86_64-linux-gnu/crtn.o": (760, "a2266079f95b84ccc2162ebbf279bcd78858a748aa1882e0bdb912316c76a58f"),
}
FALSE_FLAGS = ("ANDROID_ONLY", "ROOT_CODEGEN", "RESOLVER_ONLY", "FROZEN_LOCK", "ROOT_SCOPE",
               "LINUX_DRIVER_ONLY", "LINUX_EFFECTIVE_ONLY", "PREPARE_LINUX_TRACE_RUST",
               "BUILD_LINUX_FROZEN_CLI_ONLY", "OBSERVE_ANDROID_RELINK")
NAME = r"[a-z0-9][a-z0-9+.-]{0,127}"
BINARY = NAME + r"(?::amd64)?"
VERSION = r"[A-Za-z0-9.+:~_-]{1,128}"
NOTICE_CAP = 2 << 20

def gate(env, system, machine):
    expected = {"GITHUB_ACTIONS":"true", "RUNNER_ENVIRONMENT":"github-hosted",
                "GITHUB_REPOSITORY":"blastmann/rillframe-nsh", "GITHUB_REF":"refs/heads/dot/android-0111-release-graph",
                "GITHUB_EVENT_NAME":"workflow_dispatch", "GITHUB_RUN_ATTEMPT":"1",
                "CANDIDATE":"true", "LINUX_CRT_ONLY":"true", "ImageOS":"ubuntu24", "ImageVersion":IMAGE}
    expected.update({key:"false" for key in FALSE_FLAGS})
    need(system=="Linux" and machine=="x86_64" and all(env.get(k)==v for k,v in expected.items()),"CRT_ADMISSION")
    need(all(re.fullmatch(r"[0-9a-f]{40}",env.get(k,"")) for k in ("EXPECTED_HEAD","EXPECTED_TREE"))
         and env.get("GITHUB_SHA")==env["EXPECTED_HEAD"] and re.fullmatch(r"[1-9][0-9]{1,19}",env.get("GITHUB_RUN_ID","")),
         "CRT_RUN_IDENTITY")

def owner_line(raw, path):
    m=re.fullmatch(("("+BINARY+r"): "+re.escape(path)+chr(10)).encode("ascii"),raw)
    need(m is not None,"CRT_OWNER_QUERY")
    return m[1].decode("ascii")

def package_line(raw, owner):
    pattern=(f"({BINARY})\t({VERSION})\t({NAME})\t({VERSION})\t(amd64)\t(install ok installed)\n")
    m=re.fullmatch(pattern.encode("ascii"),raw)
    need(m is not None,"CRT_PACKAGE_QUERY")
    name,version,source,source_version,arch,status=[x.decode("ascii") for x in m.groups()]
    need(name==owner,"CRT_PACKAGE_OWNER")
    return {"binaryPackage":name,"version":version,"sourcePackage":source,"sourceVersion":source_version,
            "architecture":arch,"status":status}

def md5_record(raw, path, data):
    # Match exactly one package database record for the original canonical path.
    need(0<len(raw)<=NOTICE_CAP and path in PINS,"CRT_PACKAGE_MANIFEST")
    pattern=rb"([0-9a-f]{32})  "+re.escape(path.removeprefix("/").encode("ascii"))
    matches=[m[1].decode("ascii") for line in raw.splitlines() if (m:=re.fullmatch(pattern,line))]
    need(len(matches)==1 and matches[0]==hashlib.md5(data,usedforsecurity=False).hexdigest(),"CRT_PACKAGE_MD5")
    return matches[0]

def root_readonly(held):
    st=os.fstat(held.file.fileno())
    need(st.st_uid==0 and not st.st_mode & (stat.S_IWGRP|stat.S_IWOTH),"CRT_FILE_MODE")
    held.recheck()

def exact_object(stack, path):
    size,digest=PINS[path];p=Path(path)
    need(p.resolve(strict=True)==p,"CRT_PATH")
    h=Held(stack,p,8192);root_readonly(h)
    need(h.size==size and h.digest==digest,"CRT_PRIOR_HASH")
    b=h.read();need(len(b)>=64 and b[:6]==bytes.fromhex("7f454c460201") and struct.unpack_from("<HH",b,16)==(1,62),"CRT_ELF")
    return h,b

def observe(env):
    gate(env,platform.system(),platform.machine())
    deadline=time.monotonic()+45
    rows=[];notices={}; all_held=[]; aliases=[]
    with contextlib.ExitStack() as stack:
        tool,dpkg=identity(stack,DPKG,(DPKG,),exact=True);root_readonly(dpkg)
        need(dpkg.size==137792 and dpkg.digest==DPKG_SHA,"CRT_DPKG_PIN")
        all_held.append(dpkg)
        objects={p:exact_object(stack,p) for p in PINS}
        all_held.extend(h for h,_ in objects.values())
        need(len({h.key for h,_ in objects.values()})==5,"CRT_PHYSICAL_ALIAS")
        packages={}
        for path,(h,b) in objects.items():
            own,own_query=query(DPKG,["-S",path],dpkg,deadline);owner=owner_line(own,path)
            if owner not in packages:
                fmt=r"-f=${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\t${Architecture}\t${Status}\n"
                raw,pq=query(DPKG,["-W",fmt,owner],dpkg,deadline);pkg=package_line(raw,owner)
                mdpath=Path("/var/lib/dpkg/info")/(owner+".md5sums")
                need(mdpath.resolve(strict=True)==mdpath,"CRT_MD5_PATH")
                md=Held(stack,mdpath,NOTICE_CAP);root_readonly(md)
                alias=Path("/usr/share/doc")/owner.split(":")[0]/"copyright"
                real=alias.resolve(strict=True)
                need(real.is_relative_to(Path("/usr/share/doc")) and real.name=="copyright" and
                     re.fullmatch(NAME,real.parent.name) is not None and real.parent.parent==Path("/usr/share/doc"),"CRT_NOTICE_PATH")
                notice=Held(stack,real,NOTICE_CAP);root_readonly(notice)
                notices[notice.digest]=notice.read()
                all_held.extend((md,notice));aliases.append((alias,real))
                packages[owner]=(pkg,pq,md,notice,real.parent.name)
            pkg,pq,md,notice,doc_owner=packages[owner]
            match=md5_record(md.read(),path,b)
            rows.append({"path":path,"bytes":h.size,"sha256":h.digest,"physical":{"device":h.key[0],"inode":h.key[1]},
                         "package":pkg,"ownerQuery":own_query,"packageQuery":pq,"packageManifestSha256":md.digest,
                         "packageObjectMd5":match,"copyrightDocPackage":doc_owner,
                         "copyrightSha256":notice.digest,"copyrightBytes":notice.size})
        for h in all_held:root_readonly(h)
        need(all(alias.resolve(strict=True)==real for alias,real in aliases),"CRT_NOTICE_CHANGED")
        need(time.monotonic()<deadline,"CRT_DEADLINE")
    result={"schema":1,"scope":"LINUX_CRT_EXACT_PACKAGE_PROVENANCE_ONLY","priorRun":RUN,"priorMaterialSha256":MATERIAL,
            "run":int(env["GITHUB_RUN_ID"]),"attempt":1,"recipe":env["EXPECTED_HEAD"],"tree":env["EXPECTED_TREE"],
            "image":IMAGE,"tool":tool,"rows":rows,"noticeObjects":{k:len(v) for k,v in sorted(notices.items())},
            "allFiveByteIdentical":True,"allPackageFileMd5Matched":True,"heldPreAndPost":True,
            "compilerBuildInvoked":False,"relink":False,"rightsApproved":False,"releaseAuthorized":False,"defaultAuthorized":False}
    need(len(pack(result))<=32768,"CRT_RECEIPT_CAP")
    return result,notices

def main():
    try:
        env=os.environ; result,notices=observe(env)
        parent=Path(env["RUNNER_TEMP"])
        need(parent.is_absolute() and parent.resolve(strict=True)==parent and parent.is_dir(),"CRT_OUTPUT_PARENT")
        out=parent/"nsh-0111-linux-crt-provenance"
        out.mkdir(mode=0o700)
        for name,raw in notices.items():
            with (out/(name+".txt")).open("xb") as f:f.write(raw)
        with (out/"receipt.json").open("xb") as f:f.write(pack(result))
        print("LINUX_CRT_EXACT_PACKAGE_PROVENANCE_OBSERVED_RELEASE_BLOCKED")
    except Exception:
        # No arbitrary exception text, paths or host metadata.
        print("LINUX_CRT_PROVENANCE_NONPASS")
        raise SystemExit(1) from None

if __name__=="__main__":main()
