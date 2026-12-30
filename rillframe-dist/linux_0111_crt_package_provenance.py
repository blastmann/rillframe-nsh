"""Read-only exact observed Linux CRT package provenance; never builds or authorizes release."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
import stat
import struct
import subprocess
import time

from android_0111_root_link_witness import Held, need, pack, sha, identity as stat_identity
from linux_0111_driver_discovery import identity, CAP, ENV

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
CRT_QUERY_SECONDS = 15
CRT_WALL_SECONDS = 90
PACKAGE_FORMAT = '-f=${binary:Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\t${Architecture}\\t${Status}\\n'

STAGES = frozenset(("gate","dpkg-identity","object-identity","object-alias","owner-query","owner-parse",
                    "package-query","package-parse","package-manifest","copyright","object-md5",
                    "final-held","receipt","output"))
OBJECT_TOKENS = {path:("gcc-" if "/gcc/" in path else "glibc-")+Path(path).name for path in PINS}
REASONS = frozenset(("CRT_ADMISSION","CRT_RUN_IDENTITY","CRT_OWNER_QUERY","CRT_PACKAGE_QUERY",
    "CRT_PACKAGE_OWNER","CRT_PACKAGE_MANIFEST","CRT_PACKAGE_MD5","CRT_FILE_MODE","CRT_PATH",
    "CRT_PRIOR_SIZE","CRT_PRIOR_HASH","CRT_ELF","CRT_DPKG_SIZE","CRT_DPKG_HASH","CRT_PHYSICAL_ALIAS","CRT_DIAGNOSTIC_STAGE","CRT_QUERY_ARGS","CRT_PROVENANCE_ROWS",
    "CRT_MD5_PATH","CRT_NOTICE_PATH","CRT_NOTICE_CHANGED","CRT_DEADLINE","CRT_RECEIPT_CAP","CRT_OUTPUT_PARENT",
    "DRIVER_PIN","INPUT_CHANGED","INPUT_FILE","NONCANONICAL_PATH","LINUX_DRIVER_LEXICAL","LINUX_DRIVER_PATH_SCOPE",
    "LINUX_DRIVER_EXEC_MODE","LINUX_DRIVER_ELF","LINUX_DRIVER_CHANGED","LINUX_DRIVER_TIMEOUT",
    "LINUX_DRIVER_STREAM_CAP","LINUX_DRIVER_QUERY_EXIT","LINUX_DRIVER_QUERY_STDERR","LINUX_DRIVER_QUERY_EMPTY"))

class Progress:
    def __init__(self):
        self.set("gate")
    def set(self,stage,path=None):
        need(stage in STAGES and (path is None or path in OBJECT_TOKENS),"CRT_DIAGNOSTIC_STAGE")
        self.stage=stage;self.object=OBJECT_TOKENS[path] if path is not None else "NONE"

def failure_label(exc,progress):
    if isinstance(exc,OSError):
        errno=exc.errno
        reason="OS_ERROR errno="+(str(errno) if type(errno) is int and 0<=errno<=4095 else "UNKNOWN")
    elif isinstance(exc,subprocess.TimeoutExpired):
        reason="SUBPROCESS_TIMEOUT"
    elif isinstance(exc,subprocess.SubprocessError):
        reason="SUBPROCESS_ERROR"
    elif isinstance(exc,UnicodeError):
        reason="DECODE_ERROR"
    elif isinstance(exc,ValueError) and len(exc.args)==1 and type(exc.args[0]) is str and exc.args[0] in REASONS:
        reason=exc.args[0]
    else:
        reason="UNCLASSIFIED"
    return "LINUX_CRT_PROVENANCE_NONPASS stage="+progress.stage+" object="+progress.object+" reason="+reason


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
    need(h.size==size,"CRT_PRIOR_SIZE")
    need(h.digest==digest,"CRT_PRIOR_HASH")
    b=h.read();need(len(b)>=64 and b[:6]==bytes.fromhex("7f454c460201") and struct.unpack_from("<HH",b,16)==(1,62),"CRT_ELF")
    return h,b

def crt_query(args, held, deadline):
    # Exact CRT-only invocation vocabulary; retain the existing owned pipe
    # bounds and timeout cleanup, but permit the observed slow dpkg query.
    need((len(args)==2 and args[0]=="-S" and args[1] in PINS)
         or (len(args)==3 and args[0]=="-W" and args[1]==PACKAGE_FORMAT
             and re.fullmatch(BINARY,args[2]) is not None),"CRT_QUERY_ARGS")
    path=DPKG
    held.recheck();need(path.resolve(strict=True)==held.path,"LINUX_DRIVER_CHANGED")
    limit=min(deadline,time.monotonic()+CRT_QUERY_SECONDS)
    need(limit>time.monotonic(),"LINUX_DRIVER_TIMEOUT")
    with subprocess.Popen([str(path),*args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          cwd="/",env=ENV,shell=False,start_new_session=True) as proc:
        result={"stdout":bytearray(),"stderr":bytearray()}
        try:
            with selectors.DefaultSelector() as s:
                for key,stream in (("stdout",proc.stdout),("stderr",proc.stderr)):s.register(stream,selectors.EVENT_READ,key)
                while s.get_map():
                    remaining=limit-time.monotonic()
                    need(remaining>0,"LINUX_DRIVER_TIMEOUT")
                    for key,_ in s.select(remaining):
                        b=os.read(key.fileobj.fileno(),4096)
                        if not b:s.unregister(key.fileobj);continue
                        result[key.data].extend(b)
                        need(len(result[key.data])<=CAP,"LINUX_DRIVER_STREAM_CAP")
            need(proc.wait(timeout=max(0.001,limit-time.monotonic()))==0,"LINUX_DRIVER_QUERY_EXIT")
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=2)
    held.recheck();need(path.resolve(strict=True)==held.path and not result["stderr"],"LINUX_DRIVER_QUERY_STDERR")
    out=bytes(result["stdout"]);need(0<len(out)<=CAP,"LINUX_DRIVER_QUERY_EMPTY")
    return out,{"bytes":len(out),"sha256":sha(out)}

def notice_mode(st):
    # Only bounded mode categories; never emit an arbitrary uid, path or text.
    return {"uidRoot":st.st_uid==0,"groupWritable":bool(st.st_mode & stat.S_IWGRP),
            "otherWritable":bool(st.st_mode & stat.S_IWOTH)}

def notice_allowed(mode):
    return mode["uidRoot"] and not mode["groupWritable"] and not mode["otherWritable"]

class NoticeHeld:
    # Notice-specific descriptor: enforce mode and identity before any read;
    # the generic Held constructor is deliberately not used here.
    def __init__(self,path,file,opened):
        self.path=path;self.file=file;self.key=stat_identity(opened);self.size=opened.st_size
        self.digest=sha(self._read_checked())
        self.recheck()
    def _check(self):
        current=os.fstat(self.file.fileno())
        named=self.path.stat()
        need(self.path.resolve(strict=True)==self.path and stat.S_ISREG(current.st_mode)
             and stat.S_ISREG(named.st_mode) and stat_identity(current)==stat_identity(named)==self.key,
             "CRT_NOTICE_CHANGED")
        need(notice_allowed(notice_mode(current)) and notice_allowed(notice_mode(named)),"CRT_FILE_MODE")
    def _read_checked(self):
        self._check()
        self.file.seek(0);raw=self.file.read(self.size+1);self.file.seek(0)
        self._check()
        need(len(raw)==self.size,"CRT_NOTICE_CHANGED")
        return raw
    def read(self):
        raw=self._read_checked()
        need(sha(raw)==self.digest,"CRT_NOTICE_CHANGED")
        return raw
    def recheck(self):
        self.read()

def observe_notice(stack,owner):
    alias=Path("/usr/share/doc")/owner.split(":")[0]/"copyright"
    real=alias.resolve(strict=True)
    need(real.is_relative_to(Path("/usr/share/doc")) and real.name=="copyright" and
         re.fullmatch(NAME,real.parent.name) is not None and real.parent.parent==Path("/usr/share/doc"),"CRT_NOTICE_PATH")
    initial=real.stat()
    need(stat.S_ISREG(initial.st_mode),"INPUT_FILE")
    mode=notice_mode(initial)
    if not notice_allowed(mode):
        return {"noticeObserved":False,"mode":mode},None,None
    # Open only the canonical ordinary file. A changed uid/mode is reported
    # without fdopen, hashing or reading even if the initial stat was good.
    fd=os.open(real,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        opened=os.fstat(fd)
        need(stat.S_ISREG(opened.st_mode) and 0<opened.st_size<=NOTICE_CAP
             and (opened.st_dev,opened.st_ino)==(initial.st_dev,initial.st_ino),"CRT_NOTICE_CHANGED")
        mode=notice_mode(opened)
        if not notice_allowed(mode):
            return {"noticeObserved":False,"mode":mode},None,None
        need(stat_identity(opened)==stat_identity(initial) and real.resolve(strict=True)==real,
             "CRT_NOTICE_CHANGED")
        file=os.fdopen(fd,"rb")
        fd=None
        file=stack.enter_context(file)
        notice=NoticeHeld(real,file,opened)
        root_readonly(notice)
        return {"noticeObserved":True,"mode":mode,"copyrightDocPackage":real.parent.name,
                "copyrightSha256":notice.digest,"copyrightBytes":notice.size},notice,(alias,real)
    finally:
        if fd is not None:os.close(fd)

def observe(env,progress=None):
    progress=progress or Progress()
    progress.set("gate")
    gate(env,platform.system(),platform.machine())
    deadline=time.monotonic()+CRT_WALL_SECONDS
    rows=[];notices={}; all_held=[]; aliases=[]; notice_observations={}
    with contextlib.ExitStack() as stack:
        progress.set("dpkg-identity")
        tool,dpkg=identity(stack,DPKG,(DPKG,),exact=True);root_readonly(dpkg)
        need(dpkg.size==137792,"CRT_DPKG_SIZE")
        need(dpkg.digest==DPKG_SHA,"CRT_DPKG_HASH")
        all_held.append(dpkg)
        objects={}
        for p in PINS:
            progress.set("object-identity",p)
            objects[p]=exact_object(stack,p)
        all_held.extend(h for h,_ in objects.values())
        progress.set("object-alias")
        need(len({h.key for h,_ in objects.values()})==5,"CRT_PHYSICAL_ALIAS")
        packages={}
        for path,(h,b) in objects.items():
            progress.set("owner-query",path)
            own,own_query=crt_query(["-S",path],dpkg,deadline)
            progress.set("owner-parse",path);owner=owner_line(own,path)
            if owner not in packages:
                progress.set("package-query",path)
                raw,pq=crt_query(["-W",PACKAGE_FORMAT,owner],dpkg,deadline)
                progress.set("package-parse",path);pkg=package_line(raw,owner)
                progress.set("package-manifest",path)
                mdpath=Path("/var/lib/dpkg/info")/(owner+".md5sums")
                need(mdpath.resolve(strict=True)==mdpath,"CRT_MD5_PATH")
                md=Held(stack,mdpath,NOTICE_CAP);root_readonly(md)
                all_held.append(md)
                packages[owner]=(pkg,pq,md,path)
            pkg,pq,md,_=packages[owner]
            progress.set("object-md5",path)
            match=md5_record(md.read(),path,b)
            rows.append({"path":path,"bytes":h.size,"sha256":h.digest,"physical":{"device":h.key[0],"inode":h.key[1]},
                         "package":pkg,"ownerQuery":own_query,"packageQuery":pq,"packageManifestSha256":md.digest,
                         "packageObjectMd5":match})
        # Complete all five exact package provenance rows and recheck held
        # inputs before looking at any local documentation.
        progress.set("final-held")
        need(len(rows)==5 and {r["path"] for r in rows}==set(PINS),"CRT_PROVENANCE_ROWS")
        for h in all_held:root_readonly(h)
        need(time.monotonic()<deadline,"CRT_DEADLINE")
        for owner,(_,_,_,first_path) in packages.items():
            progress.set("copyright",first_path)
            observed,notice,alias=observe_notice(stack,owner)
            notice_observations[owner]=observed
            if observed["noticeObserved"]:
                notices[notice.digest]=notice.read()
                all_held.append(notice);aliases.append(alias)
        progress.set("final-held")
        for h in all_held:root_readonly(h)
        need(all(alias.resolve(strict=True)==real for alias,real in aliases),"CRT_NOTICE_CHANGED")
        need(time.monotonic()<deadline,"CRT_DEADLINE")
    progress.set("receipt")
    result={"schema":2,"scope":"LINUX_CRT_EXACT_PACKAGE_PROVENANCE_ONLY","priorRun":RUN,"priorMaterialSha256":MATERIAL,
            "run":int(env["GITHUB_RUN_ID"]),"attempt":1,"recipe":env["EXPECTED_HEAD"],"tree":env["EXPECTED_TREE"],
            "image":IMAGE,"tool":tool,"rows":rows,"localNoticeObservations":notice_observations,
            "noticeObjects":{k:len(v) for k,v in sorted(notices.items())},
            "allLocalNoticesObserved":all(r["noticeObserved"] for r in notice_observations.values()),
            "provenanceCandidate":True,"officialSourceArchiveAndNoticeVerified":False,
            "allFiveByteIdentical":True,"allPackageFileMd5Matched":True,"heldPreAndPost":True,
            "compilerBuildInvoked":False,"relink":False,"rightsApproved":False,"releaseAuthorized":False,"defaultAuthorized":False}
    need(len(pack(result))<=32768,"CRT_RECEIPT_CAP")
    return result,notices

def main():
    progress=Progress()
    try:
        env=os.environ; result,notices=observe(env,progress)
        progress.set("output")
        parent=Path(env["RUNNER_TEMP"])
        need(parent.is_absolute() and parent.resolve(strict=True)==parent and parent.is_dir(),"CRT_OUTPUT_PARENT")
        out=parent/"nsh-0111-linux-crt-provenance"
        out.mkdir(mode=0o700)
        for name,raw in notices.items():
            with (out/(name+".txt")).open("xb") as f:f.write(raw)
        with (out/"receipt.json").open("xb") as f:f.write(pack(result))
        print("LINUX_CRT_EXACT_PACKAGE_PROVENANCE_OBSERVED_RELEASE_BLOCKED" if result["allLocalNoticesObserved"]
              else "LINUX_CRT_EXACT_PACKAGE_PROVENANCE_CANDIDATE_LOCAL_NOTICE_UNVERIFIED_RELEASE_BLOCKED")
    except Exception as exc:
        # No arbitrary exception text, paths or host metadata.
        print(failure_label(exc,progress))
        raise SystemExit(1) from None

if __name__=="__main__":main()
