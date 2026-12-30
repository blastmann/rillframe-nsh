"""Read-only explicit GNU driver discovery. Never compiles or authorizes a release."""
import contextlib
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

from android_0111_root_link_witness import Held, actual_driver_pin, pack, sha, need

TARGET = "x86_64-unknown-linux-gnu"
ENV = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin"}
CAP = 8192
RUST = Path("/home/runner/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/bin/rustc")
FLAGS = ("CANDIDATE", "ANDROID_ONLY", "ROOT_CODEGEN", "RESOLVER_ONLY", "FROZEN_LOCK", "ROOT_SCOPE", "LINUX_DRIVER_ONLY")


# Explicit finite diagnostics; never print arbitrary exception messages, paths or env.
STAGES = frozenset(('gate', 'cc-identity', 'gcc-identity', 'cc-gcc-alias', 'ld-identity', 'ld-alias', 'dpkg-identity', 'cc-version', 'cc-target', 'cc-full-version', 'gcc-version', 'gcc-target', 'gcc-full-version', 'cc-package', 'collect2-query', 'collect2-identity', 'collect2-package', 'ld-query', 'ld-resolution', 'ld-version', 'ld-package', 'rustc-presence', 'rustc-version', 'final-identities', 'receipt'))
REASONS = frozenset(('DRIVER_PIN', 'INPUT_CHANGED', 'INPUT_FILE', 'LINUX_DRIVER_ADMISSION', 'LINUX_DRIVER_ALIAS_MISMATCH', 'LINUX_DRIVER_CHANGED', 'LINUX_DRIVER_COLLECT2', 'LINUX_DRIVER_DIAGNOSTIC_STAGE', 'LINUX_DRIVER_DISCOVERY_NONPASS', 'LINUX_DRIVER_ELF', 'LINUX_DRIVER_EXEC_MODE', 'LINUX_DRIVER_FINAL_IDENTITY', 'LINUX_DRIVER_FULL_VERSION', 'LINUX_DRIVER_LD_ALIAS', 'LINUX_DRIVER_LD_REPORT', 'LINUX_DRIVER_LEXICAL', 'LINUX_DRIVER_LINKER_MISMATCH', 'LINUX_DRIVER_ONLY', 'LINUX_DRIVER_PACKAGE_ID', 'LINUX_DRIVER_PACKAGE_OWNER', 'LINUX_DRIVER_PACKAGE_PATH', 'LINUX_DRIVER_PACKAGE_VERSION', 'LINUX_DRIVER_PATH_SCOPE', 'LINUX_DRIVER_QUERY_EMPTY', 'LINUX_DRIVER_QUERY_EXIT', 'LINUX_DRIVER_QUERY_STDERR', 'LINUX_DRIVER_RECEIPT_CAP', 'LINUX_DRIVER_RUN_IDENTITY', 'LINUX_DRIVER_RUSTC_ID', 'LINUX_DRIVER_STREAM_CAP', 'LINUX_DRIVER_TARGET', 'LINUX_DRIVER_TIMEOUT', 'LINUX_DRIVER_VERSION', 'LINUX_DRIVER_VERSION_MISMATCH', 'NONCANONICAL_PATH'))

# GCC -print-prog-name searches for a program, not necessarily a canonical
# absolute path. Classify raw bytes without resolving, opening or printing
# any rejected path; the original exact collect2 predicate remains unchanged.
def collect2_shape(raw):
    need(type(raw) is bytes and 0<len(raw)<=CAP,"LINUX_DRIVER_COLLECT2")
    ending="CRLF" if raw.endswith(b"\r\n") else "LF" if raw.endswith(b"\n") else "NONE"
    body=raw[:-2] if ending=="CRLF" else raw[:-1] if ending=="LF" else raw
    ascii_path=bool(re.fullmatch(rb"[A-Za-z0-9_./+-]+",body))
    form="INVALID"
    if ascii_path:form="ABSOLUTE" if body.startswith(b"/") else "BARE" if b"/" not in body else "RELATIVE"
    prefix="OTHER"
    version="NOT_APPLICABLE"
    known=b"/usr/lib/gcc/x86_64-linux-gnu/"
    if body.startswith(known):
        prefix="GCC_TARGET"
        parts=body[len(known):].split(b"/")
        if len(parts)==2:
            version="INTEGER" if re.fullmatch(rb"[0-9]+",parts[0]) else "DOTTED" if re.fullmatch(rb"[0-9]+(?:\.[0-9]+)+",parts[0]) else "OTHER"
        else:version="NESTED"
    elif body.startswith(b"/usr/lib/gcc/"):prefix="GCC_OTHER"
    elif body.startswith(b"/usr/bin/"):prefix="USR_BIN"
    elif body.startswith(b"/usr/libexec/gcc/"):prefix="GCC_LIBEXEC"
    elif body==b"collect2":prefix="BARE_COLLECT2"
    return {"bytes":len(raw),"sha256":sha(raw),"ending":ending,"form":form,"prefix":prefix,
            "version":version,"basenameCollect2":body.rsplit(b"/",1)[-1]==b"collect2",
            "dotSegments":any(x in (b".",b"..") for x in body.split(b"/")),
            "duplicateSlash":b"//" in body,"internalLineBreak":b"\n" in body or b"\r" in body}

def bounded_shape(shape):
    fields={"ending":{"CRLF","LF","NONE"},"form":{"INVALID","ABSOLUTE","BARE","RELATIVE"},
            "prefix":{"OTHER","GCC_TARGET","GCC_OTHER","USR_BIN","GCC_LIBEXEC","BARE_COLLECT2"},
            "version":{"NOT_APPLICABLE","INTEGER","DOTTED","OTHER","NESTED"}}
    flags={"basenameCollect2","dotSegments","duplicateSlash","internalLineBreak"}
    need(type(shape) is dict and set(shape)==set(fields)|flags|{"bytes","sha256"}
         and type(shape["bytes"]) is int and 0<shape["bytes"]<=CAP
         and type(shape["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}",shape["sha256"]) is not None
         and all(type(shape[k]) is str and shape[k] in v for k,v in fields.items())
         and all(type(shape[k]) is bool for k in flags),"LINUX_DRIVER_DIAGNOSTIC_STAGE")
    return pack(shape).decode("ascii").strip()

def failure_label(exc,stage,shape=None):
    need(stage in STAGES,"LINUX_DRIVER_DIAGNOSTIC_STAGE")
    if isinstance(exc,OSError):
        n=exc.errno
        return "LINUX_DRIVER_DISCOVERY_NONPASS stage="+stage+" reason=OS_ERROR errno="+(str(n) if type(n) is int and 0<=n<=4095 else "UNKNOWN")
    if isinstance(exc,UnicodeError):reason="DECODE_ERROR"
    elif isinstance(exc,subprocess.TimeoutExpired):reason="SUBPROCESS_TIMEOUT"
    elif isinstance(exc,subprocess.SubprocessError):reason="SUBPROCESS_ERROR"
    elif isinstance(exc,ValueError) and len(exc.args)==1 and type(exc.args[0]) is str and exc.args[0] in REASONS:reason=exc.args[0]
    else:reason="UNCLASSIFIED"
    result="LINUX_DRIVER_DISCOVERY_NONPASS stage="+stage+" reason="+reason
    if stage=="collect2-query" and reason=="LINUX_DRIVER_COLLECT2" and shape is not None:result+=" shape="+bounded_shape(shape)
    return result

def gate(env, machine, sysname):
    need(sysname == "Linux" and machine == "x86_64" and all(env.get(k)==v for k,v in {
        "GITHUB_ACTIONS":"true", "RUNNER_ENVIRONMENT":"github-hosted",
        "GITHUB_REPOSITORY":"blastmann/rillframe-nsh", "GITHUB_REF":"refs/heads/dot/android-0111-release-graph",
        "GITHUB_EVENT_NAME":"workflow_dispatch", "GITHUB_RUN_ATTEMPT":"1",
        "EXPECTED_HEAD":env.get("GITHUB_SHA"), "CANDIDATE":"true", "ANDROID_ONLY":"false",
        "ROOT_CODEGEN":"false","RESOLVER_ONLY":"false","FROZEN_LOCK":"false","ROOT_SCOPE":"false","LINUX_DRIVER_ONLY":"true",
    }.items()),"LINUX_DRIVER_ADMISSION")
    need(all(re.fullmatch(r"[0-9a-f]{40}",env.get(k,"")) for k in ("EXPECTED_HEAD","EXPECTED_TREE"))
         and re.fullmatch(r"[1-9][0-9]{1,19}",env.get("GITHUB_RUN_ID",""))
         and env.get("ImageOS") == "ubuntu24"
         and re.fullmatch(r"[0-9]{8}\.[0-9]{1,4}\.[0-9]{1,4}",env.get("ImageVersion","")),
         "LINUX_DRIVER_RUN_IDENTITY")

def ordinary(path, allowed):
    need(path.is_absolute() and str(path).startswith("/") and not any(x in ("..",".") for x in path.parts),
         "LINUX_DRIVER_LEXICAL")
    real=path.resolve(strict=True)
    need(any(real.is_relative_to(p) for p in allowed),"LINUX_DRIVER_PATH_SCOPE")
    return real

def identity(stack,path,allowed,*,exact=False):
    real=ordinary(path,allowed)
    need(not exact or real==path,"LINUX_DRIVER_PATH_SCOPE")
    held=Held(stack,real,256<<20)
    st=real.stat()
    need(st.st_mode & 0o111 and not st.st_mode & (stat.S_ISUID|stat.S_ISGID),"LINUX_DRIVER_EXEC_MODE")
    head=held.file.read(64);held.file.seek(0)
    need(len(head)>=64 and head[:6]==b"\x7fELF\x02\x01" and struct.unpack_from("<HH",head,16)[0] in (2,3)
         and struct.unpack_from("<H",head,18)[0]==62,"LINUX_DRIVER_ELF")
    return {"path":str(path),"resolved":str(real),"pin":actual_driver_pin(path,held)},held

def query(path, args, held, deadline):
    # Only fixed callsites below; bounded live pipe reads, no shell or file output.
    held.recheck();need(path.resolve(strict=True)==held.path,"LINUX_DRIVER_CHANGED")
    limit=min(deadline,time.monotonic()+3)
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

def single(data, pattern, label):
    text=data.decode("ascii","strict")
    need(text.endswith("\n") and "\n" not in text[:-1] and re.fullmatch(pattern,text[:-1]) is not None,label)
    return text[:-1]

def version(data, pattern):
    first=data.splitlines()[0].decode("ascii","strict")
    need(len(first)<=200 and re.fullmatch(pattern,first) is not None,"LINUX_DRIVER_VERSION")
    return first

def source_package(queryfn, path):
    s,sp=queryfn(["-S",path])
    line=single(s,r"[a-z0-9][a-z0-9+.:~-]{0,127}: /[A-Za-z0-9_./+-]+","LINUX_DRIVER_PACKAGE_OWNER")
    owner,actual=line.split(": ",1);need(actual==path,"LINUX_DRIVER_PACKAGE_PATH")
    t,tp=queryfn(["-W","-f=${binary:Package}\t${Version}\n",owner])
    exact=single(t,r"[a-z0-9][a-z0-9+.:~-]{0,127}\t[A-Za-z0-9.+:~_-]{1,128}","LINUX_DRIVER_PACKAGE_VERSION")
    name,v=exact.split("\t");need(name==owner or name.split(":")[0]==owner.split(":")[0],"LINUX_DRIVER_PACKAGE_ID")
    return {"name":name,"version":v,"ownerQuery":sp,"versionQuery":tp}

def linker_resolution(raw,ld):
    if raw=="ld":return "GNU_DEFAULT_LINKER_CANDIDATE_ONLY"
    need(raw.startswith("/") and Path(raw).resolve(strict=True)==ld,"LINUX_DRIVER_LINKER_MISMATCH")
    return "GNU_REPORTED_LINKER_CANDIDATE_ONLY"


OBSERVED_COLLECT2_LIBEXEC = "/usr/libexec/gcc/x86_64-linux-gnu/13/collect2"
OBSERVED_COLLECT2_LIBEXEC_SHA = "c0b7638fa61ef43107d74ccefe76e6f9cd3c061bfee7d6ffd58a7b783012afed"
def collect2_candidate(raw, gcc_version, allowed):
    # The legacy exact path predicate is unchanged. One separately observed
    # libexec spelling is accepted only for GCC major 13; no generic libexec
    # prefix or guessed version, relative path, dot segment or alias.
    if raw == (OBSERVED_COLLECT2_LIBEXEC+"\n").encode("ascii"):
        need(sha(raw)==OBSERVED_COLLECT2_LIBEXEC_SHA and re.fullmatch(r"13\.[0-9]+(?:\.[0-9]+)?",gcc_version) is not None,
             "LINUX_DRIVER_COLLECT2")
        path=Path(OBSERVED_COLLECT2_LIBEXEC)
        # Exact file as the allowlist root, not its parent; identity() must
        # reject a resolved spelling other than this exact file before opening.
        return path,(path,)
    value=single(raw,r"/usr/lib/gcc/x86_64-linux-gnu/[0-9]+/collect2","LINUX_DRIVER_COLLECT2")
    return Path(value),allowed

def observe(env, progress=None):
    if progress is None:progress={}
    def stage(value):
        need(value in STAGES,"LINUX_DRIVER_DIAGNOSTIC_STAGE");progress["stage"]=value
    stage("gate");gate(env,platform.machine(),platform.system())
    deadline=time.monotonic()+30
    allowed=(Path("/usr/bin"),Path("/usr/lib/gcc/x86_64-linux-gnu"))
    with contextlib.ExitStack() as stack:
        stage("cc-identity");cc,ch=identity(stack,Path("/usr/bin/cc"),allowed)
        stage("gcc-identity");gcc,gh=identity(stack,Path("/usr/bin/gcc"),allowed)
        stage("cc-gcc-alias");need(cc["resolved"]==gcc["resolved"] and ch.key==gh.key and ch.digest==gh.digest,"LINUX_DRIVER_ALIAS_MISMATCH")
        stage("ld-identity");ld,lh=identity(stack,Path("/usr/bin/ld"),allowed)
        stage("ld-alias");targetld,tlh=identity(stack,Path("/usr/bin/x86_64-linux-gnu-ld"),allowed)
        need(ld["resolved"]==targetld["resolved"] and lh.key==tlh.key,"LINUX_DRIVER_LD_ALIAS")
        stage("dpkg-identity");dpkg,dh=identity(stack,Path("/usr/bin/dpkg-query"),allowed)
        def dq(args):return query(Path(dpkg["path"]),args,dh,deadline)
        rows={}
        for tool,held in ((cc,ch),(gcc,gh)):
            p=Path(tool["path"]);prefix="cc" if tool is cc else "gcc";stage(prefix+"-version");raw,r=query(p,["--version"],held,deadline)
            tool["version"]=version(raw,r"[A-Za-z0-9_+.-]+ \([A-Za-z0-9 .+~:()-]+\) [0-9.]+")
            tool["versionQuery"]=r
            stage(prefix+"-target");raw,r=query(p,["-dumpmachine"],held,deadline)
            tool["target"]=single(raw,r"x86_64-linux-gnu","LINUX_DRIVER_TARGET");tool["targetQuery"]=r
            stage(prefix+"-full-version");raw,r=query(p,["-dumpfullversion"],held,deadline)
            tool["fullVersion"]=single(raw,r"[0-9]+\.[0-9]+(?:\.[0-9]+)?","LINUX_DRIVER_FULL_VERSION");tool["fullVersionQuery"]=r
            rows[tool["path"]]=tool
        need(cc["fullVersion"]==gcc["fullVersion"],"LINUX_DRIVER_VERSION_MISMATCH")
        stage("cc-package");cc["package"]=gcc["package"]=source_package(dq,cc["resolved"])
        stage("collect2-query");raw,r=query(Path(cc["path"]),["-print-prog-name=collect2"],ch,deadline)
        progress["collect2Shape"]=collect2_shape(raw)
        collect,collect_allowed=collect2_candidate(raw,gcc["fullVersion"],allowed)
        stage("collect2-identity");collector,coh=identity(stack,collect,collect_allowed,exact=(collect_allowed==(collect,)));collector["query"]=r;stage("collect2-package");collector["package"]=source_package(dq,collector["resolved"])
        stage("ld-query");raw,r=query(Path(cc["path"]),["-print-prog-name=ld"],ch,deadline)
        value=single(raw,r"(?:ld|/usr/[A-Za-z0-9_./+-]+)","LINUX_DRIVER_LD_REPORT")
        stage("ld-resolution");mode=linker_resolution(value,lh.path)
        stage("ld-version");raw,lr=query(Path(ld["path"]),["--version"],lh,deadline)
        ld["version"]=version(raw,r"GNU ld \([A-Za-z0-9 .+~:()-]+\) [0-9.]+")
        ld["versionQuery"]=lr;stage("ld-package");ld["package"]=source_package(dq,ld["resolved"])
        stage("rustc-presence");rust={"status":"NOT_OBSERVED"}
        if RUST.exists():
            rust,rh=identity(stack,RUST,(RUST.parent,))
            stage("rustc-version");raw,rr=query(RUST,["-Vv"],rh,deadline)
            s=raw.decode("ascii","strict")
            need(s.startswith("rustc 1.99.1 ") and "\nrelease: 1.99.1\n" in s and "\nhost: "+TARGET+"\n" in s,"LINUX_DRIVER_RUSTC_ID")
            rust.update(status="EXACT_PREINSTALLED_VERSION_OBSERVED_ONLY",versionQuery=rr)
            rh.recheck()
        stage("final-identities")
        for tool,held in ((cc,ch),(gcc,gh),(ld,lh),(targetld,tlh),(dpkg,dh),(collector,coh)):
            held.recheck();need(Path(tool["path"]).resolve(strict=True)==held.path,"LINUX_DRIVER_FINAL_IDENTITY")
    stage("receipt");return {"schema":1,"scope":"FROZEN_LINUX_EXPLICIT_DRIVER_DISCOVERY_ONLY","candidateOnly":True,
            "recipe":env["EXPECTED_HEAD"],"tree":env["EXPECTED_TREE"],"run":env["GITHUB_RUN_ID"],"attempt":1,
            "image":env["ImageOS"],"imageVersion":env["ImageVersion"],"target":TARGET,
            "driver":cc,"gcc":gcc,"collect2":collector,"ld":ld,"ldAlias":targetld,
            "linkerDiscovery":{"status":mode,"reported":value,"query":r,"effectiveLinkerProven":False},
            "rustcObservation":rust,"packageQuery":dpkg,
            "driverReadOnlyQueries":True,"compilerBuildInvoked":False,"linkerInvoked":False,"productBuilt":False,"native":False,"relink":False,
            "rightsApproved":False,"releaseAuthorized":False,"defaultAuthorized":False}

if __name__=="__main__":
    progress={"stage":"gate"}
    try:
        data=pack(observe(os.environ,progress));need(len(data)<=32768,"LINUX_DRIVER_RECEIPT_CAP")
    except (OSError,ValueError,UnicodeError,subprocess.SubprocessError) as exc:
        raise SystemExit(failure_label(exc,progress["stage"],progress.get("collect2Shape"))) from None
    print(data.decode("ascii"),end="")
