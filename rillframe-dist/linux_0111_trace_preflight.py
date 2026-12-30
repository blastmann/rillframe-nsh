"""Hosted read-only exact exec-trace preflight. No compiler build or product link."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import time

import linux_0111_driver_discovery as D
from android_0111_root_link_witness import Held, pack, need

CAP=1<<20
RUST_ROOT=Path("/home/runner/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu")
ROOT_PYTHON="/usr/bin/python3"
CHILD_TRUE="/usr/bin/true"
TRACE_TOOL="/usr/bin/strace"
PROGRAM="import subprocess; raise SystemExit(subprocess.run(['/usr/bin/true'],check=False).returncode)"
def gate(env):
    copy=dict(env)
    need(env.get("LINUX_TRACE_ONLY")=="true" and env.get("LINUX_DRIVER_ONLY")=="false" and env.get("TRACE_RUST_SETUP") in ("true","false"),"LINUX_TRACE_MODE")
    copy["LINUX_DRIVER_ONLY"]="true"
    D.gate(copy,platform.machine(),platform.system())
    need(env.get("ImageVersion")=="20261129.29.1","LINUX_TRACE_IMAGE_DRIFT")

def parse_fixture(files, expected_root, expected_child):
    # -ff gives separate, complete per-PID traces. Never infer parent from
    # ordering or infer a successful exec from argv text.
    need(type(files) is dict and len(files)==2 and all(type(p) is int and 0<p<=2**31-1 for p in files),"TRACE_PID_SET")
    rows={}
    for pid,raw in files.items():
        need(type(raw) is bytes and 0<len(raw)<=CAP and raw.endswith(b"\n"),"TRACE_RAW_BOUND")
        lines=raw.splitlines()
        need(len(lines)>=3 and lines[-1]==b"+++ exited with 0 +++"
             and re.fullmatch(rb"exit_group\(0\)\s+= \?",lines[-2]) is not None,"TRACE_EXIT_BOUNDARY")
        execs=[];children=[];waited=[]
        for line in lines[:-2]:
            need(0<len(line)<=65536,"TRACE_LINE_BOUND")
            m=re.fullmatch(rb'execve\("(/[A-Za-z0-9_./+-]+)",.*\)\s+= 0',line)
            if m:execs.append(m.group(1).decode("ascii"));continue
            m=re.fullmatch(rb"(?:clone3|clone|fork|vfork)\(.*\)\s+= ([1-9][0-9]{0,9})",line)
            if m:children.append(int(m.group(1)));continue
            if re.fullmatch(rb"(?:clone3|clone)\(.*\)\s+= -1 ENOSYS \(Function not implemented\)",line):continue
            m=re.fullmatch(rb"wait4\(([1-9][0-9]{0,9}), .*WIFEXITED\(s\).*WEXITSTATUS\(s\) == 0.*\)\s+= ([1-9][0-9]{0,9})",line)
            if m:
                need(m.group(1)==m.group(2),"TRACE_WAIT_PID");waited.append(int(m.group(1)));continue
            need(re.fullmatch(rb"wait4\([1-9][0-9]{0,9}, .*WNOHANG.*\)\s+= 0",line) is not None,"TRACE_UNRECOGNIZED_LINE")
        need(len(execs)==1,"TRACE_ONE_EXEC")
        rows[pid]={"exec":execs[0],"children":children,"waited":waited,"bytes":len(raw),"sha256":D.sha(raw)}
    roots=[p for p,r in rows.items() if r["exec"]==expected_root]
    children=[p for p,r in rows.items() if r["exec"]==expected_child]
    need(len(roots)==len(children)==1 and roots[0]!=children[0],"TRACE_ROLE_CHAIN")
    parent,child=roots[0],children[0];a,b=rows[parent],rows[child]
    need(a["children"]==[child] and a["waited"]==[child] and b["children"]==[] and b["waited"]==[],"TRACE_COMPLETE_PID_LINEAGE")
    return {"rootPid":parent,"childPid":child,"roles":[{"role":"fixture-root","pid":parent,"bytes":a["bytes"],"sha256":a["sha256"]},
            {"role":"fixture-child","pid":child,"bytes":b["bytes"],"sha256":b["sha256"]}],
            "completePidLineage":True,"bothTraceExit0":True,"actualTracerExitVerified":False,"heldPreAndPostVerified":False}

def trace_files(root):
    rows={};children=list(root.iterdir());need(len(children)==2,"TRACE_FILE_COUNT")
    for p in children:
        m=re.fullmatch(r"trace\.([1-9][0-9]{0,9})",p.name)
        need(m and not p.is_symlink() and p.is_file() and p.stat().st_nlink==1 and 0<p.stat().st_size<=CAP,"TRACE_FILE_SCOPE")
        with p.open("rb") as f:raw=f.read(CAP+1)
        need(len(raw)==p.stat().st_size,"TRACE_FILE_SIZE")
        rows[int(m.group(1))]=raw
    return rows

def run_owned_fixture(trace,root):
    # Only exact root + child harmless program, private fresh directory, no
    # user network/account, no compiler or linker. Resource bound inherited.
    import resource
    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE,(CAP,CAP))
    cmd=[trace,"-ff","-e","trace=execve,execveat,clone,clone3,fork,vfork,wait4,waitid,exit,exit_group",
         "-e","signal=none","-s","4096","-o",str(root/"trace"),"--",ROOT_PYTHON,"-I","-B","-c",PROGRAM]
    start=time.monotonic()
    with subprocess.Popen(cmd,cwd=root,env=D.ENV,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,start_new_session=True,preexec_fn=limit) as proc:
        need(os.getpgid(proc.pid)==proc.pid,"TRACE_OWNED_GROUP")
        try:rc=proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            if proc.poll() is None and os.getpgid(proc.pid)==proc.pid:
                os.killpg(proc.pid,signal.SIGKILL)
                proc.wait(timeout=3)
            raise ValueError("TRACE_TIMEOUT") from None
        need(rc==0,"TRACE_TRACER_EXIT")
        pid=proc.pid
    try:os.killpg(pid,0)
    except ProcessLookupError:pass
    else:raise ValueError("TRACE_GROUP_NOT_DRAINED")
    return {"tracerPid":pid,"tracerExit":rc,"groupAbsent":True,"elapsedMs":round((time.monotonic()-start)*1000),
            "commandSha256":D.sha(pack(cmd))}

def observe(env):
    gate(env)
    runner=Path(env["RUNNER_TEMP"]).resolve(strict=True);work=runner/"linux-effective-linker-preflight"
    need(not work.exists() and not work.is_symlink(),"TRACE_FRESH_SCOPE")
    raw=(Path(__file__).parent/"candidates/android-cli-0111-four-patches/linux-driver-observation.json").read_bytes()
    need(len(raw)==5304 and D.sha(raw)=="5ce636be7ffe6a4a89175efa88e37aa4f6db3829896f9b20b97fcd15be32ed38","TRACE_DRIVER_RECEIPT")
    old=json.loads(raw);deadline=time.monotonic()+30
    with contextlib.ExitStack() as stack:
        helds=[];observed={}
        for name in ("driver","gcc","collect2","ld","ldAlias","packageQuery"):
            expected=old[name];p=Path(expected["path"])
            row,h=D.identity(stack,p,(Path(expected["resolved"]),),exact=False)
            need(row["resolved"]==expected["resolved"] and row["pin"]==expected["pin"],"TRACE_DRIVER_DRIFT")
            helds.append((p,h));observed[name]=row
        for name,path in (("tracer",TRACE_TOOL),("fixturePython",ROOT_PYTHON),("fixtureTrue",CHILD_TRUE)):
            p=Path(path);row,h=D.identity(stack,p,(Path("/usr/bin"),));helds.append((p,h));observed[name]=row
        p=Path(TRACE_TOOL);h=helds[-3][1];version,vr=D.query(p,["--version"],h,deadline)
        observed["tracer"]["version"]=D.version(version,r"strace -- version [0-9.]+")
        observed["tracer"]["versionQuery"]=vr
        def dq(args):return D.query(Path("/usr/bin/dpkg-query"),args,helds[5][1],deadline)
        observed["tracer"]["package"]=D.source_package(dq,observed["tracer"]["resolved"])
        rust=RUST_ROOT/"bin/rustc";row,h=D.identity(stack,rust,(rust,),exact=True);helds.append((rust,h))
        ver,vr=D.query(rust,["-Vv"],h,deadline);s=ver.decode("ascii","strict")
        need(s.startswith("rustc 1.99.1 ") and "\nrelease: 1.99.1\n" in s and "\nhost: "+D.TARGET+"\n" in s,"TRACE_RUSTC_VERSION")
        sr,srr=D.query(rust,["--print","sysroot"],h,deadline)
        need(sr==(str(RUST_ROOT)+"\n").encode(),"TRACE_RUSTC_SYSROOT")
        row.update(versionQuery=vr,sysrootQuery=srr);observed["rustc"]=row
        binpath=RUST_ROOT/"lib/rustlib/x86_64-unknown-linux-gnu/bin"
        # Exact public toolchain candidates, not an effective linker claim.
        for name,p in (("rustLld",binpath/"rust-lld"),("rustLldWrapper",binpath/"gcc-ld/ld.lld")):
            if not p.exists():observed[name]={"status":"NOT_PRESENT"};continue
            row,h=D.identity(stack,p,(binpath,));helds.append((p,h));observed[name]=row
        need(observed["rustLld"].get("pin") is not None,"TRACE_RUST_LLD_ABSENT")
        manifest=RUST_ROOT/"lib/rustlib/multirust-channel-manifest.toml"
        m=Held(stack,manifest,4<<20);helds.append((manifest,m));observed["rustManifest"]={"bytes":m.size,"sha256":m.digest}
        work.mkdir(mode=0o700,exist_ok=False)
        outcome=run_owned_fixture(TRACE_TOOL,work)
        trace=parse_fixture(trace_files(work),ROOT_PYTHON,CHILD_TRUE)
        for p,h in helds:
            h.recheck();need(p.resolve(strict=True)==h.path,"TRACE_HELD_DRIFT")
        need(outcome["tracerExit"]==0 and outcome["groupAbsent"] is True and trace["completePidLineage"] is True,"TRACE_ACTUAL_WITNESS")
    return {"schema":1,"scope":"HARMLESS_LINUX_EXEC_TRACE_PREFLIGHT_ONLY","recipe":env["EXPECTED_HEAD"],"tree":env["EXPECTED_TREE"],
            "run":env["GITHUB_RUN_ID"],"attempt":1,"toolIdentities":observed,"fixtureTrace":trace,"ownedTracer":outcome,
            "actualFixtureHeldPreAndPost":True,"effectiveProductLinkerProven":False,"compilerBuildInvoked":False,
            "linkerInvoked":False,"productBuilt":False,"native":False,"relink":False,"rightsApproved":False,"releaseAuthorized":False,"defaultAuthorized":False}

TRACE_REASONS=frozenset(('LINUX_TRACE_IMAGE_DRIFT', 'LINUX_TRACE_MODE', 'LINUX_TRACE_ONLY', 'TRACE_ACTUAL_WITNESS', 'TRACE_COMPLETE_PID_LINEAGE', 'TRACE_DRIVER_DRIFT', 'TRACE_DRIVER_RECEIPT', 'TRACE_EXIT_BOUNDARY', 'TRACE_FILE_COUNT', 'TRACE_FILE_SCOPE', 'TRACE_FILE_SIZE', 'TRACE_FRESH_SCOPE', 'TRACE_GROUP_NOT_DRAINED', 'TRACE_HELD_DRIFT', 'TRACE_LINE_BOUND', 'TRACE_ONE_EXEC', 'TRACE_OWNED_GROUP', 'TRACE_PID_SET', 'TRACE_RAW_BOUND', 'TRACE_RECEIPT_CAP', 'TRACE_ROLE_CHAIN', 'TRACE_RUSTC_SYSROOT', 'TRACE_RUSTC_VERSION', 'TRACE_RUST_LLD_ABSENT', 'TRACE_RUST_SETUP', 'TRACE_TIMEOUT', 'TRACE_TRACER_EXIT', 'TRACE_UNRECOGNIZED_LINE', 'TRACE_WAIT_PID'))

if __name__=="__main__":
    try:
        row=observe(os.environ);raw=pack(row);need(len(raw)<=32768,"TRACE_RECEIPT_CAP")
    except (OSError,ValueError,UnicodeError,subprocess.SubprocessError) as x:
        label=x.args[0] if type(x) is ValueError and len(x.args)==1 and type(x.args[0]) is str and x.args[0] in TRACE_REASONS|D.REASONS else type(x).__name__
        raise SystemExit("LINUX_TRACE_PREFLIGHT_NONPASS "+label) from None
    print(raw.decode("ascii"),end="")
