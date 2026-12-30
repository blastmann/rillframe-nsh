"""Linux-only effective linker audit: one existing final driver callback."""
import contextlib,hashlib,json,os,re,signal,stat,subprocess,time
from pathlib import Path
from android_0111_root_link_witness import Held,actual_driver_pin,pack,need,sha

PREFLIGHT_SHA="558061caf11fe1afaf0f940bed9a0989743bdcbe86444d962c1d0bf49d9b9716"
TRACE_CAP=8<<20
MAX_PIDS=512
TARGET="x86_64-unknown-linux-gnu"
ROOT="/usr/bin/cc"
TOOL_KEYS=("driver","gcc","collect2","ld","ldAlias","packageQuery","tracer","rustc","rustLld","rustLldWrapper")
ROLES={"driver":"driver","collect2":"collect2","ld":"gnu-linker","ldAlias":"gnu-linker",
       "rustLld":"rust-lld","rustLldWrapper":"rust-lld-wrapper"}

def fixture_receipt(path):
    need(path.is_absolute() and path.resolve(strict=True)==path and not path.is_symlink(),"ACTUAL_TRACE_PREFLIGHT_PATH")
    raw=path.read_bytes();need(len(raw)==6754 and sha(raw)==PREFLIGHT_SHA,"ACTUAL_TRACE_PREFLIGHT_SHA")
    row=json.loads(raw)
    need(row["scope"]=="HARMLESS_LINUX_EXEC_TRACE_PREFLIGHT_ONLY" and row["run"]=="52741216858" and row["attempt"]==1
         and row["actualFixtureHeldPreAndPost"] is True and row["ownedTracer"]["groupAbsent"] is True
         and row["ownedTracer"]["tracerExit"]==0 and row["fixtureTrace"]["completePidLineage"] is True
         and row["effectiveProductLinkerProven"] is False and all(row[k] is False for k in ("compilerBuildInvoked","linkerInvoked","productBuilt","native","relink","rightsApproved","releaseAuthorized","defaultAuthorized")),"ACTUAL_TRACE_PREFLIGHT_SCOPE")
    return row

def held_tools(stack,row):
    pins={}
    for name in TOOL_KEYS:
        item=row["toolIdentities"][name];p=Path(item["path"]);resolved=p.resolve(strict=True)
        need(str(resolved)==item["resolved"],"ACTUAL_TRACE_TOOL_PATH")
        h=Held(stack,resolved,256<<20);need(actual_driver_pin(p,h)==item["pin"],"ACTUAL_TRACE_TOOL_PIN")
        pins[name]=(p,h,item)
    manifest=Path(row["toolIdentities"]["rustc"]["resolved"]).parents[1]/"lib/rustlib/multirust-channel-manifest.toml"
    mh=Held(stack,manifest,4<<20);need({"bytes":mh.size,"sha256":mh.digest}==row["toolIdentities"]["rustManifest"],"ACTUAL_TRACE_RUST_MANIFEST")
    return pins,mh

def allow_exec(pins):
    result={}
    for name,role in ROLES.items():
        p,h,item=pins[name]
        for path in (p,h.path):
            token=str(path)
            value={"role":role,"bytes":h.size,"sha256":h.digest,"resolvedPathTokenSha256":sha(str(h.path).encode())}
            need(token not in result or result[token]==value,"ACTUAL_TRACE_ALIAS_AMBIGUOUS")
            result[token]=value
    return result

EXEC=re.compile(rb'execve\("(/[A-Za-z0-9_./+-]{1,4095})",.*\)\s+= (0|-1 (?:ENOENT|EACCES) \([^\r\n]{1,120}\))')
FORK=re.compile(rb"(clone3|clone|fork|vfork)\((.*)\)\s+= ([1-9][0-9]{0,9})")
WAIT=re.compile(rb"wait4\((-1|[1-9][0-9]{0,9}), .*WIFEXITED\(s\).*WEXITSTATUS\(s\) == 0.*\)\s+= ([1-9][0-9]{0,9})")
def parse_processes(files,allowed):
    need(type(files) is dict and 1<=len(files)<=MAX_PIDS and sum(map(len,files.values()))<=TRACE_CAP,"ACTUAL_TRACE_RAW_CAP")
    rows={};parents={};failed=0
    for pid,raw in files.items():
        need(type(pid) is int and 0<pid<=2**31-1 and type(raw) is bytes and raw.endswith(b"\n"),"ACTUAL_TRACE_PID")
        lines=raw.splitlines();need(lines and lines[-1]==b"+++ exited with 0 +++","ACTUAL_TRACE_EXIT")
        execs=[];children=[];waited=[];explicit=False;activity_before_exec=False
        for line in lines[:-1]:
            need(0<len(line)<=TRACE_CAP,"ACTUAL_TRACE_LINE_CAP")
            need(not explicit,"ACTUAL_TRACE_AFTER_EXIT")
            m=EXEC.fullmatch(line)
            if m:
                p=m.group(1).decode("ascii")
                if m.group(2)!=b"0":failed+=1;need(failed<=128,"ACTUAL_TRACE_FAILED_CAP");continue
                need(not activity_before_exec,"ACTUAL_TRACE_EXEC_ORDER")
                need(p in allowed,"ACTUAL_TRACE_UNKNOWN_EXEC")
                execs.append((p,allowed[p]));need(len(execs)<=3,"ACTUAL_TRACE_EXEC_COUNT");continue
            m=FORK.fullmatch(line)
            if m:
                activity_before_exec |= not bool(execs)
                child=int(m.group(3));thread=b"CLONE_THREAD" in m.group(2)
                need(child!=pid and child not in parents,"ACTUAL_TRACE_PARENT")
                parents[child]=(pid,thread);children.append((child,thread));continue
            if re.fullmatch(rb"(?:clone3|clone)\(.*\)\s+= -1 ENOSYS \(Function not implemented\)",line):
                activity_before_exec |= not bool(execs);continue
            m=WAIT.fullmatch(line)
            if m:
                activity_before_exec |= not bool(execs)
                child=int(m.group(2));need(child in [p for p,t in children if not t],"ACTUAL_TRACE_WAIT_ORDER");need(m.group(1) in (b"-1",m.group(2)),"ACTUAL_TRACE_WAIT_PID")
                waited.append(child);continue
            if re.fullmatch(rb"wait4\((-1|[1-9][0-9]{0,9}), .*WNOHANG.*\)\s+= 0",line):
                activity_before_exec |= not bool(execs);continue
            if re.fullmatch(rb"exit(?:_group)?\(0\)\s+= \?",line):
                need(not explicit,"ACTUAL_TRACE_EXIT_DUPLICATE");explicit=True;continue
            raise ValueError("ACTUAL_TRACE_GRAMMAR")
        rows[pid]={"execs":execs,"children":children,"waited":waited,"explicitExit":explicit,"bytes":len(raw),"sha256":sha(raw)}
    need(set(parents)<=set(rows),"ACTUAL_TRACE_MISSING_CHILD")
    roots=set(rows)-set(parents);need(len(roots)==1,"ACTUAL_TRACE_ROOT_COUNT");root=next(iter(roots))
    # Verify full acyclic connected process/thread tree.
    seen=set()
    def walk(pid):
        need(pid not in seen,"ACTUAL_TRACE_CYCLE");seen.add(pid)
        row=rows[pid];thread=parents.get(pid,(None,False))[1]
        if thread:
            need(not row["execs"] and not row["waited"] and all(t for _,t in row["children"]),"ACTUAL_TRACE_THREAD_EXEC")
        else:
            need(row["explicitExit"] and row["execs"],"ACTUAL_TRACE_PROCESS_EXIT")
            need(sorted(row["waited"])==sorted(p for p,t in row["children"] if not t),"ACTUAL_TRACE_WAIT_CLOSURE")
        for child,_ in row["children"]:walk(child)
    walk(root);need(seen==set(rows),"ACTUAL_TRACE_DISCONNECTED")
    # Actual successful driver->collect2->only one linker process chain.
    proc_ids=[p for p in rows if not parents.get(p,(None,False))[1]]
    need(len(proc_ids)==3,"ACTUAL_TRACE_PROCESS_COUNT")
    rootrow=rows[root];need(len(rootrow["execs"])==1 and rootrow["execs"][0][0]==ROOT,"ACTUAL_TRACE_DRIVER")
    c=[p for p,t in rootrow["children"] if not t];need(len(c)==1,"ACTUAL_TRACE_COLLECT2_PARENT");c=c[0]
    need([r["role"] for _,r in rows[c]["execs"]]==["collect2"],"ACTUAL_TRACE_COLLECT2")
    l=[p for p,t in rows[c]["children"] if not t];need(len(l)==1,"ACTUAL_TRACE_LINKER_PARENT");l=l[0]
    chain=rows[l]["execs"];roles=tuple(r["role"] for _,r in chain)
    need(roles in (("gnu-linker",),("rust-lld",),("rust-lld-wrapper","rust-lld")),"ACTUAL_TRACE_LINKER_CHAIN")
    need(not any(not t for _,t in rows[l]["children"]),"ACTUAL_TRACE_EXTRA_PROCESS")
    observed=[]
    for p in (root,c,l):
        for path,pin in rows[p]["execs"]:observed.append({"pid":p,"pathTokenSha256":sha(path.encode()),**pin})
    return {"rootPid":root,"collect2Pid":c,"linkerPid":l,"processCount":3,"threadCount":len(rows)-3,
            "lineage":[{"pid":p,"parent":parents[p][0] if p in parents else None,"thread":parents[p][1] if p in parents else False,
                        "bytes":rows[p]["bytes"],"sha256":rows[p]["sha256"]} for p in sorted(rows)],
            "successfulExecs":observed,"failedExecCount":failed,"effectiveLinkerRole":roles[-1],"effectiveLinkerPin":chain[-1][1]}

def trace_inventory(root,read=False):
    rows={};total=0
    for p in root.iterdir():
        need(len(rows)<MAX_PIDS,"ACTUAL_TRACE_PID_CAP")
        m=re.fullmatch(r"trace\.([1-9][0-9]{0,9})",p.name);st=p.lstat()
        need(m and stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<=st.st_size<=TRACE_CAP,"ACTUAL_TRACE_FILE")
        total+=st.st_size;need(total<=TRACE_CAP,"ACTUAL_TRACE_BYTE_CAP")
        if read:
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,"rb") as f:
                actual=os.fstat(f.fileno());need((actual.st_dev,actual.st_ino,actual.st_size)==(st.st_dev,st.st_ino,st.st_size),"ACTUAL_TRACE_FILE_ID")
                raw=f.read(TRACE_CAP+1);need(len(raw)==st.st_size,"ACTUAL_TRACE_FILE_SIZE")
            rows[int(m.group(1))]=raw
        else:rows[int(m.group(1))]=None
    return rows

def run_actual(argv,audit,preflight):
    need(argv and argv[0]==ROOT and os.environ.get("NSH_LINUX_EFFECTIVE_AUDIT")=="1" and os.environ.get("LINUX_FROZEN_CLI_ONLY")=="true" and os.environ.get("NSH_AUDIT_PART")=="linux-cli","ACTUAL_TRACE_ADMISSION")
    row=fixture_receipt(preflight)
    with contextlib.ExitStack() as stack:
        pins,mh=held_tools(stack,row);allowed=allow_exec(pins)
        root=audit/"linux-effective-exec-raw";root.mkdir(mode=0o700,exist_ok=False)
        tracer=pins["tracer"][0]
        cmd=[str(tracer),"-ff","-e","trace=execve,execveat,clone,clone3,fork,vfork,wait4,waitid,exit,exit_group",
             "-e","signal=none","-s","4096","-o",str(root/"trace"),"--",*argv]
        start=time.monotonic()
        with subprocess.Popen(cmd,start_new_session=True) as proc:
            need(os.getpgid(proc.pid)==proc.pid,"ACTUAL_TRACE_GROUP")
            try:
                while proc.poll() is None:
                    trace_inventory(root)
                    need(time.monotonic()-start<=600,"ACTUAL_TRACE_TIMEOUT")
                    time.sleep(0.1)
                rc=proc.returncode
            except (OSError,ValueError):
                if proc.poll() is None and os.getpgid(proc.pid)==proc.pid:
                    os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=5)
                raise
            pid=proc.pid
        try:os.killpg(pid,0)
        except ProcessLookupError:pass
        else:raise ValueError("ACTUAL_TRACE_GROUP_NOT_DRAINED")
        need(rc==0,"ACTUAL_TRACE_DRIVER_EXIT")
        result=parse_processes(trace_inventory(root,read=True),allowed)
        for p,h,item in pins.values():
            h.recheck();need(p.resolve(strict=True)==h.path,"ACTUAL_TRACE_TOOL_DRIFT")
        mh.recheck()
    return {"schema":1,"scope":"ACTUAL_LINUX_ROOT_EFFECTIVE_EXEC_NOT_RELINK","target":TARGET,
            "preflightSha256":PREFLIGHT_SHA,"driverArgvSha256":sha(pack(argv[1:])),"tracerCommandSha256":sha(pack(cmd)),
            "tracerPid":pid,"tracerExit":rc,"groupAbsent":True,"heldPreAndPost":True,
            "actualEffectiveLinkerProven":True,"trace":result,"rawTraceRetained":False,"relink":False,"rightsApproved":False,"releaseAuthorized":False}


def validate_effective(row,direct,preflight):
    need(type(row) is dict and set(row)=={"schema","scope","target","preflightSha256","driverArgvSha256","tracerCommandSha256","tracerPid","tracerExit","groupAbsent","heldPreAndPost","actualEffectiveLinkerProven","trace","rawTraceRetained","relink","rightsApproved","releaseAuthorized","rootWitnessSha256","linkedOutput"},"ACTUAL_TRACE_RECEIPT_SHAPE")
    def hash64(x):return type(x) is str and re.fullmatch(r"[0-9a-f]{64}",x) is not None
    def pid32(x):return type(x) is int and 0<x<=2**31-1
    need(type(row["schema"]) is int and row["schema"]==1 and hash64(row["tracerCommandSha256"])
         and pid32(row["tracerPid"]) and type(row["tracerExit"]) is int and row["scope"]=="ACTUAL_LINUX_ROOT_EFFECTIVE_EXEC_NOT_RELINK" and row["target"]==TARGET
         and row["preflightSha256"]==PREFLIGHT_SHA and row["driverArgvSha256"]==direct["argvSha256"]
         and row["rootWitnessSha256"]==sha(pack(direct)) and row["linkedOutput"]==direct["linkedOutput"]
         and direct["rootExit"]==0 and row["tracerExit"]==0 and row["groupAbsent"] is True and row["heldPreAndPost"] is True
         and row["actualEffectiveLinkerProven"] is True and all(row[k] is False for k in ("rawTraceRetained","relink","rightsApproved","releaseAuthorized")),"ACTUAL_TRACE_RECEIPT_BINDING")
    proof=fixture_receipt(preflight)
    tokens={}
    for name,role in ROLES.items():
        item=proof["toolIdentities"][name];pin=item["pin"]
        for path in (item["path"],item["resolved"]):
            token=sha(path.encode());value={"role":role,"bytes":pin["bytes"],"sha256":pin["sha256"],"resolvedPathTokenSha256":pin["resolvedPathTokenSha256"]}
            need(token not in tokens or tokens[token]==value,"ACTUAL_TRACE_RECEIPT_ALIAS")
            tokens[token]=value
    t=row["trace"];need(type(t) is dict and set(t)=={"rootPid","collect2Pid","linkerPid","processCount","threadCount","lineage","successfulExecs","failedExecCount","effectiveLinkerRole","effectiveLinkerPin"},"ACTUAL_TRACE_RECEIPT_TRACE_SHAPE")
    rp,cp,lp=(t[k] for k in ("rootPid","collect2Pid","linkerPid"))
    need(all(type(p) is int and 0<p<=2**31-1 for p in (rp,cp,lp)) and len({rp,cp,lp})==3 and type(t["processCount"]) is int and t["processCount"]==3
         and type(t["threadCount"]) is int and 0<=t["threadCount"]<=MAX_PIDS-3 and type(t["failedExecCount"]) is int and 0<=t["failedExecCount"]<=128,"ACTUAL_TRACE_RECEIPT_PID")
    lineage={}
    need(type(t["lineage"]) is list and len(t["lineage"])==t["threadCount"]+3,"ACTUAL_TRACE_RECEIPT_LINEAGE")
    for q in t["lineage"]:
        need(type(q) is dict and set(q)=={"pid","parent","thread","bytes","sha256"} and type(q["pid"]) is int and 0<q["pid"]<=2**31-1
             and q["pid"] not in lineage and q["pid"]!=row["tracerPid"] and type(q["thread"]) is bool and type(q["bytes"]) is int and 0<q["bytes"]<=TRACE_CAP and hash64(q["sha256"]),"ACTUAL_TRACE_RECEIPT_LINEAGE")
        lineage[q["pid"]]=q
    need(len(lineage)==t["threadCount"]+3 and sum(q["bytes"] for q in lineage.values())<=TRACE_CAP
         and set(p for p,q in lineage.items() if not q["thread"])=={rp,cp,lp}
         and lineage[rp]["parent"] is None and lineage[cp]["parent"]==rp and lineage[lp]["parent"]==cp,"ACTUAL_TRACE_RECEIPT_TREE")
    for p in lineage:
        visited=set()
        while p!=rp:
            need(p in lineage and p not in visited and type(lineage[p]["parent"]) is int,"ACTUAL_TRACE_RECEIPT_TREE")
            visited.add(p);p=lineage[p]["parent"]
    observed=t["successfulExecs"];need(type(observed) is list and len(observed) in (3,4),"ACTUAL_TRACE_RECEIPT_EXECS")
    roles=[]
    for q in observed:
        need(type(q) is dict and set(q)=={"pid","pathTokenSha256","role","bytes","sha256","resolvedPathTokenSha256"} and pid32(q["pid"]) and hash64(q["pathTokenSha256"]) and q["pathTokenSha256"] in tokens,"ACTUAL_TRACE_RECEIPT_EXEC")
        pin=tokens[q["pathTokenSha256"]];need({k:q[k] for k in pin}==pin,"ACTUAL_TRACE_RECEIPT_EXEC_PIN")
        roles.append(q["role"])
    need(tuple(roles) in (("driver","collect2","gnu-linker"),("driver","collect2","rust-lld"),("driver","collect2","rust-lld-wrapper","rust-lld"))
         and [q["pid"] for q in observed]==[rp,cp]+[lp]*(len(observed)-2)
         and observed[0]["pathTokenSha256"]==sha(ROOT.encode()) and t["effectiveLinkerRole"]==roles[-1]
         and t["effectiveLinkerPin"]==tokens[observed[-1]["pathTokenSha256"]],"ACTUAL_TRACE_RECEIPT_ROLE")
    return row
