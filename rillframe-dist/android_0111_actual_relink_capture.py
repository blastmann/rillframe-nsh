#!/usr/bin/env python3
"""Prospective hosted Android same-root relink capture, opt-in only.
No default, package, rights or release authority. Actual not run in source tests.
"""
import argparse,contextlib,hashlib,json,os,re,selectors,signal,stat,subprocess,time
from pathlib import Path,PurePosixPath
from android_0111_root_link_witness import Held,actual_driver_pin,exactpath,need,pack,sha,validate_driver_pin
from android_0111_root_driver_pins import SDK,PINS,DRIVERS,TOOLCHAIN
from android_0111_relink_trusted_caller import expand_held,effective_linker,require_alias
from android_0111_lld_dependency_capture import help_diagnostic,support_candidate,plan_with_depfile,parse_depfile,library_candidates,held_dependency_inventory,compare_depfiles

TRACE_CAP=32<<20
DRIVER_OUTPUT_CAP=4<<20
MAX_OPEN_PATHS=20000
MAX_PIDS=512
UTILITIES={"tracer":"/usr/bin/strace","env":"/usr/bin/env","shell":"/bin/bash","dirname":"/usr/bin/dirname","readlink":"/usr/bin/readlink","realpath":"/usr/bin/realpath"}
# Exact actual same-image wrapper interpreter/utilities from signed
# diagnostic 52758670021 (not ambient PATH replacements).
def wrapper_utility_pins():
    def pin(name,size,digest,lexical,resolved):
        return {"name":name,"bytes":size,"sha256":digest,"pathTokenSha256":sha(lexical.encode()),"resolvedPathTokenSha256":sha(resolved.encode())}
    return {"env":pin("env",48072,"886e5fa8be716b03eeda48856e0f04493f2969fc148fb7812594ffac647fa050","/usr/bin/env","/usr/bin/env"),
            "shell":pin("bash",1446024,"bc5945feb8bd26203ebfafea5ce1878bb2e32cb8fb50ab7ae395cfb1e1aaaef1","/bin/bash","/usr/bin/bash"),
            "dirname":pin("dirname",35208,"0c6767fd8f78935fef72524709bf57e147498a077eaf47ad29eacf8f8e8d4413","/usr/bin/dirname","/usr/bin/dirname")}


def gate(env):
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and env.get("GITHUB_REF")=="refs/heads/dot/android-0111-release-graph" and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_RUN_ATTEMPT")=="1" and env.get("NSH_AUDIT_PART")=="android" and env.get("NSH_AUDIT_ROOT_WITNESS")=="1" and env.get("NSH_AUDIT_ROOT_RELINK")=="1" and env.get("NSH_ROOT_SCOPE_PREFLIGHT") not in ("1","true") and env.get("NSH_USE_FROZEN_FOUR_PATCH_LOCK")=="true" and re.fullmatch(r"[0-9a-f]{40}",env.get("GITHUB_SHA","")) is not None and env.get("EXPECTED_HEAD")==env["GITHUB_SHA"] and re.fullmatch(r"[0-9a-f]{40}",env.get("EXPECTED_TREE","")) is not None and re.fullmatch(r"[1-9][0-9]+",env.get("GITHUB_RUN_ID","")) is not None,"RELINK_ACTUAL_GATE")
    return exactpath(env["RUNNER_TEMP"])

def safe_code(exc):
    s=str(exc)
    return s if isinstance(exc,ValueError) and re.fullmatch(r"[A-Z0-9_]{1,100}",s) else type(exc).__name__.upper()

def bounded_run(cmd,env,root,cap=8<<20,seconds=30):
    """Owned process, bounded files during capture; never export raw output."""
    root.mkdir(mode=0o700,exist_ok=False);stdout=root/"stdout";stderr=root/"stderr"
    start=time.monotonic()
    with stdout.open("xb") as out,stderr.open("xb") as err:
        with subprocess.Popen(cmd,env=dict(env),stdout=out,stderr=err,start_new_session=True) as proc:
            need(os.getpgid(proc.pid)==proc.pid,"RELINK_OWNED_GROUP")
            try:
                while proc.poll() is None:
                    need(stdout.stat().st_size+stderr.stat().st_size<=cap and time.monotonic()-start<=seconds,"RELINK_CAPTURE_LIMIT")
                    time.sleep(.05)
                rc=proc.returncode
            except (OSError,ValueError):
                if proc.poll() is None and os.getpgid(proc.pid)==proc.pid:os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=5)
                raise
            pid=proc.pid
    try:os.killpg(pid,0)
    except ProcessLookupError:pass
    else:raise ValueError("RELINK_GROUP_NOT_DRAINED")
    need(stdout.stat().st_size+stderr.stat().st_size<=cap,"RELINK_CAPTURE_LIMIT")
    return rc,stdout.read_bytes(),stderr.read_bytes()

def tool_holds(stack,preflight=None):
    rows={};holds={}
    for name,alias in UTILITIES.items():
        p=Path(alias);q=Held(stack,p.resolve(strict=True),64<<20);row=actual_driver_pin(p,q)
        if name in wrapper_utility_pins():need(row==wrapper_utility_pins()[name],"RELINK_WRAPPER_UTILITY_DRIFT")
        if preflight is not None:need(row==preflight["utilities"][name],"RELINK_PREFLIGHT_TOOL_DRIFT")
        rows[name]=row;holds[name]=(p,q)
    for label,row in zip(("clang","lld"),TOOLCHAIN):
        p=Path(SDK)/row["name"];q=Held(stack,p.resolve(strict=True),256<<20)
        need(str(q.path)==str(Path(SDK)/row["resolved"]) and q.size==row["bytes"] and q.digest==row["sha256"],"RELINK_NDK_TOOL_DRIFT")
        holds[label]=(p,q)
    return rows,holds

def check_tools(holds):
    for p,q in holds.values():q.recheck();require_alias(p,q.path)

# Exact public NDK r30 BUILD_INFO, AndroidVersion.txt and manifest_16134705.xml
# identify this vendor release revision, version and source checkout.
LLD_REVISION="9f872551d3c681d06fd303b36f16ed5c274735eb"
LLD_PUBLISHER_SOURCE="/mnt/disks/build-disk/src/googleplex-android/llvm-r574158-release/out/llvm-project/llvm"
LLD_OFFICIAL_SOURCE="https://android.googlesource.com/toolchain/llvm-project"
LLD_VERSION_PREFIX="LLD 21.0.0"
LLD_COMPAT_SUFFIX=" (compatible with GNU linkers)\n"
def lld_version_forms():
    return {
        "LLD 21.0.0 (NO_VCS_DISPLAY)":(LLD_VERSION_PREFIX+LLD_COMPAT_SUFFIX).encode("ascii"),
        "LLD 21.0.0 (NDK_R30_PUBLISHER_BUILD)":(LLD_VERSION_PREFIX+" ("+LLD_PUBLISHER_SOURCE+" "+LLD_REVISION+")"+LLD_COMPAT_SUFFIX).encode("ascii"),
        "LLD 21.0.0 (NDK_R30_OFFICIAL_REPOSITORY)":(LLD_VERSION_PREFIX+" ("+LLD_OFFICIAL_SOURCE+" "+LLD_REVISION+")"+LLD_COMPAT_SUFFIX).encode("ascii"),
    }
def lld_version_candidate(raw):
    need(type(raw) is bytes and 0<len(raw)<=4096,"RELINK_LLD_VERSION_BOUND")
    matches=[name for name,value in lld_version_forms().items() if raw==value]
    need(len(matches)==1,"RELINK_LLD_VERSION_GRAMMAR")
    return matches[0]
def lld_version_diagnostic(raw):
    need(type(raw) is bytes and 0<len(raw)<=4096,"RELINK_LLD_VERSION_BOUND")
    return {"versionSha256":sha(raw),"versionBytes":len(raw),"lineFeedCount":raw.count(b"\n"),"expectedPrefix":raw.startswith(LLD_VERSION_PREFIX.encode("ascii")+b" "),"expectedCompatibilitySuffix":raw.endswith(LLD_COMPAT_SUFFIX.encode("ascii")),"expectedPublisherSource":LLD_PUBLISHER_SOURCE.encode("ascii") in raw,"expectedOfficialRepository":LLD_OFFICIAL_SOURCE.encode("ascii") in raw,"expectedRevision":LLD_REVISION.encode("ascii") in raw}

def preflight(env):
    runner=gate(env);receipt=runner/"nsh-0111-android-relink-preflight.json";root=runner/"nsh-0111-android-relink-preflight-raw";root.mkdir(mode=0o700,exist_ok=False)
    controlled={"PATH":"/usr/bin","LANG":"C","LC_ALL":"C","HOME":str(root),"TMPDIR":str(root)}
    with contextlib.ExitStack() as stack:
        utility,tools=tool_holds(stack);lld=tools["lld"][0]
        rc,out,err=bounded_run([str(lld),"--help"],controlled,root/"help");need(rc==0,"RELINK_LLD_HELP_EXIT")
        try:help_result=support_candidate(out+err)
        except ValueError as exc:
            if str(exc)=="DEPFILE_HELP_UNPROVEN":
                print("ANDROID_RELINK_LLD_HELP_NONPASS "+json.dumps(help_diagnostic(out+err),sort_keys=True,separators=(",",":")),flush=True)
            raise
        rc,version,err=bounded_run([str(lld),"--version"],controlled,root/"version");need(rc==0 and version.startswith(b"LLD ") and len(version+err)<=4096,"RELINK_LLD_VERSION")
        rc,tracer,err=bounded_run([str(tools["tracer"][0]),"--version"],controlled,root/"tracer");need(rc==0 and tracer.startswith(b"strace -- version") and len(tracer+err)<=65536,"RELINK_TRACE_VERSION")
        check_tools(tools)
    try:version_line=lld_version_candidate(version)
    except ValueError as exc:
        if str(exc)=="RELINK_LLD_VERSION_GRAMMAR":
            print("ANDROID_RELINK_LLD_VERSION_NONPASS "+json.dumps(lld_version_diagnostic(version),sort_keys=True,separators=(",",":")),flush=True)
        raise
    row={"schema":1,"scope":"ACTUAL_HELD_NDK_LLD_HELP_AND_TRACE_TOOL_PREFLIGHT_NOT_LINK","recipe":env["GITHUB_SHA"],"tree":env["EXPECTED_TREE"],"run":env.get("GITHUB_RUN_ID"),"attempt":"1","utilities":utility,"toolchain":TOOLCHAIN,"help":help_result,"lldVersion":version_line,"versionBytes":len(version),"versionSha256":sha(version),"tracerVersionSha256":sha(tracer),"productLinkerInvoked":False,"releaseAuthorized":False}
    with receipt.open("xb") as f:f.write(pack(row))
    return row

def read_preflight(env):
    root=gate(env);p=exactpath(root/"nsh-0111-android-relink-preflight.json");need(p.is_file() and 0<p.stat().st_size<=65536,"RELINK_PREFLIGHT_SIZE")
    raw=p.read_bytes();row=json.loads(raw);need(type(row) is dict and set(row)=={"schema","scope","recipe","tree","run","attempt","utilities","toolchain","help","lldVersion","versionBytes","versionSha256","tracerVersionSha256","productLinkerInvoked","releaseAuthorized"} and type(row["schema"]) is int and row["schema"]==1 and row["scope"]=="ACTUAL_HELD_NDK_LLD_HELP_AND_TRACE_TOOL_PREFLIGHT_NOT_LINK" and row["recipe"]==env["GITHUB_SHA"] and row["tree"]==env["EXPECTED_TREE"] and row["run"]==env.get("GITHUB_RUN_ID") and row["attempt"]=="1" and row["toolchain"]==TOOLCHAIN and set(row["utilities"])==set(UTILITIES) and row["help"]["status"]=="HELP_FEATURE_OBSERVED_NOT_ACTUAL_LINK" and row["productLinkerInvoked"] is False and row["releaseAuthorized"] is False and pack(row)==raw,"RELINK_PREFLIGHT_BINDING")
    need(set(row["help"])=={"helpSha256","status"} and all(type(v) is str and re.fullmatch(r"[0-9a-f]{64}",v) for v in (row["help"]["helpSha256"],row["versionSha256"],row["tracerVersionSha256"])) and type(row["lldVersion"]) is str and row["lldVersion"] in lld_version_forms() and type(row["versionBytes"]) is int and len(lld_version_forms()[row["lldVersion"]])==row["versionBytes"] and sha(lld_version_forms()[row["lldVersion"]])==row["versionSha256"],"RELINK_PREFLIGHT_PINS")
    for pin in row["utilities"].values():validate_driver_pin(pin)
    need(all(row["utilities"].get(role)==pin for role,pin in wrapper_utility_pins().items()),"RELINK_PREFLIGHT_WRAPPER_PINS")
    return row,sha(raw)

OPEN=re.compile(rb"openat2?\(.*\)\s+=\s+([0-9]+)<(/[^<>\r\n]{1,4095})>")
EXEC=re.compile(rb'execve\("(/[A-Za-z0-9_./+@=-]{1,4095})",.*\)\s+=\s+0')
FORK=re.compile(rb"(?:clone3|clone|fork|vfork)\(.*\)\s+=\s+([1-9][0-9]{0,9})")
def trace_rows(root,read=False):
    rows={};total=0
    for p in root.iterdir():
        m=re.fullmatch(r"trace\.([1-9][0-9]{0,9})",p.name);st=p.lstat();need(m and stat.S_ISREG(st.st_mode) and st.st_nlink==1 and len(rows)<MAX_PIDS,"RELINK_TRACE_FILE")
        total+=st.st_size;need(total<=TRACE_CAP,"RELINK_TRACE_CAP")
        if read:
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,"rb") as f:
                a=os.fstat(f.fileno());need((a.st_dev,a.st_ino,a.st_size)==(st.st_dev,st.st_ino,st.st_size),"RELINK_TRACE_ID")
                data=f.read(TRACE_CAP+1);need(len(data)==a.st_size,"RELINK_TRACE_FILE_SIZE")
            rows[int(m.group(1))]=data
        else:rows[int(m.group(1))]=None
    return rows

ENTROPY_DEVICE="/dev/urandom"
class EntropyHold:
    """Hold only the exact canonical char1:9 node; never read entropy."""
    def __init__(self,stack):
        self.cwd=str(exactpath(Path.cwd()));self.path=Path(ENTROPY_DEVICE)
        self.fd=os.open(self.path,os.O_PATH|os.O_NOFOLLOW);stack.callback(os.close,self.fd)
        self.key=self.identity(os.fstat(self.fd));self.recheck()
    @staticmethod
    def identity(st):
        need(stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev)==1 and os.minor(st.st_rdev)==9,"RELINK_ENTROPY_DEVICE")
        return (st.st_dev,st.st_ino,st.st_rdev)
    def recheck(self):
        need(self.path.resolve(strict=True)==self.path and self.identity(self.path.lstat())==self.identity(os.fstat(self.fd))==self.key and str(exactpath(Path.cwd()))==self.cwd,"RELINK_ENTROPY_DEVICE_CHANGED")
    def event(self,line):return entropy_event(line,self.cwd)
    def observation(self,events):
        self.recheck()
        return {"device":"URANDOM_CHAR_1_9","deviceIdentitySha256":sha(pack(list(self.key))),"cwdTokenSha256":sha(self.cwd.encode()),"count":len(events),"events":events,"linkedMaterial":False,"determinismProven":False}

def entropy_event(line,cwd):
    # Exactly the actual observed successful readonly open, not arbitrary FD
    # annotations, device aliases, flags, or cwd. No raw row is retained.
    need(type(cwd) is str and re.fullmatch(r"/[A-Za-z0-9_./+@=-]+",cwd) is not None and str(PurePosixPath(cwd))==cwd and ".." not in PurePosixPath(cwd).parts,"RELINK_ENTROPY_CWD")
    prefix=b'openat(AT_FDCWD<'+cwd.encode()+b'>, "/dev/urandom", O_RDONLY) = '
    m=re.fullmatch(re.escape(prefix)+rb"([1-9][0-9]{0,9})</dev/urandom<char 1:9>>",line)
    return int(m.group(1)) if m is not None and int(m.group(1))<=2**31-1 else None

def wrapper_exec_topology(root,lineage,execs,forks,driver_token):
    """Strict witnessed publisher shell topology; never a generic shell."""
    l={q["pid"]:q["parent"] for q in lineage}
    need(root in l and l[root] is None and len(l)==len(lineage),"RELINK_WRAPPER_LINEAGE")
    expected={"driver":driver_token,"shell":wrapper_utility_pins()["shell"]["resolvedPathTokenSha256"],"dirname":wrapper_utility_pins()["dirname"]["pathTokenSha256"],"clang":sha((SDK+"/"+TOOLCHAIN[0]["name"]).encode()),"lld":sha((SDK+"/"+TOOLCHAIN[1]["name"]).encode())}
    need(type(execs) is list and len(execs)==5 and all(q.get("role") in expected and q.get("pathTokenSha256")==expected[q["role"]] and q.get("pid") in l and integer(q.get("ordinal"),0,TRACE_CAP) for q in execs),"RELINK_WRAPPER_EXEC_PINS")
    by={q["role"]:q for q in execs};need(set(by)==set(expected),"RELINK_WRAPPER_ROLE_COUNT")
    ranks=[(q["pid"],q["ordinal"]) for q in execs];need(ranks==sorted(set(ranks)),"RELINK_WRAPPER_EXEC_ORDINALS")
    d,s,n,c,x=(by[k] for k in ("driver","shell","dirname","clang","lld"))
    need(d["pid"]==s["pid"]==root and d["ordinal"]==0 and d["ordinal"]<s["ordinal"] and len({root,n["pid"],c["pid"],x["pid"]})==4 and all(q["ordinal"]==0 for q in (n,c,x)),"RELINK_WRAPPER_EXEC_ORDER")
    need(l[n["pid"]]==l[c["pid"]]==root and l[x["pid"]]==c["pid"] and {pid for pid,parent in l.items() if parent==root}=={n["pid"],c["pid"]} and {pid for pid,parent in l.items() if parent==c["pid"]}=={x["pid"]} and not any(parent==n["pid"] for parent in l.values()),"RELINK_WRAPPER_PARENT_CHAIN")
    # Extra no-exec rows may only be LLD descendant threads.
    for pid in set(l)-{root,n["pid"],c["pid"],x["pid"]}:
        active=set();p=pid
        while p!=x["pid"]:
            need(p in l and l[p] is not None and p not in active and p not in (root,n["pid"],c["pid"]),"RELINK_WRAPPER_FOREIGN_CHILD");active.add(p);p=l[p]
    need(type(forks) is list and len(forks)==len(l)-1,"RELINK_WRAPPER_FORK_COUNT")
    seen={};ordinals=set()
    for q in forks:
        fields(q,("parentPid","childPid","ordinal"),"RELINK_WRAPPER_FORK_SHAPE")
        parent,child,o=q["parentPid"],q["childPid"],q["ordinal"]
        need(integer(parent,1,2**31-1) and integer(child,1,2**31-1) and child in l and l[child]==parent and child not in seen and integer(o,0,TRACE_CAP) and (parent,o) not in ordinals,"RELINK_WRAPPER_FORK_PIN")
        seen[child]=(parent,o);ordinals.add((parent,o))
    need(set(seen)==set(l)-{root} and s["ordinal"]<seen[n["pid"]][1]<seen[c["pid"]][1] and c["ordinal"]<seen[x["pid"]][1] and all((q["pid"],q["ordinal"]) not in ordinals for q in execs),"RELINK_WRAPPER_FORK_ORDER")
    need([(q["parentPid"],q["ordinal"]) for q in forks]==sorted(ordinals),"RELINK_WRAPPER_FORK_ORDINALS")
    return {"scope":"EXACT_NDK_ENV_BASH_DIRNAME_CLANG_LLD_LINEAGE","implicitEnvPathTokenSha256":wrapper_utility_pins()["env"]["pathTokenSha256"],"implicitEnvExplicitExec":False,"allTraceFilesExitZero":True,"forkEdges":forks}

def access_inventory(rows,allowed,driver,lld,entropy=None):
    """Bound actual owned exec lineage and readable FD resolved path tokens.
    Not a complete kernel access audit; unexpected successful open grammar
    blocks the second link rather than silently counting it as material proof.
    """
    need(type(rows) is dict and 0<len(rows)<=MAX_PIDS and sum(map(len,rows.values()))<=TRACE_CAP,"RELINK_TRACE_ROWS")
    parents={};execs=[];opened=set();lineage=[];entropy_events=[];forks=[]
    for pid,raw in sorted(rows.items()):
        lines=raw.splitlines();need(lines and lines[-1]==b"+++ exited with 0 +++","RELINK_TRACE_EXIT")
        for ordinal,line in enumerate(lines[:-1]):
            fd=entropy.event(line) if entropy is not None else None
            if fd is not None:
                need(len(entropy_events)<32,"RELINK_ENTROPY_EVENT_CAP")
                entropy_events.append({"pid":pid,"ordinal":ordinal,"fd":fd,"rowSha256":sha(line),"rowBytes":len(line)})
                continue
            e=EXEC.fullmatch(line)
            if e:
                p=e.group(1).decode("ascii");need(p in allowed,"RELINK_UNKNOWN_EXEC");execs.append({"pid":pid,"ordinal":ordinal,"pathTokenSha256":sha(p.encode()),"role":allowed[p]});continue
            f=FORK.fullmatch(line)
            if f:
                child=int(f.group(1));need(child!=pid and child not in parents,"RELINK_TRACE_PARENT");parents[child]=pid;forks.append({"parentPid":pid,"childPid":child,"ordinal":ordinal});continue
            m=OPEN.fullmatch(line)
            if m:
                p=m.group(2).decode("ascii",errors="strict");need(str(PurePosixPath(p))==p and ".." not in PurePosixPath(p).parts and not any(ord(c)<32 or ord(c)==127 for c in p),"RELINK_TRACE_OPEN_PATH")
                need(p!=ENTROPY_DEVICE and not p.startswith("/dev/"),"RELINK_OTHER_DEVICE_OPEN")
                if re.search(rb"\bO_(?:RDONLY|RDWR)\b",line) and b"O_PATH" not in line:
                    opened.add(p);need(len(opened)<=MAX_OPEN_PATHS,"RELINK_TRACE_OPEN_CAP")
                continue
            if line.startswith((b"openat(",b"openat2(",b"execve(",b"execveat(")):
                need(re.search(rb"\s+=\s+-1 [A-Z0-9]+ \([^\r\n]{1,160}\)$",line) is not None,"RELINK_UNKNOWN_ACCESS_OR_EXEC")
            elif line.startswith((b"clone(",b"clone3(",b"fork(",b"vfork(")):
                need(re.search(rb"\s+=\s+-1 [A-Z0-9]+ \([^\r\n]{1,160}\)$",line) is not None,"RELINK_UNKNOWN_FORK")
            elif not line.startswith((b"wait4(",b"waitid(",b"exit(",b"exit_group(")):
                raise ValueError("RELINK_TRACE_GRAMMAR")
        lineage.append({"pid":pid,"bytes":len(raw),"sha256":sha(raw)})
    root=set(rows)-set(parents);need(len(root)==1 and set(parents)<=set(rows),"RELINK_TRACE_LINEAGE")
    r=next(iter(root))
    for p in parents:
        active=set()
        while p!=r:need(p in parents and p not in active,"RELINK_TRACE_CYCLE");active.add(p);p=parents[p]
    for q in lineage:q["parent"]=parents.get(q["pid"])
    need(SDK+"/"+TOOLCHAIN[1]["name"] in lld,"RELINK_WRAPPER_LLD_PIN")
    wrapper=wrapper_exec_topology(r,lineage,execs,forks,sha(str(driver).encode()))
    tokens=sorted(sha(p.encode()) for p in opened)
    observation={"rootPid":r,"lineage":lineage,"successfulExecs":execs,"wrapperLineage":wrapper,"openedPathCount":len(opened),"openedPathTokens":tokens,"openedPathInventorySha256":sha(pack(tokens)),"scope":"OWNED_ACTUAL_EXEC_AND_OPEN_PATH_OBSERVATION_NOT_LINKED_CLOSURE"}
    if entropy is not None:observation["entropyDeviceObservation"]=entropy.observation(entropy_events)
    return opened,observation

class BoundedDriverOutput:
    def __init__(self,stdout,stderr,cap):self.files={"stdout":stdout,"stderr":stderr};self.cap=cap;self.sizes={k:0 for k in self.files};self.hashes={k:hashlib.sha256() for k in self.files};self.observed=0;self.exceeded=False
    def write(self,role,raw):
        need(role in self.files and type(raw) is bytes and not self.exceeded,"RELINK_DRIVER_CAPTURE_STATE")
        self.observed+=len(raw);remaining=self.cap-sum(self.sizes.values());part=raw[:remaining];self.files[role].write(part);self.hashes[role].update(part);self.sizes[role]+=len(part)
        if len(raw)>remaining:self.exceeded=True;raise ValueError("RELINK_TRACE_DRIVER_OUTPUT_CAP")
    def receipt(self):
        r={"status":"OUTPUT_CAP_EXCEEDED" if self.exceeded else "BOUNDED_HASH_ONLY","stdoutBytes":self.sizes["stdout"],"stderrBytes":self.sizes["stderr"]}
        if self.exceeded:r.update(observedMinimumBytes=self.observed,stdoutPrefixSha256=self.hashes["stdout"].hexdigest(),stderrPrefixSha256=self.hashes["stderr"].hexdigest())
        else:r.update(stdoutSha256=self.hashes["stdout"].hexdigest(),stderrSha256=self.hashes["stderr"].hexdigest())
        return r

def trace_run(argv,env,root,tracer,allowed,driver,lld):
    with contextlib.ExitStack() as stack:
        entropy=EntropyHold(stack)
        result=_trace_run(argv,env,root,tracer,allowed,driver,lld,entropy)
        entropy.recheck();return result

def _trace_run(argv,env,root,tracer,allowed,driver,lld,entropy):
    root.mkdir(mode=0o700,exist_ok=False);trace_root=root/"trace-files";trace_root.mkdir(mode=0o700)
    stdout=root/"stdout";stderr=root/"stderr"
    cmd=[str(tracer),"-ff","-yy","-e","trace=execve,execveat,openat,openat2,clone,clone3,fork,vfork,wait4,waitid,exit,exit_group","-e","signal=none","-s","4096","-o",str(trace_root/"trace"),"--",*argv]
    start=time.monotonic();failure=None
    with stdout.open("xb") as out,stderr.open("xb") as err,selectors.DefaultSelector() as sel:
        capture=BoundedDriverOutput(out,err,DRIVER_OUTPUT_CAP)
        with subprocess.Popen(cmd,env=dict(env),stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True) as proc:
            need(os.getpgid(proc.pid)==proc.pid,"RELINK_TRACE_GROUP")
            for role,pipe in (("stdout",proc.stdout),("stderr",proc.stderr)):sel.register(pipe,selectors.EVENT_READ,role)
            try:
                while sel.get_map() or proc.poll() is None:
                    trace_rows(trace_root);need(time.monotonic()-start<=600,"RELINK_TRACE_TIMEOUT")
                    for key,_ in sel.select(.05):
                        chunk=os.read(key.fileobj.fileno(),min(65536,DRIVER_OUTPUT_CAP-sum(capture.sizes.values())+1))
                        if chunk:capture.write(key.data,chunk)
                        else:sel.unregister(key.fileobj)
                rc=proc.wait(timeout=5)
            except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
                if proc.poll() is None and os.getpgid(proc.pid)==proc.pid:os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=5)
                failure=safe_code(exc);rc=proc.returncode
            pid=proc.pid
    try:os.killpg(pid,0)
    except ProcessLookupError:pass
    else:raise ValueError("RELINK_TRACE_GROUP_NOT_DRAINED")
    need(stdout.stat().st_size==capture.sizes["stdout"] and stderr.stat().st_size==capture.sizes["stderr"],"RELINK_DRIVER_CAPTURE_SIZE")
    record={"tracerCommandSha256":sha(pack(cmd)),"tracerExit":rc,"returnedExit":rc,"groupAbsent":True,"driverOutput":capture.receipt()}
    if failure or rc:
        record.update(status="NONPASS",reason=failure or "RELINK_TRACE_DRIVER_EXIT",returnedExit=rc if rc else 1)
        print("RELINK_TRACE_NONPASS "+json.dumps(record,sort_keys=True,separators=(",",":")),flush=True,file=__import__("sys").stderr)
        return record["returnedExit"],None,record
    try:opened,observed=access_inventory(trace_rows(trace_root,read=True),allowed,driver,lld,entropy)
    except (ValueError,OSError,UnicodeError) as exc:
        record.update(status="NONPASS",reason=safe_code(exc));return rc,None,record
    record.update(status="OBSERVED",trace=observed);return rc,opened,record

def effective_dep_pair(first_raw,second_raw,lld,output,mapfile,audit,target):
    from android_0111_relink_trusted_caller import linker_slots
    # Dependency option is separately a write-side output, not a link input.
    first=effective_linker(first_raw,lld);second=effective_linker(second_raw,lld)
    root=PurePosixPath(audit);fd=str(root/(target+".inputs.d"));sd=str(root/(target+".relink.inputs.d"));newout=root/(target+".relink.so");newmap=root/(target+".relink.map")
    di=[i for i,x in enumerate(first) if "dependency-file" in x];need(len(di)==1 and first[di[0]]=="--dependency-file="+fd,"RELINK_EFFECTIVE_DEPFILE")
    oi,(mi,prefix)=linker_slots(first,output,mapfile);need(len({oi,mi,di[0]})==3,"RELINK_EFFECTIVE_DEPFILE_SLOT")
    expected=list(first);expected[oi]=str(newout);expected[mi]=prefix+str(newmap);expected[di[0]]="--dependency-file="+sd
    need(expected==second,"RELINK_EFFECTIVE_DEPFILE_DRIFT")
    return first,second

def main():
    p=argparse.ArgumentParser();p.add_argument("--preflight",action="store_true",required=True);p.parse_args();row=preflight(os.environ);print("ANDROID_RELINK_PREFLIGHT_OBSERVED "+sha(pack(row)),flush=True)
class HeldDir:
    def __init__(self,stack,p):
        self.path=exactpath(p);self.fd=os.open(self.path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);stack.callback(os.close,self.fd)
        st=os.fstat(self.fd);need(stat.S_ISDIR(st.st_mode),"RELINK_DIRECTORY_HOLD");self.key=(st.st_dev,st.st_ino);self.recheck()
    def recheck(self):
        a=self.path.stat();b=os.fstat(self.fd);need(exactpath(self.path)==self.path and (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino)==self.key,"RELINK_DIRECTORY_CHANGED")

def map_dependency_tokens(observation,inventory):
    indexed={q["identity"]:q for q in inventory["inputs"]};tokens=[]
    for q in observation["files"]:
        d=indexed.get(q["identity"]);need(d is not None and (d["bytes"],d["sha256"])==(q["bytes"],q["sha256"]),"RELINK_MAP_DEPFILE_INPUT_UNPROVEN");tokens.append(d["pathTokenSha256"])
    need(tokens and len(tokens)==len(set(tokens)),"RELINK_MAP_DEPFILE_TOKEN_SET")
    return sorted(tokens)

NDK_ROOT=SDK+"/ndk/30.0.16248370"
NDK_TOOLCHAIN=NDK_ROOT+"/toolchains/llvm/prebuilt/linux-x86_64"
MULTIARCH={"aarch64-linux-android":"aarch64-linux-android","armv7-linux-androideabi":"arm-linux-androideabi","x86_64-linux-android":"x86_64-linux-android"}

def ndk_alias_pairs(target,role):
    # Exact known source-derived effective Clang sysroot spellings only.
    # Direct operands only the two Android shared CRT objects.
    need(target in MULTIARCH,"RELINK_ALIAS_TARGET")
    triple=MULTIARCH[target]
    tails=({"direct-input":[f"/usr/lib/{triple}/28/crtbegin_so.o",f"/usr/lib/{triple}/28/crtend_so.o"],
            "search-directory":["",f"/usr/lib/{triple}/28",f"/usr/lib/{triple}","/usr/lib"]}.get(role,[]))
    return {NDK_TOOLCHAIN+"/bin/../sysroot"+x:NDK_TOOLCHAIN+"/sysroot"+x for x in tails}

def alias_binding(raw,canonical,role):
    return {"role":role,"lexicalPathTokenSha256":sha(raw.encode()),"canonicalPathTokenSha256":sha(canonical.encode())}

def check_ndk_alias(raw,canonical,role,target,hold_dir):
    need(ndk_alias_pairs(target,role).get(raw)==canonical,"RELINK_NDK_ALIAS_SCOPE")
    p=Path(raw);q=Path(canonical);base=Path(NDK_ROOT)
    need(p.is_absolute() and q.is_relative_to(base) and p.resolve(strict=True)==q and exactpath(q)==q,"RELINK_NDK_ALIAS_RESOLUTION")
    # Hold canonical NDK ancestry including the lexical bin traversed by ..,
    # and destination ancestors. No symlink in either traversal.
    leaf=q.parent if role=="direct-input" else q
    chain=[base];bin_dir=Path(NDK_TOOLCHAIN)/"bin"
    for endpoint in (bin_dir,leaf):
        cur=base
        for part in endpoint.relative_to(base).parts:
            cur=cur/part
            if cur not in chain:chain.append(cur)
    for d in chain:need(exactpath(d)==d and d.is_dir() and not d.is_symlink(),"RELINK_NDK_ALIAS_ANCESTOR");hold_dir(d)
    need((q.is_file() and not q.is_symlink()) if role=="direct-input" else (q.is_dir() and not q.is_symlink()),"RELINK_NDK_ALIAS_KIND")
    return q

class RootCapture:
    """Called only from existing witness() inside its live Held ExitStack."""
    def __init__(self,env):self.env=env;self.row,self.preflight_sha=read_preflight(env);self.status={"status":"NOT_RUN"};self.preheld={};self.dirs={};self.effective_aliases={}
    def before(self,stack,argv,source,outdir,audit,target,mapfile,driver,held_driver,objects,responses,output):
        self.stack=stack;self.argv=list(argv);self.source=source;self.audit=audit;self.target=target;self.mapfile=mapfile;self.driver=driver;self.output=output;self.root_objects=objects;self.responses=responses;self.held_driver=held_driver
        need(target in PINS and actual_driver_pin(driver,held_driver)==PINS[target],"RELINK_ROOT_DRIVER_PIN")
        _,self.tools=tool_holds(stack,self.row);check_tools(self.tools)
        self.scratch=audit/(target+"-relink-private");self.scratch.mkdir(mode=0o700,exist_ok=False)
        home=self.scratch/"home";tmp=self.scratch/"tmp";home.mkdir(mode=0o700);tmp.mkdir(mode=0o700)
        self.controlled={"PATH":"/usr/bin","LANG":"C","LC_ALL":"C","HOME":str(home),"TMPDIR":str(tmp)}
        for d in (Path("/usr/bin"),home,tmp,source,audit,outdir):self.hold_dir(d)
        self.roots=[("workspace",source),("android-ndk",exactpath(Path(SDK)/"ndk/30.0.16248370")),("cargo",exactpath(self.env["CARGO_HOME"])),("runner-temp",gate(self.env))]
        rust=exactpath(self.env["NSH_RELINK_RUST_SYSROOT"]);self.roots.append(("rust",rust))
        self.allowed={str(driver):"driver",str(held_driver.path):"driver"}
        for role,(p,q) in self.tools.items():
            if role in ("tracer","env"):continue
            for x in (p,q.path):
                k=str(x);need(k not in self.allowed or self.allowed[k]==role,"RELINK_EXEC_ALIAS");self.allowed[k]=role
        self.lld={str(x) for x in self.tools["lld"][:1]}|{str(self.tools["lld"][1].path)}
        expanded=expand_held(self.argv,responses,source,audit);need(self.argv.count("--no-default-config")==expanded.count("--no-default-config")==1,"RELINK_DEFAULT_CONFIG_NOT_DISABLED")
        self.relink,self.plan=plan_with_depfile(self.argv,expanded,source,audit,target,output,mapfile)
        for q in objects:self.preheld[str(q.path)]=q
        self.first_dep=audit/(target+".inputs.d");self.second_dep=audit/(target+".relink.inputs.d");self.second_output=audit/(target+".relink.so");self.second_map=audit/(target+".relink.map")
        need(all(not p.exists() and not p.is_symlink() for p in (self.first_dep,self.second_dep,self.second_output,self.second_map)),"RELINK_OUTPUT_NOT_FRESH")
        # Actual dry-run before the one ordinary first real link. Unknown
        # effective grammar remains a finite observation, never second-link GO.
        try:
            p1=self.probe(self.argv,self.scratch/"first-probe");p2=self.probe(self.relink,self.scratch/"second-probe")
            self.first_effective,self.second_effective=effective_dep_pair(p1,p2,self.tools["lld"][0],output,mapfile,audit,target)
            self.probes={"firstSha256":sha(p1),"secondSha256":sha(p2),"firstEffectiveArgvSha256":sha(pack(self.first_effective)),"secondEffectiveArgvSha256":sha(pack(self.second_effective)),"environmentSha256":sha(pack(self.controlled))}
            self.prehold_candidates()
        except (ValueError,OSError,UnicodeError) as exc:self.status={"status":"NONPASS","reason":safe_code(exc),"stage":"EFFECTIVE_PREFLIGHT"}
    def probe(self,argv,root):
        cmd=[str(self.driver),*argv,"-###"];rc,out,err=bounded_run(cmd,self.controlled,root);need(rc==0 and not out,"RELINK_EFFECTIVE_PROBE_EXIT");check_tools(self.tools);self.held_driver.recheck();return err
    def admit(self,p,role="direct"):
        raw=str(p);pairs=ndk_alias_pairs(self.target,role) if hasattr(self,"target") else {}
        if raw in pairs:
            canonical=pairs[raw];q=check_ndk_alias(raw,canonical,role,self.target,self.hold_dir)
            need(any(name=="android-ndk" and q.is_relative_to(r) and str(r)==NDK_ROOT for name,r in self.roots),"RELINK_INPUT_SCOPE")
            binding=(canonical,role);need(raw not in self.effective_aliases or self.effective_aliases[raw]==binding,"RELINK_NDK_ALIAS_ROLE")
            if role=="direct-input":
                k=str(q)
                if k not in self.preheld:self.preheld[k]=Held(self.stack,q,1<<30)
                self.preheld[k].recheck()
            self.effective_aliases[raw]=binding;return q
        p=Path(p);need(p.is_absolute() and str(p)==str(p.resolve(strict=True)) and any(p.is_relative_to(r) for _,r in self.roots),"RELINK_INPUT_SCOPE");return p
    def recheck_aliases(self):
        for raw,(canonical,role) in self.effective_aliases.items():
            need(ndk_alias_pairs(self.target,role).get(raw)==canonical,"RELINK_NDK_ALIAS_SCOPE")
            q=check_ndk_alias(raw,canonical,role,self.target,self.hold_dir)
            if role=="direct-input":need(str(q) in self.preheld,"RELINK_NDK_ALIAS_FILE_NOT_HELD");self.preheld[str(q)].recheck()
    def alias_observations(self):
        return [alias_binding(raw,canonical,role) for raw,(canonical,role) in sorted(self.effective_aliases.items())]
    def hold_dir(self,p):
        p=exactpath(p);k=str(p)
        if k not in self.dirs:self.dirs[k]=HeldDir(self.stack,p)
        self.dirs[k].recheck()
    def hold(self,p):
        p=self.admit(p);k=str(p)
        if k not in self.preheld:
            q=Held(self.stack,p,1<<30);self.preheld[k]=q
        q=self.preheld[k];q.recheck();return q
    def prehold_candidates(self):
        # Hold known direct paths and finite actual -L candidates. Unknown
        # dependency inputs discovered by actual first link remain separate.
        paths=set();dirs=[];names=set();a=self.first_effective;i=1
        special={str(self.output),str(self.mapfile),str(self.first_dep)}
        while i<len(a):
            v=a[i]
            if v in ("-o","-Map"):i+=2;continue
            if v.startswith(("-Map=","--dependency-file=")):i+=1;continue
            value=None
            if v in ("-L","--sysroot","-T","--script","--version-script","-rpath-link","--rpath-link"):
                need(i+1<len(a),"RELINK_EFFECTIVE_INPUT_ARG");i+=1;value=a[i]
            elif v.startswith(("-L/","-T/")):value=v[2:]
            elif v.startswith(("--sysroot=","--version-script=","--script=","--rpath-link=")):value=v.split("=",1)[1]
            elif v.startswith("/"):value=v
            if value is not None and value not in special:
                p=self.admit(value,"search-directory" if v in ("-L","--sysroot","-rpath-link","--rpath-link") or v.startswith(("-L/","--sysroot=","--rpath-link=")) else "direct-input")
                if p.is_dir():dirs.append(p);self.hold_dir(p)
                else:need(p.is_file(),"RELINK_EFFECTIVE_DIRECT_INPUT");paths.add(p)
            elif v=="-l" or v.startswith("-l"):
                if v=="-l":need(i+1<len(a),"RELINK_EFFECTIVE_LIBRARY_ARG");i+=1;n=a[i]
                else:n=v[2:]
                need(re.fullmatch(r":?[A-Za-z0-9_.+-]+",n),"RELINK_EFFECTIVE_LIBRARY_NAME");names.update({n[1:]} if n.startswith(":") else {"lib"+n+".a","lib"+n+".so"})
            i+=1
        need(len(dirs)<=128 and len(names)<=512,"RELINK_EFFECTIVE_SEARCH_BOUND")
        for d in set(dirs):
            for n in names:
                p=d/n
                if p.is_file():paths.add(self.admit(p,"library-candidate"))
        need(len(paths)<=20000,"RELINK_PREHOLD_FILE_CAP")
        for p in sorted(paths):self.hold(p)
        need(sum(q.size for q in self.preheld.values())<=2<<30,"RELINK_PREHOLD_BYTES_CAP")
    def recheck(self):
        check_tools(self.tools);self.held_driver.recheck();self.recheck_aliases()
        for q in [*self.preheld.values(),*self.responses,*self.dirs.values()]:q.recheck()
        expanded=expand_held(self.argv,self.responses,self.source,self.audit);v,p=plan_with_depfile(self.argv,expanded,self.source,self.audit,self.target,self.output,self.mapfile)
        need(v==self.relink and p==self.plan,"RELINK_ACTUAL_PLAN_CHANGED")
    def run_first(self,argv):
        need(argv==[str(self.driver),*self.argv],"RELINK_FIRST_ARGV");self.recheck()
        rc,self.first_access,self.first_trace=trace_run(argv,self.controlled,self.scratch/"first-trace",self.tools["tracer"][0],self.allowed,self.driver,self.lld)
        self.recheck();return rc
    def after(self,receipt,linked):
        base={"schema":1,"scope":"ACTUAL_ANDROID_FIRST_ROOT_RELINK_OBSERVATION_NOT_RELEASE","target":self.target,"preflightSha256":self.preflight_sha,"rootWitnessSha256":sha(pack(receipt)),"originalOutput":receipt["linkedOutput"],"plan":self.plan,"firstTrace":self.first_trace,"rightsApproved":False,"linkedClosureApproved":False,"releaseAuthorized":False,"actualRelink":"NOT_RUN"}
        if hasattr(self,"probes"):base["effectiveProbes"]=dict(self.probes,effectiveAliasBindings=self.alias_observations())
        try:
            fm=Held(self.stack,self.mapfile,256<<20);fd=Held(self.stack,self.first_dep,16<<20);need(fm.digest==receipt["map"]["sha256"],"RELINK_FIRST_MAP_DRIFT")
            deps=parse_depfile(fd.read(),self.output,[r for _,r in self.roots]);base["firstDependencySha256"]=fd.digest;base["dependencyCount"]=len(deps)
            prior=set(self.preheld);discovered=[];holds=[]
            for p in deps:
                if str(p) not in prior:discovered.append(str(p))
                holds.append(self.hold(p))
            inv=held_dependency_inventory(deps,holds,self.roots);base["heldDependencyInventory"]=inv;base["newlyDiscoveredAfterFirstPathTokens"]=sorted(sha(x.encode()) for x in discovered)
            if self.status["status"]=="NONPASS":raise ValueError(self.status["reason"])
            need(self.first_access is not None and all(str(p) in self.first_access for p in deps),"RELINK_FIRST_DEPFILE_ACCESS_UNPROVEN")
            base["firstDepfileObservedOpenPathTokens"]=sorted(sha(str(p).encode()) for p in deps)
            base["librarySelectionCandidates"]=library_candidates(self.first_effective,deps)
            # Newly discovered ordinary inputs are held after the first actual
            # access, not claimed to have prior byte proof. A second byte-match
            # candidate may still inform independent review, never a PASS.
            base["preFirstDependencyHoldComplete"]=not discovered
            from android_0111_material_observation import map_observations
            from android_0111_relink_witness_plan import compare_observed_maps
            first_map=map_observations(fm.read().decode("utf8",errors="strict"),self.roots);tokens=[q["pathTokenSha256"] for q in receipt["rootObjects"]];compare_observed_maps(first_map,first_map,tokens);base["firstMapDependencyMatchedPathTokens"]=map_dependency_tokens(first_map,inv)
            self.recheck();fm.recheck();fd.recheck();linked.recheck()
            need(all(not p.exists() and not p.is_symlink() for p in (self.second_output,self.second_map,self.second_dep)),"RELINK_SECOND_OUTPUT_NOT_FRESH")
            base["actualRelink"]="STARTED_NONPASS"
            rc,access,trace=trace_run([str(self.driver),*self.relink],self.controlled,self.scratch/"second-trace",self.tools["tracer"][0],self.allowed,self.driver,self.lld)
            base["secondTrace"]=trace;base["actualRelink"]="EXECUTED_NONPASS";base["secondExit"]=rc
            need(rc==0 and access is not None,"RELINK_SECOND_TRACE_NONPASS")
            self.recheck();fm.recheck();fd.recheck();linked.recheck();sm=Held(self.stack,self.second_map,256<<20);sd=Held(self.stack,self.second_dep,16<<20);so=Held(self.stack,self.second_output,1<<30)
            base["secondOutput"]={"bytes":so.size,"sha256":so.digest};base["secondMapSha256"]=sm.digest;base["secondObservedDependencySha256"]=sd.digest
            second_paths=parse_depfile(sd.read(),self.second_output,[r for _,r in self.roots]);need(all(str(p) in access for p in second_paths),"RELINK_SECOND_DEPFILE_ACCESS_UNPROVEN")
            comparison=compare_depfiles(fd.read(),sd.read(),self.output,self.second_output,[r for _,r in self.roots],holds,self.roots)
            base["secondDepfileObservedOpenPathTokens"]=sorted(sha(str(p).encode()) for p in second_paths);base["dependencyComparison"]=comparison
            second_map=map_observations(sm.read().decode("utf8",errors="strict"),self.roots);matched=map_dependency_tokens(second_map,inv);need(matched==base["firstMapDependencyMatchedPathTokens"],"RELINK_MAP_DEPFILE_TOKEN_DRIFT");comparison=compare_observed_maps(first_map,second_map,tokens);base["secondMapDependencyMatchedPathTokens"]=matched;base["mapComparison"]=comparison
            need(so.size==linked.size and so.digest==linked.digest,"RELINK_OUTPUT_BYTE_MISMATCH");self.recheck();linked.recheck();fm.recheck();fd.recheck();so.recheck();sm.recheck();sd.recheck()
            base["actualRelink"]="BYTE_MATCH_CANDIDATE" if not discovered else "BYTE_MATCH_AFTER_FIRST_DISCOVERY_CANDIDATE";base["status"]="OBSERVED_NOT_INDEPENDENT_REVIEW"
        except (ValueError,OSError,UnicodeError) as exc:base["status"]="NONPASS";base["reason"]=safe_code(exc)
        dest=self.audit/(self.target+".relink-observation.json");raw=pack(base);need(len(raw)<=8<<20,"RELINK_RECEIPT_BOUND")
        with dest.open("xb") as f:f.write(raw)


# Evidence reader: the writer's authority is not inferred from a candidate label.
BASE_FIELDS={"schema","scope","target","preflightSha256","rootWitnessSha256","originalOutput","plan","firstTrace","rightsApproved","linkedClosureApproved","releaseAuthorized","actualRelink","status"}
FIRST_FIELDS={"effectiveProbes","firstDependencySha256","dependencyCount","heldDependencyInventory","newlyDiscoveredAfterFirstPathTokens","firstDepfileObservedOpenPathTokens","librarySelectionCandidates","preFirstDependencyHoldComplete","firstMapDependencyMatchedPathTokens"}
SECOND_FIELDS={"secondTrace","secondExit","secondDepfileObservedOpenPathTokens","dependencyComparison","secondMapDependencyMatchedPathTokens","mapComparison","secondOutput","secondMapSha256","secondObservedDependencySha256"}
def h64(v):return type(v) is str and re.fullmatch(r"[0-9a-f]{64}",v) is not None
def integer(v,lo,hi):return type(v) is int and lo<=v<=hi
def fields(v,keys,label):need(type(v) is dict and set(v)==set(keys),label)
def hash_list(v,cap,nonempty=False):
    return type(v) is list and (not nonempty or bool(v)) and len(v)<=cap and all(h64(x) for x in v) and v==sorted(set(v))
def reason(v):return type(v) is str and re.fullmatch(r"[A-Z0-9_]{1,100}",v) is not None

def verified_plan(p,target,direct):
    fields(p,"schema scope target basePlan dependencyArgIndex firstDependencyIdentity secondDependencyIdentity relinkArgvSha256 releaseAuthorized".split(),"RELINK_READER_PLAN_SHAPE")
    b=p["basePlan"];fields(b,"schema scope target originalArgvSha256 relinkArgvSha256 originalArgumentCount changedArgumentIndexes outputIdentity mapIdentity actualRelink releaseAuthorized".split(),"RELINK_READER_BASE_PLAN")
    n=b["originalArgumentCount"];ix=b["changedArgumentIndexes"]
    need(type(p["schema"]) is int and p["schema"]==1 and p["scope"]=="SAME_ROOT_DRIVER_DEPFILE_PLAN_NOT_EXECUTED" and p["target"]==b["target"]==target and p["releaseAuthorized"] is False and type(b["schema"]) is int and b["schema"]==1 and b["scope"]=="SAME_ROOT_DRIVER_RELINK_PLAN_NOT_EXECUTED" and b["actualRelink"]=="NOT_RUN" and b["releaseAuthorized"] is False,"RELINK_READER_PLAN_SCOPE")
    need(integer(n,2,100000) and n==direct["argumentCount"] and b["originalArgvSha256"]==direct["argvSha256"] and all(h64(x) for x in (b["originalArgvSha256"],b["relinkArgvSha256"],p["relinkArgvSha256"])) and len({b["originalArgvSha256"],b["relinkArgvSha256"],p["relinkArgvSha256"]})==3 and type(ix) is list and len(ix)==2 and all(integer(x,0,n-1) for x in ix) and ix[0]>0 and ix[0]!=ix[1] and ix[0]-1!=ix[1] and integer(p["dependencyArgIndex"],0,n-1) and p["dependencyArgIndex"] not in ix and p["dependencyArgIndex"]!=ix[0]-1,"RELINK_READER_PLAN_ARGS")
    need(b["outputIdentity"]=="audit/"+target+".relink.so" and b["mapIdentity"]=="audit/"+target+".relink.map" and p["firstDependencyIdentity"]=="audit/"+target+".inputs.d" and p["secondDependencyIdentity"]=="audit/"+target+".relink.inputs.d","RELINK_READER_PLAN_OUTPUTS")

def verified_trace(row,target,preflight,driver_pin,expected_exit=None):
    common={"tracerCommandSha256","tracerExit","returnedExit","groupAbsent","driverOutput","status"}
    need(type(row) is dict and row.get("status") in ("OBSERVED","NONPASS"),"RELINK_READER_TRACE_STATUS")
    fields(row,common|({"trace"} if row["status"]=="OBSERVED" else {"reason"}),"RELINK_READER_TRACE_SHAPE")
    need(h64(row["tracerCommandSha256"]) and integer(row["tracerExit"],-255,255) and integer(row["returnedExit"],-255,255) and (row["tracerExit"]==row["returnedExit"] or (row["tracerExit"]==0 and row["returnedExit"]==1 and row["status"]=="NONPASS")) and row["groupAbsent"] is True and (expected_exit is None or row["returnedExit"]==expected_exit),"RELINK_READER_TRACE_EXIT")
    capture=row["driverOutput"];need(type(capture) is dict and capture.get("status") in ("BOUNDED_HASH_ONLY","OUTPUT_CAP_EXCEEDED"),"RELINK_READER_DRIVER_CAPTURE")
    cap_fields={"status","stdoutBytes","stderrBytes"};fields(capture,cap_fields|({"stdoutSha256","stderrSha256"} if capture["status"]=="BOUNDED_HASH_ONLY" else {"observedMinimumBytes","stdoutPrefixSha256","stderrPrefixSha256"}),"RELINK_READER_DRIVER_CAPTURE_SHAPE")
    need(all(integer(capture[k],0,2**63-1) for k in ("stdoutBytes","stderrBytes")),"RELINK_READER_DRIVER_CAPTURE_SIZE")
    if capture["status"]=="BOUNDED_HASH_ONLY":need(capture["stdoutBytes"]+capture["stderrBytes"]<=DRIVER_OUTPUT_CAP and h64(capture["stdoutSha256"]) and h64(capture["stderrSha256"]),"RELINK_READER_DRIVER_CAPTURE_HASH")
    else:need(row["status"]=="NONPASS" and capture["stdoutBytes"]+capture["stderrBytes"]==DRIVER_OUTPUT_CAP and integer(capture["observedMinimumBytes"],DRIVER_OUTPUT_CAP+1,DRIVER_OUTPUT_CAP+65536) and h64(capture["stdoutPrefixSha256"]) and h64(capture["stderrPrefixSha256"]),"RELINK_READER_DRIVER_CAPTURE_CAP")
    if row["status"]=="NONPASS":need(reason(row["reason"]),"RELINK_READER_TRACE_REASON");return None
    need(row["tracerExit"]==row["returnedExit"]==0 and capture["status"]=="BOUNDED_HASH_ONLY","RELINK_READER_TRACE_SUCCESS")
    t=row["trace"];trace_fields=set("rootPid lineage successfulExecs openedPathCount openedPathTokens openedPathInventorySha256 scope".split())
    fields(t,trace_fields|({"entropyDeviceObservation"} if "entropyDeviceObservation" in t else set())|({"wrapperLineage"} if "wrapperLineage" in t else set()),"RELINK_READER_TRACE_CONTENT")
    need(t["scope"]=="OWNED_ACTUAL_EXEC_AND_OPEN_PATH_OBSERVATION_NOT_LINKED_CLOSURE" and integer(t["rootPid"],1,2**31-1) and type(t["lineage"]) is list and 0<len(t["lineage"])<=MAX_PIDS and hash_list(t["openedPathTokens"],MAX_OPEN_PATHS) and t["openedPathCount"]==len(t["openedPathTokens"]) and type(t["openedPathCount"]) is int and t["openedPathInventorySha256"]==sha(pack(t["openedPathTokens"])),"RELINK_READER_TRACE_INVENTORY")
    l={};total=0
    for q in t["lineage"]:
        fields(q,"pid parent bytes sha256".split(),"RELINK_READER_LINEAGE_SHAPE");need(integer(q["pid"],1,2**31-1) and q["pid"] not in l and (q["parent"] is None or integer(q["parent"],1,2**31-1)) and integer(q["bytes"],1,TRACE_CAP) and h64(q["sha256"]),"RELINK_READER_LINEAGE_ROW");l[q["pid"]]=q;total+=q["bytes"]
    root=t["rootPid"];need(total<=TRACE_CAP and root in l and {p for p,q in l.items() if q["parent"] is None}=={root},"RELINK_READER_LINEAGE_ROOT")
    for p in l:
        active=set()
        while p!=root:need(p in l and p not in active and l[p]["parent"] is not None,"RELINK_READER_LINEAGE_CYCLE");active.add(p);p=l[p]["parent"]
    allowed={}
    def pin(role,tokens):
        for h in tokens:need(h64(h) and (h not in allowed or allowed[h]==role),"RELINK_READER_EXEC_PIN");allowed[h]=role
    pin("driver",[driver_pin["pathTokenSha256"],driver_pin["resolvedPathTokenSha256"]])
    for label,q in zip(("clang","lld"),TOOLCHAIN):pin(label,[sha((SDK+"/"+q[k]).encode()) for k in ("name","resolved")])
    for label,q in preflight["utilities"].items():
        if label not in ("tracer","env"):pin(label,[q["pathTokenSha256"],q["resolvedPathTokenSha256"]])
    ex=t["successfulExecs"];need(type(ex) is list and 3<=len(ex)<=MAX_PIDS*3,"RELINK_READER_EXEC_COUNT")
    for q in ex:
        fields(q,set("pid pathTokenSha256 role".split())|({"ordinal"} if "wrapperLineage" in t else set()),"RELINK_READER_EXEC_ROW")
        need(integer(q["pid"],1,2**31-1) and q["pid"] in l and h64(q["pathTokenSha256"]) and q["pathTokenSha256"] in allowed and allowed[q["pathTokenSha256"]]==q["role"],"RELINK_READER_EXEC_BINDING")
    if "wrapperLineage" in t:
        w=t["wrapperLineage"];fields(w,"scope implicitEnvPathTokenSha256 implicitEnvExplicitExec allTraceFilesExitZero forkEdges".split(),"RELINK_READER_WRAPPER_SHAPE")
        need(all(preflight["utilities"].get(role)==pin for role,pin in wrapper_utility_pins().items()),"RELINK_READER_WRAPPER_UTILITIES")
        need(w["allTraceFilesExitZero"] is True and w["implicitEnvExplicitExec"] is False and wrapper_exec_topology(root,t["lineage"],ex,w["forkEdges"],driver_pin["pathTokenSha256"])==w,"RELINK_READER_WRAPPER_TOPOLOGY")
    else:
        # Historical writer shape only; removing the new marker cannot admit
        # the observed publisher shell topology.
        need(not all(preflight["utilities"].get(role)==pin for role,pin in wrapper_utility_pins().items()),"RELINK_READER_WRAPPER_MARKER_REQUIRED")
        need([q["role"] for q in ex if q["pid"]==root]==["driver","clang"] and sum(q["role"]=="driver" for q in ex)==sum(q["role"]=="clang" for q in ex)==sum(q["role"]=="lld" for q in ex)==1 and next(q["pid"] for q in ex if q["role"]=="lld")!=root,"RELINK_READER_EXEC_CHAIN")
    if "entropyDeviceObservation" in t:
        e=t["entropyDeviceObservation"];fields(e,"device deviceIdentitySha256 cwdTokenSha256 count events linkedMaterial determinismProven".split(),"RELINK_READER_ENTROPY_SHAPE")
        need(e["device"]=="URANDOM_CHAR_1_9" and h64(e["deviceIdentitySha256"]) and h64(e["cwdTokenSha256"]) and e["linkedMaterial"] is False and e["determinismProven"] is False and integer(e["count"],0,32) and type(e["events"]) is list and len(e["events"])==e["count"] and sha(ENTROPY_DEVICE.encode()) not in t["openedPathTokens"],"RELINK_READER_ENTROPY_SCOPE")
        ranks=[]
        for q in e["events"]:
            fields(q,"pid ordinal fd rowSha256 rowBytes".split(),"RELINK_READER_ENTROPY_EVENT")
            need(integer(q["pid"],1,2**31-1) and q["pid"] in l and integer(q["ordinal"],0,TRACE_CAP) and integer(q["fd"],1,2**31-1) and h64(q["rowSha256"]) and integer(q["rowBytes"],1,8192),"RELINK_READER_ENTROPY_EVENT_PIN")
            ranks.append((q["pid"],q["ordinal"]))
        need(ranks==sorted(set(ranks)),"RELINK_READER_ENTROPY_EVENT_ORDER")
        if "wrapperLineage" in t:need(not set(ranks)&({(q["pid"],q["ordinal"]) for q in ex}|{(q["parentPid"],q["ordinal"]) for q in t["wrapperLineage"]["forkEdges"]}),"RELINK_READER_ENTROPY_ORDINAL_COLLISION")
    return set(t["openedPathTokens"])

def verified_inventory(inv,count):
    fields(inv,"inputs scriptEdgeTokens scope linkedClosureApproved rightsApproved releaseAuthorized".split(),"RELINK_READER_INVENTORY_SHAPE")
    need(inv["scope"]=="FIRST_OBSERVED_DEPFILE_INPUTS_HELD_NOT_PRE_FIRST_OR_LINKED_CLOSURE" and all(inv[k] is False for k in ("linkedClosureApproved","rightsApproved","releaseAuthorized")) and type(inv["inputs"]) is list and integer(count,1,20000) and len(inv["inputs"])==count,"RELINK_READER_INVENTORY_SCOPE")
    tokens=set();ids=set();size=0
    for q in inv["inputs"]:
        fields(q,"identity pathTokenSha256 bytes sha256".split(),"RELINK_READER_INPUT_ROW");ident=q["identity"]
        need(type(ident) is str and len(ident)<=4096 and not any(ord(c)<32 or ord(c)==127 for c in ident) and str(PurePosixPath(ident))==ident and ".." not in PurePosixPath(ident).parts and ident.split('/')[0] in ("workspace","rust","android-ndk","cargo","runner-temp") and '/' in ident and not ident.endswith('/') and ident not in ids and h64(q["pathTokenSha256"]) and q["pathTokenSha256"] not in tokens and h64(q["sha256"]) and integer(q["bytes"],1,1<<30),"RELINK_READER_INPUT_PIN")
        ids.add(ident);tokens.add(q["pathTokenSha256"]);size+=q["bytes"]
    need(size<=2<<30 and [q["identity"] for q in inv["inputs"]]==sorted(ids) and type(inv["scriptEdgeTokens"]) is dict and set(inv["scriptEdgeTokens"])<=tokens,"RELINK_READER_INPUT_INVENTORY")
    for refs in inv["scriptEdgeTokens"].values():need(type(refs) is list and refs and len(refs)<=20000 and all(h64(x) and x in tokens for x in refs) and refs==sorted(refs),"RELINK_READER_SCRIPT_EDGES")
    return tokens

def validate_relink_observation(raw,receipt,direct,preflight,preflight_sha,target):
    def unique(pairs):
        d={}
        for k,v in pairs:need(k not in d,"RELINK_READER_DUPLICATE_JSON_KEY");d[k]=v
        return d
    need(type(raw) is bytes and 0<len(raw)<=8<<20 and h64(preflight_sha) and sha(pack(preflight))==preflight_sha,"RELINK_READER_BOUND_PREFLIGHT")
    row=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("RELINK_READER_NONFINITE")))
    need(type(row) is dict and BASE_FIELDS<=set(row)<=BASE_FIELDS|FIRST_FIELDS|SECOND_FIELDS|{"reason"} and pack(row)==raw,"RELINK_READER_CANONICAL_SHAPE")
    candidate=row["actualRelink"] in ("BYTE_MATCH_CANDIDATE","BYTE_MATCH_AFTER_FIRST_DISCOVERY_CANDIDATE")
    if candidate:fields(row,BASE_FIELDS|FIRST_FIELDS|SECOND_FIELDS,"RELINK_READER_CANDIDATE_FULL_SCHEMA")
    else:need(reason(row.get("reason")) and row["status"]=="NONPASS" and row["actualRelink"] in ("NOT_RUN","STARTED_NONPASS","EXECUTED_NONPASS"),"RELINK_READER_NONPASS_SCOPE")
    need(type(row["schema"]) is int and row["schema"]==1 and row["scope"]=="ACTUAL_ANDROID_FIRST_ROOT_RELINK_OBSERVATION_NOT_RELEASE" and row["target"]==target==direct["target"] and row["preflightSha256"]==preflight_sha and row["rootWitnessSha256"]==receipt["rootCodegenWitnessSha256"]==sha(pack(direct)) and row["originalOutput"]==direct["linkedOutput"]=={"identity":"workspace/"+receipt["linkedOutput"],"bytes":receipt["linkedBytes"],"sha256":receipt["linkedSha256"]} and all(row[k] is False for k in ("rightsApproved","linkedClosureApproved","releaseAuthorized")),"RELINK_READER_ROOT_BINDING")
    verified_plan(row["plan"],target,direct);opened1=verified_trace(row["firstTrace"],target,preflight,direct["driver"],0)
    if "effectiveProbes" in row:
        probes=row["effectiveProbes"];keys=set("firstSha256 secondSha256 firstEffectiveArgvSha256 secondEffectiveArgvSha256 environmentSha256".split())
        fields(probes,keys|({"effectiveAliasBindings"} if "effectiveAliasBindings" in probes else set()),"RELINK_READER_PROBE_SHAPE");need(all(h64(probes[k]) for k in keys) and probes["firstSha256"]!=probes["secondSha256"] and probes["firstEffectiveArgvSha256"]!=probes["secondEffectiveArgvSha256"],"RELINK_READER_PROBE_PINS")
        if "effectiveAliasBindings" in probes:
            aliases=probes["effectiveAliasBindings"];allowed=[alias_binding(a,b,role) for role in ("direct-input","search-directory") for a,b in ndk_alias_pairs(target,role).items()]
            need(type(aliases) is list and len(aliases)<=len(allowed) and all(q in allowed for q in aliases) and len({q["lexicalPathTokenSha256"] for q in aliases})==len(aliases),"RELINK_READER_NDK_ALIAS_BINDINGS")
    need(("firstDependencySha256" in row)==("dependencyCount" in row),"RELINK_READER_DEPFILE_PAIR")
    if "dependencyCount" in row:need(h64(row["firstDependencySha256"]) and integer(row["dependencyCount"],1,20000),"RELINK_READER_DEPFILE_PIN")
    tokens=None
    need(("heldDependencyInventory" in row)==("newlyDiscoveredAfterFirstPathTokens" in row),"RELINK_READER_HELD_PAIR")
    if "heldDependencyInventory" in row:
        need("dependencyCount" in row,"RELINK_READER_HELD_DEPFILE");tokens=verified_inventory(row["heldDependencyInventory"],row["dependencyCount"]);discovered=row["newlyDiscoveredAfterFirstPathTokens"];need(hash_list(discovered,20000) and set(discovered)<=tokens,"RELINK_READER_DISCOVERED_PINS")
    if "firstDepfileObservedOpenPathTokens" in row:need(tokens is not None and opened1 is not None and hash_list(row["firstDepfileObservedOpenPathTokens"],20000,True) and set(row["firstDepfileObservedOpenPathTokens"])==tokens<=opened1,"RELINK_READER_FIRST_ACCESS")
    if "librarySelectionCandidates" in row:
        libs=row["librarySelectionCandidates"];need(tokens is not None and type(libs) is list and len(libs)<=20000,"RELINK_READER_LIBRARY_SCOPE")
        ix=set()
        for q in libs:fields(q,"argumentIndex name state pathTokenSha256".split(),"RELINK_READER_LIBRARY_ROW");need(integer(q["argumentIndex"],1,100000) and q["argumentIndex"] not in ix and type(q["name"]) is str and re.fullmatch(r":?[A-Za-z0-9_.+-]+",q["name"]) and q["state"] in ("static","dynamic") and q["pathTokenSha256"] in tokens,"RELINK_READER_LIBRARY_PIN");ix.add(q["argumentIndex"])
    if "preFirstDependencyHoldComplete" in row:need(tokens is not None and "firstDepfileObservedOpenPathTokens" in row and "librarySelectionCandidates" in row and type(row["preFirstDependencyHoldComplete"]) is bool and row["preFirstDependencyHoldComplete"]==(not row["newlyDiscoveredAfterFirstPathTokens"]),"RELINK_READER_DISCOVERED_FLAG")
    if "firstMapDependencyMatchedPathTokens" in row:need(tokens is not None and hash_list(row["firstMapDependencyMatchedPathTokens"],20000,True) and set(row["firstMapDependencyMatchedPathTokens"])<=tokens,"RELINK_READER_FIRST_MAP_DEPFILE")
    if row["actualRelink"]=="NOT_RUN":need(not set(row)&SECOND_FIELDS,"RELINK_READER_UNRUN_SECOND")
    else:need(FIRST_FIELDS<=set(row) and opened1 is not None,"RELINK_READER_SECOND_WITHOUT_FIRST")
    opened2=None
    need(("secondTrace" in row)==("secondExit" in row),"RELINK_READER_SECOND_TRACE_PAIR")
    if "secondTrace" in row:need(integer(row["secondExit"],-255,255),"RELINK_READER_SECOND_EXIT");opened2=verified_trace(row["secondTrace"],target,preflight,direct["driver"],row["secondExit"])
    if row["actualRelink"]=="STARTED_NONPASS":need(not set(row)&SECOND_FIELDS,"RELINK_READER_STARTED_PARTIAL")
    if row["actualRelink"]=="EXECUTED_NONPASS":need("secondTrace" in row,"RELINK_READER_EXECUTED_TRACE")
    if "secondDepfileObservedOpenPathTokens" in row:need(tokens is not None and opened2 is not None and hash_list(row["secondDepfileObservedOpenPathTokens"],20000,True) and set(row["secondDepfileObservedOpenPathTokens"])==tokens<=opened2,"RELINK_READER_SECOND_ACCESS")
    if "dependencyComparison" in row:
        d=row["dependencyComparison"];fields(d,"firstDependencySha256 secondDependencySha256 heldInventorySha256 inputCount scope releaseAuthorized".split(),"RELINK_READER_DEP_COMPARE_SHAPE");need(tokens is not None and "secondDepfileObservedOpenPathTokens" in row and d["scope"]=="DEPFILE_EQUAL_SET_CANDIDATE_NOT_ACTUAL_RELINK_OR_RIGHTS" and d["releaseAuthorized"] is False and d["inputCount"]==len(tokens) and type(d["inputCount"]) is int and d["firstDependencySha256"]==row["firstDependencySha256"] and h64(d["secondDependencySha256"]) and d["secondDependencySha256"]==row.get("secondObservedDependencySha256") and d["firstDependencySha256"]!=d["secondDependencySha256"] and d["heldInventorySha256"]==sha(pack(row["heldDependencyInventory"])),"RELINK_READER_DEP_COMPARE_PIN")
    if "secondMapDependencyMatchedPathTokens" in row:need(tokens is not None and hash_list(row["secondMapDependencyMatchedPathTokens"],20000,True) and set(row["secondMapDependencyMatchedPathTokens"])<=tokens and row["secondMapDependencyMatchedPathTokens"]==row.get("firstMapDependencyMatchedPathTokens"),"RELINK_READER_SECOND_MAP_DEPFILE")
    if "mapComparison" in row:
        m=row["mapComparison"];fields(m,"observedMapInputsSha256 observedFileCount observedOccurrences observedBytes unresolvedRootTokens linkedClosureApproved".split(),"RELINK_READER_MAP_COMPARE_SHAPE");need(h64(m["observedMapInputsSha256"]) and tokens is not None and integer(m["observedFileCount"],1,len(tokens)) and m["observedFileCount"]==len(row.get("secondMapDependencyMatchedPathTokens",[])) and integer(m["observedOccurrences"],m["observedFileCount"],5000000) and integer(m["observedBytes"],1,sum(q["bytes"] for q in row["heldDependencyInventory"]["inputs"])) and hash_list(m["unresolvedRootTokens"],len(direct["rootObjects"])) and set(m["unresolvedRootTokens"])<={q["pathTokenSha256"] for q in direct["rootObjects"]} and m["linkedClosureApproved"] is False,"RELINK_READER_MAP_COMPARE_PIN")
    need(("secondOutput" in row)==("secondMapSha256" in row)==("secondObservedDependencySha256" in row),"RELINK_READER_SECOND_OUTPUT_PAIR")
    if "secondOutput" in row:fields(row["secondOutput"],("bytes","sha256"),"RELINK_READER_SECOND_OUTPUT_SHAPE");need(integer(row["secondOutput"]["bytes"],1,1<<30) and h64(row["secondOutput"]["sha256"]) and h64(row["secondMapSha256"]) and h64(row["secondObservedDependencySha256"]),"RELINK_READER_SECOND_OUTPUT_PIN")
    if candidate:
        need(row["status"]=="OBSERVED_NOT_INDEPENDENT_REVIEW" and opened1 is not None and opened2 is not None and row["secondExit"]==0 and row["firstTrace"]["tracerCommandSha256"]!=row["secondTrace"]["tracerCommandSha256"] and bool(tokens) and row["preFirstDependencyHoldComplete"] is (row["actualRelink"]=="BYTE_MATCH_CANDIDATE") and row["secondOutput"]=={"bytes":receipt["linkedBytes"],"sha256":receipt["linkedSha256"]},"RELINK_READER_CANDIDATE_PROOF")
    return row

if __name__=="__main__":raise SystemExit(main())
