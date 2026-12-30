"""One ephemeral hosted emulator owner; no Windows/user device path."""
import hashlib,json,os,re,signal,subprocess,sys,time,shutil,stat,socket,ctypes
from pathlib import Path
ADB_PORT=15066; CONSOLE=5566; SERIAL="emulator-5566"; PKG="org.example.nsh.nestedvideo.fixture"
ADB_SHA256="7c8042370cb04ad0f6ead179174d8cc52f119ffbcafdefe6db9a4db49b731f95"
ADB_VERSION="37.0.3"; ADB_SOCKET=f"tcp:localhost:{ADB_PORT}"
SCAN_PORTS=set(range(5554,5684))
EXPECTED=("progressive_load_progress","nested_resize_parent_focus_back_key_window_local_session","retire_A_fresh_B","intersection_empty_ceiling_old_path","pending_prepare_replaced","progressive_gate_refuses_4_modes","component_destroy_parent_survives")
# Only these literal labels may reach hosted output. Never format exception text.
CODES={
 "ADB/emulator port collision":"PORT_COLLISION","unexpected default ADB":"DEFAULT_ADB",
 "private ADB listener owner mismatch":"ADB_LISTENER","owned emulator console absent":"CONSOLE_ABSENT",
 "console owner mismatch":"CONSOLE_OWNER","missing exact native markers":"NATIVE_MARKERS",
 "instrumentation success absent":"NATIVE_CODE","instrumentation failure":"NATIVE_FAILURE",
 "ephemeral workflow required":"HOST_SCOPE","KVM unavailable":"KVM_ACCESS",
 "KVM accel check":"KVM_ACCEL","existing ADB/emulator process":"EXISTING_PROCESS",
 "AVD identity":"AVD_IDENTITY","exact SDK system image missing":"SYSTEM_IMAGE",
 "owner deadline":"OWNER_DEADLINE","disk guard":"DISK_GUARD","runner disk preflight":"DISK_PREFLIGHT",
 "ADB exited":"ADB_EXITED","owner exited":"OWNER_EXITED","emulator boot process exited":"BOOT_EXITED",
 "boot deadline":"BOOT_DEADLINE","guest identity":"GUEST_IDENTITY","fixture package collision":"PACKAGE_COLLISION",
 "fixture install":"APK_INSTALL","instrumentation command failed":"NATIVE_COMMAND",
 "fixture installed package identity":"APK_INSTALLED_UID","fixture installed path":"APK_INSTALLED_PATH",
 "fixture installed SHA":"APK_INSTALLED_SHA","fixture host APK identity":"APK_HOST_SHA",
 "owner port drain failure":"PORT_DRAIN","owner group not drained":"GROUP_DRAIN",
 "owner forced drain":"FORCED_DRAIN",
 "owner terminated":"OWNER_TERMINATED","owner subreaper setup":"SUBREAPER_SETUP",
 "owner descendant reap bound":"DESCENDANT_REAP_BOUND","owner unscoped adopted descendant":"ADOPTED_DESCENDANT",
 "owner descendant abnormal exit":"DESCENDANT_ABNORMAL_EXIT","owner adopted identity changed":"ADOPTED_IDENTITY",
 "ADB version or binary mismatch":"ADB_PIN","ADB probe empty transport required":"ADB_PROBE_TRANSPORT",
 "ADB probe protocol":"ADB_PROBE_PROTOCOL","unexpected scan-range listener":"SCAN_PORT_COLLISION",
}
STAGES=("host_scope","adb_pin","kvm","port_preflight","process_preflight","avd_create","avd_inventory",
 "owner_preflight","adb_spawn","adb_listener","adb_probe","emulator_spawn","boot","guest_identity",
 "package_absent","apk_install","apk_installed_identity","instrumentation","teardown")
class OwnerError(RuntimeError):
 def __init__(self,label):super().__init__(CODES.get(label,"UNCLASSIFIED_GUARD"))
def need(ok,label):
 if not ok:raise OwnerError(label)
def failure_code(exc):
 if type(exc) is OwnerError:return str(exc) if str(exc) in CODES.values() else "UNCLASSIFIED_GUARD"
 if isinstance(exc,subprocess.TimeoutExpired):return "COMMAND_TIMEOUT"
 if isinstance(exc,subprocess.CalledProcessError):return "COMMAND_EXIT"
 if isinstance(exc,OSError):return "OS_ERROR"
 if isinstance(exc,KeyboardInterrupt):return "INTERRUPTED"
 return "UNCLASSIFIED_EXCEPTION"
def receipt(stage,state,**values):
 assert stage in STAGES and state in ("START","PASS","FAIL","OBSERVE")
 print("OWNER "+json.dumps({"stage":stage,"state":state,**values},sort_keys=True,separators=(",",":")),flush=True)
def bounded_log(path):
 # Fixed-size prefix/suffix and labels only: never print a raw path, URL or log.
 patterns={"option_error":rb"unknown (?:option|argument)|unrecognized option|invalid option",
           "bind_error":rb"address already in use|could not bind|cannot bind",
           "adb_hostname_unsupported":rb"listening on specified hostname currently unsupported",
           "adb_smartsocket_listener":rb"could not install \*smartsocket\* listener",
           "adb_fatal_check":rb"check failed:|assertion .* failed|fatal signal",
           "adb_mdns_init":rb"mdns.*(?:fatal|failed|error)",
           "adb_auth_init":rb"adb_auth.*(?:fatal|failed|error)",
           "avd_error":rb"unknown avd|cannot find avd|missing avd|avd.*not found",
           "kvm_error":rb"kvm.*(?:failed|denied|unavailable)|acceleration.*required",
           "gpu_error":rb"gpu.*(?:failed|unsupported)|egl.*failed|vulkan.*failed",
           "adb_usb_error":rb"usb.*(?:failed|error)|libusb.*(?:failed|error)",
           "adb_socket_error":rb"cannot.*socket|failed.*socket|cannot connect to daemon",
           "network_error":rb"restrict.*(?:invalid|unsupported)|network.*(?:invalid option|failed)"}
 try:
  if not stat.S_ISREG(path.lstat().st_mode):return {"status":"not_regular"}
  fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0))
  with os.fdopen(fd,"rb") as f:
   st=os.fstat(f.fileno());size=st.st_size
   if not stat.S_ISREG(st.st_mode):return {"status":"not_regular"}
   sample=f.read(32768)
   if size>32768:f.seek(max(32768,size-32768));sample+=f.read(32768)
  return {"bytes":size,"sample_sha256":hashlib.sha256(sample).hexdigest(),
          "labels":sorted(k for k,v in patterns.items() if re.search(v,sample,re.I))}
 except OSError:return {"status":"unavailable"}
def port_summary(observed):
 return {str(p):{"count":len(rs),"loopback":sum(a in (f"127.0.0.1:{p}",f"[::1]:{p}") for a,_ in rs),
                 "pid_count":sum(len(ids) for _,ids in rs)} for p,rs in observed.items()}
def guarded_rows():
 try:return port_summary(rows())
 except (OSError,subprocess.SubprocessError,ValueError):return {"status":"unavailable"}

def rows():
 text=subprocess.check_output(["ss","-H","-ltnp"],text=True,timeout=5)
 result={}
 for line in text.splitlines():
  fields=line.split()
  if len(fields)<5:continue
  local=fields[3]; port=local.rsplit(":",1)[-1]
  if not port.isdecimal():continue
  p=int(port)
  if p in (5037,ADB_PORT) or p in SCAN_PORTS:
   result.setdefault(p,[]).append((local,[int(x) for x in re.findall(r"pid=(\d+)",line)]))
 return result
def empty_ports(observed):
 need(not observed,"ADB/emulator port collision")
def validate_ports(observed,adb_pid,emulator_pgid=None,require_console=False):
 need(5037 not in observed,"unexpected default ADB")
 need(not ((set(observed)&SCAN_PORTS)-{CONSOLE,CONSOLE+1}),"unexpected scan-range listener")
 r=observed.get(ADB_PORT,[])
 need(r and all(a==f"127.0.0.1:{ADB_PORT}" and p==[adb_pid] for a,p in r),"private ADB listener owner mismatch")
 for port in (CONSOLE,CONSOLE+1):
  vals=observed.get(port,[])
  if require_console:need(vals,"owned emulator console absent")
  for address,pids in vals:
   need(emulator_pgid is not None and address in (f"127.0.0.1:{port}",f"[::1]:{port}") and pids and all(os.getpgid(p)==emulator_pgid for p in pids),"console owner mismatch")
# Only fixture-owned literal assertions may be exported. Never echo Throwable
# messages, paths, tokens or unknown result lines from am instrument.
FIXTURE_MESSAGES={
 "grant rejected":"GRANT_REJECTED","bundle load failed":"BUNDLE_LOAD",
 "surface missing":"SURFACE_MISSING","child bootstrap":"CHILD_BOOTSTRAP",
 "child fatal after bootstrap":"CHILD_FATAL","invalid synthetic asset":"SYNTHETIC_ASSET",
 "parent load":"PARENT_LOAD","parent ready":"PARENT_READY","native component mounted":"COMPONENT_MOUNT",
 "real progressive load":"PROGRESSIVE_LOAD","progress advancing":"PROGRESS_ADVANCE",
 "progressive origin counters":"PROGRESSIVE_ORIGIN","child resize":"CHILD_RESIZE",
 "resize re-created surface":"RESIZE_RECREATED","child stole parent focus":"PARENT_FOCUS",
 "parent session inactive":"PARENT_MEDIA_SESSION","child changed window chrome":"WINDOW_CHROME",
 "parent back":"PARENT_BACK","double/unowned back":"BACK_OWNERSHIP",
 "fresh B progressive load":"FRESH_B_LOAD","retired A emitted or fetched again":"RETIRED_A",
 "B did not fetch":"B_NO_FETCH","wrong declaration denied":"DECLARATION_DENIAL",
 "declaration did not deny":"DECLARATION_LEAK","wrong grant denied":"GRANT_DENIAL",
 "host ceiling did not deny":"GRANT_LEAK","empty grant denied":"EMPTY_GRANT_DENIAL",
 "empty host ceiling did not deny":"EMPTY_GRANT_LEAK","old path denied":"OLD_PATH_DENIAL",
 "old A path reached B":"OLD_PATH_LEAK","pending request not admitted":"PENDING_ADMISSION",
 "not a pending prepare":"PENDING_WITNESS","pending retired before reply":"PENDING_RETIRE",
 "replacement after pending prepare":"REPLACEMENT_LOAD","stalled worker did not complete":"PENDING_WORKER",
 "retired prepare callback":"RETIRED_PREPARE_CALLBACK","non-progressive leaked":"NON_PROGRESSIVE_LEAK",
 "admission reservation changed":"ADMISSION_RESERVATION","admission owner changed":"ADMISSION_OWNER",
 "nonexact admission endpoint":"ADMISSION_ENDPOINT","admission redirect":"ADMISSION_REDIRECT",
 "invalid rejection response":"ADMISSION_REJECTION_RESPONSE","invalid admission response":"ADMISSION_RESPONSE",
 "invalid admission prefix":"ADMISSION_PREFIX","progressive preflight rejected":"ADMISSION_PROGRESSIVE_REJECTED",
 "component destroyed":"COMPONENT_DESTROY","parent survives child":"PARENT_SURVIVAL",
 "fatal runtime callback during fixture":"FATAL_RUNTIME","fixture parent":"PARENT_FATAL",
}
DENIAL_LABELS=("wrong declaration denied","wrong grant denied","empty grant denied","old path denied",
               "content denial hls","content denial unknown","content denial redirect","content denial spoof")
for label in DENIAL_LABELS:
 FIXTURE_MESSAGES["not authenticated video denial: "+label]="UNAUTHENTICATED_DENIAL"
for mode in ("hls","unknown","redirect","spoof"):
 FIXTURE_MESSAGES["content denial "+mode]="CONTENT_DENIAL_"+mode.upper()
INSTRUMENT_PREFIX="INSTRUMENTATION_RESULT: stream=NestedFixture "
PROGRESS_TERM_FIELDS=(("before","bucket"),("after","bucket"),("ackVersion","version"),("pauseAck","count"),("invalidAck","count"),("pauseSent","bool"),("sendAccepted","bool"),("windowFocus","bool"),("ackRef","bool"),("wrongGeneration","count"),("beforeProgress","count"),("load","count"),("start","count"),("progress","count"),("numeric","count"),("nonfinite","count"),("malformed","count"),("buffer","count"),("buffering","bool"),("end","count"),("focusPaused","count"),("focusInterrupted","count"),("error","count"),("mediaError","count"),("otherError","count"),("invalidError","count"),("fatal","count"),("late","count"),("hits","count"),("headers","count"),("delivered","count"),("io","count"),("everAbove","bool"),("current","bool"),("problem","bool"))
def progress_advance_terms(msg):
 patterns={"bucket":r"(nonfinite|negative|zero|low|advanced)","version":r"([01])","count":r"(0|[1-9][0-9]{0,2})","bool":r"(true|false)"}
 match=re.fullmatch("progress advance terms: "+",".join(k+"="+patterns[t] for k,t in PROGRESS_TERM_FIELDS),msg)
 if not match:return {}
 terms={k:(v=="true" if t=="bool" else int(v) if t in ("count","version") else v) for (k,t),v in zip(PROGRESS_TERM_FIELDS,match.groups())}
 if any(terms[k]>255 for k,t in PROGRESS_TERM_FIELDS if t=="count"):return {}
 if terms["ackVersion"]!=(1 if terms["pauseAck"]>0 else 0):return {}
 return terms
def instrumentation_observation(r):
 out,rawout=describe_output(r.stdout);err,rawerr=describe_output(r.stderr)
 lines=r.stdout.splitlines() if out["bytes"]<=65536 else []
 stream=[l for l in lines if l.startswith(INSTRUMENT_PREFIX)]
 codes=[int(m.group(1)) for l in lines if (m:=re.fullmatch(r"INSTRUMENTATION_CODE: (-?[0-9]{1,9})",l))]
 statuses=sum(l.startswith("INSTRUMENTATION_STATUS:") or l.startswith("INSTRUMENTATION_STATUS_CODE:") for l in lines)
 labels=[]
 if any("INSTRUMENTATION_FAILED" in l for l in lines):labels.append("INSTRUMENTATION_FAILED")
 if any(l.startswith("INSTRUMENTATION_RESULT: shortMsg=") for l in lines):labels.append("SHORT_MSG")
 if any(l=="INSTRUMENTATION_RESULT: shortMsg=Process crashed." or l=="INSTRUMENTATION_RESULT: shortMsg=Process crashed" for l in lines):labels.append("PROCESS_CRASHED")
 observed=[];prefix_ok=False;kind="missing_or_duplicate";failure="UNKNOWN_OR_ABSENT";unknown_cases=0;retired_terms=[];content_terms={};progress_terms={}
 if len(stream)==1:
  m=re.fullmatch(re.escape(INSTRUMENT_PREFIX)+r"(PASS|FAIL) \[([^\]]*)\](?: reason=(.*))?",stream[0])
  if m:
   kind=m.group(1);parts=m.group(2).split(", ") if m.group(2) else []
   observed=[n for n in parts if n in EXPECTED];unknown_cases=len(parts)-len(observed);prefix_ok=parts==list(EXPECTED[:len(parts)])
   if kind=="FAIL" and m.group(3):
    t,sep,msg=m.group(3).partition(":")
    failure=FIXTURE_MESSAGES.get(msg,"OTHER_FIXTURE_FAILURE") if sep and t in ("AssertionError","IllegalStateException","RuntimeException") else "OTHER_FIXTURE_FAILURE"
    if t=="AssertionError" and not parts:
     progress_terms=progress_advance_terms(msg)
     if progress_terms:failure="PROGRESS_ADVANCE"
    retired=re.fullmatch(r"retired A stale terms: progress=(true|false),loads=(true|false),errors=(true|false),late=(true|false),hits=(true|false)",msg) if t=="AssertionError" else None
    if retired:
     retired_terms=[k for k,v in zip(("progress","loads","errors","late","hits"),retired.groups()) if v=="true"]
     if retired_terms:failure="RETIRED_A"
    keys=("hit","sent415","body","mediaHeaders","wrong","io","boot","start","load","progress","error","mediaError","otherError","invalidError","fatal","late","current","problem","hostError","forgeryRejected")
    content=re.fullmatch(r"content denial terms: (hls|unknown|redirect|spoof)"+''.join(","+k+"=(true|false)" for k in keys),msg) if t=="AssertionError" else None
    if content:
     failure="CONTENT_DENIAL_"+content.group(1).upper()
     content_terms=dict(zip(keys,(v=="true" for v in content.groups()[1:])))
 result={"returncode":r.returncode,"stdout":out,"stderr":err,"raw_result_stream_count":len(stream),
         "instrumentation_code_count":len(codes),"instrumentation_codes":codes[:8],
         "status_line_count":statuses,"known_labels":labels,"fixture_kind":kind,
         "ordered_prefix":prefix_ok,"known_observed_cases":observed[:len(EXPECTED)],"unknown_case_count":unknown_cases,
         "failure_code":failure,"retired_a_stale_terms":retired_terms,"content_denial_terms":content_terms}
 if progress_terms:result["progress_advance_terms"]=progress_terms
 return result
def oracle(stdout):
 # Android15 raw reporter emits one bundle line followed by one code line.
 # The fixture emits no status updates, only this final public marker.
 lines=[l for l in stdout.splitlines() if l]
 expected=INSTRUMENT_PREFIX+"PASS ["+", ".join(EXPECTED)+"]"
 need(lines.count(expected)==1,"missing exact native markers")
 need(lines.count("INSTRUMENTATION_CODE: -1")==1,"instrumentation success absent")
 need(lines==[expected,"INSTRUMENTATION_CODE: -1"],"instrumentation failure")
INSTALL_FAILURE_CODES=(
 "INSTALL_FAILED_INVALID_APK","INSTALL_FAILED_TEST_ONLY","INSTALL_FAILED_NO_MATCHING_ABIS",
 "INSTALL_FAILED_INSUFFICIENT_STORAGE","INSTALL_FAILED_UPDATE_INCOMPATIBLE",
 "INSTALL_FAILED_VERSION_DOWNGRADE","INSTALL_FAILED_DUPLICATE_PERMISSION","INSTALL_FAILED_OLDER_SDK",
 "INSTALL_FAILED_DEXOPT","INSTALL_FAILED_USER_RESTRICTED","INSTALL_FAILED_INTERNAL_ERROR",
 "INSTALL_PARSE_FAILED_NO_CERTIFICATES","INSTALL_PARSE_FAILED_MANIFEST_MALFORMED",
 "INSTALL_PARSE_FAILED_BAD_MANIFEST","INSTALL_PARSE_FAILED_UNEXPECTED_EXCEPTION",
 "INSTALL_PARSE_FAILED_INCONSISTENT_CERTIFICATES","INSTALL_FAILED_MISSING_SHARED_LIBRARY",
 "INSTALL_FAILED_VERIFICATION_FAILURE","INSTALL_FAILED_ABORTED")
def describe_output(value):
 raw=value.encode("utf-8",errors="replace")
 sample=raw if len(raw)<=65536 else raw[:32768]+raw[-32768:]
 return {"bytes":len(raw),"sample_sha256":hashlib.sha256(sample).hexdigest()},sample
def install_result(r):
 out,rawout=describe_output(r.stdout);err,rawerr=describe_output(r.stderr)
 combined=rawout+b"\n"+rawerr
 labels=[code for code in INSTALL_FAILURE_CODES if re.search(rb"(?<![A-Z0-9_])"+code.encode()+rb"(?![A-Z0-9_])",combined)]
 if re.search(rb"INSTALL_(?:FAILED|PARSE_FAILED)_[A-Z0-9_]+",combined) and not labels:labels.append("OTHER_PM_FAILURE")
 for label,pattern in (("INCREMENTAL_OUTPUT",rb"Performing Incremental Install"),
                       ("PUSH_OUTPUT",rb"Performing Push Install"),
                       ("STREAM_OUTPUT",rb"Performing Streamed Install"),
                       ("PM_FAILURE_TEXT",rb"Failure\s*\["),
                       ("PM_WARNING",rb"Completed with warning\(s\)|Warning:"),
                       ("HOST_COPY_ERROR",rb"failed to install: copy_to_file|connect error for write")):
  if re.search(pattern,combined):labels.append(label)
 ok=(r.returncode==0 and r.stdout in ("Performing Streamed Install\nSuccess","Performing Streamed Install\nSuccess\n") and r.stderr=="")
 return ok,{"returncode":r.returncode,"stdout":out,"stderr":err,"labels":sorted(labels),"exact_stream_success":ok}
def host_apk_sha(root):
 apk=root/"fixture.apk";receipt_file=root/"fixture.apk.sha256"
 need(apk.is_file() and not apk.is_symlink() and 0<apk.stat().st_size<134217728 and
      receipt_file.is_file() and not receipt_file.is_symlink() and receipt_file.stat().st_size<4096,"fixture host APK identity")
 # Exact sha256sum receipt identifies this current run's APK, never prior bytes.
 expected=receipt_file.read_text().strip()
 m=re.fullmatch(r"([0-9a-f]{64})  "+re.escape(str(apk)),expected)
 need(m,"fixture host APK identity")
 with apk.open("rb") as f:actual=hashlib.file_digest(f,"sha256").hexdigest()
 need(actual==m.group(1),"fixture host APK identity")
 return actual
def identity_observation(check,r):
 out,_=describe_output(r.stdout);err,_=describe_output(r.stderr)
 receipt("apk_installed_identity","OBSERVE",check=check,returncode=r.returncode,stdout=out,stderr=err)
def installed_uid(r):
 m=re.fullmatch(r"package:"+re.escape(PKG)+r" uid:([0-9]{5})",r.stdout.strip())
 need(r.returncode==0 and r.stderr=="" and m and 10000<=int(m.group(1))<=19999,"fixture installed package identity")
 return int(m.group(1))
def installed_path(r):
 # Exactly one base APK and safe shell chars; reject splits and arbitrary path.
 m=re.fullmatch(r"package:(/data/app/~~[A-Za-z0-9_-]{22}==/"+re.escape(PKG)+r"-[A-Za-z0-9_-]{22}==/base\.apk)",r.stdout.strip())
 need(r.returncode==0 and r.stderr=="" and m,"fixture installed path")
 return m.group(1)
def installed_sha(r,path,expected):
 m=re.fullmatch(r"([0-9a-f]{64}) [ *]"+re.escape(path),r.stdout.strip())
 need(r.returncode==0 and r.stderr=="" and m and m.group(1)==expected,"fixture installed SHA")
 return True
def process_kind(pid):
 # Only finite kinds of the observed port owners, no raw process names.
 try:
  with Path(f"/proc/{pid}/comm").open(encoding="utf-8",errors="replace") as f:comm=f.read(128).strip()
  return "adb" if comm=="adb" else ("emulator" if comm.startswith("emulator") else ("qemu" if comm.startswith("qemu-system") else "other"))
 except OSError:return "unknown"
def process_state(pid):
 try:
  with Path(f"/proc/{pid}/stat").open(encoding="utf-8",errors="replace") as f:raw=f.read(1024)
  rest=raw.rsplit(")",1)[1].strip().split()
  state=rest[0]
  return state if state in "RSDZTtXxIKWP" and len(state)==1 else "unknown"
 except (OSError,IndexError):return "unknown"
def residual_details(observed,processes):
 summary=port_summary(observed);owned={p.pid for p in processes}
 for port,rs in observed.items():
  counts={"owned_group":0,"other_group":0,"unknown_group":0}
  kinds={"adb":0,"emulator":0,"qemu":0,"other":0,"unknown":0};states={}
  for _,ids in rs:
   for pid in ids:
    try:group=os.getpgid(pid)
    except OSError:counts["unknown_group"]+=1
    else:counts["owned_group" if group in owned else "other_group"]+=1
    kinds[process_kind(pid)]+=1
    state=process_state(pid);states[state]=states.get(state,0)+1
  summary[str(port)].update(counts,kinds=kinds,states=states)
 return summary
def enable_subreaper():
 # Linux PR_SET_CHILD_SUBREAPER only changes this dedicated owner process.
 # Verify via PR_GET_CHILD_SUBREAPER before spawning any child session.
 libc=ctypes.CDLL(None,use_errno=True);flag=ctypes.c_int()
 need(libc.prctl(36,ctypes.c_ulong(1),ctypes.c_ulong(0),ctypes.c_ulong(0),ctypes.c_ulong(0))==0 and libc.prctl(37,ctypes.byref(flag),ctypes.c_ulong(0),ctypes.c_ulong(0),ctypes.c_ulong(0))==0 and flag.value==1,"owner subreaper setup")
def observed_child_role(pid,identity):
 # comm is a bounded observation, not executable provenance or exit authority.
 try:
  with Path(f"/proc/{pid}/comm").open(encoding="utf8",errors="replace") as f:comm=f.read(128).strip()
 except OSError:return "unknown"
 if proc_identity(pid)!=identity:return "unknown"
 return {"adb":"adb","emulator":"emulator","qemu-system-x86":"qemu","qemu-system-x86_64":"qemu",
         "crashpad_handle":"crashpad","crashpad_handler":"crashpad","netsimd":"netsimd"}.get(comm,"other")
def child_row(pid,identity):
 parent,group,state,start=identity
 return {"pid":pid,"birth_ticks":start,"ppid":parent,"pgid":group,"state":state,"comm_role":observed_child_role(pid,identity)}
def prestop_children(processes,tracked):
 # Only identity-matched previously witnessed members; no foreign details.
 owned={p.pid for p in processes};out={}
 for pid,identity in sorted(proc_snapshot().items()):
  parent,group,state,start=identity
  if (pid,start) not in tracked or (group not in owned and parent!=os.getpid()):continue
  if start<=0 or proc_identity(pid)!=identity:continue
  if len(out)>=64:break # Diagnostic only; never obstruct owned cleanup.
  row=child_row(pid,identity)
  if proc_identity(pid)==identity:out[(pid,start)]=row
 return out
def reap_child(pid,identity,pending,tracked,prestop,signals):
 # waitid WNOWAIT retains the exact owned zombie until identity and observed
 # exit status are captured; waitpid is exact PID, never an unscoped wait.
 parent,group,state,start=identity
 need(parent==os.getpid() and state=="Z" and start>0 and pending.si_pid==pid,"owner adopted identity changed")
 need(proc_identity(pid)==identity,"owner adopted identity changed")
 row=child_row(pid,identity); prior=prestop.get((pid,start))
 row.update(previously_tracked=(pid,start) in tracked,prestop=prior,group_sigterm_sent="TERM" in signals.get(group,()),
            group_sigkill_sent="KILL" in signals.get(group,()),wait_code=pending.si_code,wait_status=pending.si_status)
 need(proc_identity(pid)==identity,"owner adopted identity changed")
 try:waited,status=os.waitpid(pid,os.WNOHANG)
 except ChildProcessError:raise OwnerError("owner adopted identity changed")
 need(waited==pid,"owner adopted identity changed")
 rc=os.waitstatus_to_exitcode(status)
 row["returncode"]=rc
 receipt("teardown","OBSERVE",reaped_child=row)
 expected=pending.si_status if pending.si_code==os.CLD_EXITED else -pending.si_status if pending.si_code in (os.CLD_KILLED,os.CLD_DUMPED) else None
 need(rc==expected,"owner adopted identity changed")
 return rc
def reap_owned_groups(processes,limit=64,tracked=None,prestop=None,signals=None,deadline=None,natural_seen=None):
 # Only after all Popen leaders are waited. P_PGID selects this owner's
 # adopted children in the exact same process group; retain status first.
 exits=[]
 for p in processes:
  while True:
   if deadline is not None and time.monotonic()>=deadline:return exits
   need(len(exits)<limit,"owner descendant reap bound")
   try:pending=os.waitid(os.P_PGID,p.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
   except ChildProcessError:break
   if pending is None:break
   pid=pending.si_pid
   identity=proc_identity(pid)
   need(identity is not None and identity[1]==p.pid,"owner adopted identity changed")
   if natural_seen is not None:
    accepted,reason=grace_identity(pid,identity,p.pid,tracked or set(),natural_seen)
    if not accepted:
     receipt("teardown","OBSERVE",emulator_grace_reason=reason)
     raise OwnerError("owner adopted identity changed")
   exits.append(reap_child(pid,identity,pending,tracked or set(),prestop or {},signals or {}))
 return exits
def own_children_absent():
 # Read-only WNOWAIT existence check, no unscoped wait/reaping.
 try:os.waitid(os.P_ALL,0,os.WEXITED|os.WNOHANG|os.WNOWAIT)
 except ChildProcessError:return True
 return False
def proc_identity(pid):
 try:
  with Path(f"/proc/{pid}/stat").open(encoding="utf8",errors="replace") as f:raw=f.read(1024)
  fields=raw.rsplit(")",1)[1].strip().split()
  state=fields[0] if len(fields[0])==1 and fields[0] in "RSDZTtXxIKWP" else "unknown"
  parent,group,start=int(fields[1]),int(fields[2]),int(fields[19])
  return parent,group,state,start
 except (OSError,IndexError,ValueError):return None
def proc_snapshot():
 out={}
 for entry in Path("/proc").iterdir():
  if not entry.name.isdecimal():continue
  pid=int(entry.name);identity=proc_identity(pid)
  if identity is not None:out[pid]=identity
 return out
def live_leader(p,leaders):
 if p.poll() is not None:return None
 ident=proc_identity(p.pid)
 if ident is None:return None
 parent,group,state,start=ident
 return ident if parent==os.getpid() and group==p.pid and state!="Z" and start>0 and leaders.get(p.pid)==start else None
def tracked_descendants(processes,leaders):
 # Seed only exact verified live Popen direct children. Historical PID/PGID
 # after leader exit cannot certify a reused unrelated group.
 first={p.pid:live_leader(p,leaders) for p in processes}
 snapshot=proc_snapshot()
 roots={p.pid for p in processes if first[p.pid] is not None
        and (after:=live_leader(p,leaders)) is not None
        and after[0:2]==first[p.pid][0:2] and after[3]==first[p.pid][3]
        and (at:=snapshot.get(p.pid)) is not None
        and at[0:2]==after[0:2] and at[3]==after[3]}
 tracked=set(roots)
 for pid,(_parent,group,_state,_start) in snapshot.items():
  if group in roots:tracked.add(pid)
 while True:
  extra={pid for pid,(parent,_group,_state,_start) in snapshot.items() if parent in tracked}-tracked
  if not extra:break
  tracked.update(extra)
 return {(pid,snapshot[pid][3]) for pid in tracked if pid in snapshot}
def reap_adopted_zombies(processes,tracked,limit=64,prestop=None,signals=None):
 owned={p.pid for p in processes};exits=[];previously_tracked=0
 # Dedicated subreaper direct PPID witness; no unscoped reap or signal.
 for pid,identity in proc_snapshot().items():
  parent,group,state,start=identity
  if parent!=os.getpid() or group in owned or state!="Z":continue
  need(start>0 and len(exits)<limit,"owner adopted identity changed")
  need(proc_identity(pid)==identity,"owner adopted identity changed")
  try:pending=os.waitid(os.P_PID,pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
  except ChildProcessError:raise OwnerError("owner adopted identity changed")
  need(pending is not None,"owner adopted identity changed")
  exits.append(reap_child(pid,identity,pending,tracked,prestop or {},signals or {}))
  if (pid,start) in tracked:previously_tracked+=1
 return exits,previously_tracked
def group_members(processes):
 owned={p.pid:i for i,p in enumerate(processes)}
 counts=[{} for _ in processes];unscoped={}
 for pid,(parent,group,state,start) in proc_snapshot().items():
  if group in owned:
   d=counts[owned[group]];d[state]=d.get(state,0)+1
  elif parent==os.getpid():
   unscoped[state]=unscoped.get(state,0)+1
 return counts,unscoped
def group_member_kinds(processes):
 owned={p.pid:i for i,p in enumerate(processes)}
 groups=[{} for _ in processes];adopted={}
 for pid,(parent,group,state,start) in proc_snapshot().items():
  if group in owned:d=groups[owned[group]]
  elif parent==os.getpid():d=adopted
  else:continue
  kind=process_kind(pid);d[kind]=d.get(kind,0)+1
 return groups,adopted
def group_presence(processes):
 groups=[]
 for p in processes:
  try:os.killpg(p.pid,0)
  except ProcessLookupError:groups.append("absent")
  except OSError:groups.append("unknown")
  else:groups.append("present")
 return groups
def final_drain(result,processes,forced,probe_only=False,tracked=None,prestop=None,signals=None,early_reaped=None,grace_seconds=0):
 # Strict absence proof is inseparable from the final receipt.
 end=time.monotonic()+max(0,10-grace_seconds);reaped=list(early_reaped or []);adopted=[];previously_tracked=0
 while True:
  reaped.extend(reap_owned_groups(processes,64-len(reaped)-len(adopted),tracked,prestop,signals))
  if tracked is not None:
   exits,n=reap_adopted_zombies(processes,tracked,64-len(reaped)-len(adopted),prestop,signals);adopted.extend(exits);previously_tracked+=n
  observed=rows();groups=group_presence(processes);members,unscoped=group_members(processes);children_absent=own_children_absent()
  if (not observed and all(g=="absent" for g in groups) and not any(members) and not unscoped and children_absent) or time.monotonic()>=end:break
  time.sleep(.2)
 # ss -ltnp lists LISTEN sockets only, not TIME_WAIT. Report independent
 # group proof even when residual listener fails; never kill unknown owners.
 kinds,adopted_kinds=group_member_kinds(processes) if tracked is not None else ([],{})
 receipt("teardown","OBSERVE",ports=residual_details(observed,processes),
         process_groups=groups,group_members=members,group_kinds=kinds,unscoped_adopted=unscoped,unscoped_kinds=adopted_kinds,
         reaped_owned_descendants=len(reaped),reaped_exit_codes=reaped,
         reaped_direct_adopted=len(adopted),adopted_exit_codes=adopted,adopted_previously_tracked=previously_tracked,own_children_absent=children_absent,owner_exit=[p.returncode for p in processes],forced_kill_count=forced)
 need(not observed,"owner port drain failure")
 need(all(g=="absent" for g in groups) and not any(members),"owner group not drained")
 need(not unscoped and children_absent,"owner unscoped adopted descendant")
 need(all(x in (0,-15) for x in reaped+adopted),"owner descendant abnormal exit")
 # Forced cleanup may contain the run, but cannot satisfy natural acceptance.
 details={"groups":len(processes),"ports_empty":True,"forced_kill_count":forced,
          "owner_exit":[p.returncode for p in processes]}
 if forced:
  receipt("teardown","FAIL",code="FORCED_DRAIN",**details)
  return False
 receipt("teardown","PASS",**details)
 if not result:return False
 print("Owned ADB/emulator groups and ports drained; "+("ADB-only probe PASS (native NOT_RUN)" if probe_only else "native acceptance PASS"))
 return True
def adb_environment(e,sdk,home,avd):
 e=dict(e);e.pop("GITHUB_TOKEN",None)
 for name in list(e):
  if name.startswith(("ADB_","ANDROID_ADB_")) or name in ("ANDROID_SERIAL","ANDROID_USER_HOME","ANDROID_AVD_HOME","ANDROID_EMULATOR_HOME","ANDROID_SDK_HOME"):e.pop(name,None)
 e.update(ANDROID_HOME=str(sdk),ANDROID_SDK_ROOT=str(sdk),HOME=str(home),
          ANDROID_USER_HOME=str(home),ANDROID_EMULATOR_HOME=str(home),ANDROID_AVD_HOME=str(avd),
          ADB_SERVER_SOCKET=ADB_SOCKET,ANDROID_ADB_SERVER_PORT=str(ADB_PORT),
          ADB_USB="0",ADB_MDNS="0",ADB_MDNS_AUTO_CONNECT="0",ADB_EMU="1",
          ADB_LOCAL_TRANSPORT_MAX_PORT=str(CONSOLE+1))
 return e
def adb_server_args(adb,legacy_bind=False):
 # AOSP server listener parser accepts literal localhost; numeric 127 host
 # is unsupported for bind even though numeric client connection is valid.
 if legacy_bind:return [adb,"-H","127.0.0.1","-P",str(ADB_PORT),"server","nodaemon"]
 return [adb,"-L",ADB_SOCKET,"server","nodaemon"]
def adb_pin(adb):
 p=Path(adb);need(p.is_file() and not p.is_symlink() and p.stat().st_size<=64*1024**2,"ADB version or binary mismatch")
 with p.open("rb") as f:raw=f.read(64*1024**2+1)
 sha=hashlib.sha256(raw).hexdigest()
 need(sha==ADB_SHA256 and all(anchor in raw for anchor in (b"ADB_USB",b"ADB_MDNS",b"ADB_MDNS_AUTO_CONNECT",b"listening on specified hostname currently unsupported",b"could not install *smartsocket* listener")),"ADB version or binary mismatch")
 r=subprocess.run([adb,"version"],capture_output=True,text=True,timeout=5)
 need(r.returncode==0 and re.search(r"(?m)^Version "+re.escape(ADB_VERSION)+r"(?:-[0-9]+)?$",r.stdout),"ADB version or binary mismatch")
 receipt("adb_pin","OBSERVE",version=ADB_VERSION,sha256=sha)
def recv_exact(sock,n):
 data=b""
 while len(data)<n:
  block=sock.recv(n-len(data));need(bool(block),"ADB probe protocol");data+=block
 return data
def query_transports():
 # Read only raw host:devices query, never launch/kill an ADB client.
 # An exact owned IPv4 loopback listener is checked immediately before/after.
 with socket.create_connection(("127.0.0.1",ADB_PORT),timeout=4) as sock:
  request=b"host:devices";sock.sendall(f"{len(request):04x}".encode()+request)
  need(recv_exact(sock,4)==b"OKAY","ADB probe protocol")
  raw=recv_exact(sock,4);need(re.fullmatch(rb"[0-9a-fA-F]{4}",raw),"ADB probe protocol")
  size=int(raw,16);need(size<=4096,"ADB probe protocol")
  return recv_exact(sock,size)
def probe_transport():
 need(query_transports()==b"","ADB probe empty transport required")
def legacy_bind_failure(stage,code,exits,observed,labels):
 return (stage=="adb_listener" and code=="ADB_EXITED" and exits==[-6]
         and observed=={} and "adb_hostname_unsupported" in labels and "adb_smartsocket_listener" in labels)
def signal_owned_group(p,sig,tracked,leaders):
 # A live leader is our exact Popen child. If it has already exited, only
 # signal a surviving group if every member has its witnessed PID/starttime.
 if p.poll() is None:
  if live_leader(p,leaders) is None:return False
  if live_leader(p,leaders) is None:return False
 else:
  members={pid:ident for pid,ident in proc_snapshot().items() if ident[1]==p.pid}
  if not members or not all((pid,ident[3]) in tracked and proc_identity(pid)==ident for pid,ident in members.items()):return False
  again={pid:ident for pid,ident in proc_snapshot().items() if ident[1]==p.pid}
  if set(again)!=set(members) or any(again[pid][0:2]!=ident[0:2] or again[pid][3]!=ident[3] for pid,ident in members.items()):return False
 try:os.killpg(p.pid,sig)
 except ProcessLookupError:return False
 return True
def graceful_emulator_stop(adb,env,processes,leaders):
 if len(processes)!=2:return
 owner,em=processes
 if live_leader(owner,leaders) is None or live_leader(em,leaders) is None:return
 try:
  validate_ports(rows(),owner.pid,em.pid,True)
  need(query_transports()==(SERIAL+"\tdevice\n").encode(),"guest identity")
  need(live_leader(owner,leaders) is not None and live_leader(em,leaders) is not None,"owner exited")
  validate_ports(rows(),owner.pid,em.pid,True)
  need(live_leader(owner,leaders) is not None and live_leader(em,leaders) is not None,"owner exited")
  r=subprocess.run([adb,"-H","127.0.0.1","-P",str(ADB_PORT),"-s",SERIAL,"emu","kill"],
                   env=env,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=6)
  out,_=describe_output(r.stdout);err,_=describe_output(r.stderr)
  receipt("teardown","OBSERVE",console_stop="sent",returncode=r.returncode,stdout=out,stderr=err)
  if r.returncode==0:
   try:em.wait(timeout=5)
   except subprocess.TimeoutExpired:receipt("teardown","OBSERVE",console_stop="leader_wait_expired")
   else:
    receipt("teardown","OBSERVE",console_stop="leader_exited",returncode=em.returncode)
    return em.returncode==0
 except (OwnerError,OSError,subprocess.SubprocessError) as exc:
  # No retry or command to an unverified serial; existing owned SIGTERM
  # fallback remains and strict drain independently decides acceptance.
  receipt("teardown","OBSERVE",console_stop="not_confirmed",code=failure_code(exc))
def grace_identity(pid,ident,group,tracked,seen):
 # This observation is local to confirmed console/leader shutdown. It never
 # adds identities to the signal-authorizing tracked set.
 parent,actual_group,state,start=ident
 if pid<=0 or start<=0:return False,"invalid_birth"
 if actual_group!=group:return False,"changed_group"
 if any(old_pid==pid and old_birth!=start for old_pid,old_birth in tracked):return False,"changed_birth"
 previous=seen.get(pid)
 if previous is not None and previous["birth_ticks"]!=start:return False,"changed_birth"
 actual=proc_identity(pid)
 if actual is None:return False,"missing_identity"
 if actual!=ident:
  if actual[3]!=start:return False,"changed_birth"
  if actual[1]!=group:return False,"changed_group"
  if actual[0]!=parent:return False,"changed_parent"
  # Live state can change; do not conflate state-only transition with reuse.
  ident=actual
 if (pid,start) in tracked:return True,"previously_tracked"
 if parent!=os.getpid():return False,"untracked_nonowner"
 if previous is not None and previous["ppid"]!=parent:return False,"changed_parent"
 row=child_row(pid,ident)
 # Exact observed emulator role is a finite comm diagnostic, not executable
 # provenance. No generic role or new signal authority is granted.
 if row["comm_role"]!="emulator":return False,"untracked_role"
 if proc_identity(pid)!=ident:return False,"changed_identity"
 if previous is None:
  if len(seen)>=64:return False,"identity_limit"
  seen[pid]=row;receipt("teardown","OBSERVE",natural_adopted_child=row)
 return True,"stable_direct_adoption"
def grace_group_state(em,tracked,seen):
 groups=group_presence([em])
 if groups==["absent"]:return "absent","group_absent"
 if groups!=["present"]:return "unknown","group_presence_unknown"
 members={pid:ident for pid,ident in proc_snapshot().items() if ident[1]==em.pid}
 if not members:
  # A disappearing group between the kernel probe and /proc enumeration is
  # acceptable only after both a fresh absence and empty exact census.
  after=group_presence([em])
  again={pid:ident for pid,ident in proc_snapshot().items() if ident[1]==em.pid}
  if after==["absent"] and not again and group_presence([em])==["absent"]:return "absent","group_presence_empty_race"
  if after!=["present"] or not again:return "unknown","group_presence_census_mismatch"
  members=again
 for pid,ident in members.items():
  accepted,reason=grace_identity(pid,ident,em.pid,tracked,seen)
  if not accepted:
   if reason=="missing_identity" and group_presence([em])==["absent"] and not any(ident[1]==em.pid for ident in proc_snapshot().values()) and group_presence([em])==["absent"]:return "absent","group_presence_empty_race"
   return "unknown",reason
 return ("live_residual" if any(ident[2]!="Z" for ident in members.values()) else "zombie_residual"),"stable_owned_group"
def natural_emulator_drain(em,tracked,prestop,signals,seconds=3):
 # Existing 10s final-drain allowance; ADB remains running during grace.
 start=time.monotonic();end=start+seconds;exits=[];seen={}
 while True:
  exits.extend(reap_owned_groups([em],64-len(exits),tracked,prestop,signals,end,seen))
  state,reason=grace_group_state(em,tracked,seen)
  if state in ("absent","unknown") or time.monotonic()>=end:break
  time.sleep(min(.2,max(0,end-time.monotonic())))
  if time.monotonic()>=end:
   state,reason=grace_group_state(em,tracked,seen);break
 receipt("teardown","OBSERVE",emulator_natural_grace=state,emulator_grace_reason=reason,reaped_exit_codes=exits)
 return exits,max(0,time.monotonic()-start),state
def grace_result(result,state):
 if state=="unknown":
  receipt("teardown","FAIL",code="ADOPTED_IDENTITY")
  return False
 return result
def execute(root,stage,probe_only=False,legacy_bind=False):
 stage("host_scope");need(not legacy_bind or probe_only,"ephemeral workflow required");need(os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and "GH_TOKEN" not in os.environ,"ephemeral workflow required")
 sdk=Path(os.environ["ANDROID_HOME"]); adb=str(sdk/"platform-tools/adb"); emu=str(sdk/"emulator/emulator")
 # Prevent an abort from preserving potentially large process core data.
 import resource
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 def terminate(_signum,_frame):raise OwnerError("owner terminated")
 signal.signal(signal.SIGTERM,terminate)
 stage("adb_pin");adb_pin(adb)
 if not probe_only:
  stage("kvm");need(Path("/dev/kvm").exists() and os.access("/dev/kvm",os.R_OK|os.W_OK),"KVM unavailable")
  need(subprocess.run([emu,"-accel-check"],capture_output=True,timeout=10).returncode==0,"KVM accel check")
 stage("port_preflight");empty_ports(rows())
 # Before spawning, reject any existing emulator/ADB task, regardless of port.
 stage("process_preflight");proc_names=[(p/"comm").read_text().strip() for p in Path("/proc").iterdir() if p.name.isdigit() and (p/"comm").is_file()]
 need(not any(re.match(r"^(adb|emulator|qemu-system)",n) for n in proc_names),"existing ADB/emulator process")
 home=root/"home";home.mkdir();avd=root/"avd";avd.mkdir()
 e=adb_environment(os.environ,sdk,home,avd)
 name="nested_fixture_"+e["GITHUB_RUN_ID"]+"_"+e["GITHUB_RUN_ATTEMPT"]
 need(re.fullmatch(r"nested_fixture_\d+_1",name),"AVD identity")
 avdm=sdk/"cmdline-tools/latest/bin/avdmanager"; image="system-images;android-35;google_apis;x86_64"
 if not probe_only:
  need((sdk/"system-images/android-35/google_apis/x86_64/system.img").is_file(),"exact SDK system image missing")
  stage("avd_create");subprocess.run([str(avdm),"create","avd","-n",name,"-k",image],input="no\n",text=True,env=e,check=True,timeout=30,capture_output=True)
  stage("avd_inventory")
  # Diagnostic evidence only: don't infer validity from filenames or rewrite config.
  receipt("avd_inventory","OBSERVE",ini=(avd/(name+".ini")).is_file(),
          config=(avd/(name+".avd")/"config.ini").is_file())
 stage("owner_preflight");empty_ports(rows());enable_subreaper();need(own_children_absent(),"owner unscoped adopted descendant"); processes=[]; logs=[]; result=False; failure=None; deadline=time.monotonic()+(30 if probe_only else 600)
 def budget():
  remain=deadline-time.monotonic();need(remain>0,"owner deadline")
  available=shutil.disk_usage(root).free;need(available>=2*1024**3 and initial-free_now()<=10*1024**3,"disk guard")
  return remain
 def free_now():return shutil.disk_usage(root).free
 initial=free_now();need(initial>=12*1024**3,"runner disk preflight")
 boot_state="not_started";legacy_known=False;leaders={};tracked=set()
 def spawn(label,argv):
  f=(root/(label+".log")).open("xb");logs.append(f)
  p=subprocess.Popen(argv,env=e,stdin=subprocess.DEVNULL,stdout=f,stderr=f,start_new_session=True);processes.append(p)
  ident=proc_identity(p.pid)
  if p.poll() is None and ident is not None and ident[0]==os.getpid() and ident[1]==p.pid and ident[2]!="Z" and ident[3]>0:
   leaders[p.pid]=ident[3]
   if live_leader(p,leaders) is None:leaders.pop(p.pid,None)
  return p
 try:
  stage("adb_spawn");owner=spawn("adb",adb_server_args(adb,legacy_bind))
  stage("adb_listener");until=time.monotonic()+10
  while ADB_PORT not in rows() and time.monotonic()<until:
   need(owner.poll() is None,"ADB exited");time.sleep(.2)
  validate_ports(rows(),owner.pid)
  stage("adb_probe");probe_transport();need(owner.poll() is None,"ADB exited");validate_ports(rows(),owner.pid)
  tracked.update(tracked_descendants(processes,leaders))
  if probe_only:result=True
  else:
   stage("emulator_spawn");em=spawn("emulator",[emu,"-avd",name,"-port",str(CONSOLE),"-accel","on","-no-snapshot","-no-window","-no-audio","-gpu","swiftshader_indirect","-wifi-user-mode-options","restrict=on","-network-user-mode-options","restrict=on","-feature","-WiFiPacketStream"])
   tracked.update(tracked_descendants(processes,leaders))
   def verify():
    need(owner.poll() is None and em.poll() is None,"owner exited")
    validate_ports(rows(),owner.pid,em.pid,True);budget()
   def command(args,timeout=15,guest=True):
    verify();argv=[adb,"-H","127.0.0.1","-P",str(ADB_PORT)]
    if guest:argv+=["-s",SERIAL]
    r=subprocess.run(argv+args,env=e,timeout=min(timeout,budget()),capture_output=True,text=True)
    verify();return r
   stage("boot");boot_state="waiting_console";end=time.monotonic()+180
   while time.monotonic()<end:
    need(owner.poll() is None and em.poll() is None,"emulator boot process exited")
    v=rows();validate_ports(v,owner.pid,em.pid)
    budget()
    if CONSOLE in v and CONSOLE+1 in v:
     rr=command(["devices"],guest=False);boot_state="device_list_not_exact" if rr.returncode==0 else "device_list_exit"
     if rr.returncode==0 and rr.stdout.strip()=="List of devices attached\n"+SERIAL+"\tdevice":
      boot=command(["shell","getprop","sys.boot_completed"]);boot_state="boot_incomplete" if boot.returncode==0 else "boot_property_exit"
      if boot.returncode==0 and boot.stdout.strip()=="1":boot_state="boot_complete";break
    time.sleep(1)
   else:raise OwnerError("boot deadline")
   tracked.update(tracked_descendants(processes,leaders))
   stage("guest_identity");
   for prop,value in [("ro.kernel.qemu","1"),("ro.build.version.sdk","35"),("ro.product.cpu.abi","x86_64")]:
    r=command(["shell","getprop",prop]);need(r.returncode==0 and r.stdout.strip()==value,"guest identity")
   stage("package_absent");r=command(["shell","pm","list","packages","--user","0",PKG]);need(r.returncode==0 and not r.stdout.strip(),"fixture package collision")
   stage("apk_install");expected=host_apk_sha(root)
   # ADB's default may start an incremental helper without waiting for its
   # background completion; explicitly select one synchronous stream.
   r=command(["install","--streaming","--no-incremental","--no-fastdeploy","--user","0",str(root/"fixture.apk")],timeout=45)
   ok,details=install_result(r);receipt("apk_install","OBSERVE",**details);need(ok,"fixture install")
   stage("apk_installed_identity")
   r=command(["shell","pm","list","packages","-U","--user","0",PKG]);identity_observation("package_uid",r);installed_uid(r)
   r=command(["shell","pm","path","--user","0",PKG]);identity_observation("base_apk_path",r);path=installed_path(r)
   r=command(["shell","sha256sum",path]);identity_observation("guest_sha256",r);installed_sha(r,path,expected)
   receipt("apk_installed_identity","OBSERVE",package_exact=True,user0_uid=True,base_apk_only=True,sha256=expected)
   stage("instrumentation");r=command(["shell","am","instrument","-w","-r",PKG+"/org.example.nsh.nestedvideo.NestedFixture"],timeout=300)
   details=instrumentation_observation(r);receipt("instrumentation","OBSERVE",**details)
   need(r.returncode==0 and details["stdout"]["bytes"]<=65536 and r.stderr=="","instrumentation command failed");oracle(r.stdout)
   print("Native nested fixture exact markers observed (pre-drain):",", ".join(EXPECTED));result=True
 except BaseException as exc:
  failure=failure_code(exc)
  observed=guarded_rows();exits=[p.poll() for p in processes]
  receipt(stage.current,"FAIL",code=failure,ports=observed,owner_exit=exits,boot_state=boot_state)
  if legacy_bind:
   labels=bounded_log(root/"adb.log").get("labels",[])
   legacy_known=legacy_bind_failure(stage.current,failure,exits,observed,labels)
 finally:
  stage("teardown",previous_ok=result)
  # Capture actual old leader ancestry before shutdown, then send only
  # exact owned console kill (if verified), never a default/shared ADB.
  try:tracked.update(tracked_descendants(processes,leaders))
  except OSError:receipt("teardown","OBSERVE",ancestry="unavailable")
  try:prestop=prestop_children(processes,tracked)
  except OSError:prestop={};receipt("teardown","OBSERVE",ancestry="unavailable")
  signals={}
  receipt("teardown","OBSERVE",prestop_children=list(prestop.values()))
  confirmed=graceful_emulator_stop(adb,e,processes,leaders);early_reaped=[];grace_seconds=0;grace_state=None
  if confirmed:
   grace_started=time.monotonic()
   try:
    early_reaped,grace_seconds,grace_state=natural_emulator_drain(processes[1],tracked,prestop,signals)
    result=grace_result(result,grace_state)
   except (OwnerError,OSError) as exc:
    result=False;grace_seconds=max(0,time.monotonic()-grace_started);grace_state="unknown";receipt("teardown","FAIL",code=failure_code(exc))
  for p in reversed(processes):
   if confirmed and p is processes[1] and grace_state!="live_residual":continue
   if signal_owned_group(p,signal.SIGTERM,tracked,leaders):signals.setdefault(p.pid,[]).append("TERM")
  forced=0
  for p in reversed(processes):
   try:p.wait(timeout=10)
   except subprocess.TimeoutExpired:
    forced+=1
    if signal_owned_group(p,signal.SIGKILL,tracked,leaders):signals.setdefault(p.pid,[]).append("KILL")
    p.wait(timeout=5)
  for f in logs:f.close()
  for label in ("adb","emulator"):
   if (root/(label+".log")).is_file():receipt("teardown","OBSERVE",log=label,summary=bounded_log(root/(label+".log")))
  return_value=final_drain(result and not legacy_bind,processes,forced,probe_only,tracked,prestop,signals,early_reaped,grace_seconds)
 if legacy_known and forced==0:
  print("ADB legacy numeric bind: EXPECTED_FAILURE (native NOT_RUN)",flush=True)
  return "expected_legacy_bind_failure"
 return return_value
class Stage:
 current=None
 def __call__(self,next_stage,previous_ok=True):
  if self.current is not None and previous_ok:receipt(self.current,"PASS")
  self.current=next_stage;receipt(next_stage,"START")
def main(root,probe_only=False,corrected_only=False):
 stage=Stage()
 try:
  if not probe_only:return execute(root,stage)
  variants=("corrected_localhost_bind",) if corrected_only else ("legacy_numeric_bind","corrected_localhost_bind")
  for variant in variants:
   sub=root/variant;sub.mkdir()
   print("ADB_PROBE_VARIANT "+variant,flush=True)
   stage=Stage()
   value=execute(sub,stage,True,variant=="legacy_numeric_bind")
   if variant=="legacy_numeric_bind":
    if value!="expected_legacy_bind_failure":return False
   elif value is not True:return False
  print("ADB "+("corrected" if corrected_only else "A/B exact")+" preflight PASS (native NOT_RUN)",flush=True)
  return True
 except BaseException as exc:
  receipt(stage.current or "host_scope","FAIL",code=failure_code(exc),**({"returncode":exc.returncode} if isinstance(exc,subprocess.CalledProcessError) else {}))
  return False
if __name__=="__main__":
 if len(sys.argv) not in (2,3) or (len(sys.argv)==3 and sys.argv[2] not in ("--probe-only","--corrected-probe-only")):sys.exit(2)
 sys.exit(0 if main(Path(sys.argv[1]),len(sys.argv)==3,len(sys.argv)==3 and sys.argv[2]=="--corrected-probe-only") else 1)
