"""One ephemeral hosted emulator owner; no Windows/user device path."""
import hashlib,json,os,re,signal,subprocess,sys,time,shutil,stat,socket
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
 "owner port drain failure":"PORT_DRAIN","owner group not drained":"GROUP_DRAIN",
 "owner forced drain":"FORCED_DRAIN",
 "owner terminated":"OWNER_TERMINATED",
 "ADB version or binary mismatch":"ADB_PIN","ADB probe empty transport required":"ADB_PROBE_TRANSPORT",
 "ADB probe protocol":"ADB_PROBE_PROTOCOL","unexpected scan-range listener":"SCAN_PORT_COLLISION",
}
STAGES=("host_scope","adb_pin","kvm","port_preflight","process_preflight","avd_create","avd_inventory",
 "owner_preflight","adb_spawn","adb_listener","adb_probe","emulator_spawn","boot","guest_identity",
 "package_absent","apk_install","instrumentation","teardown")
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
def oracle(stdout):
 lines=[i.strip().removeprefix("INSTRUMENTATION_RESULT: stream=").strip() for i in stdout.splitlines() if "NestedFixture" in i and ("NestedFixture PASS" in i or "NestedFixture FAIL" in i)]
 need(lines==["NestedFixture PASS ["+", ".join(EXPECTED)+"]"],"missing exact native markers")
 need(len(re.findall(r"(?m)^INSTRUMENTATION_CODE: -1$",stdout))==1,"instrumentation success absent")
 need("INSTRUMENTATION_FAILED" not in stdout and "shortMsg=" not in stdout,"instrumentation failure")
def final_drain(result,processes,forced,probe_only=False):
 # Strict absence proof is inseparable from the final receipt.
 end=time.monotonic()+10
 while rows() and time.monotonic()<end:time.sleep(.2)
 need(not rows(),"owner port drain failure")
 for p in processes:
  try:os.killpg(p.pid,0)
  except ProcessLookupError:continue
  raise OwnerError("owner group not drained")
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
def probe_transport():
 # Read only raw host:devices query, never launch/kill an ADB client.
 # An exact owned IPv4 loopback listener is checked immediately before/after.
 with socket.create_connection(("127.0.0.1",ADB_PORT),timeout=4) as sock:
  request=b"host:devices";sock.sendall(f"{len(request):04x}".encode()+request)
  need(recv_exact(sock,4)==b"OKAY","ADB probe protocol")
  raw=recv_exact(sock,4);need(re.fullmatch(rb"[0-9a-fA-F]{4}",raw),"ADB probe protocol")
  size=int(raw,16);need(size<=4096,"ADB probe protocol")
  payload=recv_exact(sock,size)
  need(payload==b"","ADB probe empty transport required")
def legacy_bind_failure(stage,code,exits,observed,labels):
 return (stage=="adb_listener" and code=="ADB_EXITED" and exits==[-6]
         and observed=={} and "adb_hostname_unsupported" in labels and "adb_smartsocket_listener" in labels)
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
 stage("owner_preflight");empty_ports(rows()); processes=[]; logs=[]; result=False; failure=None; deadline=time.monotonic()+(30 if probe_only else 600)
 def budget():
  remain=deadline-time.monotonic();need(remain>0,"owner deadline")
  available=shutil.disk_usage(root).free;need(available>=2*1024**3 and initial-free_now()<=10*1024**3,"disk guard")
  return remain
 def free_now():return shutil.disk_usage(root).free
 initial=free_now();need(initial>=12*1024**3,"runner disk preflight")
 boot_state="not_started";legacy_known=False
 def spawn(label,argv):
  f=(root/(label+".log")).open("xb");logs.append(f)
  p=subprocess.Popen(argv,env=e,stdin=subprocess.DEVNULL,stdout=f,stderr=f,start_new_session=True);processes.append(p);return p
 try:
  stage("adb_spawn");owner=spawn("adb",adb_server_args(adb,legacy_bind))
  stage("adb_listener");until=time.monotonic()+10
  while ADB_PORT not in rows() and time.monotonic()<until:
   need(owner.poll() is None,"ADB exited");time.sleep(.2)
  validate_ports(rows(),owner.pid)
  stage("adb_probe");probe_transport();need(owner.poll() is None,"ADB exited");validate_ports(rows(),owner.pid)
  if probe_only:result=True
  else:
   stage("emulator_spawn");em=spawn("emulator",[emu,"-avd",name,"-port",str(CONSOLE),"-accel","on","-no-snapshot","-no-window","-no-audio","-gpu","swiftshader_indirect","-wifi-user-mode-options","restrict=on","-network-user-mode-options","restrict=on","-feature","-WiFiPacketStream"])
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
   stage("guest_identity");
   for prop,value in [("ro.kernel.qemu","1"),("ro.build.version.sdk","35"),("ro.product.cpu.abi","x86_64")]:
    r=command(["shell","getprop",prop]);need(r.returncode==0 and r.stdout.strip()==value,"guest identity")
   stage("package_absent");r=command(["shell","pm","list","packages","--user","0",PKG]);need(r.returncode==0 and not r.stdout.strip(),"fixture package collision")
   stage("apk_install");r=command(["install",str(root/"fixture.apk")],timeout=45);need(r.returncode==0 and r.stdout.strip() in ("Success","Performing Streamed Install\nSuccess"),"fixture install")
   stage("instrumentation");r=command(["shell","am","instrument","-w","-r",PKG+"/org.example.nsh.nestedvideo.NestedFixture"],timeout=300)
   need(r.returncode==0 and len(r.stdout)<=65536,"instrumentation command failed");oracle(r.stdout)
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
  # Fresh VM, owner-specific groups only; no default/shared adb command.
  for p in reversed(processes):
   try:os.killpg(p.pid,signal.SIGTERM)
   except ProcessLookupError:pass
  forced=0
  for p in reversed(processes):
   try:p.wait(timeout=10)
   except subprocess.TimeoutExpired:
    forced+=1
    try:os.killpg(p.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    p.wait(timeout=5)
  for f in logs:f.close()
  for label in ("adb","emulator"):
   if (root/(label+".log")).is_file():receipt("teardown","OBSERVE",log=label,summary=bounded_log(root/(label+".log")))
  return_value=final_drain(result and not legacy_bind,processes,forced,probe_only)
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
