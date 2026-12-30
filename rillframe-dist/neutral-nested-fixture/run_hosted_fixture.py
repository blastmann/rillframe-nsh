"""One ephemeral hosted emulator owner; no Windows/user device path."""
import os,re,signal,subprocess,sys,time,shutil
from pathlib import Path
ADB_PORT=15066; CONSOLE=5566; SERIAL="emulator-5566"; PKG="org.example.nsh.nestedvideo.fixture"
EXPECTED=("progressive_load_progress","nested_resize_parent_focus_back_key_window_local_session","retire_A_fresh_B","intersection_empty_ceiling_old_path","pending_prepare_replaced","progressive_gate_refuses_4_modes","component_destroy_parent_survives")
def need(ok,label):
 if not ok:raise RuntimeError(label)
def rows():
 text=subprocess.check_output(["ss","-H","-ltnp"],text=True,timeout=5)
 result={}
 for line in text.splitlines():
  fields=line.split()
  if len(fields)<5:continue
  local=fields[3]; port=local.rsplit(":",1)[-1]
  if not port.isdecimal():continue
  p=int(port)
  if p in (5037,ADB_PORT,CONSOLE,CONSOLE+1):
   result.setdefault(p,[]).append((local,[int(x) for x in re.findall(r"pid=(\d+)",line)]))
 return result
def empty_ports(observed):
 need(not observed,"ADB/emulator port collision")
def validate_ports(observed,adb_pid,emulator_pgid=None,require_console=False):
 need(5037 not in observed,"unexpected default ADB")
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
def main(root):
 need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and "GH_TOKEN" not in os.environ,"ephemeral workflow required")
 sdk=Path(os.environ["ANDROID_HOME"]); adb=str(sdk/"platform-tools/adb"); emu=str(sdk/"emulator/emulator")
 need(Path("/dev/kvm").exists() and os.access("/dev/kvm",os.R_OK|os.W_OK),"KVM unavailable")
 need(subprocess.run([emu,"-accel-check"],capture_output=True,timeout=10).returncode==0,"KVM accel check")
 empty_ports(rows())
 # Before spawning, reject any existing emulator/ADB task, regardless of port.
 proc_names=[(p/"comm").read_text().strip() for p in Path("/proc").iterdir() if p.name.isdigit() and (p/"comm").is_file()]
 need(not any(re.match(r"^(adb|emulator|qemu-system)",n) for n in proc_names),"existing ADB/emulator process")
 e=dict(os.environ);e.pop("GITHUB_TOKEN",None)
 for name in list(e):
  if name.startswith(("ADB_","ANDROID_ADB_")) or name in ("ANDROID_SERIAL","ANDROID_USER_HOME","ANDROID_AVD_HOME","ANDROID_EMULATOR_HOME","ANDROID_SDK_HOME"):e.pop(name,None)
 home=root/"home";home.mkdir();avd=root/"avd";avd.mkdir()
 name="nested_fixture_"+e["GITHUB_RUN_ID"]+"_"+e["GITHUB_RUN_ATTEMPT"]
 need(re.fullmatch(r"nested_fixture_\d+_1",name),"AVD identity")
 e.update(HOME=str(home),ANDROID_USER_HOME=str(home),ANDROID_EMULATOR_HOME=str(home),ANDROID_AVD_HOME=str(avd),ADB_SERVER_SOCKET=f"tcp:127.0.0.1:{ADB_PORT}",ANDROID_ADB_SERVER_PORT=str(ADB_PORT),ADB_MDNS_AUTO_CONNECT="none",ADB_LOCAL_TRANSPORT_MAX_PORT=str(CONSOLE+1))
 avdm=sdk/"cmdline-tools/latest/bin/avdmanager"; image="system-images;android-35;google_apis;x86_64"
 need((sdk/"system-images/android-35/google_apis/x86_64/system.img").is_file(),"exact SDK system image missing")
 subprocess.run([str(avdm),"create","avd","-n",name,"-k",image],input="no\n",text=True,env=e,check=True,timeout=30,capture_output=True)
 empty_ports(rows()); processes=[]; logs=[]; result=False; failure=None; deadline=time.monotonic()+600
 def budget():
  remain=deadline-time.monotonic();need(remain>0,"owner deadline")
  available=shutil.disk_usage(root).free;need(available>=2*1024**3 and initial-free_now()<=10*1024**3,"disk guard")
  return remain
 def free_now():return shutil.disk_usage(root).free
 initial=free_now();need(initial>=12*1024**3,"runner disk preflight")
 def spawn(label,argv):
  f=(root/(label+".log")).open("xb");logs.append(f)
  p=subprocess.Popen(argv,env=e,stdin=subprocess.DEVNULL,stdout=f,stderr=f,start_new_session=True);processes.append(p);return p
 try:
  owner=spawn("adb",[adb,"-H","127.0.0.1","-P",str(ADB_PORT),"--one-device","RF_NO_USB_"+e["GITHUB_RUN_ID"],"server","nodaemon"])
  until=time.monotonic()+10
  while ADB_PORT not in rows() and time.monotonic()<until:
   need(owner.poll() is None,"ADB exited");time.sleep(.2)
  validate_ports(rows(),owner.pid)
  em=spawn("emulator",[emu,"-avd",name,"-port",str(CONSOLE),"-accel","on","-no-snapshot","-no-window","-no-audio","-gpu","swiftshader_indirect","-wifi-user-mode-options","restrict=on","-network-user-mode-options","restrict=on","-feature","-WiFiPacketStream"])
  def verify():
   need(owner.poll() is None and em.poll() is None,"owner exited")
   validate_ports(rows(),owner.pid,em.pid,True);budget()
  def command(args,timeout=15,guest=True):
   verify();argv=[adb,"-H","127.0.0.1","-P",str(ADB_PORT)]
   if guest:argv+=["-s",SERIAL]
   r=subprocess.run(argv+args,env=e,timeout=min(timeout,budget()),capture_output=True,text=True)
   verify();return r
  end=time.monotonic()+180
  while time.monotonic()<end:
   need(owner.poll() is None and em.poll() is None,"emulator boot process exited")
   v=rows();validate_ports(v,owner.pid,em.pid)
   budget()
   if CONSOLE in v and CONSOLE+1 in v:
    rr=command(["devices"],guest=False)
    if rr.returncode==0 and rr.stdout.strip()=="List of devices attached\n"+SERIAL+"\tdevice":
     boot=command(["shell","getprop","sys.boot_completed"])
     if boot.returncode==0 and boot.stdout.strip()=="1":break
   time.sleep(1)
  else:raise RuntimeError("boot deadline")
  for prop,value in [("ro.kernel.qemu","1"),("ro.build.version.sdk","35"),("ro.product.cpu.abi","x86_64")]:
   r=command(["shell","getprop",prop]);need(r.returncode==0 and r.stdout.strip()==value,"guest identity")
  r=command(["shell","pm","list","packages","--user","0",PKG]);need(r.returncode==0 and not r.stdout.strip(),"fixture package collision")
  r=command(["install",str(root/"fixture.apk")],timeout=45);need(r.returncode==0 and r.stdout.strip() in ("Success","Performing Streamed Install\nSuccess"),"fixture install")
  r=command(["shell","am","instrument","-w","-r",PKG+"/org.example.nsh.nestedvideo.NestedFixture"],timeout=300)
  need(r.returncode==0 and len(r.stdout)<=65536,"instrumentation command failed");oracle(r.stdout)
  print("Native nested fixture exact markers PASS:",", ".join(EXPECTED));result=True
 except BaseException as exc:
  failure=type(exc).__name__ # no raw URLs/logs
 finally:
  # Fresh VM, owner-specific groups only; no default/shared adb command.
  for p in reversed(processes):
   try:os.killpg(p.pid,signal.SIGTERM)
   except ProcessLookupError:pass
  for p in reversed(processes):
   try:p.wait(timeout=10)
   except subprocess.TimeoutExpired:
    try:os.killpg(p.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    p.wait(timeout=5)
  for f in logs:f.close()
  end=time.monotonic()+10
  while rows() and time.monotonic()<end:time.sleep(.2)
  need(not rows(),"owner port drain failure")
  for p in processes:
   try:os.killpg(p.pid,0)
   except ProcessLookupError:continue
   raise RuntimeError("owner group not drained")
 if not result:raise RuntimeError("fixture NONPASS "+str(failure))
 print("Owned ADB/emulator groups and ports drained")
if __name__=="__main__":main(Path(sys.argv[1]))
