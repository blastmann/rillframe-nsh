"""Read-only inventory plus the existing ephemeral KVM permission setup.

Report every prerequisite independently before refusing the diagnostic. No SDK
installer or emulator start is available here.
"""
from pathlib import Path
import os,re,shutil,stat,subprocess,sys

REPO="blastmann/rillframe-nsh"
ROOTS={"/usr/local/lib/android/sdk","/usr/lib/android-sdk","/opt/android-sdk"}
GIB=1024**3
PINNED_SDK_MISSING={"emulator_binary","system_image_api35_google_apis_x86_64","system_image_package_metadata","emulator_accel_check"}
SDK_FILES={
 "api35_android_jar":"platforms/android-35/android.jar",
 "build_tools_35_0_1_aapt2":"build-tools/35.0.1/aapt2",
 "build_tools_35_0_1_d8":"build-tools/35.0.1/d8",
 "build_tools_35_0_1_apksigner":"build-tools/35.0.1/apksigner",
 "build_tools_35_0_1_zipalign":"build-tools/35.0.1/zipalign",
 "build_tools_35_0_1_d8_jar":"build-tools/35.0.1/lib/d8.jar",
 "build_tools_35_0_1_apksigner_jar":"build-tools/35.0.1/lib/apksigner.jar",
 "platform_tools_adb":"platform-tools/adb",
 "emulator_binary":"emulator/emulator",
 "avdmanager":"cmdline-tools/latest/bin/avdmanager",
 "sdkmanager":"cmdline-tools/latest/bin/sdkmanager",
 "system_image_api35_google_apis_x86_64":"system-images/android-35/google_apis/x86_64/system.img",
 "system_image_package_metadata":"system-images/android-35/google_apis/x86_64/package.xml",
}
EXECUTABLES={"build_tools_35_0_1_aapt2","build_tools_35_0_1_d8","build_tools_35_0_1_apksigner","build_tools_35_0_1_zipalign","platform_tools_adb","emulator_binary","avdmanager","sdkmanager"}

class Ops:
 def directory(self,p):return p.is_dir()
 def file(self,p):return p.is_file()
 def executable(self,p):return p.is_file() and os.access(p,os.X_OK)
 def kvm_present(self):
  try:return stat.S_ISCHR(Path("/dev/kvm").lstat().st_mode)
  except OSError:return False
 def kvm_access(self):return os.access("/dev/kvm",os.R_OK|os.W_OK)
 def kvm_prepare(self):
  # Same scoped permissions as the approved previous workflow, only the
  # ephemeral Linux VM's existing /dev/kvm device. Never create one.
  # Revalidate an ordinary character device before each privileged command;
  # lstat does not follow a symlink. Do not modify any other object.
  if not self.kvm_present():return False
  identity=Path("/dev/kvm").lstat()
  for args in (["sudo","chmod","660","/dev/kvm"],["sudo","chown","--no-dereference",f"{os.getuid()}:{os.getgid()}","/dev/kvm"]):
   current=Path("/dev/kvm").lstat()
   if not stat.S_ISCHR(current.st_mode) or (current.st_dev,current.st_ino,current.st_rdev)!=(identity.st_dev,identity.st_ino,identity.st_rdev):return False
   if subprocess.run(args,capture_output=True,timeout=10).returncode:return False
  return True
 def accel(self,p):return subprocess.run([str(p),"-accel-check"],capture_output=True,timeout=10).returncode==0
 def disk(self,p):return shutil.disk_usage(p).free
 def command(self,name):return shutil.which(name) is not None

def inventory(e,ops):
 rows=[]
 def add(label,ok,detail=""):
  rows.append((label,"PASS" if ok else "FAIL",detail))
  return ok
 def safe(fn):
  try:return bool(fn())
  except (OSError,subprocess.SubprocessError,ValueError):return False
 kvm=add("kvm_device_present",safe(ops.kvm_present),"/dev/kvm")
 access_before=kvm and safe(ops.kvm_access)
 rows.append(("kvm_read_write_before","PASS" if access_before else "NO","/dev/kvm"))
 if kvm:
  # Do not change permissions unnecessarily.
  add("kvm_permission_prepare",access_before or safe(ops.kvm_prepare),"/dev/kvm")
 else:rows.append(("kvm_permission_prepare","SKIPPED","missing KVM device"))
 rw=add("kvm_read_write_after",kvm and safe(ops.kvm_access),"/dev/kvm")
 raw=e.get("ANDROID_HOME","")
 # Runner SDK roots are public; do not print arbitrary environment strings.
 root_ok=raw in ROOTS and safe(lambda:ops.directory(Path(raw)))
 root=Path(raw) if root_ok else None
 add("sdk_root",root_ok,raw if raw in ROOTS else "missing or unexpected official SDK root")
 components={}
 for label,rel in SDK_FILES.items():
  check=ops.executable if label in EXECUTABLES else ops.file
  components[label]=root is not None and safe(lambda:check(root/rel))
  add(label,components[label],str(root/rel) if root else rel)
 if rw and components["emulator_binary"]:
  add("emulator_accel_check",safe(lambda:ops.accel(root/SDK_FILES["emulator_binary"])),"-accel-check exit 0")
 else:rows.append(("emulator_accel_check","SKIPPED","KVM or emulator binary absent"))
 for name in ("java","javac","jar","keytool"):
  add("host_"+name,safe(lambda:ops.command(name)))
 try:
  free=ops.disk(Path(e["RUNNER_TEMP"]));add("runner_disk_12GiB",free>=12*GIB,f"free_bytes={free}")
 except (OSError,KeyError,ValueError):add("runner_disk_12GiB",False,"free bytes unavailable")
 return rows

def failures(rows):
 return [label for label,state,_ in rows if state=="FAIL" or state=="SKIPPED"]

def hosted_context(e,platform):
 return (platform.startswith("linux") and e.get("RUNNER_ENVIRONMENT")=="github-hosted" and e.get("GITHUB_ACTIONS")=="true" and e.get("GITHUB_REPOSITORY")==REPO and e.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and e.get("GITHUB_REF")=="refs/heads/codex/nsh-0111-generic-nested-view" and e.get("GITHUB_RUN_ATTEMPT")=="1")
def may_prepare(e,missing):
 return e.get("SDK_PREPARE")=="true" and set(missing)==PINNED_SDK_MISSING
def main():
 e=os.environ
 if not hosted_context(e,sys.platform):
  raise SystemExit("Preflight rejected outside reviewed hosted workflow")
 rows=inventory(e,Ops())
 for label,status,detail in rows:print(f"PREFLIGHT {label} {status} {detail}",flush=True)
 missing=failures(rows)
 if missing:
  if may_prepare(e,missing):
   print("PREFLIGHT_EXACT_SDK_PREPARATION_ALLOWED");return
  raise SystemExit("PREFLIGHT_BLOCKERS="+",".join(missing))
 print("PREFLIGHT_ALL_REQUIRED_PASS")
if __name__=="__main__":main()
