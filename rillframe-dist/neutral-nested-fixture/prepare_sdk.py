"""Bounded official SDK preparation, only missing two reviewed packages.

No user machine, blanket license acceptance, update, fallback or retry. Google archive
SHA1s are pins from official metadata; sdkmanager downloads/validates them.
Installed package files are independently hashed; archive bytes are not retained.
"""
import hashlib,json,os,re,shutil,signal,stat,subprocess,sys,time,urllib.request,xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path
from preflight_hosted import Ops,inventory,failures,hosted_context,GIB,PINNED_SDK_MISSING
REPO="https://dl.google.com/android/repository/"
EMULATOR="emulator"
IMAGE="system-images;android-35;google_apis;x86_64"
PIN={
 EMULATOR:{"revision":"37.3.10","metadata":REPO+"repository2-3.xml","archive":REPO+"emulator-linux_x64-16970787.zip","size":350068887,"sha1":"5f7314368fc6c05c937f6991bb4106214dc389e7"},
 IMAGE:{"revision":"9","metadata":REPO+"sys-img/google_apis/sys-img2-3.xml","archive":REPO+"sys-img/google_apis/x86_64-35_r09.zip","size":1738815903,"sha1":"0103e6dab21290c4b9d16550a3ce99476f884eef"},
}
LICENSE_HASH="efa68a6b3c661d18699d5c026771d5911cdc2f83"
MISSING=PINNED_SDK_MISSING
INIT=24*GIB;FLOOR=12*GIB;LOSS=12*GIB
MAX_SETUP=420;MAX_INSTALL=330;MAX_XML=2<<20
def need(ok,label):
 if not ok:raise RuntimeError(label)
def tag(e):return e.tag.rsplit("}",1)[-1]
def child(e,name):
 values=[x for x in e if tag(x)==name]
 need(len(values)==1,"missing/duplicate "+name)
 return values[0]
def opt(e,name):
 values=[x for x in e if tag(x)==name]
 need(len(values)<=1,"duplicate "+name);return values[0] if values else None
def val(e,name):return (child(e,name).text or "").strip()
def rev(e,stable=True):
 r=child(e,"revision");parts=[val(r,"major")]
 for k in ("minor","micro"):
  x=opt(r,k)
  if x is not None:parts.append((x.text or "").strip())
 preview=opt(r,"preview")
 need(all(re.fullmatch(r"\d+",i) for i in parts) and (not stable or preview is None),"invalid revision")
 while len(parts)>1 and parts[-1]=="0":parts.pop()
 return ".".join(parts)+("-preview"+(preview.text or "").strip() if preview is not None else "")
def read_metadata(url):
 need(url in {p["metadata"] for p in PIN.values()},"unexpected metadata URL")
 with urllib.request.urlopen(url,timeout=30) as r:
  need(r.geturl()==url,"metadata redirected")
  raw=r.read(MAX_XML+1)
 need(len(raw)<=MAX_XML and b"<!DOCTYPE" not in raw.upper(),"metadata bound/doctype")
 print("Official metadata SHA256",url,hashlib.sha256(raw).hexdigest())
 return raw
def validate_metadata(raw,package):
 pin=PIN[package];need(len(raw)<=MAX_XML and b"<!DOCTYPE" not in raw.upper(),"metadata bound")
 root=ET.fromstring(raw)
 licenses=[x for x in root.iter() if tag(x)=="license" and x.get("id")=="android-sdk-license"]
 need(len(licenses)==1 and hashlib.sha1((licenses[0].text or "").encode()).hexdigest()==LICENSE_HASH,"SDK license revision drift")
 matches=[x for x in root.iter() if tag(x)=="remotePackage" and x.get("path")==package and (c:=opt(x,"channelRef")) is not None and c.get("ref")=="channel-0"]
 need(len(matches)==1,"stable package metadata ambiguous")
 p=matches[0];need(rev(p)==pin["revision"] and child(p,"uses-license").get("ref")=="android-sdk-license","package revision/license drift")
 deps=opt(p,"dependencies")
 if package==EMULATOR:need(deps is None or not list(deps),"unexpected emulator dependency")
 else:
  need(deps is not None and len(list(deps))==1 and list(deps)[0].get("path")==EMULATOR,"unexpected image dependency")
  r=child(list(deps)[0],"min-revision")
  need((val(r,"major"),val(r,"minor"),val(r,"micro"))==("33","1","24"),"image dependency drift")
  detail=child(p,"type-details")
  need(val(detail,"api-level")=="35" and val(detail,"abi")=="x86_64" and val(child(detail,"tag"),"id")=="google_apis","wrong image metadata")
 arcs=list(child(p,"archives"))
 if package==EMULATOR:arcs=[a for a in arcs if opt(a,"host-os") is not None and val(a,"host-os")=="linux" and val(a,"host-arch")=="x64"]
 need(len(arcs)==1,"archive ambiguity")
 c=child(arcs[0],"complete");checksum=child(c,"checksum")
 url=pin["metadata"].rsplit("/",1)[0]+"/"+val(c,"url")
 need(url==pin["archive"] and int(val(c,"size"))==pin["size"] and checksum.get("type")=="sha1" and (checksum.text or "").strip()==pin["sha1"],"archive pin drift")
def check_metadata():
 for package,pin in PIN.items():validate_metadata(read_metadata(pin["metadata"]),package)
 return LICENSE_HASH
def available(text):
 found={};section=False
 for line in text.splitlines():
  if line.strip()=="Available Packages:":section=True;continue
  if line.strip().endswith(":") and section:break
  if section:
   p=[x.strip() for x in line.split("|")]
   if len(p)>=2 and p[0] in PIN:
    need(p[0] not in found,"available SDK duplicate")
    found[p[0]]=p[1]
 need(found=={p:v["revision"] for p,v in PIN.items()},"available stable revision drift")
 return found
def package_map(root):
 result={}
 for p in root.rglob("package.xml"):
  need(not p.is_symlink() and p.stat().st_size<=MAX_XML,"package XML bounds")
  raw=p.read_bytes();need(b"<!DOCTYPE" not in raw.upper(),"unexpected installed metadata doctype");e=ET.fromstring(raw);rows=[x for x in e.iter() if tag(x)=="localPackage"]
  need(len(rows)==1,"unexpected installed metadata")
  key=rows[0].get("path");need(key and key not in result,"duplicate package ID")
  result[key]=(rev(rows[0],stable=False),hashlib.sha256(p.read_bytes()).hexdigest())
  need(len(result)<=1024,"SDK inventory bound")
 return result
def verify_delta(prior,after):
 need(not (set(prior)&set(PIN)),"pinned packages not originally absent")
 need(set(after)-set(prior)==set(PIN) and set(prior).issubset(after),"unexpected package set change")
 need(all(after[k]==v for k,v in prior.items()),"existing SDK package changed")
 need(all(after[k][0]==v["revision"] for k,v in PIN.items()),"installed revision drift")
def license_present(root):
 p=root/"licenses/android-sdk-license"
 return p.is_file() and not p.is_symlink() and p.stat().st_size<=16384 and LICENSE_HASH in p.read_text().splitlines()
def regular(info):
 return stat.S_ISREG(info.st_mode) and info.st_nlink==1
def license_snapshot(root):
 directory=root/"licenses"
 if not directory.exists():
  need(not directory.is_symlink(),"SDK licenses path is a symlink")
  return None
 need(stat.S_ISDIR(directory.lstat().st_mode) and not directory.is_symlink(),"SDK licenses directory not ordinary")
 result={}
 for f in directory.iterdir():
  info=f.lstat();need(regular(info) and info.st_size<=65536,"unexpected license entry")
  result[f.name]=f.read_bytes();need(len(result)<=128,"license inventory bound")
 return result

@contextmanager
def scoped_license(root,approved,verified_hash):
 """Temporarily append only the explicitly approved exact SDK token.

 The accepted-token format follows AOSP License.getLicenseHash()/setAccepted:
 newline and raw UTF-8 text SHA1. The entire original license inventory must
 survive unchanged, including if installation fails.
 """
 need(verified_hash==LICENSE_HASH,"official SDK license proof missing")
 prior=license_snapshot(root);directory=root/"licenses";path=directory/"android-sdk-license"
 previous=None if prior is None else prior.get(path.name)
 if previous is not None and LICENSE_HASH.encode() in previous.splitlines():
  try:yield
  finally:
   need(license_snapshot(root)==prior,"preexisting SDK licenses changed")
   print("EXACT_SDK_LICENSE_PREEXISTING_UNCHANGED",flush=True)
  return
 need(approved is True,"required Android SDK license not previously accepted; explicit exact approval required")
 need(previous is None or len(previous)<=16384,"original SDK license file bound")
 created_directory=prior is None
 created_file=previous is None
 original=previous or b""
 token=b"\n"+LICENSE_HASH.encode("ascii")+b"\n"
 expected=original+token
 flags=os.O_RDWR|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0)
 if created_file:flags|=os.O_CREAT|os.O_EXCL
 made_directory=False;directory_identity=None;dirfd=None
 fd=None;file_identity=None;mutation_started=False;append_complete=False
 def identity(info):return (info.st_dev,info.st_ino)
 def prove_directory():
  now=directory.lstat()
  need(stat.S_ISDIR(now.st_mode) and identity(now)==directory_identity,"SDK license directory identity changed")
  if dirfd is not None:need(identity(os.fstat(dirfd))==directory_identity,"SDK license directory handle changed")
 def file_stat():
  if dirfd is not None:return os.stat(path.name,dir_fd=dirfd,follow_symlinks=False)
  return path.lstat()
 def prove_file():
  prove_directory()
  now=file_stat()
  need(regular(now) and identity(now)==file_identity,"SDK license file identity changed")
  if fd is not None:need(identity(os.fstat(fd))==file_identity,"SDK license file handle changed")
 def read_fd():
  os.lseek(fd,0,os.SEEK_SET);out=bytearray()
  while len(out)<=len(expected):
   part=os.read(fd,len(expected)+1-len(out))
   if not part:break
   out.extend(part)
  return bytes(out)
 try:
  if created_directory:
   directory.mkdir(mode=0o700,exist_ok=False);made_directory=True
  dstat=directory.lstat();need(stat.S_ISDIR(dstat.st_mode),"unsafe SDK license directory")
  directory_identity=identity(dstat)
  # Linux hosted runner uses a held directory descriptor. Windows only
  # exercises this helper against disposable fixtures in source tests.
  if sys.platform.startswith("linux"):
   need(os.open in os.supports_dir_fd and os.unlink in os.supports_dir_fd and os.stat in os.supports_dir_fd,"directory relative operations unavailable")
   dirfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
  prove_directory()
  prior_file_identity=None
  if not created_file:
   prior_info=file_stat();need(regular(prior_info),"unsafe original SDK license file");prior_file_identity=identity(prior_info)
  fd=os.open(path.name,flags,0o600,dir_fd=dirfd) if dirfd is not None else os.open(path,flags,0o600)
  info=os.fstat(fd);need(regular(info),"SDK license file not ordinary")
  file_identity=identity(info);prove_file()
  if prior_file_identity is not None:need(file_identity==prior_file_identity,"original SDK license replaced before open")
  need(read_fd()==original,"SDK license changed before acceptance")
  try:
   # Any write including a partial write, a flush equivalent, or fsync
   # failure is inside the restoration scope, not prior to it.
   mutation_started=True
   os.lseek(fd,0,os.SEEK_END);written=0
   while written<len(token):
    count=os.write(fd,token[written:]);need(0<count<=len(token)-written,"invalid SDK license append")
    written+=count
   os.fsync(fd);append_complete=True
   need(license_present(root),"exact SDK token not visible")
   print("EXACT_SDK_LICENSE_TEMPORARY_ACCEPTANCE",LICENSE_HASH,flush=True)
   yield
  finally:
   prove_file()
   current=read_fd()
   if append_complete:need(current==expected,"SDK license contents changed during setup")
   else:need(len(original)<=len(current)<=len(expected) and expected.startswith(current),"unknown SDK license append content")
   if not created_file and mutation_started:
    os.ftruncate(fd,len(original))
    need(read_fd()==original,"SDK license restore mismatch")
    os.fsync(fd)
 finally:
  try:
   # Only a file created by our successful, identity-attested open can be
   # unlinked. Incomplete own appends are permitted; unknown bytes are not.
   if created_file and fd is not None and file_identity is not None:
    prove_file()
    current=read_fd()
    need((current==expected if append_complete else expected.startswith(current)),"unknown temporary license content")
    os.close(fd);fd=None
    prove_file()
    if dirfd is not None:os.unlink(path.name,dir_fd=dirfd)
    else:path.unlink()
   if made_directory and directory_identity is not None:
    prove_directory()
    # Never remove a replaced or nonempty directory.
    if not any(directory.iterdir()):
     prove_directory();directory.rmdir()
  finally:
   if fd is not None:os.close(fd)
   if dirfd is not None:os.close(dirfd)
   need(license_snapshot(root)==prior,"SDK license inventory not restored")
   print("EXACT_SDK_LICENSE_RESTORED",flush=True)
def allowed_missing(rows):
 missing=set(failures(rows));return bool(missing) and missing==MISSING
class ReadOnlyOps(Ops):
 def kvm_prepare(self):return False
def sha(p):
 with p.open("rb") as src:return hashlib.file_digest(src,"sha256").hexdigest()
def bounded_manager(argv,env,log,deadline,root,initial):
 def guard():
  left=deadline-time.monotonic();need(left>0,"SDK setup deadline")
  free=shutil.disk_usage(root).free;need(free>=FLOOR and initial-free<=LOSS,"SDK setup disk guard")
  return left
 with log.open("xb") as out:
  proc=subprocess.Popen(argv,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=out,start_new_session=True)
  try:
   while proc.poll() is None:
    guard();need(log.stat().st_size<=4<<20,"SDK manager output bound");time.sleep(.5)
   guard();need(proc.returncode==0,"sdkmanager rejected or failed")
   need(log.stat().st_size<=4<<20,"SDK manager output bound")
  finally:
   if proc.poll() is None:
    try:os.killpg(proc.pid,signal.SIGTERM)
    except ProcessLookupError:pass
    try:proc.wait(5)
    except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait(5)
def main():
 e=os.environ;need(hosted_context(e,sys.platform) and e.get("SDK_PREPARE")=="true","explicit hosted SDK preparation flag required")
 need("GH_TOKEN" not in e and "REPO_OS_OVERRIDE" not in e,"unexpected SDK setup credential/OS override")
 root=Path(e["ANDROID_HOME"]);need(root==Path("/usr/local/lib/android/sdk") and root.resolve()==root,"unexpected official runner SDK root")
 rows=inventory(e,ReadOnlyOps());need(allowed_missing(rows),"unexpected initial prerequisites; refusing SDK setup")
 sdkmanager=root/"cmdline-tools/latest/bin/sdkmanager";need(sdkmanager.is_file() and os.access(sdkmanager,os.X_OK),"sdkmanager unavailable")
 tmp=Path(e["RUNNER_TEMP"]);need(root.stat().st_dev==tmp.stat().st_dev,"SDK and scratch must share monitored volume")
 work=tmp/"neutral-sdk-preparation";work.mkdir(mode=0o700,exist_ok=False)
 initial=shutil.disk_usage(root).free;need(initial>=INIT,"SDK setup disk preflight")
 deadline=time.monotonic()+MAX_SETUP
 prior=package_map(root);need(not (set(prior)&set(PIN)),"pinned package already registered")
 # Only an explicit exact license flag may authorize a temporary acceptance.
 approved=e.get("SDK_LICENSE_APPROVED")=="true"
 need(license_present(root) or approved,"required Android SDK license not previously accepted; explicit exact approval required")
 baseline_license_inventory=license_snapshot(root)
 verified_license=check_metadata()
 childenv={k:e[k] for k in ("PATH","JAVA_HOME","LANG","LC_ALL","TZ") if k in e}
 home=work/"home";home.mkdir();scratch=work/"tmp";scratch.mkdir()
 childenv.update(HOME=str(home),ANDROID_USER_HOME=str(home),ANDROID_HOME=str(root),ANDROID_SDK_ROOT=str(root),TMPDIR=str(scratch),JAVA_TOOL_OPTIONS=f"-Duser.home={home}")
 base=[str(sdkmanager),f"--sdk_root={root}","--channel=0"]
 r=subprocess.run(base+["--list"],env=childenv,stdin=subprocess.DEVNULL,capture_output=True,timeout=45,text=True)
 need(r.returncode==0 and len(r.stdout)<=4<<20,"SDK manager list failed")
 print("Exact available revisions",json.dumps(available(r.stdout),sort_keys=True))
 verified_license=check_metadata()
 need(license_snapshot(root)==baseline_license_inventory,"SDK license inventory changed before install")
 print("Pinned compressed archives total bytes",sum(p["size"] for p in PIN.values()))
 print("Existing SDKmanager SHA256",sha(sdkmanager))
 # sdkmanager official package IDs only; no --update, --licenses, yes-pipe or retry.
 with scoped_license(root,approved,verified_license):
  bounded_manager(base+["--install",EMULATOR,IMAGE],childenv,work/"install.log",min(deadline,time.monotonic()+MAX_INSTALL),root,initial)
 need(license_snapshot(root)==baseline_license_inventory,"SDK license inventory changed after install")
 check_metadata()
 after=package_map(root);verify_delta(prior,after)
 for relative in ("emulator/package.xml","emulator/emulator","system-images/android-35/google_apis/x86_64/package.xml","system-images/android-35/google_apis/x86_64/system.img"):
  p=root/relative;need(p.is_file() and not p.is_symlink(),"installed file missing")
  print("Installed SHA256",relative,sha(p))
 rows=inventory(e,ReadOnlyOps())
 for label,status,detail in rows:print(f"POST_SDK_PREFLIGHT {label} {status} {detail}",flush=True)
 need(not failures(rows),"post SDK prerequisite/acceleration failure")
 need(time.monotonic()<deadline and shutil.disk_usage(root).free>=FLOOR and initial-shutil.disk_usage(root).free<=LOSS,"SDK setup final deadline/disk guard")
 print("EXACT_SDK_SETUP_PASS")
if __name__=="__main__":
 try:main()
 except (RuntimeError,OSError,ValueError,ET.ParseError,subprocess.SubprocessError) as exc:
  # Diagnostic labels from own guards only; raw subprocess output is not public.
  print("SDK_SETUP_BLOCKED",str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__,file=sys.stderr);sys.exit(2)
