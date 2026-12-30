"""Neutral exact inputs; proposed hosted diagnostic only, not run locally."""
from pathlib import Path
import hashlib,json,os,re,stat,sys,urllib.request,urllib.error,urllib.parse,zipfile
BASE="https://api.github.com/repos/blastmann/rillframe-nsh"
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import android_0111_cross_run_promotion as P
import android_0111_frozen_pair_inputs as F
PINS={"android":P.ANDROID_EXPECTED,"linux":P.LINUX}
AAR_SHA=PINS["android"]["productSha256"]
STDLIB_SHA="1bcc74e8ce84e2c25eaafde10f1248349cce3062b6e36978cbeec610db1e930a"
STDLIB_URL="https://repo.maven.apache.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/2.1.20/kotlin-stdlib-2.1.20.jar"
WHEEL_SHA="c7e46fcec401dd990405049d2e2f475e2b397779df2519b544b8aab515195282"
WHEEL_URL="https://files.pythonhosted.org/packages/a0/2d/43c8522a2038e9d0e7dbdf3a61195ecc31ca576fb1527a528c877e87d973/imageio_ffmpeg-0.6.0-py3-none-manylinux2014_x86_64.whl"
class InputError(ValueError):
 """Only internal, static validation error codes may reach public logs."""
def need(ok,label):
 if not ok:raise InputError(label)
def sha(p):
 with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None
def auth_read(url,token):
 need(url.startswith(BASE+"/"),"wrong authenticated origin")
 req=urllib.request.Request(url,headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"})
 return urllib.request.build_opener(NoRedirect()).open(req,timeout=45)
def metadata(url,token):
 with auth_read(url,token) as r:
  raw=r.read(1_048_577);need(len(raw)<=1_048_576,"metadata limit")
  return P.parse(raw)
def bounded(url,out,length,digest):
 u=urllib.parse.urlsplit(url);need(u.scheme=="https" and not u.username and not u.password and not u.fragment,"invalid download URL")
 # Only trusted public artifact blob redirect or two exact public package URLs.
 if url not in (STDLIB_URL,WHEEL_URL):
  host=u.hostname or ""
  need(host.endswith(".blob.core.windows.net") or host.endswith(".actions.githubusercontent.com"),"unexpected artifact redirect host")
 with urllib.request.build_opener(NoRedirect()).open(url,timeout=90) as r,out.open("xb") as f:
  total=0;h=hashlib.sha256()
  while chunk:=r.read(1<<20):
   total+=len(chunk);need(total<=length,"download exceeded bound")
   h.update(chunk);f.write(chunk)
 need(total==length and h.hexdigest()==digest,"download bytes/hash mismatch")
def artifact(kind,token,root,pair=None):
 pin=(PINS if pair is None else pair["producers"])[kind];aid=pin["artifactId"];length=pin["zipBytes"];digest=pin["zipSha256"]
 if pair is None:P.online_identity(kind,pin,lambda q:metadata(BASE+"/"+q,token))
 elif pair["scope"]=="frozen-quickjs-path-android-cli-pair-inputs-not-native-or-release":F.online_identity(kind,pin,lambda q:metadata(BASE+"/"+q,token),quickjs_path=True)
 else:F.online_identity(kind,pin,lambda q:metadata(BASE+"/"+q,token))
 try:
  with auth_read(f"{BASE}/actions/artifacts/{aid}/zip",token):raise ValueError("artifact redirect expected")
 except urllib.error.HTTPError as e:
  need(e.code==302,"artifact redirect status")
  loc=e.headers["Location"]
 out=root/(kind+".zip");bounded(loc,out,length,digest);return out
def members(z,max_total,max_count):
 infos=z.infolist();names=[i.filename for i in infos]
 need(len(names)<=max_count and len(names)==len(set(names)) and len(names)==len({n.casefold() for n in names}),"duplicate/large member inventory")
 total=0
 for i in infos:
  p=Path(i.filename);need(not p.is_absolute() and ".." not in p.parts and chr(92) not in i.orig_filename and not stat.S_ISLNK(i.external_attr>>16),"bad member path")
  total+=i.file_size
 need(total<=max_total,"expanded archive cap")
 return set(names)
def extract(z,member,p,limit):
 i=z.getinfo(member);need(not i.is_dir() and i.file_size<=limit,"member bound")
 with z.open(i) as src,p.open("xb") as out:
  total=0
  while chunk:=src.read(1<<20):
   total+=len(chunk);need(total<=limit,"member read cap");out.write(chunk)
 need(total==i.file_size,"member truncated")
CLI_SHA=PINS["linux"]["productSha256"]
FFMPEG_MEMBER="imageio_ffmpeg/binaries/ffmpeg-linux-x86_64-v7.0.2"
FFMPEG_SIZE=79826272
FFMPEG_SHA="e7e7fb30477f717e6f55f9180a70386c62677ef8a4d4d1a5d948f4098aa3eb99"
AAR_MEMBERS={
 "AndroidManifest.xml","R.txt","baseline-prof.txt","classes.jar","proguard.txt",
 "jni/","jni/arm64-v8a/","jni/armeabi-v7a/","jni/x86_64/",
 "jni/arm64-v8a/libnsh.so","jni/armeabi-v7a/libnsh.so","jni/x86_64/libnsh.so",
}
def exact_zip(z,expected,total,label):
 need(members(z,total,len(expected))==set(expected),label+" inventory")
 need(all(z.getinfo(k).file_size==n for k,n in expected.items()),label+" member sizes")
def exact_file(p,length,digest,label):
 need(p.is_file() and not p.is_symlink() and p.stat().st_size==length and sha(p)==digest,label+" exact bytes")
def verify_lifecycle_receipt(info):
 need(info.get("patchesSha256")==P.PATCHES and "packaged-lifecycle-jvm" in info.get("checks",()) and "com/longbridge/nsh/ViewLifetime.class" in info.get("classes",()),"patched lifecycle receipt mismatch")
def safe_error_label(e):
 return str(e) if isinstance(e,InputError) and re.fullmatch(r"[A-Za-z0-9 /_-]{1,96}",str(e)) else type(e).__name__
def input_stage(label):print("INPUT_STAGE",label,flush=True)
def validate_inputs(root,android,cli,kotlin,wheel,pair=None):
 proofs=[]
 for kind,archive in (("android",android),("linux",cli)):
  input_stage(kind+"_cross_run")
  pin=(PINS if pair is None else pair["producers"])[kind]
  exact_file(archive,pin["zipBytes"],pin["zipSha256"],kind+" ZIP")
  proof=root/(kind+"-proof");proof.mkdir(mode=0o700)
  if pair is None:
   result=P.artifact_bytes(kind,archive.read_bytes(),pin,proof)
   for key in ("product","report"):
    P.verify_attestation(result[key],pin,result["subjects"])
  else:
   result=F.verify_artifact(kind,archive.read_bytes(),pin,proof,quickjs_path=True) if pair["scope"]=="frozen-quickjs-path-android-cli-pair-inputs-not-native-or-release" else F.verify_artifact(kind,archive.read_bytes(),pin,proof)
   F.verify_attestations(result,pin)
   proofs.append(result["lockSelection"])
  if kind=="android":
   if pair is None:
    sdk=proof/"preinstalled-sdk.json";sdk.write_bytes(result["sdk"])
    P.verify_attestation(sdk,pin,result["subjects"])
   info=P.parse(result["receipt"])
   verify_lifecycle_receipt(info)
   with zipfile.ZipFile(result["product"]) as z:
    need(members(z,512<<20,40)==AAR_MEMBERS,"AAR inventory")
    for name,output,limit in [("classes.jar","classes.jar",16<<20),("jni/x86_64/libnsh.so","libnsh.so",128<<20)]:
     extract(z,name,root/output,limit);need(sha(root/output)==info["membersSha256"][name],"AAR member hash")
  else:
   result["product"].rename(root/"nsh")
   exact_file(root/"nsh",pin["productBytes"],pin["productSha256"],"CLI retained bytes")
   (root/"nsh").chmod(0o700)
 if pair is not None:need(len(proofs)==2 and proofs[0]==proofs[1],"frozen pair lock evidence differs")
 input_stage("kotlin_stdlib")
 exact_file(kotlin,1724057,STDLIB_SHA,"Kotlin stdlib")
 if kotlin!=root/"kotlin.jar":
  with kotlin.open("rb") as f,(root/"kotlin.jar").open("xb") as out:out.write(f.read(1724058))
  exact_file(root/"kotlin.jar",1724057,STDLIB_SHA,"retained Kotlin stdlib")
 input_stage("ffmpeg_wheel")
 exact_file(wheel,29498237,WHEEL_SHA,"FFmpeg wheel")
 with zipfile.ZipFile(wheel) as z:
  keys=members(z,100<<20,128)
  bins=[x for x in keys if re.fullmatch(r"imageio_ffmpeg/binaries/ffmpeg-linux-x86_64-v[0-9.]+",x)]
  need(bins==[FFMPEG_MEMBER] and z.getinfo(FFMPEG_MEMBER).file_size==FFMPEG_SIZE,"wrong ffmpeg binary membership/size")
  lic=[x for x in keys if "license" in x.lower() or "copying" in x.lower()]
  need(bool(lic),"missing wheel license")
  print("FFmpeg wheel notice inventory:",sorted(lic),flush=True)
  extract(z,FFMPEG_MEMBER,root/"ffmpeg",FFMPEG_SIZE)
 exact_file(root/"ffmpeg",FFMPEG_SIZE,FFMPEG_SHA,"FFmpeg executable")
 (root/"ffmpeg").chmod(0o700)
 print(json.dumps({p.name:sha(p) for p in (root/"nsh",root/"classes.jar",root/"libnsh.so",root/"kotlin.jar",root/"ffmpeg")},sort_keys=True),flush=True)
 print("EXACT_PUBLIC_INPUTS_PASS",flush=True)
 print("PAIR_INPUTS_OBSERVED "+P.pack(pair_marker(pair)).decode("ascii").strip(),flush=True)
def pair_marker(pair=None):
 if pair is not None:return F.pair_marker(pair)
 pair={"upstream":P.UPSTREAM,"producers":PINS}
 return {"producerPairSha256":P.sha(P.pack(pair)),"androidAarSha256":AAR_SHA,"linuxCliSha256":CLI_SHA,"androidArtifactId":PINS["android"]["artifactId"],"linuxArtifactId":PINS["linux"]["artifactId"]}
def main(root,pair=None):
 need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh","public hosted only")
 token=os.environ["GH_TOKEN"]
 root.mkdir(mode=0o700,parents=False,exist_ok=False)
 input_stage("android_download");android=artifact("android",token,root,pair)
 input_stage("linux_cli_download");cli=artifact("linux",token,root,pair)
 input_stage("kotlin_download");kotlin=root/"kotlin.jar";bounded(STDLIB_URL,kotlin,1724057,STDLIB_SHA)
 input_stage("ffmpeg_download");wheel=root/"ffmpeg.whl";bounded(WHEEL_URL,wheel,29498237,WHEEL_SHA)
 validate_inputs(root,android,cli,kotlin,wheel,pair)
if __name__=="__main__":
 try:
  need(len(sys.argv) in (2,3) and (len(sys.argv)==2 or sys.argv[2]=="--frozen-pair"),"unexpected pair mode")
  pair=F.load_native_pair() if len(sys.argv)==3 else None
  main(Path(sys.argv[1]),pair)
 except (OSError,ValueError,KeyError,zipfile.BadZipFile,urllib.error.URLError) as e:
  # Only our own validation labels and exception type names, never raw
  # urllib errors or signed redirect URL/auth data in the public log.
  label=safe_error_label(e)
  print("INPUT_PREFLIGHT_BLOCKED",label,file=sys.stderr);sys.exit(2)
