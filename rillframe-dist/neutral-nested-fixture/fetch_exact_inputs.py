"""Neutral exact inputs; proposed hosted diagnostic only, not run locally."""
from pathlib import Path
import hashlib,json,os,re,stat,sys,urllib.request,urllib.error,urllib.parse,zipfile
BASE="https://api.github.com/repos/blastmann/rillframe-nsh"
RUN=52673869493
HEAD="8fc0559353ab37abfd9d658bf4da084c2a85138a"
ARTS={
 "android":(18210143284,"candidate-0.11.1-android-1",75583236,"98b6239ed348fb2bf6c53c525c554018aeb1be9b8fbb465afdc2ef621f8b5f40"),
 "cli":(18209062158,"candidate-0.11.1-linux-cli-1",44686287,"ea0485f6730905ee108796c9dc5d8a5722ffbc0d70c6567e3dca1369981ba9d3"),
}
AAR_SHA="5313d6f41330bb9a7ab06ae71739fec860602ae07a2941bc72b9123846803b7e"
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
  return json.loads(raw)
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
def artifact(kind,token,root):
 aid,name,length,digest=ARTS[kind]
 m=metadata(f"{BASE}/actions/artifacts/{aid}",token)
 need(m["name"]==name and m["id"]==aid and m["size_in_bytes"]==length and m.get("expired") is False and m["digest"]=="sha256:"+digest and m["workflow_run"]["id"]==RUN and m["workflow_run"]["head_sha"]==HEAD,"artifact provenance")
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
ANDROID_MEMBERS={
 "android/LICENSE-APACHE":10297,"android/candidate.json":16024,"android/nsh.aar":75720874,
}
CLI_MEMBERS={
 "cli/LICENSE-APACHE":10297,"cli/receipt.json":660,"cli/nsh":146509416,
}
CLI_SHA="2dbee6b6378af849f93d63262dfb25f8bde29fbdb7dc17dc98ca21991b7a50cd"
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
def verify_receipt(info):
 need(info.get("repository")=="longbridge/nsh" and info.get("tag")=="v0.11.1" and info.get("commit")=="9b9260cd8ce04e797729e424c6188f79715bce85" and info.get("tree")=="e496987694122c944f96afd6172b954a14aa07db" and info.get("recipe")==HEAD and info.get("run")==str(RUN) and info.get("attempt")=="1" and info.get("candidateOnly") is True,"producer inner receipt provenance")
VIDEO_PATCH_SHA="c009625c99aa50c580d33c34b00e2d74e81c243e32f55a5d93d0f82ec1f639c0"
CANDIDATE_RECEIPT_SHA="161dc709e4aa880d045965722a4428a01cd4d400cf6867dab18ad06e1fd607b4"
CLI_RECEIPT_SHA="9821aeeba9651c44b269d137bb4f19c564937234aa1c99facdc1b53dd65477a4"
def verify_lifecycle_receipt(info):
 need(info.get("patchesSha256",{}).get("video.patch")==VIDEO_PATCH_SHA and "packaged-lifecycle-jvm" in info.get("checks",()) and "com/longbridge/nsh/ViewLifetime.class" in info.get("classes",()),"patched lifecycle receipt mismatch")
def safe_error_label(e):
 return str(e) if isinstance(e,InputError) and re.fullmatch(r"[A-Za-z0-9 /_-]{1,96}",str(e)) else type(e).__name__
def input_stage(label):print("INPUT_STAGE",label,flush=True)
def validate_inputs(root,android,cli,kotlin,wheel):
 input_stage("android_archive")
 exact_file(android,ARTS["android"][2],ARTS["android"][3],"Android ZIP")
 with zipfile.ZipFile(android) as z:
  exact_zip(z,ANDROID_MEMBERS,100<<20,"Android")
  extract(z,"android/nsh.aar",root/"nsh.aar",ANDROID_MEMBERS["android/nsh.aar"]);raw=z.read("android/candidate.json");need(hashlib.sha256(raw).hexdigest()==CANDIDATE_RECEIPT_SHA,"Android receipt hash");info=json.loads(raw)
 verify_receipt(info)
 verify_lifecycle_receipt(info)
 need(info["minSdk"]==28 and info["abis"]==["arm64-v8a","armeabi-v7a","x86_64"],"AAR receipt ABI")
 need(sha(root/"nsh.aar")==AAR_SHA and info["aarSha256"]==AAR_SHA and info["externalKotlinStdlib"]=={"version":"2.1.20","sha256":STDLIB_SHA},"AAR/stdlib pin")
 input_stage("android_aar")
 with zipfile.ZipFile(root/"nsh.aar") as z:
  keys=members(z,512<<20,40);need(keys==AAR_MEMBERS,"AAR inventory")
  for name,output,limit in [("classes.jar","classes.jar",16<<20),("jni/x86_64/libnsh.so","libnsh.so",128<<20)]:
   extract(z,name,root/output,limit);need(sha(root/output)==info["membersSha256"][name],"AAR member hash")
 input_stage("linux_cli_archive")
 exact_file(cli,ARTS["cli"][2],ARTS["cli"][3],"CLI ZIP")
 with zipfile.ZipFile(cli) as z:
  exact_zip(z,CLI_MEMBERS,150<<20,"CLI")
  extract(z,"cli/nsh",root/"nsh",CLI_MEMBERS["cli/nsh"]);raw=z.read("cli/receipt.json");need(hashlib.sha256(raw).hexdigest()==CLI_RECEIPT_SHA,"CLI receipt hash");info=json.loads(raw)
 verify_receipt(info)
 need(info.get("target")=="linux" and info["cliVersion"]=="nsh 0.11.1 (9b9260c)" and info["cliSha256"]==CLI_SHA and sha(root/"nsh")==CLI_SHA,"CLI receipt")
 (root/"nsh").chmod(0o700)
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
def main(root):
 need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh","public hosted only")
 token=os.environ["GH_TOKEN"]
 input_stage("producer_run_metadata")
 run=metadata(f"{BASE}/actions/runs/{RUN}",token)
 need(run["head_sha"]==HEAD and run["run_attempt"]==1 and run["conclusion"]=="success","producer run mismatch")
 root.mkdir(mode=0o700,parents=False,exist_ok=False)
 input_stage("android_download");android=artifact("android",token,root)
 input_stage("linux_cli_download");cli=artifact("cli",token,root)
 input_stage("kotlin_download");kotlin=root/"kotlin.jar";bounded(STDLIB_URL,kotlin,1724057,STDLIB_SHA)
 input_stage("ffmpeg_download");wheel=root/"ffmpeg.whl";bounded(WHEEL_URL,wheel,29498237,WHEEL_SHA)
 validate_inputs(root,android,cli,kotlin,wheel)
if __name__=="__main__":
 try:main(Path(sys.argv[1]))
 except (OSError,ValueError,KeyError,zipfile.BadZipFile,urllib.error.URLError) as e:
  # Only our own validation labels and exception type names, never raw
  # urllib errors or signed redirect URL/auth data in the public log.
  label=safe_error_label(e)
  print("INPUT_PREFLIGHT_BLOCKED",label,file=sys.stderr);sys.exit(2)
