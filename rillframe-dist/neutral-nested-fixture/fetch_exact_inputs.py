"""Neutral exact inputs; proposed hosted diagnostic only, not run locally."""
from pathlib import Path
import hashlib,json,os,re,stat,sys,urllib.request,urllib.error,urllib.parse,zipfile
BASE="https://api.github.com/repos/blastmann/rillframe-nsh"
RUN=52573706370
HEAD="10f34ceec9d04e99721d5d82ceaca77077493a40"
ARTS={
 "android":(18167519368,"candidate-0.11.1-android-1",75581229,"b906e9f22d6d662122491d9bb1be30463d9f4e971c986bcae8d206569b21dc4e"),
 "cli":(18168830135,"candidate-0.11.1-linux-cli-1",44686272,"0bce625cbf0c29748bc5dc14872ea5d1a16a3f380ea1fdc9a39b875ef809f6f9"),
}
AAR_SHA="0e5cb397033d5b48c64aa9740333e3f93baa54cc215eb2eb944c977c8e1b0f0d"
STDLIB_SHA="1bcc74e8ce84e2c25eaafde10f1248349cce3062b6e36978cbeec610db1e930a"
STDLIB_URL="https://repo.maven.apache.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/2.1.20/kotlin-stdlib-2.1.20.jar"
WHEEL_SHA="c7e46fcec401dd990405049d2e2f475e2b397779df2519b544b8aab515195282"
WHEEL_URL="https://files.pythonhosted.org/packages/a0/2d/43c8522a2038e9d0e7dbdf3a61195ecc31ca576fb1527a528c877e87d973/imageio_ffmpeg-0.6.0-py3-none-manylinux2014_x86_64.whl"
def need(ok,label):
 if not ok:raise ValueError(label)
def sha(p):return hashlib.file_digest(p.open("rb"),"sha256").hexdigest()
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
def main(root):
 need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh","public hosted only")
 token=os.environ["GH_TOKEN"]
 run=metadata(f"{BASE}/actions/runs/{RUN}",token)
 need(run["head_sha"]==HEAD and run["run_attempt"]==1 and run["conclusion"]=="success","producer run mismatch")
 root.mkdir(mode=0o700,parents=False,exist_ok=False)
 android=artifact("android",token,root);cli=artifact("cli",token,root)
 with zipfile.ZipFile(android) as z:
  need(members(z,100<<20,3)=={"nsh.aar","candidate.json","LICENSE-APACHE"},"Android inventory")
  extract(z,"nsh.aar",root/"nsh.aar",100<<20);info=json.loads(z.read("candidate.json"))
 need(sha(root/"nsh.aar")==AAR_SHA and info["aarSha256"]==AAR_SHA and info["externalKotlinStdlib"]=={"version":"2.1.20","sha256":STDLIB_SHA},"AAR/stdlib pin")
 with zipfile.ZipFile(root/"nsh.aar") as z:
  keys=members(z,512<<20,40);need({"classes.jar","jni/x86_64/libnsh.so"}.issubset(keys),"missing AAR members")
  for name,output,limit in [("classes.jar","classes.jar",16<<20),("jni/x86_64/libnsh.so","libnsh.so",128<<20)]:
   extract(z,name,root/output,limit);need(sha(root/output)==info["membersSha256"][name],"AAR member hash")
 with zipfile.ZipFile(cli) as z:
  need(members(z,150<<20,3)=={"nsh","receipt.json","LICENSE-APACHE"},"CLI inventory")
  extract(z,"nsh",root/"nsh",128<<20);info=json.loads(z.read("receipt.json"))
 need(info["cliVersion"]=="nsh 0.11.1 (9b9260c)" and sha(root/"nsh")==info["cliSha256"],"CLI receipt")
 (root/"nsh").chmod(0o700)
 bounded(STDLIB_URL,root/"kotlin.jar",1724057,STDLIB_SHA)
 bounded(WHEEL_URL,root/"ffmpeg.whl",29498237,WHEEL_SHA)
 with zipfile.ZipFile(root/"ffmpeg.whl") as z:
  keys=members(z,100<<20,128)
  bins=[x for x in keys if re.fullmatch(r"imageio_ffmpeg/binaries/ffmpeg-linux-x86_64-v[0-9.]+",x)]
  need(len(bins)==1,"wrong ffmpeg binary membership")
  lic=[x for x in keys if "license" in x.lower() or "copying" in x.lower()]
  need(bool(lic),"missing wheel license")
  print("FFmpeg wheel notice inventory:",sorted(lic))
  extract(z,bins[0],root/"ffmpeg",80<<20)
 (root/"ffmpeg").chmod(0o700)
 print(json.dumps({p.name:sha(p) for p in (root/"nsh",root/"classes.jar",root/"libnsh.so",root/"kotlin.jar",root/"ffmpeg")},sort_keys=True))
if __name__=="__main__":
 try:main(Path(sys.argv[1]))
 except (OSError,ValueError,KeyError,zipfile.BadZipFile,urllib.error.URLError) as e:
  # Signed redirect URL or auth data must never be in public output.
  print("Input preflight rejected:",type(e).__name__,file=sys.stderr);sys.exit(2)
