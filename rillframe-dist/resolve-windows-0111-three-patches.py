"""Evidence-only hosted Cargo lock resolution, no compiler build or release."""
import copy, hashlib, json, os, pathlib, re, subprocess, time, tomllib, tarfile, sys
P=pathlib.Path
BASE_LOCK_SHA="aeb71cf9a224e27cbeefed5c1c8782996916a4b5c858f0b925011596fcf95187"
TARGET="x86_64-pc-windows-msvc"
FEATURES="desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib"
ORDER=("crc32c","escape-simd","json-escape-simd")
ROWS={
 "crc32c":("0.6.8","3a47af21622d091a8f0fb295b88bc886ac74efcc613efc19f5d0b21de5c89e47","0.6.9","7f132a176423ee852e8f0a35d43088d1850966b50745be818a88b76f64b1c6cb","MIT OR Apache-2.0"),
 "escape-simd":("0.1.0","120339709b24832c07464b0838828361b735d793c409b8ca3147db0dae601542","0.1.1","f0440157235aa4badd45ea073af8de2ba44ffead74bf8a7833b215533c36f08e","MIT AND Apache-2.0"),
 "json-escape-simd":("3.1.2","6520172708e1b08b95f31bbf76cec064db4203a615cf2fb4e1128d6dd142b033","3.1.3","d302fe9761f19c4123edfe82b66be55a08e54012403cd7e27f8a176538737954","MIT")
}
NOTICES={
 "crc32c":{"LICENSE-APACHE":"cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30","LICENSE-MIT":"10ee639af58890becf8c0751984e576cf6ef7d3f619cbfc47603d7be5eb77e01"},
 "escape-simd":{"LICENSE":"954a942f9846ed16e113c7f8fea4a3134d245cb5c40a70dd6aae45ff3a743973","LICENSE-APACHE":"c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4","NOTICE":"4dd596e085d863cefb558a9338e38cbf94663e1c1235fba9c05579d1536c76ac"},
 "json-escape-simd":{"LICENSE":"954a942f9846ed16e113c7f8fea4a3134d245cb5c40a70dd6aae45ff3a743973","LICENSE-APACHE":"c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4","NOTICE":"4dd596e085d863cefb558a9338e38cbf94663e1c1235fba9c05579d1536c76ac"}}
REG="registry+https://github.com/rust-lang/crates.io-index"
CAP=2*1024**3; OUT_CAP=12*1024**2; TIME=300
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
def parsed(b):return tomllib.loads(b.decode("utf-8"))
def index(lock):
 result={}
 for p in lock["package"]:
  k=(p["name"],p["version"],p.get("source"))
  need(k not in result,"duplicate lock package");result[k]=p
 return result
def state(lock,name):
 a=[p for p in lock["package"] if p["name"]==name];need(len(a)==1,"ambiguous target");p=a[0]
 old,oldh,new,newh,_=ROWS[name]; need(p.get("source")==REG and (p["version"],p.get("checksum")) in ((old,oldh),(new,newh)),"wrong target identity")
 return p["version"]
def validate_delta(old,new,complete=True):
 expected=copy.deepcopy(old)
 for name,(ov,oh,nv,nh,_) in ROWS.items():
  need(state(old,name)==ov,"baseline identity changed");cur=state(new,name)
  need(not complete or cur==nv,"target not upgraded")
  if cur==nv:
   for p in expected["package"]:
    if p["name"]==name:p["version"],p["checksum"]=nv,nh
    if "dependencies" in p:
     p["dependencies"]=[re.sub(r"^"+re.escape(name+" "+ov)+r"(?=$| )",name+" "+nv,d) for d in p["dependencies"]]
 # Compare complete TOML including all dependency entries; ignore only package/dependency list ordering.
 def normalized(l):
  l=copy.deepcopy(l); packs=index(l)
  for p in packs.values():
   if "dependencies" in p:p["dependencies"]=sorted(p["dependencies"])
  l["package"]=sorted(packs.values(),key=lambda p:(p["name"],p["version"],p.get("source","")))
  return l
 need(normalized(expected)==normalized(new),"unexpected lock identity/edge/metadata delta")
def graph_normalize(raw,root):
 # Preserve actual indentation/duplicate subtree markers/build section labels; only known checkout path removed.
 val=raw.decode("utf-8").replace("\\","/").replace(str(root).replace("\\","/"),"<checkout>")
 need("\x00" not in val and len(val)<OUT_CAP,"invalid graph")
 lines=val.splitlines()
 for a in lines:
  # Workspace paths are sanitized before digest; no raw graphs leave runner.
  need(not re.search(r"[A-Za-z]:/",a),"unrecognized local graph path")
 return "\n".join(lines)+"\n"
def graph_delta(before,after):
 expected=before
 for n,(ov,oh,nv,nh,lic) in ROWS.items():
  pattern=r"(?<![A-Za-z0-9_.+\-])"+re.escape(n+" v"+ov)+r"(?=$|[\s)])"
  expected,nsub=re.subn(pattern,n+" v"+nv,expected,flags=re.M);need(nsub>0,"target missing in baseline tree")
 need(expected==after,"unexpected selected graph delta")
def identities(flat):
 result=set()
 for line in flat.splitlines():
  m=re.match(r"^(\S+) v([^\s]+)",line)
  need(m is not None,"unknown flat tree row");result.add(m.groups())
 return result
def validate_flat(old,new,expected_count):
 a,b=identities(old),identities(new)
 need(len(a)==len(b)==expected_count,"unexpected graph counts")
 for n,(ov,oh,nv,nh,lic) in ROWS.items():
  need((n,ov) in a,"baseline graph missing target");a.remove((n,ov));a.add((n,nv))
 need(a==b,"selected graph nodes changed")
def cache_size(home):
 total=0
 for root,dirs,files in os.walk(home,followlinks=False):
  for name in dirs+files:
   p=P(root)/name
   try:
    if p.is_symlink():raise ValueError("unexpected cache link")
    if name in files:total+=p.stat().st_size
   except FileNotFoundError:
    continue
 return total
def run_cargo(root,home,logs,args,offline=False):
 env=os.environ.copy();env.update(CARGO_HOME=str(home),CARGO_TARGET_DIR=str(home/"target"),CARGO_INCREMENTAL="0",CARGO_REGISTRIES_CRATES_IO_PROTOCOL="sparse",CARGO_NET_RETRY="0",CARGO_HTTP_TIMEOUT="20",CARGO_TERM_COLOR="never")
 # Prevent inherited path overrides/registry selectors and wrappers from changing the resolver.
 for k in list(env):
  if k.startswith(("CARGO_REGISTRIES_","CARGO_SOURCE_")) and k!="CARGO_REGISTRIES_CRATES_IO_PROTOCOL":del env[k]
  if k in ("RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_BUILD_RUSTC_WRAPPER","CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"):del env[k]
 cmd=["cargo",*args];need(args[0] in ("update","tree") or args==["--version"],"nonresolver invocation")
 out=logs/"stdout";err=logs/"stderr";started=time.monotonic()
 with out.open("wb") as fo,err.open("wb") as fe:
  proc=subprocess.Popen(cmd,cwd=root,env=env,stdout=fo,stderr=fe)
  try:
   while proc.poll() is None:
    total=cache_size(home)
    need(total<=CAP and out.stat().st_size+err.stat().st_size<=OUT_CAP and time.monotonic()-started<TIME,"resolver bound exceeded")
    time.sleep(1)
   need(proc.returncode==0,"resolver nonzero; raw process log not exported")
  finally:
   if proc.poll() is None:
    subprocess.run(["taskkill","/PID",str(proc.pid),"/T","/F"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=False)
    proc.wait(timeout=15)
 need(out.stat().st_size+err.stat().st_size<=OUT_CAP and cache_size(home)<=CAP,"resolver output/cache cap")
 need(not (home/"target").exists(),"unexpected build target directory")
 return out.read_bytes()
def verify_archive(home,name):
 version=ROWS[name][2];prefix=name+"-"+version
 matches=list((home/"registry"/"cache").glob("*/"+prefix+".crate"));need(len(matches)==1,"expected one exact registry archive")
 p=matches[0];need(0<p.stat().st_size<=8*1024**2 and sha(p.read_bytes())==ROWS[name][3],"registry archive mismatch")
 with tarfile.open(p,"r:gz") as t:
  names=t.getnames();need(len(set(names))==len(names),"duplicate archive member")
  def member(path):
   m=t.getmember(prefix+"/"+path);need(m.isfile() and 0<m.size<=2*1024**2,"invalid notice/member");return t.extractfile(m).read()
  pkg=parsed(member("Cargo.toml"))["package"];need(pkg["name"]==name and pkg["version"]==version and pkg["license"]==ROWS[name][4],"manifest identity/license mismatch")
  notices={k:{"sha256":sha(member(k)),"bytes":len(member(k))} for k in NOTICES[name]}
  need(all(notices[k]["sha256"]==v for k,v in NOTICES[name].items()),"notice changed")
  return {"name":name,"version":version,"archiveSha256":ROWS[name][3],"declaredLicense":ROWS[name][4],"notices":notices,"status":"candidate-not-legal-approval"}
def main():
 root=P.cwd();runid=os.environ["GITHUB_RUN_ID"];need(re.fullmatch(r"[0-9]+",runid),"run identity")
 need(os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_RUN_ATTEMPT")=="1","not fresh authorized runner")
 work=P(os.environ["RUNNER_TEMP"])/("nsh-0111-lock-resolver-"+runid);work.mkdir(exist_ok=False)
 home=work/"cargo-home";home.mkdir();logs=work/"logs";logs.mkdir();evidence=work/"evidence";evidence.mkdir()
 lock=root/"Cargo.lock";original=lock.read_bytes().replace(b"\r\n",b"\n");need(sha(original)==BASE_LOCK_SHA,"baseline lock differs")
 original_tree=parsed(original);need(all(p.get("source",REG)==REG for p in original_tree["package"]),"nonregistry source present")
 git=lambda *a:subprocess.check_output(["git",*a],cwd=root).decode().strip()
 need(not git("status","--porcelain"),"checkout dirty")
 version=run_cargo(root,home,logs,["--version"]).decode().strip();need(version.startswith("cargo 1.99.1 "),"wrong cargo version")
 tree=["tree","--locked","--target",TARGET,"-p","nsh-platform-windows","--no-default-features","--features",FEATURES]
 old_graph={}
 for edge,count in (("normal",419),("normal,build",444)):
  a=graph_normalize(run_cargo(root,home,logs,tree+["--edges",edge,"--charset","ascii"]),root)
  f=graph_normalize(run_cargo(root,home,logs,tree+["--offline","--edges",edge,"--prefix","none"]),root)
  need(len(identities(f))==count,"baseline graph count mismatch");old_graph[edge]=(a,f,count)
 for name in ORDER:
  old,_,new,_,_=ROWS[name]; cur=state(parsed(lock.read_bytes()),name)
  if cur==old:run_cargo(root,home,logs,["update","-p",name+"@"+old,"--precise",new])
  else:need(cur==new,"invalid prior solver update")
  validate_delta(original_tree,parsed(lock.read_bytes()),complete=False)
 final=lock.read_bytes().replace(b"\r\n",b"\n");validate_delta(original_tree,parsed(final))
 graphs=[]
 for edge,(a,f,count) in old_graph.items():
  b=graph_normalize(run_cargo(root,home,logs,tree+["--edges",edge,"--charset","ascii"]),root)
  g=graph_normalize(run_cargo(root,home,logs,tree+["--offline","--edges",edge,"--prefix","none"]),root)
  graph_delta(a,b);validate_flat(f,g,count);graphs.append({"edges":edge,"count":count,"baselineGraphSha256":sha(a.encode()),"resolvedGraphSha256":sha(b.encode())})
 need(git("status","--porcelain")=="M Cargo.lock","unexpected checkout changes")
 candidate=[verify_archive(home,n) for n in ORDER]
 (evidence/"Cargo.lock").write_bytes(final)
 receipt={"claim":"resolver-only Cargo lock candidate; no build, legal review, linked BOM or release","baseLockSha256":sha(original),"candidateLockSha256":sha(final),"recipe":git("rev-parse","HEAD"),"tree":git("rev-parse","HEAD^{tree}"),"cargoVersion":version,"runId":runid,"graphs":graphs,"candidates":candidate,"macStatus":"BLOCKED unchanged","releaseStatus":"NOT_RUN","runnerBound":{"cacheStorageBytes":CAP,"commandSeconds":TIME,"outputBytes":OUT_CAP,"network":"sparse registry, zero retries, 20s HTTP timeout; not hard transferred-byte cap"}}
 (evidence/"resolver-evidence.json").write_text(json.dumps(receipt,indent=2)+"\n",encoding="utf8")
 (evidence/"SHA256SUMS").write_text("\n".join(sha(p.read_bytes())+"  "+p.name for p in (evidence/"Cargo.lock",evidence/"resolver-evidence.json"))+"\n",encoding="ascii")
 with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf8") as o:o.write("evidence_ready=true\nrun_id="+runid+"\n")
if __name__=="__main__":
 try:main()
 except (OSError,ValueError,subprocess.SubprocessError,KeyError,tarfile.TarError):
  print("Resolver evidence failed closed; no raw logs or artifact exported",file=sys.stderr);sys.exit(1)
