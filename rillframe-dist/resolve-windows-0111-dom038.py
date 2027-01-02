"""Hosted DOM dependency resolution only. Never compiles, publishes or upgrades unrelated packages."""
import pathlib,os,subprocess,json,time,tomllib,hashlib,re,tarfile,sys
P=pathlib.Path
BASE="a35d6eebc513c4d1d724928fca0d0746ed174cc5"
PATCH_RECEIPT="2947d2fa49f12527fc6c2f6cd5fe632cbdd5bb4a55b66ea90051e5dbfb3cc732"
DOM_RECEIPT="b9922236bb18fde861073d67455fb0b3ed7986b2164f5b1e8b643e4b5c70472e"
OLD="3b05cf7a77badf8c1294933d058dd0fa6c15aae5401b560b4190749ae5d85cc7"
REG="registry+https://github.com/rust-lang/crates.io-index"
TARGET="x86_64-pc-windows-msvc";FEATURES="desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib"
FAMILY={"html5ever":("0.38.0","1054432bae2f14e0061e33d23402fbaa67a921d319d56adc6bcf887ddad1cbc2"),"xml5ever":("0.38.0","d3dc9559429edf0cd3f327cc0afd9d6b36fa8cec6d93107b7fbe64f806b5f2d9"),"markup5ever":("0.38.0","8983d30f2915feeaaab2d6babdd6bc7e9ed1a00b66b5e6d74df19aa9c0e91862"),"markup5ever_rcdom":("0.38.0+unofficial","333171ccdf66e915257740d44e38ea5b1b19ce7b45d33cc35cb6f118fbd981ff"),"tendril":("0.5.1","5fed54709c5b3a53d09bb1c113ea4f5ceafd1e772ddcb0030a82e1d56c087b08")}
ROOTS={"html5ever","markup5ever_rcdom"}
OLD_FAMILY={"html5ever":"0.27.0","xml5ever":"0.18.1","markup5ever":"0.12.1","markup5ever_rcdom":"0.3.0","tendril":"0.4.3"}
PLATFORM=("nsh-platform-windows","0.11.1",None)
NSH_BASE=("nsh-base","0.11.1",None)
CAP=2*1024**3;OUT=12*1024**2;TIME=300
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
def parse(b):return tomllib.loads(b.decode("utf8"))
def index(lock):
 out={}
 for p in lock["package"]:
  k=p["name"],p["version"],p.get("source")
  need(k not in out and (k[2] is None or k[2]==REG),"unexpected duplicate/source")
  if k[2]==REG:need(isinstance(p.get("checksum"),str) and re.fullmatch("[0-9a-f]{64}",p["checksum"]),"invalid registry checksum")
  else:need("checksum" not in p,"unexpected local checksum")
  out[k]=p
 return out
def graph(indexed):
 by={}
 for k in indexed:by.setdefault(k[0],[]).append(k)
 out={}
 for k,p in indexed.items():
  deps=set()
  for d in p.get("dependencies",[]):
   m=re.fullmatch(r"(\S+)(?: (\S+))?(?: \((.+)\))?",d);need(m is not None,"unrecognized lock edge")
   n,v,source=m.groups();hits=[key for key in by.get(n,[]) if (not v or key[1]==v) and (not source or key[2]==source)]
   need(len(hits)==1,"ambiguous lock edge");deps.add(hits[0])
  out[k]=deps
 return out
def closure(g,roots):
 seen=set();q=list(roots)
 while q:
  k=q.pop()
  if k not in seen:seen.add(k);q.extend(g[k])
 return seen
def family_check(idx):
 for n,(v,h) in FAMILY.items():
  hits=[k for k in idx if k[0]==n and k[1]==v and k[2]==REG]
  need(len(hits)==1 and idx[hits[0]]["checksum"]==h,"missing/wrong reviewed DOM family identity")
def prior_evidence(patch_raw,dom_raw):
 need(sha(patch_raw)==PATCH_RECEIPT and sha(dom_raw)==DOM_RECEIPT,"prior actual receipt digest differs")
 patch,dom=json.loads(patch_raw),json.loads(dom_raw)
 need(patch["runId"]=="52661869989" and patch["candidateLockSha256"]==OLD and dom["runId"]=="52664928501" and dom["candidateLockSha256"]=="022d1d465766132263c6bbe54d7b9f107d2c9539109c4607e73964ac08874335" and dom["result"]=="CANDIDATE_REVIEW_REQUIRED","prior actual receipt identity differs")
 need(len(patch["candidates"])==3 and len(dom["addedSelectedNoticeCandidates"])==12,"prior candidate proof incomplete")
 return patch,dom
def patch_check(idx,patch,selected=None):
 for p in patch["candidates"]:
  k=(p["name"],p["version"],REG)
  need(k in idx and idx[k]["checksum"]==p["archiveSha256"] and sum(x[0]==k[0] for x in idx)==1,"patch package identity changed")
  if selected is not None:need(k[:2] in selected,"patch package absent from selected graph")
def graph_normalize(raw,root):
 val=raw.decode("utf-8").replace("\\","/").replace(str(root).replace("\\","/"),"<checkout>")
 need("\x00" not in val and len(val)<OUT,"invalid graph")
 lines=val.splitlines()
 need(all(not re.search(r"[A-Za-z]:/",x) for x in lines),"unrecognized local graph path")
 return "\n".join(lines)+"\n"
def combined_delta(old,new,patch,dom):
 patch_check(index(old),patch);patch_check(index(new),patch)
 result=analyze(old,new)
 need(result==dom["lockDelta"],"combined DOM closure/lock delta differs from actual independent resolver")
 return result
def combined_selected(old,new,oldidx,newidx,analysis,edge,patch,dom):
 patch_check(oldidx,patch,old);patch_check(newidx,patch,new)
 result=selected_delta(old,new,oldidx,newidx,analysis)
 need(result==dom["selectedGraphs"][edge],"combined selected DOM delta differs from actual independent resolver")
 return result
def verify_combined_archives(added,patch_rows,patch,dom):
 need(added==dom["addedSelectedNoticeCandidates"],"combined DOM archive/notice evidence differs")
 expected=[{"name":p["name"],"version":p["version"],"archiveSha256":p["archiveSha256"],"license":p["declaredLicense"],"notices":p["notices"],"status":"candidate-review-required"} for p in patch["candidates"]]
 need(patch_rows==expected,"combined patch archive/notice evidence differs")
def analyze(old,new):
 a,b=index(old),index(new);ga,gb=graph(a),graph(b);family_check(b)
 need({k for k in a if k[2] is None}=={k for k in b if k[2] is None},"local workspace identities changed")
 need(all(a[k]["checksum"]==b[k]["checksum"] for k in a.keys()&b.keys() if k[2]==REG),"common registry checksum changed")
 need(PLATFORM in ga and PLATFORM in gb and NSH_BASE in closure(ga,{PLATFORM}) and NSH_BASE in closure(gb,{PLATFORM}),"intended workspace root unreachable")
 ar={k for k in a if k[0] in ROOTS and (k[0],k[1]) in (("html5ever","0.27.0"),("markup5ever_rcdom","0.3.0"))}
 br={k for k in b if k[0] in ROOTS and k[1]==FAMILY[k[0]][0]}
 need(len(ar)==len(br)==2 and ar<=ga[NSH_BASE] and br<=gb[NSH_BASE],"DOM roots not exact direct nsh-base dependencies")
 ac,bc=closure(ga,ar),closure(gb,br)
 need({(n,v,REG) for n,v in OLD_FAMILY.items()}<=ac and {("mac","0.1.1",REG),("futf","0.1.5",REG)}<=ac,"old DOM closure differs")
 need({(n,v,REG) for n,(v,h) in FAMILY.items()}<=bc,"new exact DOM family outside closure")
 removed=set(a)-set(b);added=set(b)-set(a);common=set(a)&set(b)
 changed={k for k in common if a[k]!=b[k] or ga[k]!=gb[k]}
 # Root edge changes of nsh-base are expected; any unrelated package or
 # externally shared dependency changing semantics requires explicit review.
 outside=[];shared=[];allowed_root_parent=set()
 for k in removed-ac:outside.append(("removed",k))
 for k in added-bc:outside.append(("added",k))
 for k in changed:
  if k==NSH_BASE:
   ca,cb=dict(a[k]),dict(b[k]);ca.pop("dependencies",None);cb.pop("dependencies",None)
   if ca==cb and ga[k]-ar==gb[k]-br:allowed_root_parent.add(k);continue
  if k not in ac|bc:outside.append(("changed",k))
 for g,c,affected,roots,label in ((ga,ac,removed|changed,ar,"old"),(gb,bc,added|changed,br,"new")):
  for p,edges in g.items():
   if p not in c:
    for child in edges&(affected-roots-allowed_root_parent):
     shared.append((label,p,child))
 need({k:v for k,v in old.items() if k!="package"}=={k:v for k,v in new.items() if k!="package"},"lock top-level metadata changed")
 def rows(keys):return [{"name":k[0],"version":k[1],"source":k[2]} for k in sorted(keys,key=lambda k:(k[0],k[1],k[2] or ""))]
 return {"removed":rows(removed),"added":rows(added),"changedCommon":rows(changed),"unrelatedChanges":[[k,*v] for k,v in outside],"sharedBoundaryChanges":[[t,list(p),list(c)] for t,p,c in shared],"oldDomClosure":rows(ac),"newDomClosure":rows(bc),"reviewRequired":bool(outside or shared)}
def flat(raw):
 vals=set()
 for line in raw.decode("utf8").splitlines():
  m=re.match(r"^(\S+) v([^\s]+)",line);need(m is not None,"unrecognized tree row");vals.add(m.groups())
 return vals
def selected_paths(selected,idx,roots,family,require_mac):
 keys=set()
 for n,v in selected:
  hits=[k for k in idx if k[:2]==(n,v)];need(len(hits)==1,"selected identity absent/ambiguous in lock");keys.add(hits[0])
 need(PLATFORM in keys and NSH_BASE in keys and roots<=keys,"selected workspace/DOM roots missing")
 g0=graph(idx);g={k:g0[k]&keys for k in keys}
 need(NSH_BASE in closure(g,{PLATFORM}) and roots<=g[NSH_BASE],"selected lock-induced root path differs")
 reachable=closure(g,roots)
 need(family<=reachable,"selected family not reachable from intended DOM roots")
 if require_mac:need({("mac","0.1.1",REG),("futf","0.1.5",REG)}<=reachable,"baseline mac/futf not reachable")
def selected_delta(old,new,oldidx,newidx,analysis):
 need(all(n not in ("mac","futf") for n,v in new),"mac/futf remains in selected graph")
 oldroots={(n,OLD_FAMILY[n],REG) for n in ROOTS};newroots={(n,FAMILY[n][0],REG) for n in ROOTS}
 selected_paths(old,oldidx,oldroots,{(n,v,REG) for n,v in OLD_FAMILY.items()},True)
 selected_paths(new,newidx,newroots,{(n,v,REG) for n,(v,h) in FAMILY.items()},False)
 oldc={(v["name"],v["version"]) for v in analysis["oldDomClosure"]};newc={(v["name"],v["version"]) for v in analysis["newDomClosure"]}
 def rows(values):return [list(x) for x in sorted(values)]
 outside={"removed":rows((old-new)-oldc),"added":rows((new-old)-newc)}
 return {"oldCount":len(old),"newCount":len(new),"removed":rows(old-new),"added":rows(new-old),"outsideClosure":outside,"reviewRequired":bool(outside["removed"] or outside["added"]),"pathEvidence":"selected node sets intersect exact lock closure from nsh-platform-windows through nsh-base; not complete target edge proof"}
def size(p):
 n=0
 for root,ds,fs in os.walk(p,followlinks=False):
  for name in ds+fs:
   f=P(root)/name
   try:
    need(not f.is_symlink(),"unexpected runner cache link")
    if name in fs:n+=f.stat().st_size
   except FileNotFoundError:pass
 return n
def command(root,work,env,args):
 need(args[0] in ("tree","update") or args==["--version"],"not resolver command")
 out=work/"stdout";err=work/"stderr";start=time.monotonic()
 with out.open("wb") as a,err.open("wb") as b:
  p=subprocess.Popen(["cargo",*args],cwd=root,env=env,stdout=a,stderr=b)
  try:
   while p.poll() is None:
    need(size(work)<=CAP and out.stat().st_size+err.stat().st_size<=OUT and time.monotonic()-start<TIME,"runner bound")
    time.sleep(2)
   need(p.returncode==0,"resolver nonzero")
  finally:
   if p.poll() is None:
    subprocess.run(["taskkill","/PID",str(p.pid),"/T","/F"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=False)
    p.wait(timeout=15)
 need(size(work)<=CAP and out.stat().st_size+err.stat().st_size<=OUT and not (work/"target").exists(),"runner bound or unexpected build")
 return out.read_bytes()
def archive_notice(home,key,row):
 name,v,source=key;prefix=name+"-"+v
 matches=list((home/"registry"/"cache").glob("*/"+prefix+".crate"));need(len(matches)==1,"missing selected archive")
 path=matches[0];need(0<path.stat().st_size<=64*1024**2 and sha(path.read_bytes())==row["checksum"],"archive mismatch")
 found={}
 with tarfile.open(path,"r:gz") as t:
  names=t.getnames();need(len(set(names))==len(names),"duplicate source archive member")
  m=t.getmember(prefix+"/Cargo.toml");need(m.isfile() and m.size<=2*1024**2,"invalid metadata")
  pkg=parse(t.extractfile(m).read())["package"];need(pkg["name"]==name and pkg["version"]==v,"archive package identity")
  for x in t:
   if x.name.startswith(prefix+"/") and re.fullmatch(r"(license|licence|copying|copyright|notice|unlicense)([-_. ].*)?",x.name[len(prefix)+1:],re.I):
    need(x.isfile() and 0<x.size<=2*1024**2,"invalid notice")
    b=t.extractfile(x).read();found[x.name[len(prefix)+1:]]={"sha256":sha(b),"bytes":len(b)}
  license=pkg.get("license")
 if name in FAMILY and v==FAMILY[name][0]:
  expected_mit="60a7062291b01ba068f300612cdbdc20382ac1d4934f07bcdd7167c15299f309" if name=="tendril" else "86dd7f026f916daf7511e39951ad8ea8cf55a8db67ae64060dacf829761c18f3"
  need(license=="MIT OR Apache-2.0" and found.get("LICENSE-MIT",{}).get("sha256")==expected_mit and found.get("LICENSE-APACHE",{}).get("sha256")=="a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2","reviewed family notice mismatch")
 return {"name":name,"version":v,"archiveSha256":row["checksum"],"license":license,"notices":found,"status":"candidate-review-required" if found and license else "BLOCKED"}
def main():
 root=P.cwd();run=os.environ["GITHUB_RUN_ID"];need(re.fullmatch("[0-9]+",run),"run id")
 need(os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_RUN_ATTEMPT")=="1","runner identity")
 work=P(os.environ["RUNNER_TEMP"])/("nsh-0111-dom-resolver-"+run);work.mkdir(exist_ok=False);home=work/"cargo-home";home.mkdir();ev=work/"evidence";ev.mkdir()
 env=os.environ.copy()
 for k in list(env):
  if k.startswith(("CARGO_REGISTRIES_","CARGO_SOURCE_","CARGO_BUILD_")) or k in ("RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS"):del env[k]
 env.update(CARGO_HOME=str(home),CARGO_TARGET_DIR=str(work/"target"),CARGO_INCREMENTAL="0",CARGO_TERM_COLOR="never",CARGO_NET_RETRY="0",CARGO_HTTP_TIMEOUT="20",CARGO_REGISTRIES_CRATES_IO_PROTOCOL="sparse")
 git=lambda p,*a:subprocess.check_output(["git",*a],cwd=p,stderr=subprocess.DEVNULL)
 stage="identity";report={"claim":"Combined Windows lock resolver only; no parser test/build/native/license/release approval","runId":run,"recipe":git(root,"rev-parse","HEAD").decode().strip(),"tree":git(root,"rev-parse","HEAD^{tree}").decode().strip(),"result":"NON_PASS"}
 try:
  need(not git(root,"status","--porcelain").strip(),"dirty checkout")
  need(git(root,"rev-parse","HEAD^").decode().strip()==BASE,"combined resolver exact parent differs")
  patch,dom=prior_evidence(git(root,"show","HEAD:rillframe-dist/unified-windows-0111-prior-patch-receipt.json"),git(root,"show","HEAD:rillframe-dist/unified-windows-0111-prior-dom-receipt.json"))
  old=git(root,"show",BASE+":Cargo.lock");need(sha(old)==OLD and (root/"Cargo.lock").read_bytes().replace(b"\r\n",b"\n")==old,"stale baseline lock mismatch")
  old_manifest=git(root,"show",BASE+":Cargo.toml");expected=old_manifest.replace(b'html5ever = "0.27"',b'html5ever = "=0.38.0"').replace(b'markup5ever_rcdom = "0.3.0"',b'markup5ever_rcdom = "=0.38.0"')
  need((root/"Cargo.toml").read_bytes().replace(b"\r\n",b"\n")==expected,"unexpected direct manifest delta")
  baseline=work/"baseline";git(root,"worktree","add","--detach",str(baseline),BASE)
  ver=command(root,work,env,["--version"]).decode().strip();need(ver.startswith("cargo 1.99.1 "),"wrong toolchain");report["cargoVersion"]=ver
  args=["tree","--locked","--target",TARGET,"-p","nsh-platform-windows","--no-default-features","--features",FEATURES,"--prefix","none","--format","{p}"]
  stage="baseline-graph";oldsets={}
  for edge,count in (("normal",419),("normal,build",444)):
   v=flat(command(baseline,work,env,args+["--edges",edge]));need(len(v)==count and {("mac","0.1.1"),("futf","0.1.5")}<=v,"baseline graph differs")
   patch_check(index(parse(old)),patch,v)
   expected=next(g for g in patch["graphs"] if g["edges"]==edge)
   full_args=["tree","--locked","--target",TARGET,"-p","nsh-platform-windows","--no-default-features","--features",FEATURES,"--edges",edge,"--charset","ascii"]
   digest=sha(graph_normalize(command(baseline,work,env,full_args),baseline).encode());need(digest==expected["resolvedGraphSha256"],"exact patched baseline full graph differs")
   oldsets[edge]=v
   report.setdefault("patchedBaselineGraphs",{})[edge] = {"count":len(v),"sha256":digest}
  stage="resolve"
  # Initial exact direct-version change may already resolve the other family. Do not hand edit.
  for n in ("html5ever","markup5ever_rcdom","tendril"):
   idx=index(parse((root/"Cargo.lock").read_bytes()));wanted=FAMILY[n][0]
   hits=[k for k in idx if k[0]==n]
   if not any(k[1]==wanted for k in hits):
    need(len(hits)==1,"ambiguous update selector")
    command(root,work,env,["update","-p",n+"@"+hits[0][1],"--precise",wanted])
  new=(root/"Cargo.lock").read_bytes().replace(b"\r\n",b"\n");a,b=parse(old),parse(new);idx=index(b)
  report["lockDelta"]=combined_delta(a,b,patch,dom)
  stage="candidate-graph";graphresult={};selected=set()
  for edge in ("normal","normal,build"):
   v=flat(command(root,work,env,args+["--edges",edge]));graphresult[edge]=combined_selected(oldsets[edge],v,index(a),idx,report["lockDelta"],edge,patch,dom);selected|=v
  report["selectedGraphs"]=graphresult
  stage="notice-audit";archives=[]
  for row in report["lockDelta"]["added"]:
   n,v,source=row["name"],row["version"],row["source"]
   if (n,v) in selected and source==REG:archives.append(archive_notice(home,(n,v,source),idx[(n,v,source)]))
  patched=[archive_notice(home,(p["name"],p["version"],REG),idx[(p["name"],p["version"],REG)]) for p in patch["candidates"]]
  verify_combined_archives(archives,patched,patch,dom)
  report["retainedPatchNoticeCandidates"]=patched
  report["addedSelectedNoticeCandidates"]=archives
  need(all(any(x["name"]==n and x["version"]==v for x in archives) for n,(v,h) in FAMILY.items()),"family notice audit missing")
  need(git(root,"status","--porcelain").decode().strip()=="M Cargo.lock","unexpected checkout changes")
  # A real solver lock is retained as candidate even if downstream notice/shared edge review is blocked.
  (ev/"Cargo.lock").write_bytes(new);report["candidateLockSha256"]=sha(new);report["baseLockSha256"]=sha(old)
  report["result"]="BLOCKED_REVIEW" if report["lockDelta"]["reviewRequired"] or any(g["reviewRequired"] for g in graphresult.values()) or any(x["status"]=="BLOCKED" for x in archives) else "CANDIDATE_REVIEW_REQUIRED"
 except (OSError,ValueError,KeyError,subprocess.SubprocessError,tarfile.TarError):
  report["failureStage"]=stage
 finally:
  data=(json.dumps(report,indent=2)+"\n").encode();(ev/"dom-resolver-evidence.json").write_bytes(data)
  paths=[ev/"dom-resolver-evidence.json"]+([ev/"Cargo.lock"] if (ev/"Cargo.lock").is_file() else [])
  (ev/"SHA256SUMS").write_text("\n".join(sha(p.read_bytes())+"  "+p.name for p in paths)+"\n",encoding="ascii")
  with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf8") as o:o.write("evidence_ready=true\nrun_id="+run+"\n")
 return 0 if report["result"]=="CANDIDATE_REVIEW_REQUIRED" else 2
if __name__=="__main__":raise SystemExit(main())
