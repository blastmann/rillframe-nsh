"""Actual Rust parser regression only on isolated hosted old/new lock fixtures."""
import hashlib,json,os,pathlib,re,subprocess,time,sys
P=pathlib.Path
BASE="93a456d2eb2feb8f1ce54ea919a60d1b761c484f"
CANDIDATE="4a4c7f56f46fe8120faf9808c3136a6256db437f"
OLD="aeb71cf9a224e27cbeefed5c1c8782996916a4b5c858f0b925011596fcf95187"
NEW="022d1d465766132263c6bbe54d7b9f107d2c9539109c4607e73964ac08874335"
INVENTORY="002fd8ba3b0fc5a317533f1b3a54935501ca177a2a92fb822bfbbca6c6b6e5c0"
TARGET="x86_64-pc-windows-msvc";CAP=12*1024**3;OUT=16*1024**2;TIME=1500
GROUPS={"text_view::html::tests::":37,"rich_editor::formats::html::tests::":25,"rich_editor::formats::html_out::tests::":12,"rich_editor::formats::markdown::tests::":77}
APPENDS={"crates/nsh-base/src/text_view/html/tests.rs":3,"crates/nsh-base/src/rich_editor/formats/html/tests.rs":2}
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def clean_bytes(path):return path.read_bytes().replace(b"\r\n",b"\n")
def inventory(b):
 need(sha(b)==INVENTORY,"inventory bytes differ")
 j=json.loads(b);need(j["oldBaseline"]==BASE and j["candidate"]==CANDIDATE and j["totalPerMode"]==151,"inventory identity")
 seen=set();names=set()
 for group in j["groups"]:
  f=group["testFilter"];expected=group["expectedExactNamedTests"]
  need(f not in seen and f in GROUPS and len(expected)==GROUPS[f] and len(set(expected))==len(expected),"inventory group")
  need(all(x.startswith(f) and re.fullmatch(r"[\w:]+",x) for x in expected) and not names.intersection(expected),"duplicate/bad named case")
  need(group["features"]==("no-default-features" if f.startswith("text_view") else "rich-editor"),"feature group wrong")
  seen.add(f);names.update(expected)
 need(seen==set(GROUPS) and len(names)==151,"inventory incomplete")
 return j["groups"]
def plain_output(raw):
 lines=[]
 for l in raw.decode("utf8").splitlines():
  if l.startswith("{"):
   try:j=json.loads(l)
   except ValueError:raise ValueError("unparseable cargo JSON output")
   if isinstance(j,dict) and "reason" in j:continue
   raise ValueError("unexpected JSON output")
  lines.append(l)
 return lines
def discovery(raw,expected):
 lines=plain_output(raw)
 actual=[l[:-6] for l in lines if l.endswith(": test")]
 summaries=[l for l in lines if re.fullmatch(r"\d+ tests?, \d+ benchmarks?",l)]
 need(len(summaries)==1 and summaries[0]==f"{len(expected)} tests, 0 benchmarks","incorrect discovery summary")
 need(len(actual)==len(set(actual)) and set(actual)==set(expected),"actual discovered named tests differ")
 return sorted(actual)
def results(raw,expected):
 lines=plain_output(raw)
 summaries=[l for l in lines if l.startswith("test result:")]
 need(len(summaries)==1 and re.fullmatch(r"test result: ok\. "+str(len(expected))+r" passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out; finished in [0-9.]+s",summaries[0]),"test summary did not pass")
 matching=[re.fullmatch(r"test ([\w:]+) \.\.\. ok",l) for l in lines if l.startswith("test ") and not l.startswith("test result:")]
 need(all(x is not None for x in matching),"test line not genuine success")
 actual=[x.group(1) for x in matching];need(len(actual)==len(set(actual)) and set(actual)==set(expected),"exact named test successes differ")
 return sorted(actual)
def size(work):
 n=0
 for root,ds,fs in os.walk(work,followlinks=False):
  for name in ds+fs:
   f=P(root)/name
   try:
    need(not f.is_symlink(),"unexpected runner link")
    if name in fs:n+=f.stat().st_size
   except FileNotFoundError:pass
 return n
def error_codes(raw):
 # Do not export raw diagnostics, paths, user data or command output.
 codes=set()
 for line in raw.decode("utf8",errors="replace").splitlines():
  try:j=json.loads(line)
  except ValueError:continue
  if not isinstance(j,dict) or j.get("reason")!="compiler-message":continue
  m=j.get("message",{})
  if m.get("level")=="error":
   c=(m.get("code") or {}).get("code","unknown")
   if re.fullmatch(r"E[0-9]{4}",str(c)):codes.add(c)
   else:codes.add("unknown")
 return sorted(codes)
class CargoFailure(ValueError):
 def __init__(self,codes):super().__init__("cargo test nonzero");self.codes=codes
def command(root,work,env,args):
 need(args[0]=="test" or args==["--version"],"non-test invocation")
 out=work/"stdout";err=work/"stderr";start=time.monotonic()
 with out.open("wb") as a,err.open("wb") as b:
  p=subprocess.Popen(["cargo",*args],cwd=root,env=env,stdout=a,stderr=b)
  try:
   while p.poll() is None:
    need(size(work)<=CAP and out.stat().st_size+err.stat().st_size<=OUT and time.monotonic()-start<TIME,"runner bound")
    time.sleep(3)
  finally:
   if p.poll() is None:
    subprocess.run(["taskkill","/PID",str(p.pid),"/T","/F"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=False)
    p.wait(timeout=15)
 need(size(work)<=CAP and out.stat().st_size+err.stat().st_size<=OUT,"runner bound")
 data=out.read_bytes()
 if p.returncode!=0:raise CargoFailure(error_codes(data))
 return data
def append_verified(old,new,group):
 path=group["path"];a=clean_bytes(old/path);b=clean_bytes(new/path)
 need(sha(a)==group["oldSourceSha256"] and sha(b)==group["newSourceSha256"] and b.startswith(a),"fixture prefix/provenance")
 count=APPENDS.get(path,0)
 need((a!=b)==group["baselineFixtureAppendOnly"] and b[len(a):].count(b"#[test]")==count,"fixture append not exact")
 if count:(old/path).write_bytes(b)
def main():
 root=P.cwd();run=os.environ["GITHUB_RUN_ID"];need(re.fullmatch("[0-9]+",run),"run identity")
 need(os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_RUN_ATTEMPT")=="1","runner identity")
 work=P(os.environ["RUNNER_TEMP"])/("nsh-0111-dom-parser-regression-"+run);work.mkdir(exist_ok=False)
 home=work/"cargo-home";home.mkdir();ev=work/"evidence";ev.mkdir()
 env=os.environ.copy()
 for k in list(env):
  if k.startswith(("CARGO_REGISTRIES_","CARGO_SOURCE_","CARGO_BUILD_")) or k in ("RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS"):del env[k]
 env.update(CARGO_HOME=str(home),CARGO_TARGET_DIR=str(work/"target"),CARGO_INCREMENTAL="0",CARGO_PROFILE_DEV_DEBUG="0",CARGO_PROFILE_TEST_DEBUG="0",CARGO_TERM_COLOR="never",CARGO_NET_RETRY="0",CARGO_HTTP_TIMEOUT="20",CARGO_REGISTRIES_CRATES_IO_PROTOCOL="sparse")
 git=lambda p,*a:subprocess.check_output(["git",*a],cwd=p,stderr=subprocess.DEVNULL)
 stage="identity";report={"claim":"actual nsh-base parser library regression only; not product binary/native/license/release approval","runId":run,"recipe":git(root,"rev-parse","HEAD").decode().strip(),"tree":git(root,"rev-parse","HEAD^{tree}").decode().strip(),"baselineLockSha256":OLD,"candidateLockSha256":NEW,"inventorySha256":INVENTORY,"result":"NON_PASS","groups":[]}
 try:
  need(not git(root,"status","--porcelain").strip(),"dirty candidate checkout")
  need(git(root,"rev-parse","HEAD^").decode().strip()==CANDIDATE,"candidate parent differs")
  oldlock=git(root,"show",BASE+":Cargo.lock");newlock=clean_bytes(root/"Cargo.lock")
  need(sha(oldlock)==OLD and sha(newlock)==NEW,"lock identity")
  groups=inventory(clean_bytes(root/"rillframe-dist/dom-parser-test-inventory.json"))
  old=work/"baseline";git(root,"worktree","add","--detach",str(old),BASE)
  need(sha(clean_bytes(old/"Cargo.lock"))==OLD,"baseline checkout lock")
  for group in groups:append_verified(old,root,group)
  expected_changes=set(APPENDS)
  def baseline_status():
   return {l[3:].replace("\\","/") for l in git(old,"status","--porcelain").decode().splitlines()}
  need(baseline_status()==expected_changes,"baseline fixture scope")
  version=command(root,work,env,["--version"]).decode().strip();need(version.startswith("cargo 1.99.1 "),"wrong cargo toolchain");report["cargoVersion"]=version
  for mode,d,want_lock in (("old",old,OLD),("new",root,NEW)):
   for g in groups:
    filter=g["testFilter"];features=[] if g["features"]=="no-default-features" else ["--features","rich-editor"]
    args=["test","--locked","-p","nsh-base","--no-default-features",*features,"--lib","--target",TARGET,"--message-format=json",filter]
    stage=mode+":"+filter+"discovery";expected=g["expectedExactNamedTests"]
    actual=discovery(command(d,work,env,args+["--","--list"]),expected)
    stage=mode+":"+filter+"execution";passed=results(command(d,work,env,args+["--","--test-threads=1"]),expected)
    need(actual==passed and sha(clean_bytes(d/"Cargo.lock"))==want_lock,"lock/discovery changed")
    report["groups"].append({"mode":mode,"filter":filter,"features":g["features"],"sourceSha256":g["newSourceSha256"],"namedPassed":passed,"count":len(passed)})
  need(baseline_status()==expected_changes and not git(root,"status","--porcelain").strip(),"source changed")
  for g in groups:
   need(sha(clean_bytes(old/g["path"]))==g["newSourceSha256"] and sha(clean_bytes(root/g["path"]))==g["newSourceSha256"],"test fixture changed")
  need(len(report["groups"])==8 and sum(g["count"] for g in report["groups"])==302,"groups incomplete")
  report["result"]="PASS"
 except CargoFailure as exc:report["failureStage"]=stage;report["compilerErrorCodes"]=exc.codes
 except (OSError,ValueError,KeyError,subprocess.SubprocessError):report["failureStage"]=stage
 finally:
  data=(json.dumps(report,indent=2)+"\n").encode();(ev/"parser-regression-evidence.json").write_bytes(data);(ev/"SHA256SUMS").write_text(sha(data)+"  parser-regression-evidence.json\n",encoding="ascii")
  with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf8") as o:o.write("evidence_ready=true\nrun_id="+run+"\n")
 return 0 if report["result"]=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
