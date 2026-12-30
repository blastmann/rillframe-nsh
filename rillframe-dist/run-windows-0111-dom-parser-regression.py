"""Actual Rust parser regression only on isolated hosted old/new lock fixtures."""
import hashlib,json,os,pathlib,re,subprocess,time,sys
P=pathlib.Path
BASE="93a456d2eb2feb8f1ce54ea919a60d1b761c484f"
CANDIDATE="4a4c7f56f46fe8120faf9808c3136a6256db437f"
PR64_PARENT="a0c4854ac4908bbad0eaa8874ebadd824dc5f467"
PR64_TIMING="dec8d37f09e089d8275b844caa34afb8a0f21fdd"
PR64_PRIOR="de2da9013006569c4b7febfe0435f21da13d37a7"
CANDIDATE_TREE="20f37503bfc7fc0629d8e06ca843b7996ed329df"
EVIDENCE_PATHS={".github/workflows/rillframe-windows-desktop-release-r2.yml","rillframe-dist/WINDOWS-0111-DOM-PARSER-REGRESSION.md","rillframe-dist/dom-parser-followup-prior-evidence.json","rillframe-dist/dom-parser-prior-evidence.json","rillframe-dist/dom-parser-test-inventory.json","rillframe-dist/run-windows-0111-dom-parser-regression.py","rillframe-dist/test-windows-0111-dom-parser-regression.py"}
OLD="aeb71cf9a224e27cbeefed5c1c8782996916a4b5c858f0b925011596fcf95187"
NEW="022d1d465766132263c6bbe54d7b9f107d2c9539109c4607e73964ac08874335"
INVENTORY="b95f58ff6a4757b17f99bfc0e4c5065d000a04ca4e15fa038352416eb49af0bd"
FOLLOWUP_SHA="e5eeaa158b6f8d0b3d1cdc52cea698f189d19cb718be740a288bb5297d557cd1"
TIMING="rich_editor::formats::markdown::part_tests::reading_time"
TIMING_REASON="timing: cargo test --release -- --ignored --nocapture"
TIMING_POLICY={"name":TIMING,"reason":TIMING_REASON,"status":"NOT_RUN_TIMING_DIAGNOSTIC"}
PRIOR_SHA="0990d9f22ba3895463d40b48bb056e11e8c1d3163419c34667a54e50643f38eb"
PRIOR_GROUPS={"text_view::html::tests::","rich_editor::formats::html::tests::","rich_editor::formats::html_out::tests::"}
TARGET="x86_64-pc-windows-msvc";CAP=12*1024**3;OUT=16*1024**2;TIME=1500
GROUPS={"text_view::html::tests::":37,"rich_editor::formats::html::tests::":25,"rich_editor::formats::html_out::tests::":12,"rich_editor::formats::markdown::tests::":74,"rich_editor::formats::markdown::part_tests::":3}
APPENDS={"crates/nsh-base/src/text_view/html/tests.rs":3,"crates/nsh-base/src/rich_editor/formats/html/tests.rs":2}
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def exact_candidate_lineage(git):
 head=git("rev-parse","HEAD").decode().strip()
 for node,parent in ((head,PR64_PARENT),(PR64_PARENT,PR64_TIMING),(PR64_TIMING,PR64_PRIOR),(PR64_PRIOR,CANDIDATE)):
  need(git("rev-list","--parents","-n","1",node).decode().split()==[node,parent],"candidate exact lineage differs")
 need(git("rev-parse",CANDIDATE+"^{tree}").decode().strip()==CANDIDATE_TREE,"candidate source tree differs")
 delta=git("diff","--name-only","-z",CANDIDATE,head).decode().split("\0")
 need(delta[-1]=="" and len(delta)==len(EVIDENCE_PATHS)+1 and set(delta[:-1])==EVIDENCE_PATHS,"candidate evidence-only tree delta differs")
def clean_bytes(path):return path.read_bytes().replace(b"\r\n",b"\n")
def inventory(b):
 need(sha(b)==INVENTORY,"inventory bytes differ")
 j=json.loads(b);need(j["oldBaseline"]==BASE and j["candidate"]==CANDIDATE and j["totalPerMode"]==151 and j["totalFunctionalPerMode"]==150 and j["totalExpectedIgnoredPerMode"]==1,"inventory identity")
 seen=set();names=set()
 for group in j["groups"]:
  f=group["testFilter"];expected=group["expectedExactNamedTests"]
  need(f not in seen and f in GROUPS and len(expected)==GROUPS[f] and len(set(expected))==len(expected),"inventory group")
  need(all(x.startswith(f) and re.fullmatch(r"[\w:]+",x) for x in expected) and not names.intersection(expected),"duplicate/bad named case")
  need(group["features"]==("no-default-features" if f.startswith("text_view") else "rich-editor"),"feature group wrong")
  ignored=group["expectedIgnoredTests"]
  need(ignored==([TIMING_POLICY] if f=="rich_editor::formats::markdown::part_tests::" else []) and all(x["name"] in expected for x in ignored),"unexpected intentional ignore inventory")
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
class NamedMismatch(ValueError):
 def __init__(self,kind,expected,actual,known,summaries):
  super().__init__("named test evidence differs")
  e,a=set(expected),set(actual);k=set(known)
  self.detail={"kind":kind,"expectedCount":len(expected),"actualCount":len(actual),"duplicateCount":len(actual)-len(a),"missingExpectedNames":sorted(e-a),"unexpectedKnownPublicNames":sorted((a-e)&k),"unknownUnexpectedCount":len((a-e)-k),"summaryCounts":summaries}
def discovery(raw,expected,known=None):
 lines=plain_output(raw);actual=[l[:-6] for l in lines if l.endswith(": test")]
 matches=[re.fullmatch(r"(\d+) tests?, (\d+) benchmarks?",l) for l in lines]
 summaries=[[int(x.group(1)),int(x.group(2))] for x in matches if x]
 if summaries!=[[len(expected),0]] or len(actual)!=len(set(actual)) or set(actual)!=set(expected):
  raise NamedMismatch("discovery",expected,actual,known or expected,summaries)
 return sorted(actual)
def results(raw,expected,known=None,ignored_policy=()):
 lines=plain_output(raw);summary_lines=[l for l in lines if l.startswith("test result:")]
 pattern=r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out; finished in [0-9.]+s"
 sm=[re.fullmatch(pattern,l) for l in summary_lines]
 counts=[{"result":x.group(1),"passed":int(x.group(2)),"failed":int(x.group(3)),"ignored":int(x.group(4)),"measured":int(x.group(5)),"filtered":int(x.group(6))} for x in sm if x]
 policy={x["name"]:x["reason"] for x in ignored_policy}
 testlines=[l for l in lines if l.startswith("test ") and not l.startswith("test result:")]
 passes=[];ignored=[];unrecognized=0
 for line in testlines:
  ok=re.fullmatch(r"test ([\w:]+) \.\.\. ok",line)
  skipped=re.fullmatch(r"test ([\w:]+) \.\.\. ignored(?:, (.*))?",line)
  if ok:passes.append(ok.group(1))
  elif skipped:
   name,reason=skipped.groups()
   if name not in policy or (reason is not None and reason!=policy[name]):unrecognized+=1
   else:ignored.append(name)
  else:unrecognized+=1
 required=set(expected)-set(policy)
 good=len(summary_lines)==1 and len(counts)==1 and counts[0]["result"]=="ok" and counts[0]["passed"]==len(required) and counts[0]["failed"]==counts[0]["measured"]==0 and counts[0]["ignored"]==len(policy)
 if not good or unrecognized or len(passes)!=len(set(passes)) or len(ignored)!=len(set(ignored)) or set(passes)!=required or set(ignored)!=set(policy):
  raise NamedMismatch("execution",expected,passes+ignored,known or expected,counts)
 return sorted(passes),sorted(ignored)
def prior_groups(raw,groups):
 need(sha(raw)==PRIOR_SHA,"prior actual receipt digest")
 r=json.loads(raw)
 need(r["runId"]=="52666014820" and r["recipe"]=="342fe46e985bd97b493a593e6550d6a6c1ca9809" and r["tree"]=="a0c3ac9f60e44aab64eb18804913e6dac1c138ab" and r["baselineLockSha256"]==OLD and r["candidateLockSha256"]==NEW and r["inventorySha256"]=="002fd8ba3b0fc5a317533f1b3a54935501ca177a2a92fb822bfbbca6c6b6e5c0" and r["cargoVersion"]=="cargo 1.99.1 (5f94df478 2026-08-27)" and r["result"]=="NON_PASS" and r["failureStage"]=="old:rich_editor::formats::markdown::tests::discovery","prior evidence identity")
 expected={g["testFilter"]:g for g in groups};out=[];seen=set()
 for g in r["groups"]:
  f=g["filter"];need(f in PRIOR_GROUPS and f not in seen and g["mode"]=="old","prior passed group identity")
  e=expected[f];need(g["features"]==e["features"] and g["sourceSha256"]==e["newSourceSha256"] and sorted(g["namedPassed"])==sorted(e["expectedExactNamedTests"]) and g["count"]==len(e["expectedExactNamedTests"]),"prior passed group names/source mismatch")
  seen.add(f);out.append({**g,"evidenceOrigin":"prior-hosted-run52666014820"})
 need(seen==PRIOR_GROUPS and sum(g["count"] for g in out)==74,"prior passed groups incomplete")
 return out
def complete_prior_groups(first,second,groups):
 original=prior_groups(first,groups)
 need(sha(second)==FOLLOWUP_SHA,"follow-up prior receipt digest")
 r=json.loads(second)
 need(r["runId"]=="52667340132" and r["recipe"]=="de2da9013006569c4b7febfe0435f21da13d37a7" and r["tree"]=="0e4fe8f400aec7495550398b2f6a94ca9ed05372" and r["baselineLockSha256"]==OLD and r["candidateLockSha256"]==NEW and r["inventorySha256"]=="17408f72acdab8f8bbf0cf18712d7a36d3b676aa22438b816fd9011a013227ad" and r["cargoVersion"]=="cargo 1.99.1 (5f94df478 2026-08-27)" and r["result"]=="NON_PASS" and r["failureStage"]=="old:rich_editor::formats::markdown::part_tests::execution","follow-up evidence identity")
 need(r["priorEvidence"]["receiptSha256"]==PRIOR_SHA and r["priorEvidence"]["reusedOldCases"]==74,"follow-up prior provenance differs")
 by={g["filter"]:g for g in r["groups"]};need(len(by)==len(r["groups"])==4,"unexpected prior groups")
 for g in original:need(by[g["filter"]]==g,"previous old74 provenance differs")
 expected={g["testFilter"]:g for g in groups};f="rich_editor::formats::markdown::tests::";g=by[f];e=expected[f]
 need(g["mode"]=="old" and g["evidenceOrigin"]=="current-hosted-run" and g["features"]==e["features"] and g["sourceSha256"]==e["newSourceSha256"] and g["count"]==74 and sorted(g["namedPassed"])==sorted(e["expectedExactNamedTests"]),"old Markdown74 receipt mismatch")
 out=[*original,{**g,"evidenceOrigin":"prior-hosted-run52667340132"}]
 miss=r["namedMismatch"];summary=miss["summaryCounts"];need(miss["kind"]=="execution" and miss["expectedCount"]==3 and miss["actualCount"]==2 and miss["duplicateCount"]==0 and miss["missingExpectedNames"]==[TIMING] and miss["unexpectedKnownPublicNames"]==[] and miss["unknownUnexpectedCount"]==0 and len(summary)==1,"partial exact-name evidence mismatch")
 need(summary[0]["result"]=="ok" and summary[0]["passed"]==2 and summary[0]["failed"]==summary[0]["measured"]==0 and summary[0]["ignored"]==1,"partial summary mismatch")
 e=expected["rich_editor::formats::markdown::part_tests::"];required=sorted(set(e["expectedExactNamedTests"])-{TIMING});need(len(required)==2 and e["expectedIgnoredTests"]==[TIMING_POLICY],"partial intended policy mismatch")
 out.append({"mode":"old","filter":e["testFilter"],"features":e["features"],"sourceSha256":e["newSourceSha256"],"namedPassed":required,"count":2,"namedExpectedIgnored":[TIMING_POLICY],"evidenceOrigin":"prior-hosted-run52667340132-derived-exact-set-difference","derivation":"exact discovered 3 from successful discovery gate; summary 2 passed/0 failed/1 ignored; missing only reading_time, zero duplicate/unexpected/unknown"})
 need(sum(g["count"] for g in out)==150,"prior functional count")
 return out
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
  stage="identity:clean-checkout"
  need(not git(root,"status","--porcelain").strip(),"dirty candidate checkout")
  stage="identity:exact-lineage"
  exact_candidate_lineage(lambda *args:git(root,*args))
  stage="identity:baseline-lock-blob"
  oldlock=git(root,"show",BASE+":Cargo.lock");report["observedBaselineLockSha256"]=sha(oldlock)
  need(sha(oldlock)==OLD,"baseline lock identity")
  stage="identity:candidate-lock-bytes"
  newlock=clean_bytes(root/"Cargo.lock");report["observedCandidateLockSha256"]=sha(newlock)
  need(sha(newlock)==NEW,"candidate lock identity")
  stage="identity:inventory"
  inventory_bytes=clean_bytes(root/"rillframe-dist/dom-parser-test-inventory.json");report["observedInventorySha256"]=sha(inventory_bytes)
  groups=inventory(inventory_bytes)
  stage="identity:timing-annotation"
  markdown=clean_bytes(root/"crates/nsh-base/src/rich_editor/formats/markdown.rs");need(re.search(rb'\#\[test\]\s*\#\[ignore = "timing: cargo test --release -- --ignored --nocapture"\]\s*fn reading_time\(\)',markdown) is not None,"timing ignore source annotation differs")
  known={n for g in groups for n in g["expectedExactNamedTests"]}
  stage="identity:prior-evidence"
  report["groups"]=complete_prior_groups(clean_bytes(root/"rillframe-dist/dom-parser-prior-evidence.json"),clean_bytes(root/"rillframe-dist/dom-parser-followup-prior-evidence.json"),groups);report["priorEvidence"]={"first":{"runId":"52666014820","artifactId":"18204274781","receiptSha256":PRIOR_SHA,"reusedOldCases":74},"second":{"runId":"52667340132","artifactId":"18206012984","receiptSha256":FOLLOWUP_SHA,"reusedOldCases":76,"twoDerivedExactSetDifference":True},"oldFunctionalCases":150,"oldTimingDiagnostic":"NOT_RUN intentionally ignored"}
  stage="identity:baseline-checkout"
  old=work/"baseline";git(root,"worktree","add","--detach",str(old),BASE)
  stage="identity:baseline-checkout-lock"
  need(sha(clean_bytes(old/"Cargo.lock"))==OLD,"baseline checkout lock")
  stage="identity:fixture-prefixes"
  for group in groups:append_verified(old,root,group)
  expected_changes=set(APPENDS)
  def baseline_status():
   return {l[3:].replace("\\","/") for l in git(old,"status","--porcelain").decode().splitlines()}
  stage="identity:fixture-scope"
  need(baseline_status()==expected_changes,"baseline fixture scope")
  stage="identity:cargo-version"
  version=command(root,work,env,["--version"]).decode().strip();need(version=="cargo 1.99.1 (5f94df478 2026-08-27)","wrong cargo toolchain");report["cargoVersion"]=version
  for mode,d,want_lock in (("new",root,NEW),):
   for g in groups:
    filter=g["testFilter"]
    features=[] if g["features"]=="no-default-features" else ["--features","rich-editor"]
    args=["test","--locked","-p","nsh-base","--no-default-features",*features,"--lib","--target",TARGET,"--message-format=json",filter]
    stage=mode+":"+filter+"discovery";expected=g["expectedExactNamedTests"]
    actual=discovery(command(d,work,env,args+["--","--list"]),expected,known)
    stage=mode+":"+filter+"execution";passed,ignored=results(command(d,work,env,args+["--","--test-threads=1"]),expected,known,g["expectedIgnoredTests"])
    need(actual==sorted(passed+ignored) and sha(clean_bytes(d/"Cargo.lock"))==want_lock,"lock/discovery changed")
    report["groups"].append({"mode":mode,"filter":filter,"features":g["features"],"sourceSha256":g["newSourceSha256"],"namedPassed":passed,"count":len(passed),"namedExpectedIgnored":g["expectedIgnoredTests"],"evidenceOrigin":"current-hosted-run"})
  need(baseline_status()==expected_changes and not git(root,"status","--porcelain").strip(),"source changed")
  for g in groups:
   need(sha(clean_bytes(old/g["path"]))==g["newSourceSha256"] and sha(clean_bytes(root/g["path"]))==g["newSourceSha256"],"test fixture changed")
  need(len(report["groups"])==10 and sum(g["count"] for g in report["groups"])==300 and sum(g["count"] for g in report["groups"] if g["evidenceOrigin"]=="current-hosted-run")==150 and sum(len(g.get("namedExpectedIgnored",[])) for g in report["groups"])==2,"groups incomplete")
  report["result"]="PASS"
 except NamedMismatch as exc:report["failureStage"]=stage;report["namedMismatch"]=exc.detail
 except CargoFailure as exc:report["failureStage"]=stage;report["compilerErrorCodes"]=exc.codes
 except (OSError,ValueError,KeyError,subprocess.SubprocessError):report["failureStage"]=stage
 finally:
  data=(json.dumps(report,indent=2)+"\n").encode();(ev/"parser-regression-evidence.json").write_bytes(data);(ev/"SHA256SUMS").write_text(sha(data)+"  parser-regression-evidence.json\n",encoding="ascii")
  with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf8") as o:o.write("evidence_ready=true\nrun_id="+run+"\n")
 return 0 if report["result"]=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
