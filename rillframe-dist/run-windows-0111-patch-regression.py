"""Standalone dependency regression, never builds product and never publishes."""
import hashlib,json,os,pathlib,re,subprocess,sys,time,tomllib
P=pathlib.Path
BASE="93a456d2eb2feb8f1ce54ea919a60d1b761c484f"
OLD="aeb71cf9a224e27cbeefed5c1c8782996916a4b5c858f0b925011596fcf95187"
NEW="3b05cf7a77badf8c1294933d058dd0fa6c15aae5401b560b4190749ae5d85cc7"
REG="registry+https://github.com/rust-lang/crates.io-index"
TARGET="x86_64-pc-windows-msvc"
FIXTURE="nsh-patch-regression-fixture"
VERSIONS={
 "old":{"crc32c":"0.6.8","escape-simd":"0.1.0","json-escape-simd":"3.1.2","serde_json":"1.0.157","oxc_sourcemap":"9.0.0"},
 "new":{"crc32c":"0.6.9","escape-simd":"0.1.1","json-escape-simd":"3.1.3","serde_json":"1.0.157","oxc_sourcemap":"9.0.0"}}
TESTS=("cpu_capability_report","crc_known_vector_and_boundary_combine","escape_controls_and_shifted_boundary_buffers","source_map_json_escaping_roundtrip")
CAP=3*1024**3; OUT=8*1024**2; TIME=600
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def parse(b):return tomllib.loads(b.decode("utf8"))
def unique(lock):
 out={}
 for row in lock["package"]:
  k=row["name"],row["version"],row.get("source")
  need(k not in out,"duplicate lock identity");out[k]=row
 return out
def validate_subset(product,fixture,mode):
 p,f=unique(product),unique(fixture);roots=[k for k in f if not k[2]]
 need(roots==[(FIXTURE,"0.0.0",None)],"unexpected fixture root")
 for k,v in f.items():
  if not k[2]:continue
  need(k[2]==REG and k in p and v.get("checksum")==p[k].get("checksum") and re.fullmatch("[0-9a-f]{64}",v.get("checksum","")),"fixture dependency differs from product lock")
 for n,v in VERSIONS[mode].items():need([k for k in f if k[0]==n]==[(n,v,REG)],"wrong direct fixture identity")
 return [{"name":k[0],"version":k[1],"checksum":v["checksum"]} for k,v in sorted(f.items(),key=lambda x:x[0][:2]) if k[2]]
def manifest(mode):
 head='[package]\nname="'+FIXTURE+'"\nversion="0.0.0"\nedition="2021"\n[workspace]\n[dependencies]\n'
 for name,version in VERSIONS[mode].items():
  if name=="escape-simd":head+=name+' = { version = "='+version+'", features = ["json"] }\n'
  else:head+=name+' = "='+version+'"\n'
 return head
def test_receipt(raw):
 s=raw.decode("utf8");need(len(s)<OUT,"test output cap")
 summaries=re.findall(r"^test result: ok\. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out(?:;[^\r\n]*)?$",s,re.M)
 need(len(summaries)==1 and len(re.findall(r"^test result:",s,re.M))==1,"exact Rust test summary missing/duplicate")
 pattern=r"^test (\w+) \.\.\. (?:RF_CPU [^\r\n]+\r?\n)?ok\r?$"
 names=re.findall(pattern,s,re.M)
 need(sorted(names)==sorted(TESTS) and len(re.findall(r"^test [^\r\n]+ \.\.\.",s,re.M))==4,"named test success mismatch")
 flags=re.findall(r"^test cpu_capability_report \.\.\. RF_CPU sse42=(true|false) sse2=(true|false) avx2=(true|false) avx512bw=(true|false) avx512vl=(true|false)\r?\nok\r?$",s,re.M)
 need(len(flags)==1,"CPU flags missing/ambiguous")
 cpu=dict(zip(("sse42","sse2","avx2","avx512bw","avx512vl"),[x=="true" for x in flags[0]]))
 return {"tests":list(TESTS),"passed":4,"cpuCapabilities":cpu,"dispatchExpected":{"crc":"SSE4.2" if cpu["sse42"] else "software","json":"AVX2" if cpu["avx2"] else "SSE2" if cpu["sse2"] else "portable"},"unselectedBackends":"NOT_RUN; dispatch not instrumented; AVX512 feature not enabled"}
def size(path):
 n=0
 for r,ds,fs in os.walk(path,followlinks=False):
  for x in ds+fs:
   f=P(r)/x
   try:
    need(not f.is_symlink(),"unexpected runner cache link")
    if x in fs:n+=f.stat().st_size
   except FileNotFoundError:pass
 return n
def command(root,work,env,args):
 need(args[0] in ("metadata","test") or args==["--version"],"unexpected command")
 out=work/"stdout";err=work/"stderr";start=time.monotonic()
 with out.open("wb") as a,err.open("wb") as b:
  p=subprocess.Popen(["cargo",*args],cwd=root,env=env,stdout=a,stderr=b)
  try:
   while p.poll() is None:
    need(size(work)<=CAP and out.stat().st_size+err.stat().st_size<=OUT and time.monotonic()-start<TIME,"runner bound")
    time.sleep(2)
   need(p.returncode==0,"cargo command failed; raw output withheld")
  finally:
   if p.poll() is None:
    subprocess.run(["taskkill","/PID",str(p.pid),"/T","/F"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=False)
    p.wait(timeout=15)
 need(size(work)<=CAP and out.stat().st_size+err.stat().st_size<=OUT,"runner bound")
 return out.read_bytes()
def selected_rows(raw,rows,mode):
 m=json.loads(raw);by_id={p["id"]:p for p in m["packages"]}
 need(len(by_id)==len(m["packages"]),"duplicate metadata id")
 nodes={n["id"]:n for n in m["resolve"]["nodes"]}
 need(nodes and len(nodes)==len(m["resolve"]["nodes"]) and set(nodes)<=set(by_id),"empty/duplicate/unknown graph id")
 root=m["resolve"].get("root");need(root in nodes,"missing metadata root")
 roots=[k for k in nodes if by_id[k].get("source") is None]
 need(roots==[root] and by_id[root]["name"]==FIXTURE and by_id[root]["version"]=="0.0.0","wrong sole fixture root")
 edges={}
 for key,n in nodes.items():
  dep_ids=n["dependencies"];deps=n["deps"];ids={d["pkg"] for d in deps}
  need(len(set(dep_ids))==len(dep_ids) and ids==set(dep_ids) and ids<=set(nodes),"unknown/ambiguous dependency id")
  need(all(d.get("dep_kinds") and all(k.get("kind") in (None,"normal","build","dev") for k in d["dep_kinds"]) for d in deps),"missing platform-filtered dependency kind")
  edges[key]=ids
 direct={(by_id[k]["name"],by_id[k]["version"],by_id[k].get("source")) for k in edges[root]}
 need(direct=={(n,v,REG) for n,v in VERSIONS[mode].items()},"fixture direct dependency selection differs")
 reach=set();stack=[root]
 while stack:
  key=stack.pop()
  if key not in reach:reach.add(key);stack.extend(edges[key])
 need(reach==set(nodes),"unreachable metadata nodes")
 indexed={(v["name"],v["version"]):v for v in rows};out=[];selected=set()
 for key in reach-{root}:
  p=by_id[key];pair=p["name"],p["version"]
  need(p["source"]==REG and pair in indexed and pair not in selected,"unknown/duplicate selected registry identity")
  selected.add(pair);out.append(indexed[pair])
 need({(n,v) for n,v in VERSIONS[mode].items()}<=selected,"direct dependencies not selected")
 return sorted(out,key=lambda v:(v["name"],v["version"]))
def actual_archive_set(home,rows):
 for row in rows:
  matches=list((home/"registry"/"cache").glob("*/"+row["name"]+"-"+row["version"]+".crate"))
  need(len(matches)==1 and matches[0].stat().st_size<=CAP and sha(matches[0].read_bytes())==row["checksum"],"actual fixture source archive mismatch")
def main():
 root=P.cwd();run=os.environ["GITHUB_RUN_ID"];need(re.fullmatch("[0-9]+",run),"run identity")
 need(os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_RUN_ATTEMPT")=="1","runner identity")
 work=P(os.environ["RUNNER_TEMP"])/("nsh-0111-patch-regression-"+run);work.mkdir(exist_ok=False)
 home=work/"cargo-home";home.mkdir();ev=work/"evidence";ev.mkdir()
 env=os.environ.copy()
 for k in list(env):
  if k.startswith(("CARGO_REGISTRIES_","CARGO_SOURCE_","CARGO_BUILD_")) or k in ("RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS"):del env[k]
 env.update(CARGO_HOME=str(home),CARGO_TARGET_DIR=str(work/"target"),CARGO_INCREMENTAL="0",CARGO_TERM_COLOR="never",CARGO_NET_RETRY="0",CARGO_HTTP_TIMEOUT="20",CARGO_REGISTRIES_CRATES_IO_PROTOCOL="sparse")
 git=lambda *a:subprocess.check_output(["git",*a],cwd=root)
 report={"claim":"actual standalone dependency regression, not product build/native/license/release approval","runId":run,"recipe":git("rev-parse","HEAD").decode().strip(),"tree":git("rev-parse","HEAD^{tree}").decode().strip(),"baselineLockSha256":OLD,"candidateLockSha256":NEW,"result":"NON_PASS","cases":[]}
 stage="identity"
 try:
  need(not git("status","--porcelain").strip(),"dirty product checkout")
  old=git("show",BASE+":Cargo.lock");new=(root/"Cargo.lock").read_bytes().replace(b"\r\n",b"\n")
  need(sha(old)==OLD and sha(new)==NEW,"product lock mismatch")
  ver=command(root,work,env,["--version"]).decode().strip();need(ver.startswith("cargo 1.99.1 "),"toolchain mismatch")
  report["cargoVersion"]=ver
  source=(root/"rillframe-dist/patch-regressions.rs").read_bytes();report["fixtureSha256"]=sha(source)
  for mode,lock in (("old",old),("new",new)):
   stage=mode+"-resolve";d=work/mode;d.mkdir();(d/"src").mkdir()
   (d/"Cargo.toml").write_text(manifest(mode),encoding="utf8");(d/"src"/"lib.rs").write_bytes(source);(d/"Cargo.lock").write_bytes(lock)
   metadata=command(d,work,env,["metadata","--format-version","1","--filter-platform",TARGET])
   generated=(d/"Cargo.lock").read_bytes();rows=validate_subset(parse(lock),parse(generated),mode);selected=selected_rows(metadata,rows,mode)
   stage=mode+"-test"
   raw=command(d,work,env,["test","--locked","--lib","--target",TARGET,"--","--nocapture","--test-threads=1"])
   need((d/"Cargo.lock").read_bytes()==generated,"fixture lock changed during test")
   actual_archive_set(home,selected)
   report["cases"].append({"mode":mode,"fixtureLockSha256":sha(generated),"packages":rows,"selectedArchiveCount":len(selected),"selectedArchiveNames":[v["name"]+"@"+v["version"] for v in selected],**test_receipt(raw)})
  need(not git("status","--porcelain").strip(),"product checkout changed")
  report["result"]="PASS"
 except (OSError,ValueError,subprocess.SubprocessError,KeyError):
  report["failureStage"]=stage
 finally:
  data=(json.dumps(report,indent=2)+"\n").encode();(ev/"regression-evidence.json").write_bytes(data)
  (ev/"SHA256SUMS").write_text(sha(data)+"  regression-evidence.json\n",encoding="ascii")
  with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf8") as o:o.write("evidence_ready=true\nrun_id="+run+"\n")
 return 0 if report["result"]=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
