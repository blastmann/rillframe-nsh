"""Read-only hosted Apple native capability observation; no build/install/approval."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess

REPO="blastmann/rillframe-nsh"
REF="refs/heads/dot/ios-0111-phase0"
COMMIT="9b9260cd8ce04e797729e424c6188f79715bce85"
TREE="e496987694122c944f96afd6172b954a14aa07db"
RUST="1.99.1"
TARGETS={"aarch64-apple-ios","aarch64-apple-ios-sim"}
PINS={
    "Cargo.lock":"b1654ecddebcfddec14f23cce0442e708479602df4f28f6cbdbdf417a68e9cb0",
    "Cargo.toml":"88a30badb5a30aa4c92132340d255a55714f1dceef44c8de66d56ffe4642d390",
    "rust-toolchain.toml":"fb9781152dbb601c53ec070f53142e569c946e4aa1571ac4800d6def4d7a4f1f",
    "crates/xtask/src/ios.rs":"3b10e5b0b7490a008c7d143f1540771bcdfb46564c98aa26ddc0dd2671d447f7",
    "crates/nsh-platform-ios/swift/NativeShell.swift":"1759ee9b5234c85f785802945a4ee6bb034ae31188e1c3dc20321a2b08c77e4a",
    "crates/nsh-platform-ios/include/nsh.h":"eae44901c933f23087e4d98e3139e6c29fa7d9d538476ec049b92935726cca76",
}
CAP=512 << 10
def need(x):
    if not x: raise ValueError("observation contract")
def hex40(x):return isinstance(x,str) and re.fullmatch("[0-9a-f]{40}",x) is not None
def sha(b):return hashlib.sha256(b).hexdigest()
def compact(x):return json.dumps(x,sort_keys=True,separators=(",",":"))
def run(args,cwd=None):
    # Only fixed local system tool queries invoked by this module. No tool installs.
    env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","USER","LOGNAME","LANG","LC_ALL","DEVELOPER_DIR","RUSTUP_HOME","CARGO_HOME")}
    p=subprocess.run(args,cwd=cwd,env=env,capture_output=True,timeout=20)
    need(p.returncode==0 and len(p.stdout)<=CAP and len(p.stderr)<=CAP)
    return p.stdout.decode("utf8",errors="strict").strip()
def version(x):
    need(re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,3}",x))
    return x
def identity(env):
    need(env.get("GITHUB_REPOSITORY")==REPO and env.get("GITHUB_REF")==REF and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_RUN_ATTEMPT")=="1" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("RUNNER_OS")=="macOS" and env.get("RUNNER_ARCH")=="ARM64")
    head,tree=env.get("EXPECTED_HEAD"),env.get("EXPECTED_TREE")
    need(hex40(head) and hex40(tree) and env.get("GITHUB_SHA")==head)
    need(re.fullmatch(r"[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID","")))
    return {"head":head,"tree":tree,"runId":int(env["GITHUB_RUN_ID"]),"attempt":1}
def verify_source(source,run=run):
    need(source.is_dir() and source.resolve()==source.absolute())
    need(run(["git","rev-parse","HEAD"],source)==COMMIT and run(["git","rev-parse","HEAD^{tree}"],source)==TREE)
    need(run(["git","status","--porcelain","--untracked-files=all"],source)=="")
    for n,h in PINS.items():
        f=source/n
        need(f.is_file() and not f.is_symlink() and f.resolve()==f.absolute() and sha(f.read_bytes())==h)
    return {"commit":COMMIT,"tree":TREE,"sourcePins":PINS}
def parse_simulators(runtimes,devices):
    rows=runtimes["runtimes"];need(type(rows) is list and len(rows)<=100)
    ios={}
    for r in rows:
        k=r["identifier"]
        if re.fullmatch(r"com\.apple\.CoreSimulator\.SimRuntime\.iOS-[0-9-]+",k):
            need(k not in ios and type(r["isAvailable"]) is bool)
            ios[k]={"version":version(r["version"]),"available":r["isAvailable"]}
    count=0
    for k,rs in devices["devices"].items():
        if k not in ios or not ios[k]["available"]:continue
        need(type(rs) is list and len(rs)<=100)
        for d in rs:
            if d.get("isAvailable") is True and re.fullmatch(r"com\.apple\.CoreSimulator\.SimDeviceType\.iPhone-[A-Za-z0-9-]+",d.get("deviceTypeIdentifier","")):
                count+=1
    return {"iosRuntimeVersions":sorted({r["version"] for r in ios.values() if r["available"]}),"availableIPhoneCount":count}
def collect(source,recipe,env,query=run):
    expected=identity(env)
    need(platform.system()=="Darwin" and platform.machine()=="arm64")
    need(query(["git","rev-parse","HEAD"],recipe)==expected["head"] and query(["git","rev-parse","HEAD^{tree}"],recipe)==expected["tree"])
    src=verify_source(source,query)
    obs={"schema":1,"scope":"ios-0111-native-host-preflight-only","recipe":expected,"upstream":src,"status":"OBSERVED_NOT_BUILD_ADMITTED","compilerInvokedForBuild":False,"simulatorBooted":False,"runtimeInstalled":False,"releaseAuthorized":False,"nativeFixturePassed":False,"rightsApproved":False}
    steps={}
    def read(n,func):
        try:steps[n]={"status":"OBSERVED","value":func()}
        except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):steps[n]={"status":"NOT_PROVEN"}
    def xcode():
        s=query(["/usr/bin/xcodebuild","-version"]);m=re.fullmatch(r"Xcode ([0-9.]+)\nBuild version ([A-Za-z0-9]+)",s);need(m is not None)
        return {"version":version(m[1]),"build":m[2]}
    read("xcode",xcode)
    for sdk,target in [("iphoneos","arm64-apple-ios15.0"),("iphonesimulator","arm64-apple-ios15.0-simulator")]:
        def tool(sdk=sdk,target=target):
            v=version(query(["/usr/bin/xcrun","--sdk",sdk,"--show-sdk-version"]))
            t=json.loads(query(["/usr/bin/xcrun","--sdk",sdk,"swiftc","-print-target-info","-target",target]))
            need(t["target"]["triple"]==target)
            return {"version":v,"targetTriple":target}
        read(sdk,tool)
    read("simulator",lambda:parse_simulators(json.loads(query(["/usr/bin/xcrun","simctl","list","runtimes","-j"])),json.loads(query(["/usr/bin/xcrun","simctl","list","devices","available","-j"]))))
    def rust():
        # rustup run never installs missing toolchains; don't call absent.
        names=[x.split()[0] for x in query(["rustup","toolchain","list"]).splitlines() if x.strip()]
        host=RUST+"-aarch64-apple-darwin"
        if host not in names:return {"exactHostInstalled":False,"targetNames":[]}
        raw=query(["rustup","run",host,"rustc","--version"])
        need(re.fullmatch(r"rustc 1\.99\.1 \([0-9a-f]{7,40} [0-9]{4}-[0-9]{2}-[0-9]{2}\)",raw))
        cargo=query(["rustup","run",host,"cargo","--version"])
        need(re.fullmatch(r"cargo 1\.99\.1 \([0-9a-f]{7,40} [0-9]{4}-[0-9]{2}-[0-9]{2}\)",cargo))
        tt=query(["rustup","target","list","--installed","--toolchain",host]).splitlines()
        need(len(set(tt))==len(tt) and all(re.fullmatch(r"[A-Za-z0-9_-]{1,100}",k) for k in tt))
        return {"exactHostInstalled":True,"rustcVersion":raw,"cargoVersion":cargo,"targetNames":sorted(TARGETS.intersection(tt))}
    read("rust",rust)
    obs["observations"]=steps
    obs["diskFreeBytes"]=shutil.disk_usage(source).free
    obs["minimumCandidateFreeBytes"]=12<<30
    obs["cache"]={"sourceTargetDirectoryPresent":(source/"target").is_dir(),"registryArchiveDirectoryPresent":(Path.home()/".cargo"/"registry"/"cache").is_dir(),"cacheReuseApproved":False}
    obs["runner"]={"os":"macOS","arch":"ARM64","standardLabel":"macos-15"}
    obs["imageVersion"]=env.get("ImageVersion") if re.fullmatch(r"[A-Za-z0-9._-]{1,80}",env.get("ImageVersion","")) else None
    return obs
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--source",type=Path,required=True);ap.add_argument("--output",type=Path,required=True);args=ap.parse_args()
    recipe=Path(os.environ["GITHUB_WORKSPACE"]).resolve();source=args.source.absolute()
    need(source==recipe/"upstream-ios" and recipe.resolve()==recipe)
    out=Path(os.environ["RUNNER_TEMP"]).resolve()/"ios-0111-native-preflight.json"
    need(args.output.absolute()==out and not out.exists())
    obs=collect(source,recipe,os.environ)
    with out.open("x",encoding="utf8",newline="\n") as f:f.write(compact(obs)+"\n")
    print("IOS_NATIVE_PREFLIGHT_OBSERVED_NOT_BUILD_ADMITTED")
if __name__=="__main__":main()
