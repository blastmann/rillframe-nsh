"""Exclusive public native SwiftUI/AVKit probe; never a product or release build."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import time

REPO="blastmann/rillframe-nsh"
REF="refs/heads/dot/ios-0111-phase0"
ROOT="rillframe-dist/neutral-ios-probe"
FILES={
    "NeutralProbe/NeutralProbeApp.swift",
    "NeutralProbeTests/NeutralProbeTests.swift",
    "NeutralProbe.xcodeproj/project.pbxproj",
    "NeutralProbe.xcodeproj/xcshareddata/xcschemes/NeutralProbe.xcscheme",
}
TESTS={"testNativeNavigationState()", "testAVKitNativeControllerLifecycle()", "testSilentGeneratedAssetSeek()"}
CAP=16<<20
MIN_FREE=8<<30
def need(value):
    if not value:raise ValueError("neutral iOS probe contract")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def parse(raw):
    def unique(pairs):
        out={}
        for k,v in pairs:need(k not in out);out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite")))
def identity(env):
    expected={"GITHUB_REPOSITORY":REPO,"GITHUB_REF":REF,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"macOS","RUNNER_ARCH":"ARM64","IOS_RUNNER_LABEL":"macos-26","IOS_NATIVE_PROBE":"true","IOS_PREFLIGHT":"false","ANDROID_EMBED":"false"}
    need(all(env.get(k)==v for k,v in expected.items()))
    head,tree=env.get("EXPECTED_HEAD",""),env.get("EXPECTED_TREE","")
    need(re.fullmatch("[0-9a-f]{40}",head) and re.fullmatch("[0-9a-f]{40}",tree) and env.get("GITHUB_SHA")==head)
    need(re.fullmatch("[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID","")) and env.get("IOS_SIMULATOR_TEST") in ("true","false"))
    return {"head":head,"tree":tree,"runId":int(env["GITHUB_RUN_ID"]),"attempt":1,"simulatorTestRequested":env["IOS_SIMULATOR_TEST"]=="true"}
def ordinary(path,directory=False):
    need(path.is_absolute() and path.resolve(strict=True)==path and not any(p.is_symlink() for p in (path,*path.parents)) and (path.is_dir() if directory else path.is_file()))
    return path
def query(args,cwd,env,timeout=20):
    p=subprocess.run(args,cwd=cwd,env=env,capture_output=True,timeout=timeout)
    need(p.returncode==0 and len(p.stdout)<=1<<20 and len(p.stderr)<=1<<20)
    return p.stdout
def git_source(work,e,env):
    def git(*args):return query(["/usr/bin/git",*args],work,env)
    need(git("rev-parse","HEAD").decode().strip()==e["head"] and git("rev-parse","HEAD^{tree}").decode().strip()==e["tree"])
    need(not git("status","--porcelain","--untracked-files=all"))
    rows=git("ls-tree","-r","-z",e["head"],"--",ROOT).split(b"\0");found={}
    for item in rows:
        if not item:continue
        meta,name=item.split(b"\t",1);mode,kind,oid=meta.decode("ascii").split();name=name.decode("ascii")
        need(mode=="100644" and kind=="blob" and name.startswith(ROOT+"/"))
        rel=name.removeprefix(ROOT+"/");need(rel in FILES and rel not in found)
        raw=git("show",e["head"]+":"+name);actual=ordinary(work/name).read_bytes();need(raw==actual and 0<len(raw)<=128<<10)
        found[rel]={"gitBlob":oid,"bytes":len(raw),"sha256":sha(raw)}
    need(set(found)==FILES)
    return found
def selected_simulator(runtime_raw,device_raw):
    runtimes=parse(runtime_raw)["runtimes"];devices=parse(device_raw)["devices"]
    need(type(runtimes) is list and len(runtimes)<=100 and type(devices) is dict and len(devices)<=100)
    versions={}
    for r in runtimes:
        key=r["identifier"];version=r["version"]
        if re.fullmatch(r"com\.apple\.CoreSimulator\.SimRuntime\.iOS-[0-9-]+",key):
            need(key not in versions and re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}",version) and type(r["isAvailable"]) is bool)
            if r["isAvailable"] and int(version.split(".")[0])>=17:versions[key]=version
    candidates=[]
    for key,rows in devices.items():
        if key not in versions:continue
        need(type(rows) is list and len(rows)<=150)
        for row in rows:
            if row.get("isAvailable") is True and row.get("state")=="Shutdown" and re.fullmatch(r"com\.apple\.CoreSimulator\.SimDeviceType\.iPhone-[A-Za-z0-9-]+",row.get("deviceTypeIdentifier","")):
                udid=row["udid"];need(re.fullmatch(r"[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}",udid))
                candidates.append((tuple(map(int,versions[key].split("."))),row["deviceTypeIdentifier"],udid,versions[key]))
    need(len({r[2] for r in candidates})==len(candidates))
    if not candidates:return None,{"availableShutdownIPhones":0,"runtimeVersion":None}
    pick=sorted(candidates,reverse=True)[0]
    return pick[2],{"availableShutdownIPhones":len(candidates),"runtimeVersion":pick[3]}
def host(work,base_env):
    def read(args,env=base_env):return query(args,work,env).decode("utf8").strip()
    developer=Path(read(["/usr/bin/xcode-select","-p"])).resolve(strict=True)
    need(re.fullmatch(r"/Applications/Xcode(?:_[0-9A-Za-z.]+)?\.app/Contents/Developer",str(developer)))
    env={**base_env,"DEVELOPER_DIR":str(developer)}
    def xread(*args):return read(list(args),env)
    v=xread("/usr/bin/xcodebuild","-version");m=re.fullmatch(r"Xcode ([0-9.]+)\nBuild version ([A-Za-z0-9]+)",v);need(m and int(m[1].split(".")[0])>=26)
    sdk={}
    for kind,environment in (("iphoneos",""),("iphonesimulator","-simulator")):
        version=xread("/usr/bin/xcrun","--sdk",kind,"--show-sdk-version")
        need(re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,3}",version) and int(version.split(".")[0])>=17)
        chosen=Path(xread("/usr/bin/xcrun","--sdk",kind,"--show-sdk-path")).resolve(strict=True)
        need(chosen.is_dir() and chosen.is_relative_to(developer))
        triple="arm64-apple-ios17.0"+environment
        raw=parse(query(["/usr/bin/xcrun","--sdk",kind,"swiftc","-print-target-info","-target",triple],work,env));need(raw["target"]["triple"]==triple)
        sdk[kind]={"version":version,"triple":triple,"pathIdentitySha256":sha(str(chosen).encode())}
    tools={}
    for name in ("swiftc","clang"):
        p=Path(xread("/usr/bin/xcrun","--find",name)).resolve(strict=True);need(p.is_file() and p.is_relative_to(developer))
        with p.open("rb") as f:tools[name]={"bytes":p.stat().st_size,"sha256":hashlib.file_digest(f,"sha256").hexdigest()}
    return env,{"xcodeVersion":m[1],"xcodeBuild":m[2],"developerIdentitySha256":sha(str(developer).encode()),"sdk":sdk,"tools":tools}
def command_plan(project,dest,requested,device):
    need(project.is_absolute() and project.name=="NeutralProbe.xcodeproj" and dest.is_absolute() and type(requested) is bool)
    need(device is None or re.fullmatch(r"[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}",device))
    args=["/usr/bin/xcodebuild","-project",str(project),"-scheme","NeutralProbe","-configuration","Debug","-sdk","iphonesimulator","-derivedDataPath",str(dest/"DerivedData"),"-parallel-testing-enabled","NO","-disableAutomaticPackageResolution","CODE_SIGNING_ALLOWED=NO","CODE_SIGNING_REQUIRED=NO","CODE_SIGN_IDENTITY=","ARCHS=arm64"]
    return {"build":args+["-destination","generic/platform=iOS Simulator","build-for-testing"],"test":args+["-destination","platform=iOS Simulator,id="+device,"-resultBundlePath",str(dest/"NeutralProbe.xcresult"),"test-without-building"] if requested and device is not None else None}
def owned_command(args,work,env,logdir,name,seconds):
    stdout=logdir/(name+".stdout");stderr=logdir/(name+".stderr")
    guard=None;end=time.monotonic()+seconds
    with stdout.open("xb") as out,stderr.open("xb") as err:
        p=subprocess.Popen(args,cwd=work,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True)
        while p.poll() is None:
            if time.monotonic()>=end:guard="TIMEOUT"
            elif stdout.stat().st_size+stderr.stat().st_size>CAP:guard="OUTPUT_BOUND"
            elif shutil.disk_usage(logdir).free<2<<30:guard="DISK_FLOOR"
            if guard:
                # Only our own child process group, never a named host service
                # or unrelated simulator. Any forced path is NONPASS.
                try:os.killpg(p.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:os.killpg(p.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    p.wait(timeout=5)
                break
            time.sleep(.2)
        rc=p.wait()
    def digest(path):
        n=path.stat().st_size
        # Bounded artifact metadata only; no raw build log or private path.
        if n>CAP:return {"bytes":n,"sha256":None}
        with path.open("rb") as f:return {"bytes":n,"sha256":hashlib.file_digest(f,"sha256").hexdigest()}
    o,e=digest(stdout),digest(stderr)
    if o["bytes"]+e["bytes"]>CAP:guard=guard or "OUTPUT_BOUND"
    return {"exitCode":rc,"guard":guard,"stdout":o,"stderr":e}
def validate_tests(raw):
    tree=parse(raw);need(type(tree["testNodes"]) is list)
    cases={};count=0
    def walk(nodes,depth):
        nonlocal count
        need(depth<=12 and type(nodes) is list)
        for n in nodes:
            count+=1;need(count<=200 and type(n) is dict)
            if n.get("nodeType")=="Test Case":
                k=n["name"];need(k in TESTS and k not in cases and n.get("result")=="Passed");cases[k]="PASS"
            if "children" in n:walk(n["children"],depth+1)
    walk(tree["testNodes"],0);need(set(cases)==TESTS)
    return dict(sorted(cases.items()))
def collect(work,runner,env):
    e=identity(env);need(platform.system()=="Darwin" and platform.machine()=="arm64")
    base={k:v for k,v in env.items() if k in ("HOME","USER","LOGNAME","LANG","LC_ALL","PATH","TMPDIR")}
    # No retained credentials, package access, developer account or keychain.
    sources=git_source(work,e,base)
    dest=runner/("neutral-ios-probe-"+str(e["runId"]));dest.mkdir(exist_ok=False);ordinary(dest,True)
    obs={"schema":1,"scope":"public-neutral-ios-swiftui-avkit-only","recipe":e,"sourceInventory":sources,"runner":{"label":"macos-26","arch":"ARM64"},"status":"NONPASS","phase":"toolchain","toolchain":None,"simulator":None,"build":None,"test":None,"testCases":None,"actualPhysicalDevice":False,"actualProduct":False,"nshDependency":False,"developerSigningAuthorized":False,"releaseAuthorized":False}
    try:
        toolenv,tools=host(work,base);obs["toolchain"]=tools
        try:
            raw_r=query(["/usr/bin/xcrun","simctl","list","runtimes","-j"],work,toolenv)
            raw_d=query(["/usr/bin/xcrun","simctl","list","devices","available","-j"],work,toolenv)
            device,sim=selected_simulator(raw_r,raw_d);obs["simulator"]={"status":"OBSERVED",**sim}
        except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):
            device=None;obs["simulator"]={"status":"NOT_PROVEN","availableShutdownIPhones":None,"runtimeVersion":None}
        need(shutil.disk_usage(dest).free>=MIN_FREE)
        obs["phase"]="build"
        project=work/ROOT/"NeutralProbe.xcodeproj"
        plan=command_plan(project,dest,e["simulatorTestRequested"],device)
        build=owned_command(plan["build"],work,toolenv,dest,"build",540)
        obs["build"]=build;need(build["exitCode"]==0 and build["guard"] is None)
        need(host(work,base)[1]==tools and git_source(work,e,base)==sources)
        if plan["test"] is None:
            obs["phase"]="complete";obs["status"]="COMPILE_ONLY_SIMULATOR_NOT_RUN";return obs
        obs["phase"]="simulator-test"
        result=dest/"NeutralProbe.xcresult"
        test=owned_command(plan["test"],work,toolenv,dest,"test",360)
        obs["test"]=test;need(test["exitCode"]==0 and test["guard"] is None)
        obs["phase"]="test-results"
        obs["testCases"]=validate_tests(query(["/usr/bin/xcrun","xcresulttool","get","test-results","tests","--path",str(result),"--compact"],work,toolenv,timeout=30))
        need(host(work,base)[1]==tools and git_source(work,e,base)==sources)
        obs["phase"]="complete";obs["status"]="NEUTRAL_SIMULATOR_TEST_PASS_NOT_PRODUCT"
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):
        pass
    return obs
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--output",type=Path,required=True);a=ap.parse_args()
    e=identity(os.environ);work=ordinary(Path(os.environ["GITHUB_WORKSPACE"]).resolve(),True);runner=ordinary(Path(os.environ["RUNNER_TEMP"]).resolve(),True)
    out=runner/"neutral-ios-probe.json";need(a.output.absolute()==out and not out.exists() and not out.is_symlink())
    row=collect(work,runner,os.environ);raw=canonical(row);need(len(raw)<=128<<10)
    with out.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    print(row["status"])
    return 0 if row["status"] in ("COMPILE_ONLY_SIMULATOR_NOT_RUN","NEUTRAL_SIMULATOR_TEST_PASS_NOT_PRODUCT") else 2
if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception:print("NEUTRAL_IOS_PROBE_NOT_ADMITTED");raise SystemExit(2) from None
