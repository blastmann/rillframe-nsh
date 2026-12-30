"""Exclusive public native SwiftUI/AVKit probe; never a product or release build."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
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
HISTORY="rillframe-dist/neutral-ios-probe-history/52762612152/neutral-ios-probe.json"
HISTORY_SHA="ef5096bc52225221eb38ca03eb57957012bfd9c2eadfb85f2e35302001309920"
DIAGNOSTIC_HISTORY="rillframe-dist/neutral-ios-probe-history/52767083093/neutral-ios-probe.json"
DIAGNOSTIC_HISTORY_SHA="0114ad50c35a0c16874c732ecdfbc2601f0eaa1e498ad94fea52d1bd0312a271"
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
def historical_compile(work):
    raw=ordinary(work/HISTORY).read_bytes();need(len(raw)==2513 and sha(raw)==HISTORY_SHA)
    old=parse(raw);need(raw==canonical(old) and old["recipe"]=={"attempt":1,"head":"039575c9b293c1077632dbe842fbf17a476a8762","runId":52762612152,"simulatorTestRequested":True,"tree":"9fb9ced162b356c7acf380c0442155e8974f0c60"})
    need(old["status"]=="NONPASS" and old["phase"]=="simulator-test" and old["build"]["exitCode"]==0 and old["build"]["guard"] is None and old["test"]["exitCode"]==65 and old["testCases"] is None)
    return {"runId":52762612152,"jobId":163306945352,"artifactId":18246935748,"receiptSha256":HISTORY_SHA,"compileExit":0,"simulatorTestExit":65,"overall":"NONPASS"}
def historical_diagnostic(work):
    raw=ordinary(work/DIAGNOSTIC_HISTORY).read_bytes();need(len(raw)==3380 and sha(raw)==DIAGNOSTIC_HISTORY_SHA)
    old=parse(raw);need(raw==canonical(old) and old["recipe"]=={"attempt":1,"head":"6082356324f66dfaab443dc53cefba8e7a1efbb9","runId":52767083093,"simulatorTestRequested":True,"tree":"a427090d5471b897248f96dd307a79fd43353826"})
    need(old["status"]=="NONPASS" and old["phase"]=="destination-check" and old["build"]["exitCode"]==0 and old["build"]["guard"] is None and old["destinations"]["command"]["exitCode"]==0 and old["destinations"]["exactSelectedAdvertised"] is False and old["destinations"]["exactSelectedIneligible"] is False and old["test"] is None and old["testCases"] is None)
    return {"runId":52767083093,"jobId":163322107983,"artifactId":18248515126,"receiptSha256":DIAGNOSTIC_HISTORY_SHA,"compileExit":0,"simulatorTest":"NOT_RUN","overall":"NONPASS"}
def eligible_simulators(runtime_raw,device_raw):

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
    need(len(candidates)<=150 and len({r[2].casefold() for r in candidates})==len(candidates))
    return {r[2].casefold():r for r in candidates}
def selected_simulator(runtime_raw,device_raw):
    candidates=eligible_simulators(runtime_raw,device_raw)
    if not candidates:return None,{"availableShutdownIPhones":0,"runtimeVersion":None}
    pick=sorted(candidates.values(),reverse=True)[0]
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
# Finite diagnostic categories only. Raw lines, paths, UDIDs, names and
# arbitrary domain text are never emitted. A category is a matched phrase,
# not a guessed root cause or authority to sign/install anything.
ERROR_PATTERNS={
 "DESTINATION_UNAVAILABLE":r"unable to find a destination|could not find a destination|ineligible destinations|destination is not available",
 "XCTESTRUN_MISSING":r"xctestrun.{0,120}(?:not found|does not exist|missing)|(?:cannot|could not|failed to) (?:find|locate|read).{0,80}xctestrun",
 "SIMULATOR_BOOT":r"(?:failed|unable|could not) to boot|simulator failed to boot|boot operation failed",
 "SIMULATOR_INSTALL":r"(?:failed|unable|could not) to install|installation failed|failed installing",
 "TEST_RUNNER_LAUNCH":r"(?:failed|unable|could not) to launch|test runner.{0,80}(?:failed|crashed|exited)|test process.{0,80}(?:failed|crashed|exited)",
 "SIGNING_REQUIREMENT":r"(?:requires|require|missing|invalid|failed|not valid|not signed|unsigned).{0,80}(?:code sign|signature|signing|provisioning)|(?:code sign|signing|signature|provisioning).{0,80}(?:failed|required|missing|invalid|not valid)",
 "BUILD_PRODUCT_MISSING":r"(?:unable|failed|could not) to find.{0,80}(?:app|bundle|product|executable)|(?:app|bundle|product|executable).{0,80}(?:does not exist|not found|missing)",
 "TEST_FAILURE":r"testing failed|test failed|assertion failed",
 "TEST_SERVICE":r"testmanagerd|test manager service|lost connection|connection invalid|failed to establish a connection",
 "TIMEOUT_MESSAGE":r"timed out|timeout expired",
}
DOMAINS=("IDETestOperationsObserverErrorDomain","IDEFoundationErrorDomain","NSPOSIXErrorDomain","NSCocoaErrorDomain","FBSOpenApplicationServiceErrorDomain","IXUserPresentableErrorDomain","MIInstallerErrorDomain","XCTRunnerErrorDomain","com.apple.CoreSimulator.SimError","com.apple.dt.CoreDeviceError")
def diagnostic_bytes(raw):
    need(type(raw) is bytes and len(raw)<=CAP)
    matches=set();domains=set();error_hashes=[];error_count=0;complete=True
    lines=raw.splitlines()
    if len(lines)>10000:complete=False
    for line in lines[:10000]:
        if len(line)>16384:complete=False;continue
        # Only raw failure-like lines; never echoed CODE_SIGNING_ALLOWED
        # or incidental text from an ordinary command.
        text=line.decode("utf8",errors="replace")
        if not re.search(r"\b(?:error|failed|failure|unable|could not|not found|does not exist|timed out|ineligible|invalid|missing)\b",text,re.I):continue
        error_count+=1
        if len(error_hashes)<12:error_hashes.append(sha(line))
        for name,pattern in ERROR_PATTERNS.items():
            if re.search(pattern,text,re.I):matches.add(name)
        for domain in DOMAINS:
            for code in re.findall(r"(?<![A-Za-z0-9_.])"+re.escape(domain)+r"(?![A-Za-z0-9_.])[^\r\n]{0,80}?\bCode\s*=\s*(-?[0-9]{1,10})(?![0-9])",text):
                n=int(code)
                if -(1<<31)<=n<(1<<32):
                    if len(domains)<128 or (domain,n) in domains:domains.add((domain,n))
                    else:complete=False
    if error_count and not matches:matches.add("OTHER_ERROR")
    need(len(domains)<=128)
    return {"projectionComplete":complete,"categories":sorted(matches),"knownDomainCodes":[{"domain":d,"code":c} for d,c in sorted(domains)],"errorLineCount":error_count,"firstErrorLineSha256":error_hashes}
def command_diagnostic(dest,name,receipt):
    need(name in ("destinations","test"))
    rows={}
    for stream in ("stdout","stderr"):
        pin=receipt[stream]
        if pin["sha256"] is None:rows[stream]={"status":"OVER_BOUND"};continue
        raw=ordinary(dest/(name+"."+stream)).read_bytes();need(len(raw)==pin["bytes"] and sha(raw)==pin["sha256"] and len(raw)<=CAP)
        rows[stream]={"status":"OBSERVED",**diagnostic_bytes(raw)}
    return rows
UUID_PATTERN=r"[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}"
def destination_rows(raw):
    need(type(raw) is bytes and len(raw)<=CAP)
    lines=raw.decode("utf8",errors="replace").splitlines()
    need(len(lines)<=10000 and all(len(x)<=16384 for x in lines))
    mode=None;rows=[];saw_available=False
    for line in lines:
        if re.search(r"^\s*Available destinations for ",line):mode="available";saw_available=True;continue
        if re.search(r"^\s*Ineligible destinations for ",line):mode="ineligible";continue
        if mode is None:continue
        # Exact destination row; placeholders are counted but can never be selected.
        if not re.match(r"^\s*\{.*\}\s*$",line):continue
        platforms=re.findall(r"(?:^|[{,])\s*platform\s*:\s*([^,}]+)",line)
        arches=re.findall(r"(?:^|[{,])\s*arch\s*:\s*([A-Za-z0-9_]+)\s*(?=,|})",line)
        ids=re.findall(r"(?:^|[{,])\s*id\s*:\s*("+UUID_PATTERN+r")\s*(?=,|})",line,re.I)
        need(len(platforms)<=1 and len(arches)<=1 and len(ids)<=1)
        rows.append((mode,platforms[0].strip() if platforms else None,arches[0] if arches else None,ids[0].casefold() if ids else None))
        need(len(rows)<=300)
    return saw_available,rows
def destination_observation(raw,device):
    need(re.fullmatch(UUID_PATTERN,device))
    saw,rows=destination_rows(raw);key=device.casefold()
    available=sum(m=="available" and p=="iOS Simulator" and a=="arm64" and i==key for m,p,a,i in rows)
    ineligible=sum(m=="ineligible" and i==key for m,p,a,i in rows)
    return {"status":"OBSERVED" if saw else "NOT_PROVEN","exactSelectedAdvertised":available==1 and ineligible==0 if saw else None,"exactSelectedIneligible":ineligible>0 if saw else None}
def destination_intersection(raw,candidates):
    need(type(candidates) is dict and 0<len(candidates)<=150 and all(re.fullmatch(UUID_PATTERN,k) and k==k.casefold() and r[2].casefold()==k for k,r in candidates.items()))
    saw,rows=destination_rows(raw);counts={"eligibleShutdownIPhones":len(candidates),"availableSimulatorRows":0,"availableExplicitArm64Rows":0,"availableMissingArchRows":0,"availableOtherArchRows":0,"matchingAvailableUUIDs":0,"matchingIneligibleUUIDs":0,"ambiguousArm64UUIDs":0,"intersectionUUIDs":0}
    overlap=set();ineligible=set();arm={}
    for mode,platform,arch,key in rows:
        if mode=="ineligible" and key in candidates:ineligible.add(key)
        if mode!="available" or platform!="iOS Simulator":continue
        counts["availableSimulatorRows"]+=1
        if key in candidates:overlap.add(key)
        if arch is None:counts["availableMissingArchRows"]+=1
        elif arch=="arm64":
            counts["availableExplicitArm64Rows"]+=1
            if key in candidates:arm[key]=arm.get(key,0)+1
        else:counts["availableOtherArchRows"]+=1
    ambiguous={k for k,n in arm.items() if n!=1}
    intersection=set(arm)-ineligible-ambiguous if saw else set()
    counts.update(matchingAvailableUUIDs=len(overlap),matchingIneligibleUUIDs=len(ineligible),ambiguousArm64UUIDs=len(ambiguous),intersectionUUIDs=len(intersection))
    if not intersection:return None,{"status":"OBSERVED" if saw else "NOT_PROVEN","counts":counts,"selectedRuntimeVersion":None,"selectionReason":"NO_EXACT_INTERSECTION"}
    selected=sorted((candidates[k] for k in intersection),reverse=True)[0]
    need(destination_observation(raw,selected[2])["exactSelectedAdvertised"] is True)
    return selected[2],{"status":"OBSERVED","counts":counts,"selectedRuntimeVersion":selected[3],"selectionReason":"EXACT_ARM64_AVAILABLE_SHUTDOWN_INTERSECTION"}
def test_products(dest):
    products=dest/"DerivedData"/"Build"/"Products"
    if not products.exists():return {"status":"NOT_PRESENT","xctestrun":[]}
    ordinary(products,True);rows=[]
    for p in sorted(products.glob("*.xctestrun")):
        ordinary(p);n=p.stat().st_size;need(0<n<=2<<20 and len(rows)<8)
        raw=p.read_bytes();doc=plistlib.loads(raw);need(type(doc) is dict)
        # xctestrun includes runner paths: only byte identity and structural
        # plist validity, never paths, keys or values.
        rows.append({"bytes":n,"sha256":sha(raw)})
    return {"status":"OBSERVED" if rows else "NOT_PRESENT","xctestrun":rows}
def test_result_observation(raw):
    tree=parse(raw);need(type(tree["testNodes"]) is list);cases=[];unknown=0;count=0
    def walk(nodes,depth):
        nonlocal unknown,count
        need(depth<=12 and type(nodes) is list)
        for row in nodes:
            count+=1;need(count<=200 and type(row) is dict)
            if row.get("nodeType")=="Test Case":
                name=row.get("name")
                if name not in TESTS:unknown+=1
                else:
                    result=row.get("result")
                    cases.append({"name":name,"result":result if result in ("Passed","Failed","Skipped","Expected Failure") else "UNKNOWN"})
            if "children" in row:walk(row["children"],depth+1)
    walk(tree["testNodes"],0)
    return {"status":"OBSERVED","knownCases":cases,"unknownCaseCount":unknown}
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
def postflight_checks(work,base,tools,e,sources):
    tool_ok=source_ok=False
    try:tool_ok=host(work,base)[1]==tools
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):pass
    try:source_ok=git_source(work,e,base)==sources
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):pass
    return tool_ok and source_ok
def execute_test(plan,work,toolenv,dest,obs,postflight):
    # A test failure, broken diagnostic stream, or malformed XCResult cannot
    # bypass the same-job source/toolchain recheck. No false PASS on any error.
    result=dest/"NeutralProbe.xcresult";result_raw=None
    try:
        test=owned_command(plan["test"],work,toolenv,dest,"test",360)
        obs["test"]=test
        try:obs["testDiagnostic"]=command_diagnostic(dest,"test",test)
        except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):
            obs["testDiagnostic"]={"status":"NOT_PROVEN"};raise
        if not result.exists():obs["testResultObservation"]={"status":"NOT_PRESENT"}
        else:
            try:
                ordinary(result,True)
                result_raw=query(["/usr/bin/xcrun","xcresulttool","get","test-results","tests","--path",str(result),"--compact"],work,toolenv,timeout=30)
                obs["testResultObservation"]=test_result_observation(result_raw)
            except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):obs["testResultObservation"]={"status":"NOT_PROVEN"}
    finally:
        try:obs["testPostflightVerified"]=postflight() is True
        except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):obs["testPostflightVerified"]=False
    return result_raw
def collect(work,runner,env):
    e=identity(env);need(platform.system()=="Darwin" and platform.machine()=="arm64")
    base={k:v for k,v in env.items() if k in ("HOME","USER","LOGNAME","LANG","LC_ALL","PATH","TMPDIR")}
    # No retained credentials, package access, developer account or keychain.
    sources=git_source(work,e,base);prior=historical_compile(work);prior_diag=historical_diagnostic(work)
    dest=runner/("neutral-ios-probe-"+str(e["runId"]));dest.mkdir(exist_ok=False);ordinary(dest,True)
    obs={"schema":3,"scope":"public-neutral-ios-swiftui-avkit-only","recipe":e,"priorCompileNonpass":prior,"priorDiagnosticNonpass":prior_diag,"sourceInventory":sources,"runner":{"label":"macos-26","arch":"ARM64"},"status":"NONPASS","phase":"toolchain","toolchain":None,"simulator":None,"build":None,"testProducts":None,"destinations":None,"test":None,"testDiagnostic":None,"testResultObservation":None,"testPostflightVerified":False,"testCases":None,"actualPhysicalDevice":False,"actualProduct":False,"nshDependency":False,"developerSigningAuthorized":False,"releaseAuthorized":False}
    try:
        toolenv,tools=host(work,base);obs["toolchain"]=tools
        try:
            raw_r=query(["/usr/bin/xcrun","simctl","list","runtimes","-j"],work,toolenv)
            raw_d=query(["/usr/bin/xcrun","simctl","list","devices","available","-j"],work,toolenv)
            candidates=eligible_simulators(raw_r,raw_d);obs["simulator"]={"status":"OBSERVED","availableShutdownIPhones":len(candidates),"runtimeVersion":None}
        except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):
            candidates={};obs["simulator"]={"status":"NOT_PROVEN","availableShutdownIPhones":None,"runtimeVersion":None}
        need(shutil.disk_usage(dest).free>=MIN_FREE)
        obs["phase"]="build"
        project=work/ROOT/"NeutralProbe.xcodeproj"
        plan=command_plan(project,dest,False,None)
        build=owned_command(plan["build"],work,toolenv,dest,"build",540)
        obs["build"]=build;need(build["exitCode"]==0 and build["guard"] is None)
        need(host(work,base)[1]==tools and git_source(work,e,base)==sources)
        try:obs["testProducts"]=test_products(dest)
        except (ValueError,OSError,TypeError,plistlib.InvalidFileException):obs["testProducts"]={"status":"NOT_PROVEN","xctestrun":[]}
        if not e["simulatorTestRequested"]:
            obs["phase"]="complete";obs["status"]="COMPILE_ONLY_SIMULATOR_NOT_RUN";return obs
        if not candidates:
            obs["phase"]="simulator-eligibility"
            obs["simulator"]["selectionReason"]="NO_ELIGIBLE_SHUTDOWN_IPHONES" if obs["simulator"]["status"]=="OBSERVED" else "SIMULATOR_QUERY_NOT_PROVEN"
            return obs
        # Read-only destination query in the same Xcode context before the
        # unchanged simulator test invocation. No new boot or install here.
        obs["phase"]="destination-check"
        dc=owned_command(plan["build"][:-3]+["-showdestinations"],work,toolenv,dest,"destinations",45)
        dd=command_diagnostic(dest,"destinations",dc);device=None;ob={"status":"NOT_PROVEN","counts":None,"selectedRuntimeVersion":None,"selectionReason":"DESTINATION_QUERY_NOT_PROVEN"}
        if dc["exitCode"]==0 and dc["guard"] is None:
            raw=ordinary(dest/"destinations.stdout").read_bytes();need(len(raw)==dc["stdout"]["bytes"] and sha(raw)==dc["stdout"]["sha256"])
            device,ob=destination_intersection(raw,candidates)
        obs["destinations"]={"command":dc,"diagnostic":dd,**ob}
        need(dc["guard"] is None and device is not None and ob["selectionReason"]=="EXACT_ARM64_AVAILABLE_SHUTDOWN_INTERSECTION")
        obs["simulator"]["runtimeVersion"]=ob["selectedRuntimeVersion"]
        # Re-observe the selected preinstalled device as shutdown immediately
        # before the only actual test. No boot/install by this helper.
        again=eligible_simulators(query(["/usr/bin/xcrun","simctl","list","runtimes","-j"],work,toolenv),query(["/usr/bin/xcrun","simctl","list","devices","available","-j"],work,toolenv))
        need(device.casefold() in again and again[device.casefold()]==candidates[device.casefold()])
        plan=command_plan(project,dest,True,device);need(plan["test"] is not None)
        obs["phase"]="simulator-test"
        result_raw=execute_test(plan,work,toolenv,dest,obs,lambda:postflight_checks(work,base,tools,e,sources))
        test=obs["test"];need(test["exitCode"]==0 and test["guard"] is None and obs["testPostflightVerified"] is True)
        obs["phase"]="test-results";need(result_raw is not None)
        obs["testCases"]=validate_tests(result_raw)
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
