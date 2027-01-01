"""Exact hosted locked-product argv observation. Selected root LINK always refused.

This deliberately does not run the product producer, CLI, source-first,
native/replay/foreign or any release/retention authority. Dependency and shim
bootstrap linking are distinct from the selected product root.
"""
import hashlib,json,os,re,runpy,subprocess,sys,time,tomllib
from pathlib import Path
from contextlib import ExitStack,contextmanager
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
MODE="RF_PRODUCT_MANAGED_LINK_PROBE_0111"
CHILD="RF_PRODUCT_ARGV_DIAGNOSTIC_CHILD"
GRAPH_SHA="RF_PRODUCT_ARGV_DIAGNOSTIC_GRAPH_SHA256"
COMPILER_SHA="RF_PRODUCT_ARGV_DIAGNOSTIC_COMPILER_SHA256"
FALSE_ROLES=("RF_PRODUCT_FULLPATH_REPLAY_0111","RF_STANDARD_USER_NATIVE_0111","RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")
REPO="blastmann/rillframe-nsh"
REF="refs/heads/dot/windows-0111-notice-candidate-intake"
WORKFLOW=".github/workflows/rillframe-windows-desktop-release-r2.yml"
TARGET="x86_64-pc-windows-msvc"
LOCK="4417a2b850fec4fea659715cbe6a492040fde86a2d882fb7d459cb4b383f9a9f"
FEATURES="desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib"
RUST_COMMIT="58cf8f9c35b355199727627d07ae34a4e2846d67"
CARGO_COMMIT="5f94df4789f005f9a352888e8355ffc645b7ed0e"
SCOPE="EXACT_LOCKED_PRODUCT_ROOT_ARGV_DIAGNOSTIC_ONLY"
MAX_RECEIPT=32768
SEARCH_SHA="a04c636d09f55282f396aa4cda450ba96872be1ff330816bc3c277554a173097"
FALSE_PROOFS=("productRootLinkInvoked","actualProductProofVerified","cliBuilt","sourceFirstCompiled","nativeRun","replayRun","foreignRun","rawArgumentRetention","rightsApproved","releaseAuthorized","productReplayQualified")
def need(ok):
    if not ok:raise ValueError("product-argv diagnostic refused")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(row):return json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def digest(v):return type(v) is str and re.fullmatch(r"[0-9a-f]{64}",v) is not None
def require(env):
    need(env.get(MODE)=="product-argv" and all(env.get(k)=="false" for k in FALSE_ROLES))
    expected={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":REPO,"GITHUB_REF":REF,"GITHUB_WORKFLOW_REF":f"{REPO}/{WORKFLOW}@{REF}","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1"}
    need(all(env.get(k)==v for k,v in expected.items()))
    need("RF_PRODUCT_LINK_JOB_POLICY_JSON" not in env and "RF_PRODUCT_SOURCE_FIRST_SHA256" not in env and re.fullmatch(r"[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID","")) is not None)
    for k in ("RF_EXPECTED_RECIPE_SHA","RF_EXPECTED_RECIPE_TREE"):need(re.fullmatch(r"[0-9a-f]{40}",env.get(k,"")) is not None)
    need(env.get("GITHUB_SHA")==env["RF_EXPECTED_RECIPE_SHA"])
    return Path(env["RUNNER_TEMP"]).resolve(strict=True)/("nsh-0111-product-argv-"+env["GITHUB_RUN_ID"])
def identity(env):
    return {"recipeHead":env["RF_EXPECTED_RECIPE_SHA"],"recipeTree":env["RF_EXPECTED_RECIPE_TREE"],"runId":int(env["GITHUB_RUN_ID"]),"runAttempt":1}
def command(cargo,proxy,mapped):
    return [str(cargo),"rustc","--locked","--offline","--release","--target",TARGET,"-p","nsh-platform-windows","--lib","--no-default-features","--features",FEATURES,"--crate-type","cdylib","--","-C","linker="+str(proxy),"-C","link-arg=/MAP:"+str(mapped),"-C","link-arg=/VERBOSE:LIB"]
def classify(D,expanded):
    # The current admission grammar is called unchanged, but never authorizes
    # a link here. Every root invocation is deliberately refused.
    try:D["input_options"](expanded)
    except D["DebugInputOptionFailure"] as problem:return {"status":"KNOWN_OPTION_SHAPE_REFUSED","inputOptionProfile":problem.input_option_profile,"inputOperandProfile":None}
    except D["DebugInputOperandFailure"] as problem:return {"status":"KNOWN_OPERAND_GRAMMAR_REFUSED","inputOptionProfile":None,"inputOperandProfile":problem.input_operand_profile}
    return {"status":"KNOWN_CURRENT_OPERAND_GRAMMAR_ACCEPTED","inputOptionProfile":None,"inputOperandProfile":None}
def search_module():
    p=HERE/"windows-0111-product-search-diagnostic.py";need(sha(p.read_bytes())==SEARCH_SHA);return runpy.run_path(str(p))
def validate_child(row,env,F):
    keys={"schema","scope","recipeHead","recipeTree","runId","runAttempt","graphSha256","compilerSha256","linkerSha256","argvSha256","expandedArgumentSha256","argumentCount","responseFileCount","status","inputOptionProfile","inputOperandProfile",*FALSE_PROOFS}
    need(type(row) is dict and type(row.get("schema")) is int and row["schema"] in (1,2) and set(row)==keys|({"searchProfile","currentV2KnownInputOptionsPassed"} if row["schema"]==2 else set()) and row["scope"]==SCOPE and all(row[k]==v for k,v in identity(env).items()) and type(row["runId"]) is type(row["runAttempt"]) is int)
    need(all(row[k] is False for k in FALSE_PROOFS) and all(digest(row[k]) for k in ("graphSha256","compilerSha256","linkerSha256","argvSha256","expandedArgumentSha256")))
    need(row["graphSha256"]==env[GRAPH_SHA] and row["compilerSha256"]==env[COMPILER_SHA] and row["linkerSha256"]==env["NSH_PRELINK_LINKER_SHA"])
    need(type(row["argumentCount"]) is int and 0<row["argumentCount"]<=16000 and type(row["responseFileCount"]) is int and 0<=row["responseFileCount"]<=32)
    status=row["status"]
    if status=="KNOWN_OPTION_SHAPE_REFUSED":
        need(row["inputOperandProfile"] is None and F["valid_input_option_profile"](row["inputOptionProfile"]) and row["inputOptionProfile"]["argumentCount"]==row["argumentCount"])
    elif status=="KNOWN_OPERAND_GRAMMAR_REFUSED":
        need(row["inputOptionProfile"] is None and F["valid_input_operand_profile"](row["inputOperandProfile"]) and row["inputOperandProfile"]["argumentCount"]==row["argumentCount"])
    else:need(status=="KNOWN_CURRENT_OPERAND_GRAMMAR_ACCEPTED" and row["inputOptionProfile"] is None and row["inputOperandProfile"] is None)
    if row["schema"]==2:need(type(row["currentV2KnownInputOptionsPassed"]) is bool and search_module()["validate"](row["searchProfile"]) and row["searchProfile"]["argumentCount"]==row["argumentCount"])
    return row

def diagnostic_lib_shape(env,linker,P):
    # Pre-anchor actual environment search literals before R would inspect
    # their physical paths. This is read-only, never a new input role.
    def value(name,optional=False):
        found=[v for k,v in env.items() if k.casefold()==name.casefold()]
        need((optional and not found) or (len(found)==1 and type(found[0]) is str and bool(found[0])))
        return found[0] if found else None
    sdk=P["path"](value("ProgramFiles(x86)"))/"Windows Kits"/"10";link=P["path"](str(linker));need(link.name.casefold()=="link.exe" and tuple(x.casefold() for x in link.parts[-4:-1])==("bin","hostx64","x64"));vc=link.parents[3]
    raw=value("LIB").split(";");need(0<len(raw)<=32 and all(raw[:-1]))
    for n in raw:
        if not n:continue
        q=P["path"](n)
        if q in (vc/"lib"/"x64",vc/"atlmfc"/"lib"/"x64"):continue
        need(q.is_relative_to(sdk));p=q.relative_to(sdk).parts
        need(len(p)==4 and p[0].casefold()=="lib" and re.fullmatch(r"10\.0\.[0-9]{1,6}\.0",p[1]) is not None and p[2].casefold() in ("um","ucrt") and p[3].casefold()=="x64")
    supplied,version=value("WindowsSdkDir",True),value("WindowsSDKVersion",True)
    need((supplied is None)==(version is None))
    if supplied is not None:need(P["path"](supplied[:-1] if supplied.endswith("\\") else supplied)==sdk)
    return True

def native_search(env,args,graph,api,F,D,linker,target,scratch):
    # Only the existing graph-bound diagnostic role reaches here. Use current
    # canonical toolchain roots without admitting or launching any product.
    B=search_module();R=runpy.run_path(str(HERE/"windows-0111-product-root-route.py"));O=runpy.run_path(str(HERE/"windows-0111-product-owned-link.py"));P=D["P"]
    cwd=str(F["canonical"](Path.cwd()));home=str(F["canonical"](Path(env["CARGO_HOME"])))
    diagnostic_lib_shape(env,linker,P)
    roots=R["input_roots"](F,env,linker,target,scratch);materials=B["expected_registry"](home,graph)
    D["default_basis"]();anchors={**roots,"cwd":cwd,**{r:v["root"] for r,v in materials.items()}}
    @contextmanager
    def hold_dirs(names):
        seen={};data={}
        with ExitStack() as live:
            for n in sorted(names):
                q=P["path"](n)
                choices=[v for r,v in anchors.items() if q==P["path"](v) or (r in roots and q.is_relative_to(P["path"](v)))]
                need(len(choices)==1)
                try:
                    c=F["W"]["held_path"](Path(choices[0]),Path(n));actual=str(c);need(actual.casefold()==n.casefold())
                    live.enter_context(F["held_parents"](api,[c]));h=live.enter_context(F["held_identity"](api,c,True))
                    identity=h["identity"][:3];need(identity not in seen or seen[identity]==actual);seen[identity]=actual
                    data[n]={"canonical":actual,"status":"HELD_EXACT" if actual==n else "HELD_CASE_ONLY"}
                except (OSError,ValueError):pass # finite HOLD_REFUSED, no raw error
            yield data
    wanted=str(P["path"](roots["msvc-lib"])/"msvcrt.lib")
    file_anchors={wanted:roots["msvc-lib"],**{v["archive"]:home for v in materials.values()},**{v["library"]:v["root"] for v in materials.values()}}
    @contextmanager
    def hold_file(n,limit):
        need(n in file_anchors)
        with ExitStack() as live:
            try:
                c=F["W"]["held_path"](Path(file_anchors[n]),Path(n));need(str(c)==n)
                live.enter_context(F["held_parents"](api,[c]));h=live.enter_context(F["held_identity"](api,c,limit=limit))
            except (OSError,ValueError):h=None # bounded absence/hold refusal
            yield h
    def present(n):
        try:return O["default_leaf_present"](n)
        except OSError:return None
    return B["observe"](args,roots,cwd,home,graph,P["path"],O["search_names"],env,hold_dirs,hold_file,present,D["DEFAULT_CRT_META"],P["LEAF"])

def expected_absent(work,target):
    names=("nsh_platform_windows.dll","nsh_platform_windows.dll.lib","nsh_platform_windows.dll.exp","nsh_platform_windows.lib","nsh_platform_windows.exp","nsh_platform_windows.pdb")
    roots=(target/TARGET/"release",target/TARGET/"release"/"deps")
    return [work/"desktop-link.map",work/"final-link-proxy"/"receipt.json",work/"final-link-proxy"/"product-fullpath-replay.json",*(r/n for r in roots for n in names)]
def root_outputs_absent(work,target):
    return all(not p.exists() and not p.is_symlink() for p in expected_absent(work,target))
def child(env,args):
    work=require(env);need(env.get(CHILD)==str(work) and os.name=="nt" and Path.cwd()==ROOT)
    F=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"))
    S=runpy.run_path(str(HERE/"windows-0111-product-fullpath-seam.py"))
    D=runpy.run_path(str(HERE/"windows-0111-product-debug-plan.py"))
    target=F["canonical"](work/"cargo");scratch=F["canonical"](work/"final-link-scratch");runner=F["canonical"](work/"final-link-proxy")
    need(all(env.get(k)==str(p) for k,p in (("NSH_PRELINK_HELPER",Path(__file__).resolve()),("NSH_PRELINK_TARGET",target),("NSH_PRELINK_SCRATCH",scratch),("NSH_PRELINK_RECEIPT",runner/"receipt.json"),("NSH_PRELINK_MAP",work/"desktop-link.map"),("CARGO_TARGET_DIR",target),("CARGO_HOME",Path(env["RUNNER_TEMP"]).resolve(strict=True)/"nsh-desktop-cargo"),("TEMP",scratch),("TMP",scratch))))
    need(env.get("RUSTUP_TOOLCHAIN")=="1.99.1-"+TARGET and env.get("CARGO_INCREMENTAL")=="0" and env.get("NSH_CHANNEL")=="stable")
    # Exactly one fresh selected product root observation. A duplicate is
    # explicitly recorded without any raw material and invalidates acceptance.
    intent=runner/"argv-diagnostic.intent"
    try:
        with intent.open("xb") as out:out.write(b"selected product root refused\n")
    except FileExistsError:
        with (runner/"argv-diagnostic.duplicate").open("xb") as out:out.write(b"duplicate\n")
        return 91
    api=F["api_scope"]();mapped=work/"desktop-link.map"
    actual,responses,expanded_sha=F["root_binding"](args,scratch,target,mapped)
    need(actual in (target/TARGET/"release"/"nsh_platform_windows.dll",target/TARGET/"release"/"deps"/"nsh_platform_windows.dll"))
    graph=work/"evidence"/"cargo-review.json"
    compiler=F["canonical"](Path(env["RUSTC"]));linker=F["canonical"](Path(env["NSH_PRELINK_LINKER"]))
    need(compiler.name=="rustc.exe" and linker.name=="link.exe")
    with ExitStack() as stack:
        stack.enter_context(F["held_parents"](api,[graph,compiler,linker,*[p for p,_,_ in responses]]))
        gh=stack.enter_context(F["held_identity"](api,graph,limit=4<<20));ch=stack.enter_context(F["held_identity"](api,compiler,limit=64<<20));lh=stack.enter_context(F["held_identity"](api,linker,limit=64<<20))
        raw=b"".join(gh["chunks"]());need(sha(raw)==gh["meta"]["sha256"]==env[GRAPH_SHA] and ch["meta"]["sha256"]==env[COMPILER_SHA] and lh["meta"]["sha256"]==env["NSH_PRELINK_LINKER_SHA"])
        g=json.loads(raw);need(g["sourceRevision"]==env["RF_EXPECTED_RECIPE_SHA"] and g["sourceTree"]==env["RF_EXPECTED_RECIPE_TREE"] and g["cargoLockSha256"]==LOCK)
        D["source_debugger_basis"](g)
        held={}
        for path,n,h in responses:
            item=stack.enter_context(F["held_identity"](api,path,limit=16<<20));need(item["meta"]=={"bytes":n,"sha256":h});held[str(path)]=item
        expanded,binding=S["expand_held"](args,held,str(scratch))
        need(binding["expandedSha256"]==expanded_sha and len(expanded)<=16000 and root_outputs_absent(work,target))
        projection=classify(D,expanded)
        try:D["input_options"](expanded,product_default=True);current_options=True
        except ValueError:current_options=False
        search=native_search(env,expanded,g,api,F,D,linker,target,scratch)
        row={"schema":2,"scope":SCOPE,**identity(env),"graphSha256":gh["meta"]["sha256"],"compilerSha256":ch["meta"]["sha256"],"linkerSha256":lh["meta"]["sha256"],"argvSha256":binding["argvSha256"],"expandedArgumentSha256":expanded_sha,"argumentCount":len(expanded),"responseFileCount":len(responses),**projection,"searchProfile":search,"currentV2KnownInputOptionsPassed":current_options,**dict.fromkeys(FALSE_PROOFS,False)}
        validate_child(row,env,F)
        again,other=S["expand_held"](args,held,str(scratch));need(again==expanded and other==binding)
    body=canonical(row);need(len(body)<=MAX_RECEIPT)
    with (runner/"argv-diagnostic-child.json").open("xb") as out:out.write(body)
    # No selected product linker, no output, no native owner call.
    return 91
def bounded_cargo(argv,env,seconds):
    start=time.monotonic()
    proc=subprocess.Popen(argv,cwd=ROOT,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        while proc.poll() is None:
            need(time.monotonic()-start<seconds);time.sleep(.2)
        return proc.returncode,int(time.monotonic()-start)
    finally:
        if proc.poll() is None:
            task=Path(os.environ["SystemRoot"])/"System32"/"taskkill.exe"
            subprocess.run([str(task),"/PID",str(proc.pid),"/T","/F"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=False)
            proc.wait(timeout=15)
def validate_result(row,env,F):
    need(type(row) is dict and set(row)=={"schema","scope","child","cargoExit","cargoSeconds","bootstrapProxyLinked","dependencyToolLinksPossible","rootOutputAbsent","proxyScopeRechecked","graphScope","toolchainSha256"} and type(row["schema"]) is int and row["schema"] in (1,2) and row["scope"]==SCOPE)
    validate_child(row["child"],env,F);need(row["child"]["schema"]==row["schema"])
    need(type(row["cargoExit"]) is int and row["cargoExit"]==101 and type(row["cargoSeconds"]) is int and 0<=row["cargoSeconds"]<=3000 and all(row[k] is True for k in ("bootstrapProxyLinked","dependencyToolLinksPossible","rootOutputAbsent","proxyScopeRechecked")))
    need(row["graphScope"]=={"normal":418,"normalAndBuild":441,"registry":431,"workspace":10} and digest(row["toolchainSha256"]))
    return row
def main(env):
    work=require(env);need(os.name=="nt" and not any(k in env for k in (CHILD,GRAPH_SHA,COMPILER_SHA,"NSH_PRELINK_HELPER","NSH_PRELINK_LINKER","NSH_PRELINK_RECEIPT")))
    P=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
    F=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"))
    T=runpy.run_path(str(HERE/"windows-0111-toolchain-observation.py"))
    H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
    L=runpy.run_path(str(HERE/"windows-0111-root-linker-env-probe.py"))
    M=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
    N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
    paths=runpy.run_path(str(HERE/"windows-desktop-source-paths.py"))
    head=P["run"](["git","rev-parse","HEAD"]);tree=P["run"](["git","rev-parse","HEAD^{tree}"]);P["hosted_identity"](env,head,tree);P["attest_source_paths"]()
    runner=Path(env["RUNNER_TEMP"]).resolve(strict=True);cargo_home=runner/"nsh-desktop-cargo"
    need(not work.exists() and not cargo_home.exists());work.mkdir();cargo_home.mkdir();target=work/"cargo";target.mkdir();temp=work/"temp";temp.mkdir();evidence=work/"evidence";evidence.mkdir()
    e=dict(L["profile_environment"](env),CARGO_HOME=str(cargo_home),CARGO_TARGET_DIR=str(target),RUSTUP_TOOLCHAIN="1.99.1-"+TARGET,CARGO_INCREMENTAL="0",NSH_CHANNEL="stable",TEMP=str(temp),TMP=str(temp))
    for k in ("RUSTFLAGS","CFLAGS","CL","CARGO_ENCODED_RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_BUILD_TARGET","CARGO_PROFILE_RELEASE_LTO","CARGO_PROFILE_RELEASE_CODEGEN_UNITS"):e.pop(k,None)
    paths["checked_hosted_paths"](e,ROOT,work)
    profile=tomllib.loads((ROOT/"Cargo.toml").read_text(encoding="utf-8"))["profile"]["release"]
    need(profile["opt-level"]==3 and profile["lto"]=="fat" and profile["codegen-units"]==1)
    compiler=F["canonical"](Path(e["RUSTC"]));cargo=F["canonical"](compiler.with_name("cargo.exe"))
    need(b"commit-hash: "+RUST_COMMIT.encode() in subprocess.check_output([str(compiler),"-vV"],timeout=20,stderr=subprocess.DEVNULL).splitlines() and b"commit-hash: "+CARGO_COMMIT.encode() in subprocess.check_output([str(cargo),"-Vv"],timeout=20,stderr=subprocess.DEVNULL).splitlines())
    maps=[(work,"/build/nsh-win-desktop"),(cargo_home,"/build/cargo"),(Path.home(),"/build/host"),(runner,"/build/runner"),(ROOT,"/build/recipe")]
    rust_maps,msvc_maps=paths["mapping_arguments"](maps)
    e["CARGO_ENCODED_RUSTFLAGS"]="\x1f".join(rust_maps+["-C","link-arg=/PDBALTPATH:nsh_platform_windows.pdb","-C","link-arg=/Brepro"]);e["CL"]=" ".join(msvc_maps);e["CC_ENABLE_DEBUG_OUTPUT"]="1"
    audit=evidence/"cargo-review.json"
    subprocess.run([sys.executable,"-B",str(HERE/"audit-windows-counted-license-bom.py"),str(ROOT),str(audit),"--prepare-locked"],cwd=ROOT,env=e,check=True,timeout=900,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    raw=P["ordinary"](audit,4<<20);graph=P["exact_json"](raw);need(graph["sourceRevision"]==head and graph["sourceTree"]==tree and graph["cargoLockSha256"]==LOCK)
    M["verify_graph"](raw,{"cargoReviewSha256":sha(raw)})
    resolver=(HERE/"unified-windows-0111-resolver-actual-receipt.json").read_bytes().replace(b"\r\n",b"\n");need(sha(resolver)==P["COMBINED_RESOLVER"]);P["combined_graph"](graph,P["exact_json"](resolver))
    tools,preflight=T["discover"](work,e)
    policy_raw=(HERE/"windows-0111-standard-user-native-policy.json").read_bytes()
    need(sha(policy_raw)==N["POLICY_SHA256"] and policy_raw==N["G"]["canonical"](N["native_policy"]()))
    stable=H["stable_toolchain_projection"](preflight);need(stable==json.loads(policy_raw)["stableToolchain"])
    e["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"]=str(tools["link.exe"])
    compiler_body=P["ordinary"](compiler,64<<20);cm={"bytes":len(compiler_body),"sha256":sha(compiler_body)}
    proxy,link_env,real_meta,proxy_meta,_,anchor=F["prepare"](work,ROOT,target,e,tools["link.exe"],preflight["tools"]["link.exe"],compiler,cm,quiet_diagnostic=True)
    link_env.update(NSH_PRELINK_HELPER=str(Path(__file__).resolve()),CARGO_TERM_COLOR="never",**{CHILD:str(work),GRAPH_SHA:sha(raw),COMPILER_SHA:cm["sha256"]})
    with F["held_compiled_proxy"](work,proxy,proxy_meta,anchor) as scope:
        code,elapsed=bounded_cargo(command(cargo,proxy,work/"desktop-link.map"),link_env,3000)
        scope.verify(work,proxy_meta)
    d=work/"final-link-proxy";child_raw=P["ordinary"](d/"argv-diagnostic-child.json",MAX_RECEIPT);child_row=validate_child(P["exact_json"](child_raw),link_env,F)
    need(child_row["schema"]==2 and child_raw==canonical(child_row) and (d/"argv-diagnostic.intent").is_file() and not (d/"argv-diagnostic.duplicate").exists() and root_outputs_absent(work,target))
    need(P["ordinary"](audit,4<<20)==raw and P["run"](["git","rev-parse","HEAD"])==head and P["run"](["git","rev-parse","HEAD^{tree}"])==tree)
    result={"schema":2,"scope":SCOPE,"child":child_row,"cargoExit":code,"cargoSeconds":elapsed,"bootstrapProxyLinked":True,"dependencyToolLinksPossible":True,"rootOutputAbsent":True,"proxyScopeRechecked":True,"graphScope":{"normal":418,"normalAndBuild":441,"registry":431,"workspace":10},"toolchainSha256":sha(canonical(stable))}
    validate_result(result,link_env,F);body=canonical(result);need(len(body)<=MAX_RECEIPT);paths["require_no_private_paths"](body,e)
    with (work/"probe.json").open("xb") as out:out.write(body)
    print(body.decode("ascii").strip())
    with Path(env["GITHUB_OUTPUT"]).open("a",encoding="ascii") as out:out.write("product_argv_ready=true\nrun_id="+env["GITHUB_RUN_ID"]+"\n")
if __name__=="__main__":
    try:
        if os.environ.get(CHILD):sys.exit(child(os.environ,sys.argv[1:]))
        main(os.environ)
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError):sys.exit("product-argv-diagnostic-refused")
