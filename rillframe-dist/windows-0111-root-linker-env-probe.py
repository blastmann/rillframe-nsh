"""Exact, intentionally refusing no-dependency root linker proxy; metadata only."""
import hashlib,json,os,re,runpy,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
TARGET="x86_64-pc-windows-msvc"
MODE="RF_PRODUCT_MANAGED_LINK_PROBE_0111"
FALSE_ROLES=("RF_PRODUCT_FULLPATH_REPLAY_0111","RF_STANDARD_USER_NATIVE_0111","RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")
def need(ok):
    if not ok:raise ValueError("exact linker-env probe boundary")
def canonical(row):return (json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
def key_count(env,key):
    return min(2,sum(k.casefold()==key.casefold() for k in env))
def value(env,key):
    found=[v for k,v in env.items() if k.casefold()==key.casefold()]
    return found[0] if len(found)==1 else None
def project_env(env,canonical_path,identity):
    lib=value(env,"LIB");tokens=lib.split(";") if lib is not None else []
    need(len(tokens)<=128)
    rows=[];seen=set();physical=set();sdk={}
    for token in tokens:
        role="EMPTY" if not token else "UNKNOWN";same=False;duplicate=False;physical_duplicate=False
        if token:
            folded=token.casefold();duplicate=folded in seen;seen.add(folded)
            try:
                p=canonical_path(Path(token));same=str(p)==token
                parts=tuple(x.casefold() for x in p.parts)
                if len(parts)>=6 and parts[-1]=="x64" and parts[-3].startswith("10.0.") and parts[-4]=="lib" and parts[-5]=="10" and parts[-6:-5]==("windows kits",):
                    if parts[-2] in ("um","ucrt"):
                        role="SDK_"+parts[-2].upper();sdk.setdefault(role,[]).append((str(p.parents[2]).casefold(),parts[-3]))
                elif parts[-3:]==("atlmfc","lib","x64"):role="ATL_MFC"
                elif parts[-2:]==("lib","x64") and "msvc" in parts:role="MSVC"
                elif parts[-3:]==("rustlib",TARGET,"lib"):role="RUST_TARGET"
                key=identity(p);physical_duplicate=key in physical;physical.add(key)
            except (OSError,ValueError):pass
        rows.append({"role":role,"canonicalSpelling":same,"casefoldDuplicate":duplicate,"physicalDuplicate":physical_duplicate})
    pair=(len(sdk.get("SDK_UM",[]))==len(sdk.get("SDK_UCRT",[]))==1 and sdk["SDK_UM"]==sdk["SDK_UCRT"])
    sdkdir=value(env,"WindowsSdkDir");sdkver=value(env,"WindowsSDKVersion")
    env_pair=False
    if pair and sdkdir and sdkver:
        try:
            v=sdkver.rstrip("\\")
            p=canonical_path(Path(sdkdir.rstrip("\\"))/"Lib")
            env_pair=(str(p).casefold(),v.casefold())==sdk["SDK_UM"][0]
        except (OSError,ValueError):pass
    return {"sdkDirKeyCount":key_count(env,"WindowsSdkDir"),"sdkVersionKeyCount":key_count(env,"WindowsSDKVersion"),
            "sdkDirNonempty":bool(sdkdir),"sdkVersionNonempty":bool(sdkver),"libKeyCount":key_count(env,"LIB"),
            "libRows":rows,"pairedSdkRoles":pair,"sdkEnvMatchesPair":env_pair,"ambientLinkOptions":bool(key_count(env,"LINK") or key_count(env,"_LINK_"))}
def validate_row(row,env):
    keys="sdkDirKeyCount sdkVersionKeyCount sdkDirNonempty sdkVersionNonempty libKeyCount libRows pairedSdkRoles sdkEnvMatchesPair ambientLinkOptions responseFileCount expandedArgumentCount unknownOptionCount responseParsed cwdRole scope rootLinkIntentionallyRefused probeRootLinkInvoked bootstrapProxyLinked productBuildAuthorized releaseAuthorized recipe tree runId runAttempt"
    need(type(row) is dict and set(row)==set(keys.split()))
    need(all(type(row[k]) is int and 0<=row[k]<=2 for k in ("sdkDirKeyCount","sdkVersionKeyCount","libKeyCount")))
    need(all(type(row[k]) is bool for k in ("sdkDirNonempty","sdkVersionNonempty","pairedSdkRoles","sdkEnvMatchesPair","ambientLinkOptions","responseParsed")))
    need(type(row["libRows"]) is list and len(row["libRows"])<=128)
    for x in row["libRows"]:
        need(type(x) is dict and set(x)=={"role","canonicalSpelling","casefoldDuplicate","physicalDuplicate"} and x["role"] in ("EMPTY","UNKNOWN","SDK_UM","SDK_UCRT","ATL_MFC","MSVC","RUST_TARGET") and all(type(x[k]) is bool for k in ("canonicalSpelling","casefoldDuplicate","physicalDuplicate")))
    need(all(type(row[k]) is int and 0<=row[k]<=100000 for k in ("responseFileCount","expandedArgumentCount","unknownOptionCount")) and row["responseFileCount"]<=129 and row["unknownOptionCount"]<=row["expandedArgumentCount"])
    need(row["scope"]=="EXACT_ROOT_LINKER_ENV_ONLY" and row["rootLinkIntentionallyRefused"] is True and row["bootstrapProxyLinked"] is True and all(row[k] is False for k in ("probeRootLinkInvoked","productBuildAuthorized","releaseAuthorized")))
    need(row["cwdRole"] in ("WORKSPACE_ROOT","PACKAGE_ROOT","OTHER") and (row["responseParsed"] or row["expandedArgumentCount"]==row["unknownOptionCount"]==0))
    need(row["recipe"]==env["RF_EXPECTED_RECIPE_SHA"] and row["tree"]==env["RF_EXPECTED_RECIPE_TREE"] and type(row["runId"]) is int and str(row["runId"])==env["GITHUB_RUN_ID"] and type(row["runAttempt"]) is int and row["runAttempt"]==1 and env["GITHUB_RUN_ATTEMPT"]=="1")
    return row
def require(env):
    need(env.get(MODE)=="linker-env" and all(env.get(k)=="false" for k in FALSE_ROLES))
    need(all(env.get(k)==v for k,v in {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1"}.items()))
    need("RF_PRODUCT_LINK_JOB_POLICY_JSON" not in env and re.fullmatch(r"[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID","")) is not None)
    for k in ("RF_EXPECTED_RECIPE_SHA","RF_EXPECTED_RECIPE_TREE"):need(re.fullmatch(r"[0-9a-f]{40}",env.get(k,"")) is not None)
    need(env.get("GITHUB_SHA")==env.get("RF_EXPECTED_RECIPE_SHA"))
    return Path(env["RUNNER_TEMP"]).resolve(strict=True)/("nsh-0111-root-linker-env-"+env["GITHUB_RUN_ID"])
def child(env,args):
    work=require(env);need(Path(env["RF_LINKER_ENV_PROBE_CHILD"])==work)
    cwd=Path.cwd();cwd_role="WORKSPACE_ROOT" if cwd==work/"fixture" else "PACKAGE_ROOT" if cwd==work/"fixture"/"crates"/"probe" else "OTHER"
    F=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"))
    def physical(p):
        s=p.stat();return (s.st_dev,s.st_ino)
    def resolved(p):
        p=F["canonical"](p)
        return p.resolve(strict=True)
    row=project_env(env,resolved,physical)
    row["responseFileCount"]=min(129,sum(a.startswith("@") for a in args))
    try:
        expanded,_=F["expand_root_args"](args,work/"scratch")
        P=runpy.run_path(str(HERE/"windows-0111-product-fullpath-replay-plan.py"))
        row["expandedArgumentCount"]=len(expanded)
        row["unknownOptionCount"]=sum(a.startswith(("/","-")) and a.upper() not in P["PLAIN"] and a.split(":",1)[0].upper() not in ("/OUT","/MAP","/IMPLIB","/PDBALTPATH","/LIBPATH","/DEF","/DEFAULTLIB","/NODEFAULTLIB","/WHOLEARCHIVE") for a in expanded)
        row["responseParsed"]=True
    except (OSError,ValueError,KeyError):row.update(responseParsed=False,expandedArgumentCount=0,unknownOptionCount=0)
    row.update(scope="EXACT_ROOT_LINKER_ENV_ONLY",rootLinkIntentionallyRefused=True,probeRootLinkInvoked=False,bootstrapProxyLinked=True,productBuildAuthorized=False,releaseAuthorized=False,cwdRole=cwd_role,recipe=env["RF_EXPECTED_RECIPE_SHA"],tree=env["RF_EXPECTED_RECIPE_TREE"],runId=int(env["GITHUB_RUN_ID"]),runAttempt=1)
    validate_row(row,env)
    with (work/"probe.json").open("xb") as out:out.write(canonical(row))
    return 91
def main(env):
    work=require(env)
    for args,key in ((["git","rev-parse","HEAD"],"RF_EXPECTED_RECIPE_SHA"),(["git","rev-parse","HEAD^{tree}"],"RF_EXPECTED_RECIPE_TREE")):
        need(subprocess.check_output(args,cwd=HERE.parent,timeout=20).decode().strip()==env[key])
    comp=Path(env["RUSTC"]).resolve(strict=True);cargo=comp.with_name("cargo.exe")
    need(comp.name=="rustc.exe" and b"commit-hash: 58cf8f9c35b355199727627d07ae34a4e2846d67" in subprocess.check_output([str(comp),"-vV"],timeout=20).splitlines()
         and b"commit-hash: 5f94df4789f005f9a352888e8355ffc645b7ed0e" in subprocess.check_output([str(cargo),"-Vv"],timeout=20).splitlines())
    work.mkdir();fixture=work/"fixture";pkg=fixture/"crates"/"probe";(pkg/"src").mkdir(parents=True);scratch=work/"scratch";scratch.mkdir()
    (fixture/"Cargo.toml").write_text('[workspace]\nmembers=["crates/probe"]\nresolver="2"\n'.replace("\\n","\n"),encoding="ascii")
    (pkg/"Cargo.toml").write_text('[package]\nname="rf-root-linker-env-probe"\nversion="0.1.0"\nedition="2021"\n'.replace("\\n","\n"),encoding="ascii")
    (pkg/"src"/"lib.rs").write_text("pub fn probe() {}\n",encoding="ascii")
    shim=work/"link.exe"
    # Only the proxy itself links. The selected probe cdylib's root link is
    # explicitly refused. No product crate, dependency or network resolution.
    e=dict(env,CARGO_HOME=str(work/"cargo-home"),CARGO_TARGET_DIR=str(work/"cargo"),RUSTC=str(comp),TEMP=str(scratch),TMP=str(scratch),CARGO_NET_OFFLINE="true")
    for k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_BUILD_TARGET"):e.pop(k,None)
    subprocess.run([str(comp),"--edition=2021",str(HERE/"windows-desktop-prelink-proxy.rs"),"--target",TARGET,"-o",str(shim)],cwd=fixture,env=e,check=True,timeout=90,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    subprocess.run([str(cargo),"generate-lockfile","--offline"],cwd=fixture,env=e,check=True,timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    e.update(NSH_PRELINK_PYTHON=str(Path(sys.executable).resolve(strict=True)),NSH_PRELINK_HELPER=str(Path(__file__).resolve()),RF_LINKER_ENV_PROBE_CHILD=str(work))
    proc=subprocess.run([str(cargo),"rustc","--locked","--offline","--release","--target",TARGET,"-p","rf-root-linker-env-probe","--lib","--no-default-features","--crate-type","cdylib","--","-C","linker="+str(shim),"-C","link-arg=/MAP:"+str(work/"desktop-link.map"),"-C","link-arg=/VERBOSE:LIB"],cwd=fixture,env=e,timeout=90,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    need(proc.returncode!=0 and (work/"probe.json").is_file() and not (work/"desktop-link.map").exists() and not list((work/"cargo").rglob("*.dll")))
    raw=(work/"probe.json").read_bytes();need(0<len(raw)<=16384);row=validate_row(json.loads(raw),env);need(raw==canonical(row))
    print(raw.decode("ascii").strip())
    with Path(env["GITHUB_OUTPUT"]).open("a",encoding="ascii") as f:f.write("linker_env_ready=true\n")
if __name__=="__main__":
    try:
        if os.environ.get("RF_LINKER_ENV_PROBE_CHILD"):sys.exit(child(os.environ,sys.argv[1:]))
        main(os.environ)
    except (ValueError,OSError,KeyError,subprocess.SubprocessError):sys.exit("root-linker-env-probe-refused")
