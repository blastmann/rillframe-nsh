"""Exact, intentionally refusing no-dependency root linker proxy; metadata only."""
import hashlib,json,os,re,runpy,subprocess,sys
from contextlib import ExitStack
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
PROFILE_SCOPE="EXACT_PROFILE_ROOT_LINKER_ENV_ONLY"
PROFILE_SCOPE_V2="EXACT_PROFILE_ROOT_LINKER_ENV_V2_ONLY"
FIXTURE_WORKSPACE=b'[workspace]\nmembers=["crates/probe"]\nresolver="2"\n[profile.release]\nopt-level=3\nlto="fat"\ncodegen-units=1\n'
FIXTURE_PACKAGE=b'[package]\nname="rf-root-linker-env-probe"\nversion="0.1.0"\nedition="2021"\n[lib]\nname="nsh_platform_windows"\n'
PROFILE={"scope":"CONFIGURED_MANIFEST_AND_ENV_FLAGS","optLevel":3,"lto":"fat","codegenUnits":1,"incremental":False,
         "workspaceManifestSha256":hashlib.sha256(FIXTURE_WORKSPACE).hexdigest(),
         "packageManifestSha256":hashlib.sha256(FIXTURE_PACKAGE).hexdigest(),
         "producerFlags":["PDBALTPATH_EXACT","BREPRO"]}
NATVIS_ROLES=frozenset(("intrinsic.natvis","liballoc.natvis","libcore.natvis","libstd.natvis"))
OPTION_CLASSES=("DEBUG_BARE","NATVIS_EXACT_TOOLCHAIN","NATVIS_OTHER","OTHER")
def empty_option_projection():
    return {"optionClasses":{k:0 for k in OPTION_CLASSES},"natvisHeld":[],"pdbAltPathProducerCount":0,"pdbAltPathOtherCount":0,"breproCount":0,"pdbAltPathRoles":[]}
PDB_ALT_ROLES=frozenset(("RUST_DEFAULT_EXACT","PRODUCER_EXACT","OTHER"))
def project_options(args,plain,observe_natvis):
    result=empty_option_projection();counts=result["optionClasses"]
    for a in args:
        u=a.upper();key=a.split(":",1)[0].upper()
        if key=="/PDBALTPATH":
            role=("PRODUCER_EXACT" if a=="/PDBALTPATH:nsh_platform_windows.pdb" else
                  "RUST_DEFAULT_EXACT" if a=="/PDBALTPATH:%_PDB%" else "OTHER")
            result["pdbAltPathRoles"].append(role)
            result["pdbAltPathProducerCount" if role=="PRODUCER_EXACT" else "pdbAltPathOtherCount"]+=1
        if u=="/BREPRO":result["breproCount"]+=1
        if not a.startswith(("/","-")) or u in plain or key in ("/OUT","/MAP","/IMPLIB","/PDBALTPATH","/LIBPATH","/DEF","/DEFAULTLIB","/NODEFAULTLIB","/WHOLEARCHIVE"):continue
        if a=="/DEBUG":counts["DEBUG_BARE"]+=1
        elif a.startswith("/NATVIS:"):
            try:held=observe_natvis(a.split(":",1)[1])
            except (OSError,ValueError,KeyError):held=None
            if held is None:counts["NATVIS_OTHER"]+=1
            else:counts["NATVIS_EXACT_TOOLCHAIN"]+=1;result["natvisHeld"].append(held)
        else:counts["OTHER"]+=1
    return result
def valid_natvis(row):
    return (type(row) is dict and set(row)=={"role","bytes","sha256","heldIdentitySha256"} and
            type(row["role"]) is str and row["role"] in NATVIS_ROLES and type(row["bytes"]) is int and 0<row["bytes"]<=1<<20 and
            all(type(row[k]) is str and re.fullmatch(r"[0-9a-f]{64}",row[k]) is not None for k in ("sha256","heldIdentitySha256")))
def valid_option_projection(row):
    counts=row["optionClasses"];held=row["natvisHeld"]
    return (type(counts) is dict and set(counts)==set(OPTION_CLASSES) and
            all(type(v) is int and 0<=v<=100000 for v in counts.values()) and sum(counts.values())==row["unknownOptionCount"] and
            type(held) is list and len(held)==counts["NATVIS_EXACT_TOOLCHAIN"] and len(held)<=32 and all(valid_natvis(x) for x in held) and
            all(type(row[k]) is int and 0<=row[k]<=row["expandedArgumentCount"] for k in ("pdbAltPathProducerCount","pdbAltPathOtherCount","breproCount")) and
            (row["responseParsed"] or (row["unknownOptionCount"]==0 and not held and row["pdbAltPathProducerCount"]==row["pdbAltPathOtherCount"]==row["breproCount"]==0)))
def held_natvis_observer(F,env,stack):
    compiler=F["canonical"](Path(env["RUSTC"]))
    base=F["canonical"](compiler.parent.parent/"lib"/"rustlib"/"etc")
    api=F["api_scope"]()
    # Only finite known public leaf paths under the exact pinned compiler's
    # selected sysroot may be opened; foreign raw operands are never accessed.
    def observe(raw):
        p=Path(raw)
        if p.name not in NATVIS_ROLES or str(p)!=raw or p.parent!=base:return None
        p=F["canonical"](p)
        need(p.parent==base and p.name in NATVIS_ROLES and str(p)==raw)
        stack.enter_context(F["held_parents"](api,[p]))
        h=stack.enter_context(F["held_identity"](api,p,limit=1<<20))
        return {"role":p.name,**h["meta"],"heldIdentitySha256":hashlib.sha256(canonical(list(h["identity"]))).hexdigest()}
    return observe
ROOT_ROLE_NAMES=frozenset(("target","owned-root-scratch","rust-target-lib","msvc-lib","msvc-atlmfc-lib","sdk-um","sdk-ucrt"))
ROOT_SEARCH_STAGES=frozenset(("NOT_RUN","LINKER_IDENTITY_REFUSED","INPUT_ROOTS_REFUSED","SEARCH_NAMES_REFUSED","HELD_SCOPE_REFUSED","ACTUAL_PROFILE_ROOT_SEARCH_HELD"))
def empty_root_search():
    return {"status":"NOT_RUN","exactLinkerBytesMatched":False,"heldRootRoles":[],"heldSearchDirectoryCount":0}
def valid_root_search(row):
    return (type(row) is dict and set(row)=={"status","exactLinkerBytesMatched","heldRootRoles","heldSearchDirectoryCount"} and type(row["status"]) is str and row["status"] in ROOT_SEARCH_STAGES
            and type(row["exactLinkerBytesMatched"]) is bool and row["exactLinkerBytesMatched"]==(row["status"] not in ("NOT_RUN","LINKER_IDENTITY_REFUSED")) and type(row["heldRootRoles"]) is list and len(row["heldRootRoles"])<=7
            and all(type(x) is str and x in ROOT_ROLE_NAMES for x in row["heldRootRoles"]) and row["heldRootRoles"]==sorted(set(row["heldRootRoles"]))
            and type(row["heldSearchDirectoryCount"]) is int and 0<=row["heldSearchDirectoryCount"]<=256
            and ((row["status"]=="ACTUAL_PROFILE_ROOT_SEARCH_HELD" and row["exactLinkerBytesMatched"] and set(row["heldRootRoles"])>=(ROOT_ROLE_NAMES-{"msvc-atlmfc-lib"}) and row["heldSearchDirectoryCount"]>=len(row["heldRootRoles"])+1)
                 or (row["status"]!="ACTUAL_PROFILE_ROOT_SEARCH_HELD" and not row["heldRootRoles"] and row["heldSearchDirectoryCount"]==0)))
# Exact same-run producer preflight metadata from run52993840327.
# A raw LIB spelling never chooses an executable. The reviewed locator and
# configuration are held first, and the selected linker bytes are pinned.
VSWHERE_SHA="c54f3b7c9164ea9a0db8641e81ecdda80c2664ef5a47c4191406f848cc07c662"
VC_CONFIG_SHA="ffd7b8b8e9100069d8c64df4984d8c6fef2087958dd4b91b7cc71d8468e46e8f"
VC_TOOLSET="14.52.37025"
# Exact published image tag win25-vs2026/20261213.340, README blob
# f323ae11dc12da17d98245bad897ad977790cc93, image 20261213.340.1:
# Visual Studio Enterprise 2026 18.13.12503.80 uses .../18/Enterprise.
# This is a finite current hosted image role, not a general numeric path.
IDENTITY_SEQUENCE=("NOT_RUN","ENV_ROOTS","LOCATOR_PATH","LOCATOR_HELD","LOCATOR_PIN","LOCATOR_QUERY","VS_SHAPE","VS_CANONICAL","CONFIG_PATH","CONFIG_HELD","CONFIG_PIN","TOOLSET_VERSION","TOOLSET_ROOT","LIB_MATCH","LINKER_PATH","LINKER_HELD","LINKER_PIN","INPUT_ROOTS","SEARCH_NAMES","HELD_SCOPE","COMPLETE")
IDENTITY_STAGES=frozenset(IDENTITY_SEQUENCE)
def empty_locator_evidence():
    return {"stage":"NOT_RUN","locatorSha256":None,"configSha256":None,"vsRole":"NOT_RUN","toolsetVersionExact":False,"linker":None}
def valid_locator_evidence(row,root):
    if not(type(row) is dict and set(row)=={"stage","locatorSha256","configSha256","vsRole","toolsetVersionExact","linker"} and type(row["stage"]) is str and row["stage"] in IDENTITY_STAGES and row["vsRole"] in ("NOT_RUN","OTHER","VS2026_ENTERPRISE_18") and type(row["toolsetVersionExact"]) is bool):return False
    def digest(v):return type(v) is str and re.fullmatch(r"[0-9a-f]{64}",v) is not None
    if not all(row[k] is None or digest(row[k]) for k in ("locatorSha256","configSha256")):return False
    if row["linker"] is not None and not(type(row["linker"]) is dict and set(row["linker"])=={"bytes","sha256"} and type(row["linker"]["bytes"]) is int and 0<row["linker"]["bytes"]<=64<<20 and digest(row["linker"]["sha256"])):return False
    at=IDENTITY_SEQUENCE.index(row["stage"])
    def before(stage):return at<IDENTITY_SEQUENCE.index(stage)
    def after(stage):return at>IDENTITY_SEQUENCE.index(stage)
    for stage,key,expected in (("LOCATOR_PIN","locatorSha256",VSWHERE_SHA),("CONFIG_PIN","configSha256",VC_CONFIG_SHA)):
        if before(stage) and row[key] is not None:return False
        if not before(stage) and row[key] is None:return False
        if after(stage) and row[key]!=expected:return False
    expected_vs="NOT_RUN" if before("VS_SHAPE") else "OTHER" if row["stage"]=="VS_SHAPE" else "VS2026_ENTERPRISE_18"
    if row["vsRole"]!=expected_vs or row["toolsetVersionExact"]!= (not before("TOOLSET_ROOT")):return False
    if before("LINKER_PIN") != (row["linker"] is None):return False
    if after("LINKER_PIN") and row["linker"]!={"bytes":3592544,"sha256":"5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276"}:return False
    if root["status"]=="NOT_RUN":return row==empty_locator_evidence()
    stages={"INPUT_ROOTS_REFUSED":"INPUT_ROOTS","SEARCH_NAMES_REFUSED":"SEARCH_NAMES","HELD_SCOPE_REFUSED":"HELD_SCOPE","ACTUAL_PROFILE_ROOT_SEARCH_HELD":"COMPLETE"}
    if root["status"] in stages:return (row["stage"]==stages[root["status"]] and row["locatorSha256"]==VSWHERE_SHA and row["configSha256"]==VC_CONFIG_SHA and row["vsRole"]=="VS2026_ENTERPRISE_18" and row["toolsetVersionExact"] is True and row["linker"]=={"bytes":3592544,"sha256":"5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276"})
    return root["status"]=="LINKER_IDENTITY_REFUSED" and row["stage"] not in ("NOT_RUN",*stages.values())
def selected_msvc_root(F,env,work,stack,api,trace=None):
    trace=empty_locator_evidence() if trace is None else trace;trace["stage"]="ENV_ROOTS"
    program,program86=value(env,"ProgramFiles"),value(env,"ProgramFiles(x86)")
    need(type(program) is str and program and type(program86) is str and program86)
    pf=F["canonical"](Path(program));pf86=F["canonical"](Path(program86))
    trace["stage"]="LOCATOR_PATH"
    locator=F["canonical"](pf86/"Microsoft Visual Studio"/"Installer"/"vswhere.exe")
    stack.enter_context(F["held_parents"](api,[locator]));trace["stage"]="LOCATOR_HELD"
    h=stack.enter_context(F["held_identity"](api,locator,limit=64<<20));trace.update(stage="LOCATOR_PIN",locatorSha256=h["meta"]["sha256"]);need(h["meta"]["sha256"]==VSWHERE_SHA)
    trace["stage"]="LOCATOR_QUERY"
    raw=subprocess.check_output([str(locator),"-latest","-products","*","-requires","Microsoft.VisualStudio.Component.VC.Tools.x86.x64","-property","installationPath"],cwd=work,env=env,timeout=20,stderr=subprocess.DEVNULL)
    need(0<len(raw)<=4096);lines=raw.decode("utf-8-sig").strip().splitlines();need(len(lines)==1)
    # Check lexical allowed installation shape BEFORE resolving/opening it.
    dest=Path(lines[0]);candidates=[p/"Microsoft Visual Studio" for p in (pf,pf86)]
    relative=[dest.relative_to(v) for v in candidates if dest.is_relative_to(v)]
    trace.update(stage="VS_SHAPE",vsRole="OTHER")
    # Current exact image documents ProgramFiles (not x86) / 18 / Enterprise.
    need(dest==pf/"Microsoft Visual Studio"/"18"/"Enterprise" and len(relative)==1 and relative[0].parts==("18","Enterprise"))
    trace.update(stage="VS_CANONICAL",vsRole="VS2026_ENTERPRISE_18")
    vs=F["canonical"](dest);need(str(vs).casefold()==lines[0].casefold())
    trace["stage"]="CONFIG_PATH"
    config=F["canonical"](vs/"VC"/"Auxiliary"/"Build"/"Microsoft.VCToolsVersion.default.txt")
    stack.enter_context(F["held_parents"](api,[config]));trace["stage"]="CONFIG_HELD"
    h=stack.enter_context(F["held_identity"](api,config,limit=4096));trace.update(stage="CONFIG_PIN",configSha256=h["meta"]["sha256"])
    content=b"".join(h["chunks"]());need(h["meta"]["sha256"]==VC_CONFIG_SHA and hashlib.sha256(content).hexdigest()==VC_CONFIG_SHA)
    trace["stage"]="TOOLSET_VERSION";need(content.decode("utf-8-sig").strip()==VC_TOOLSET)
    trace.update(stage="TOOLSET_ROOT",toolsetVersionExact=True)
    return F["canonical"](vs/"VC"/"Tools"/"MSVC"/VC_TOOLSET)
def profile_environment(env):
    # Match the producer's explicit removal of LTO/codegen overrides, but
    # refuse all other ambient release-profile overrides rather than imply an
    # effective compiler profile from a Cargo.toml alone.
    excluded={"CARGO_PROFILE_RELEASE_LTO","CARGO_PROFILE_RELEASE_CODEGEN_UNITS"}
    need(all(k.upper() in excluded for k in env if k.upper().startswith("CARGO_PROFILE_RELEASE_")))
    return {k:v for k,v in env.items() if k.upper() not in excluded}
def profile_root_search(F,P,env,work,cwd,expanded,trace=None):
    # Distinct metadata-only check of the new exact environment/root guards.
    # No launch/loaded candidate, no product admission, no raw roots in receipt.
    row=empty_root_search();row["status"]="LINKER_IDENTITY_REFUSED";trace=empty_locator_evidence() if trace is None else trace;trace["stage"]="ENV_ROOTS"
    try:
        raw=value(env,"LIB");need(type(raw) is str)
        need(Path(cwd)==work/"fixture")
        material=json.loads((HERE/"windows-0111-product-job-material.json").read_bytes())
        expected={k:material["linker"][k] for k in ("bytes","sha256")}
        api=F["api_scope"]()
        with ExitStack() as stack:
            vc=selected_msvc_root(F,env,work,stack,api,trace);trace["stage"]="LIB_MATCH";lib=F["canonical"](vc/"lib"/"x64")
            # Only the selected installation's exact case spelling may match.
            # Never canonicalize an arbitrary LIB candidate to derive a tool.
            found=[token for token in raw.split(";") if token.casefold()==str(lib).casefold()]
            need(len(found)==1 and F["canonical"](Path(found[0]))==lib)
            trace["stage"]="LINKER_PATH";linker=F["canonical"](vc/"bin"/"Hostx64"/"x64"/"link.exe")
            stack.enter_context(F["held_parents"](api,[linker]));trace["stage"]="LINKER_HELD"
            h=stack.enter_context(F["held_identity"](api,linker,limit=64<<20));trace.update(stage="LINKER_PIN",linker=h["meta"].copy());need(h["meta"]==expected)
            row["exactLinkerBytesMatched"]=True;row["status"]="INPUT_ROOTS_REFUSED";trace["stage"]="INPUT_ROOTS"
            R=runpy.run_path(str(HERE/"windows-0111-product-root-route.py"));O=runpy.run_path(str(HERE/"windows-0111-product-owned-link.py"))
            roots=R["input_roots"](F,env,linker,work/"cargo",work/"scratch")
            row["status"]="SEARCH_NAMES_REFUSED";trace["stage"]="SEARCH_NAMES"
            names,binding=O["search_names"](expanded,expanded,env,cwd,roots,P["path"])
            row["status"]="HELD_SCOPE_REFUSED";trace["stage"]="HELD_SCOPE"
            stack.enter_context(F["held_parents"](api,[Path(n) for n in names]))
            dirs={n:stack.enter_context(F["held_identity"](api,Path(n),True)) for n in sorted(names)}
            need(O["search_binding"](expanded,expanded,env,cwd,roots,dirs,P["path"])==binding and R["input_roots"](F,env,linker,work/"cargo",work/"scratch")==roots)
        row.update(status="ACTUAL_PROFILE_ROOT_SEARCH_HELD",heldRootRoles=sorted(roots),heldSearchDirectoryCount=len(dirs));trace["stage"]="COMPLETE"
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):pass
    need(valid_root_search(row));return row
def validate_row(row,env):
    keys="sdkDirKeyCount sdkVersionKeyCount sdkDirNonempty sdkVersionNonempty libKeyCount libRows pairedSdkRoles sdkEnvMatchesPair ambientLinkOptions responseFileCount expandedArgumentCount unknownOptionCount responseParsed cwdRole scope rootLinkIntentionallyRefused probeRootLinkInvoked bootstrapProxyLinked productBuildAuthorized releaseAuthorized recipe tree runId runAttempt"
    need(type(row) is dict and row.get("scope") in ("EXACT_ROOT_LINKER_ENV_ONLY",PROFILE_SCOPE,PROFILE_SCOPE_V2))
    profile=row["scope"] in (PROFILE_SCOPE,PROFILE_SCOPE_V2);v2=row["scope"]==PROFILE_SCOPE_V2
    if profile:keys+=" profile optionClasses natvisHeld pdbAltPathProducerCount pdbAltPathOtherCount breproCount rootSearch"
    if v2:keys+=" locatorEvidence pdbAltPathRoles"
    need(set(row)==set(keys.split()))
    need(all(type(row[k]) is int and 0<=row[k]<=2 for k in ("sdkDirKeyCount","sdkVersionKeyCount","libKeyCount")))
    need(all(type(row[k]) is bool for k in ("sdkDirNonempty","sdkVersionNonempty","pairedSdkRoles","sdkEnvMatchesPair","ambientLinkOptions","responseParsed")))
    need(type(row["libRows"]) is list and len(row["libRows"])<=128)
    for x in row["libRows"]:
        need(type(x) is dict and set(x)=={"role","canonicalSpelling","casefoldDuplicate","physicalDuplicate"} and x["role"] in ("EMPTY","UNKNOWN","SDK_UM","SDK_UCRT","ATL_MFC","MSVC","RUST_TARGET") and all(type(x[k]) is bool for k in ("canonicalSpelling","casefoldDuplicate","physicalDuplicate")))
    need(all(type(row[k]) is int and 0<=row[k]<=100000 for k in ("responseFileCount","expandedArgumentCount","unknownOptionCount")) and row["responseFileCount"]<=129 and row["unknownOptionCount"]<=row["expandedArgumentCount"])
    need(row["rootLinkIntentionallyRefused"] is True and row["bootstrapProxyLinked"] is True and all(row[k] is False for k in ("probeRootLinkInvoked","productBuildAuthorized","releaseAuthorized")))
    need(row["cwdRole"] in ("WORKSPACE_ROOT","PACKAGE_ROOT","OTHER") and (row["responseParsed"] or row["expandedArgumentCount"]==row["unknownOptionCount"]==0))
    need(row["recipe"]==env["RF_EXPECTED_RECIPE_SHA"] and row["tree"]==env["RF_EXPECTED_RECIPE_TREE"] and type(row["runId"]) is int and str(row["runId"])==env["GITHUB_RUN_ID"] and type(row["runAttempt"]) is int and row["runAttempt"]==1 and env["GITHUB_RUN_ATTEMPT"]=="1")
    if profile:need(type(row["profile"]) is dict and row["profile"]==PROFILE and type(row["profile"]["optLevel"]) is int and type(row["profile"]["codegenUnits"]) is int and row["profile"]["incremental"] is False and valid_option_projection(row) and valid_root_search(row["rootSearch"]) and (row["responseParsed"] or row["rootSearch"]==empty_root_search()) and (row["cwdRole"]=="WORKSPACE_ROOT" or row["rootSearch"]==empty_root_search()))
    if v2:
        roles=row["pdbAltPathRoles"];need(type(roles) is list and len(roles)<=32 and all(type(x) is str and x in PDB_ALT_ROLES for x in roles) and roles.count("PRODUCER_EXACT")==row["pdbAltPathProducerCount"] and len(roles)-roles.count("PRODUCER_EXACT")==row["pdbAltPathOtherCount"] and len(roles)+row["unknownOptionCount"]+row["breproCount"]<=row["expandedArgumentCount"] and valid_locator_evidence(row["locatorEvidence"],row["rootSearch"]))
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
    need((work/"fixture"/"Cargo.toml").read_bytes()==FIXTURE_WORKSPACE and (work/"fixture"/"crates"/"probe"/"Cargo.toml").read_bytes()==FIXTURE_PACKAGE)
    row=project_env(env,resolved,physical);trace=empty_locator_evidence()
    row["responseFileCount"]=min(129,sum(a.startswith("@") for a in args))
    try:expanded,_=F["expand_root_args"](args,work/"scratch")
    except (OSError,ValueError,KeyError):row.update(empty_option_projection(),responseParsed=False,expandedArgumentCount=0,unknownOptionCount=0,rootSearch=empty_root_search())
    else:
        P=runpy.run_path(str(HERE/"windows-0111-product-fullpath-replay-plan.py"))
        try:
            with ExitStack() as held:
                options=project_options(expanded,P["PLAIN"],held_natvis_observer(F,env,held))
        except (OSError,ValueError,KeyError):
            # Held file failure stays an option observation, never a claim of
            # exact toolchain file identity or unobserved response grammar.
            options=project_options(expanded,P["PLAIN"],lambda _:None)
        row.update(options,expandedArgumentCount=len(expanded),unknownOptionCount=sum(options["optionClasses"].values()),responseParsed=True,rootSearch=profile_root_search(F,P,env,work,str(cwd),expanded,trace) if cwd_role=="WORKSPACE_ROOT" else empty_root_search())
    row.update(scope=PROFILE_SCOPE_V2,profile=PROFILE,locatorEvidence=trace,rootLinkIntentionallyRefused=True,probeRootLinkInvoked=False,bootstrapProxyLinked=True,productBuildAuthorized=False,releaseAuthorized=False,cwdRole=cwd_role,recipe=env["RF_EXPECTED_RECIPE_SHA"],tree=env["RF_EXPECTED_RECIPE_TREE"],runId=int(env["GITHUB_RUN_ID"]),runAttempt=1)
    validate_row(row,env)
    with (work/"probe.json").open("xb") as out:out.write(canonical(row))
    return 91
def main(env):
    work=require(env)
    for args,key in ((["git","rev-parse","HEAD"],"RF_EXPECTED_RECIPE_SHA"),(["git","rev-parse","HEAD^{tree}"],"RF_EXPECTED_RECIPE_TREE")):
        need(subprocess.check_output(args,cwd=HERE.parent,timeout=20,stderr=subprocess.DEVNULL).decode().strip()==env[key])
    comp=Path(env["RUSTC"]).resolve(strict=True);cargo=comp.with_name("cargo.exe")
    need(comp.name=="rustc.exe" and b"commit-hash: 58cf8f9c35b355199727627d07ae34a4e2846d67" in subprocess.check_output([str(comp),"-vV"],timeout=20,stderr=subprocess.DEVNULL).splitlines()
         and b"commit-hash: 5f94df4789f005f9a352888e8355ffc645b7ed0e" in subprocess.check_output([str(cargo),"-Vv"],timeout=20,stderr=subprocess.DEVNULL).splitlines())
    work.mkdir();fixture=work/"fixture";pkg=fixture/"crates"/"probe";(pkg/"src").mkdir(parents=True);scratch=work/"scratch";scratch.mkdir()
    (fixture/"Cargo.toml").write_bytes(FIXTURE_WORKSPACE)
    (pkg/"Cargo.toml").write_bytes(FIXTURE_PACKAGE)
    (pkg/"src"/"lib.rs").write_text("pub fn probe() {}\n",encoding="ascii")
    shim=work/"link.exe"
    # Only the proxy itself links. The selected probe cdylib's root link is
    # explicitly refused. No product crate, dependency or network resolution.
    e=dict(profile_environment(env),CARGO_HOME=str(work/"cargo-home"),CARGO_TARGET_DIR=str(work/"cargo"),RUSTC=str(comp),TEMP=str(scratch),TMP=str(scratch),CARGO_NET_OFFLINE="true",CARGO_INCREMENTAL="0")
    for k in ("RUSTFLAGS","CFLAGS","CL","CARGO_ENCODED_RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_BUILD_TARGET","CARGO_PROFILE_RELEASE_LTO","CARGO_PROFILE_RELEASE_CODEGEN_UNITS"):e.pop(k,None)
    subprocess.run([str(comp),"--edition=2021",str(HERE/"windows-desktop-prelink-proxy.rs"),"--target",TARGET,"-o",str(shim)],cwd=fixture,env=e,check=True,timeout=90,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    subprocess.run([str(cargo),"generate-lockfile","--offline"],cwd=fixture,env=e,check=True,timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    maps=[(work,"/build/nsh-win-desktop"),(work/"cargo-home","/build/cargo"),(Path.home(),"/build/host"),(Path(env["RUNNER_TEMP"]).resolve(strict=True),"/build/runner"),(fixture,"/build/recipe")]
    paths=runpy.run_path(str(HERE/"windows-desktop-source-paths.py"))
    rust_maps,msvc_maps=paths["mapping_arguments"](maps)
    e["CARGO_ENCODED_RUSTFLAGS"]="\x1f".join(rust_maps+["-C","link-arg=/PDBALTPATH:nsh_platform_windows.pdb","-C","link-arg=/Brepro"])
    e["CL"]=" ".join(msvc_maps);e["CC_ENABLE_DEBUG_OUTPUT"]="1"
    e.update(NSH_PRELINK_PYTHON=str(Path(sys.executable).resolve(strict=True)),NSH_PRELINK_HELPER=str(Path(__file__).resolve()),RF_LINKER_ENV_PROBE_CHILD=str(work))
    proc=subprocess.run([str(cargo),"rustc","--locked","--offline","--release","--target",TARGET,"-p","rf-root-linker-env-probe","--lib","--no-default-features","--crate-type","cdylib","--","-C","linker="+str(shim),"-C","link-arg=/MAP:"+str(work/"desktop-link.map"),"-C","link-arg=/VERBOSE:LIB"],cwd=fixture,env=e,timeout=90,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    need(proc.returncode!=0 and (work/"probe.json").is_file() and not (work/"desktop-link.map").exists() and not list((work/"cargo").rglob("*.dll")) and not list((work/"cargo").rglob("*.pdb")))
    raw=(work/"probe.json").read_bytes();need(0<len(raw)<=16384);row=validate_row(json.loads(raw),env);need(raw==canonical(row) and row["scope"]==PROFILE_SCOPE_V2)
    print(raw.decode("ascii").strip())
    with Path(env["GITHUB_OUTPUT"]).open("a",encoding="ascii") as f:f.write("linker_env_ready=true\n")
if __name__=="__main__":
    try:
        if os.environ.get("RF_LINKER_ENV_PROBE_CHILD"):sys.exit(child(os.environ,sys.argv[1:]))
        main(os.environ)
    except (ValueError,OSError,KeyError,subprocess.SubprocessError):sys.exit("root-linker-env-probe-refused")
