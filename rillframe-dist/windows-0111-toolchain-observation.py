"""Bounded, observation-only MSVC/FH4 evidence. No native candidate load or release authority."""
import hashlib,json,os,re,stat,subprocess,time
from pathlib import Path
HEX=re.compile(r"[0-9a-f]{64}\Z")
TOOLS=("cl.exe","link.exe","dumpbin.exe")
MAX_TOOL=64<<20;MAX_LOG=64<<20;MAX_DUMP=8<<20
SYMBOL="__CxxFrameHandler4"
GUARD="nsh_platform_windows_cxx_guard"

def need(ok,msg):
    if not ok: raise ValueError(msg)

def sha(raw): return hashlib.sha256(raw).hexdigest()

def public_file(path,limit):
    path=Path(path)
    need(path.is_absolute() and path.resolve(strict=True)==path and all(not getattr(x.lstat(),"st_file_attributes",0)&0x400 and not x.is_symlink() for x in (path,*path.parents)),"Unexpected tool/material path identity")
    with path.open("rb") as f:
        before=os.fstat(f.fileno());need(stat.S_ISREG(before.st_mode) and 0<before.st_size<=limit,"Unexpected bounded tool/material file")
        raw=f.read(limit+1);after=os.fstat(f.fileno());again=path.stat()
        identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)
        need(len(raw)==before.st_size and identity(before)==identity(after)==identity(again),"Tool/material bytes changed during read")
    return {"sha256":sha(raw),"size":len(raw)}

def bounded_command(argv,cwd,env,out,limit,timeout,allowed=(0,)):
    need(timeout>0 and limit>0 and not out.exists(),"Expected fresh command output")
    start=time.monotonic()
    with out.open("xb") as f:
        proc=subprocess.Popen([str(x) for x in argv],cwd=cwd,env=env,stdout=f,stderr=subprocess.STDOUT)
        try:
            while proc.poll() is None:
                need(out.stat().st_size<=limit and time.monotonic()-start<timeout,"Tool observation bound")
                time.sleep(.2)
            need(proc.returncode in allowed,"Observed tool command failed")
        finally:
            if proc.poll() is None:
                subprocess.run([str(Path(os.environ["SystemRoot"])/"System32/taskkill.exe"),"/PID",str(proc.pid),"/T","/F"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=False)
                proc.wait(timeout=15)
    need(out.stat().st_size<=limit,"Tool observation output exceeded bound")
    return out.read_bytes()

def version_match(tool,raw):
    # Accept only the official numeric banner format, no paths or raw output.
    text=raw.decode("utf-8",errors="replace")
    pattern={"cl.exe":r"Microsoft \(R\) C/C\+\+ Optimizing Compiler Version ([0-9]+(?:\.[0-9]+){2,3}) for x64", "link.exe":r"Microsoft \(R\) Incremental Linker Version ([0-9]+(?:\.[0-9]+){2,3})", "dumpbin.exe":r"Microsoft \(R\) COFF/PE Dumper Version ([0-9]+(?:\.[0-9]+){2,3})"}[tool]
    if tool=="cl.exe":
        # Known official localized x64 compiler banner from an actual read-only probe.
        pattern=r"(?:"+pattern+r"|用于 x64 的 Microsoft \(R\) C/C\+\+ 优化编译器 ([0-9]+(?:\.[0-9]+){2,3}) 版)"
        hits=[v for row in re.findall(pattern,text,re.I) for v in row if v]
    else:hits=re.findall(pattern,text,re.I)
    need(len(set(hits))==1 and len(hits)>0,"Microsoft tool numeric banner unavailable")
    return hits[0]

class PreflightFailure(ValueError):
    def __init__(self, stage, reason, progress):
        super().__init__("MSVC toolchain preflight failed")
        self.observation={"stage":stage,"reason":reason,"completed":progress}

PREFLIGHT_STAGES={"environment","locator-identity","locator-query","locator-output","toolset-config","toolset-version",*{n+"-"+step for n in TOOLS for step in ("identity","version-command","version-banner","identity-recheck")}}
PREFLIGHT_REASONS={"KEY_MISSING","PATH_NOT_FOUND","OS_ERROR","VALIDATION_FAILED","COMMAND_FAILED"}

def env_exact(env,name):
    matches={v for k,v in env.items() if k.casefold()==name.casefold()}
    if not matches:raise KeyError(name)
    need(len(matches)==1 and all(type(v) is str and v for v in matches),"Ambiguous Windows environment identity")
    return next(iter(matches))

def discover(work,env):
    progress={"tools":{}};stage="environment"
    try:
        directory=Path(env_exact(env,"ProgramFiles(x86)"))/"Microsoft Visual Studio/Installer"
        stage="locator-identity"
        locator=directory/"vswhere.exe";locator_id=public_file(locator,MAX_TOOL);progress["locatorSha256"]=locator_id["sha256"]
        stage="locator-query"
        output=bounded_command([locator,"-latest","-products","*","-requires","Microsoft.VisualStudio.Component.VC.Tools.x86.x64","-property","installationPath"],work,env,work/"vswhere.txt",1<<20,30)
        stage="locator-output"
        lines=output.decode("utf-8-sig").strip().splitlines();need(len(lines)==1,"Exact VS installation path absent")
        vs=Path(lines[0]);need(vs.is_absolute() and vs.resolve(strict=True)==vs,"Invalid VS installation identity")
        stage="toolset-config"
        config=vs/"VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt"
        config_id=public_file(config,4096);progress["toolsetConfigSha256"]=config_id["sha256"]
        stage="toolset-version"
        toolset=config.read_text(encoding="utf-8-sig").strip();need(re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}",toolset),"Invalid VC toolset version");progress["toolsetVersion"]=toolset
        binroot=vs/"VC/Tools/MSVC"/toolset/"bin/Hostx64/x64";paths={n:binroot/n for n in TOOLS}
        for n,path in paths.items():
            stage=n+"-identity"
            identity=public_file(path,MAX_TOOL)
            stage=n+"-version-command"
            # These are version/help-only invocations. MSVC LINK/DUMPBIN /? actually return 1100; require exact numeric banner after that exit.
            raw=bounded_command([path,"/Bv" if n=="cl.exe" else "/?"],work,env,work/(n+".version.txt"),MAX_DUMP,30,allowed=(0,2) if n=="cl.exe" else (0,1100))
            stage=n+"-version-banner"
            version=version_match(n,raw)
            stage=n+"-identity-recheck"
            need(public_file(path,MAX_TOOL)==identity,"Tool identity changed during version observation")
            progress["tools"][n]={**identity,"version":version,"bannerSha256":sha(raw)}
        return paths,{"observationOnly":True,**progress}
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as problem:
        reason=("KEY_MISSING" if isinstance(problem,KeyError) else "PATH_NOT_FOUND" if isinstance(problem,FileNotFoundError) else "OS_ERROR" if isinstance(problem,OSError) else "COMMAND_FAILED" if isinstance(problem,subprocess.SubprocessError) else "VALIDATION_FAILED")
        raise PreflightFailure(stage,reason,progress) from None


def validate_failure(value):
    need(type(value) is dict and set(value)=={"stage","reason","completed"} and value["stage"] in PREFLIGHT_STAGES and value["reason"] in PREFLIGHT_REASONS,"Invalid finite toolchain failure diagnostic")
    p=value["completed"];need(type(p) is dict and set(p)<={"tools","locatorSha256","toolsetConfigSha256","toolsetVersion"} and "tools" in p and type(p["tools"]) is dict and set(p["tools"])<=set(TOOLS),"Invalid completed probe fields")
    for k in ("locatorSha256","toolsetConfigSha256"):
        if k in p:need(type(p[k]) is str and HEX.fullmatch(p[k]),"Invalid probe digest")
    if "toolsetVersion" in p:need(type(p["toolsetVersion"]) is str and re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}",p["toolsetVersion"]),"Invalid probe version")
    stage=value["stage"]
    sequence=("environment","locator-identity","locator-query","locator-output","toolset-config","toolset-version")
    if stage in sequence:
        n=sequence.index(stage);need(not p["tools"] and ("locatorSha256" in p)==(n>=2) and ("toolsetConfigSha256" in p)==(n>=5) and "toolsetVersion" not in p,"Completed probe stage differs")
    else:
        tool=next(n for n in TOOLS if stage.startswith(n+"-"));need(set(p["tools"])==set(TOOLS[:TOOLS.index(tool)]) and all(k in p for k in ("locatorSha256","toolsetConfigSha256","toolsetVersion")),"Completed tool stage differs")
    for row in p["tools"].values():
        need(type(row) is dict and set(row)=={"sha256","size","version","bannerSha256"} and all(type(row[k]) is str and HEX.fullmatch(row[k]) for k in ("sha256","bannerSha256")) and type(row["size"]) is int and 0<row["size"]<=MAX_TOOL and type(row["version"]) is str and re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}",row["version"]),"Invalid completed tool probe")

def guard_trace(target,cl,cl_id):
    candidates=[]
    for out in sorted((target/"release/build").glob("nsh-platform-windows-*/output")):
        meta=public_file(out,4<<20);raw=out.read_bytes();need(sha(raw)==meta["sha256"],"Guard build output changed")
        for line in raw.decode("utf-8",errors="replace").splitlines():
            if "running:" not in line or "cxx_guard.cpp" not in line.lower():continue
            match=re.search(r'running:\s+("(?:[^"\\]|\\.)*")',line)
            if not match:continue
            path=Path(json.loads(match.group(1)))
            if path.name.casefold()!="cl.exe":continue
            need(path.resolve(strict=True)==cl.resolve(strict=True) and public_file(path,MAX_TOOL)==cl_id,"Actual guard compiler differs from selected toolset")
            argv=re.findall(r'"(?:[^"\\]|\\.)*"',line[match.end():]);args=[json.loads(x) for x in argv]
            eh=[x for x in args if re.fullmatch(r"(?i)[/-]EH[^ ]*",x)]
            need(eh in (["/EHs","/EHc-"],["/EHsc","/EHs","/EHc-"]) and "/Gy" in args and not any(re.fullmatch(r"(?i)[/-]d2FH4[^ ]*",x) for x in args),"Guard effective exception flags differ")
            objects=[x for x in (out.parent/"out").glob("*.obj") if "cxx_guard" in x.name.lower()]
            libs=[x for x in (out.parent/"out").glob("*.lib") if x.stem.lower() in (GUARD,"lib"+GUARD)]
            need(len(objects)==len(libs)==1,"Exact guard object/archive absent")
            candidates.append((objects[0],libs[0],{"commandSha256":sha(line.encode("utf-8")),"buildOutputSha256":meta["sha256"],"effectiveExceptionFlags":["/EHs","/EHc-","/Gy"],"explicitFh4OverrideObserved":False,"object":public_file(objects[0],64<<20),"archive":public_file(libs[0],64<<20)}))
    need(len(candidates)==1,"Exact single actual guard compiler invocation absent")
    return candidates[0]

def parse_outputs(object_symbols,archive_symbols,imports,link_log,link_path):
    def text(x):return x.decode("utf-8",errors="replace")
    def undef(x):return any(re.search(r"\bUNDEF\b",row,re.I) and re.search(r"(?<!\w)"+SYMBOL+r"(?!\w)",row) for row in text(x).splitlines())
    lines=text(link_log).splitlines();normalized=str(link_path).replace("\\","/").casefold();actual_link=any(normalized in row.replace("\\\\","\\").replace("\\","/").casefold() and "rustc_codegen_ssa::back::link" in row and any(x in row.casefold() for x in ("running","command","linker")) for row in lines)
    causal=0
    for i,row in enumerate(lines):
        if not re.search(r"\bFound\s+(?:__imp_)?"+SYMBOL+r"(?!\w)",row,re.I):continue
        neighborhood="\n".join(lines[max(0,i-6):i+7]).lower()
        if "referenced in" in neighborhood and "loaded" in neighborhood and "cxx_guard" in neighborhood and "vcruntime" in neighborhood:causal+=1
    return {"objectUndefinedFh4":undef(object_symbols),"archiveUndefinedFh4":undef(archive_symbols),"archiveMemberObserved":"cxx_guard" in text(archive_symbols).lower(),"finalDumpbinFh4":SYMBOL in text(imports) and "vcruntime140_1.dll" in text(imports).lower(),"actualLinkerInvocationObserved":actual_link,"verboseCausalRows":causal}

def capture(paths,preflight,target,work,env,dll,link_log,pe_symbols):
    cl,link,dumpbin=(paths[n] for n in TOOLS)
    for n,path in paths.items():need(public_file(path,MAX_TOOL)=={k:preflight["tools"][n][k] for k in ("sha256","size")},"Tool changed before final observation")
    obj,archive,guard=guard_trace(target,cl,{k:preflight["tools"]["cl.exe"][k] for k in ("sha256","size")})
    obj_raw=bounded_command([dumpbin,"/symbols",obj],work,env,work/"guard-object-symbols.txt",MAX_DUMP,60)
    lib_raw=bounded_command([dumpbin,"/symbols",archive],work,env,work/"guard-archive-symbols.txt",MAX_DUMP,60)
    dll_raw=bounded_command([dumpbin,"/imports",dll],work,env,work/"final-dll-imports.txt",MAX_DUMP,60)
    log=link_log.read_bytes();need(0<len(log)<=MAX_LOG,"Bounded linker log unavailable")
    indicators=parse_outputs(obj_raw,lib_raw,dll_raw,log,link)
    for n,path in paths.items():need(public_file(path,MAX_TOOL)=={k:preflight["tools"][n][k] for k in ("sha256","size")},"Tool changed after final observation")
    need(public_file(obj,64<<20)==guard["object"] and public_file(archive,64<<20)==guard["archive"],"Guard object/archive changed")
    return {"observationOnly":True,"nativeLoadAuthorized":False,"guard":guard,"dumpbinObjectSymbolsSha256":sha(obj_raw),"dumpbinArchiveSymbolsSha256":sha(lib_raw),"dumpbinImportsSha256":sha(dll_raw),"linkLogSha256":sha(log),"linkLogSize":len(log),"peIntFh4":SYMBOL in pe_symbols,**indicators,"completeProvenanceVerified":False}

def validate(preflight,final):
    def digest(x):return type(x) is str and HEX.fullmatch(x) is not None
    if preflight is None:need(final is None,"Final provenance without preflight");return
    need(set(preflight)=={"observationOnly","toolsetVersion","locatorSha256","toolsetConfigSha256","tools"} and preflight["observationOnly"] is True and re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}",preflight["toolsetVersion"]) and digest(preflight["locatorSha256"]) and digest(preflight["toolsetConfigSha256"]) and set(preflight["tools"])==set(TOOLS),"Malformed tool preflight")
    for x in preflight["tools"].values():need(set(x)=={"sha256","size","version","bannerSha256"} and digest(x["sha256"]) and digest(x["bannerSha256"]) and type(x["size"]) is int and 0<x["size"]<=MAX_TOOL and re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}",x["version"]),"Malformed tool identity")
    if final is None:return
    need(set(final)=={"observationOnly","nativeLoadAuthorized","guard","dumpbinObjectSymbolsSha256","dumpbinArchiveSymbolsSha256","dumpbinImportsSha256","linkLogSha256","linkLogSize","peIntFh4","objectUndefinedFh4","archiveUndefinedFh4","archiveMemberObserved","finalDumpbinFh4","actualLinkerInvocationObserved","verboseCausalRows","completeProvenanceVerified"} and final["observationOnly"] is True and final["nativeLoadAuthorized"] is False and final["completeProvenanceVerified"] is False,"Malformed FH4 observation authority")
    need(all(digest(final[x]) for x in ("dumpbinObjectSymbolsSha256","dumpbinArchiveSymbolsSha256","dumpbinImportsSha256","linkLogSha256")) and type(final["linkLogSize"]) is int and 0<final["linkLogSize"]<=MAX_LOG and type(final["verboseCausalRows"]) is int and 0<=final["verboseCausalRows"]<=1000000,"Malformed bounded provenance metadata")
    need(all(type(final[k]) is bool for k in ("peIntFh4","objectUndefinedFh4","archiveUndefinedFh4","archiveMemberObserved","finalDumpbinFh4","actualLinkerInvocationObserved")),"Malformed observed FH4 flags")
    guard=final["guard"];need(set(guard)=={"commandSha256","buildOutputSha256","effectiveExceptionFlags","explicitFh4OverrideObserved","object","archive"} and guard["effectiveExceptionFlags"]==["/EHs","/EHc-","/Gy"] and guard["explicitFh4OverrideObserved"] is False and digest(guard["commandSha256"]) and digest(guard["buildOutputSha256"]),"Malformed guard identity")
    for k in ("object","archive"):
        x=guard[k];need(set(x)=={"sha256","size"} and digest(x["sha256"]) and type(x["size"]) is int and 0<x["size"]<=64<<20,"Malformed guard material")
