#!/usr/bin/env python3
"""Hosted-only rustc observer: add linker map to exact final Android/CLI target."""
import hashlib,json,os,re,subprocess,sys
from pathlib import Path

ANDROID={"aarch64-linux-android","armv7-linux-androideabi","x86_64-linux-android"}
LINUX="x86_64-unknown-linux-gnu"

def option(args,name):
    for i,a in enumerate(args):
        if a==name and i+1<len(args): return args[i+1]
        if a.startswith(name+"="): return a[len(name)+1:]
    return None

def final_target(part, package, args):
    crate=option(args,"--crate-name");types=set();target=option(args,"--target")
    for i,a in enumerate(args):
        if a=="--crate-type" and i+1<len(args):types.update(args[i+1].split(","))
        elif a.startswith("--crate-type="):types.update(a.split("=",1)[1].split(","))
    if part=="android" and package=="nsh-platform-android" and crate=="nsh" and "cdylib" in types and target in ANDROID:return target
    if part=="linux-cli" and package=="nsh-cli" and crate=="nsh" and "bin" in types and target in (None,LINUX):return LINUX
    return None

def linked_output(args, source, target):
    out=Path(option(args,"--out-dir") or "").resolve()
    if not out.is_relative_to(source/"target") or not out.is_dir():raise RuntimeError("unexpected linker output directory")
    suffix=""
    for i,a in enumerate(args):
        v=args[i+1] if a=="-C" and i+1<len(args) else a[2:] if a.startswith("-C") else ""
        if v.startswith("extra-filename="):suffix=v.split("=",1)[1]
    if not re.fullmatch(r"(?:-[0-9a-f]{16})?",suffix):raise RuntimeError("unexpected linker filename suffix")
    name="nsh"+suffix if target==LINUX else "libnsh"+suffix+".so"
    path=out/name
    if not path.is_file() or path.is_symlink() or not 0<path.stat().st_size<=1<<30:raise RuntimeError("missing exact linker output")
    return path


def observed_arguments(part,package,args,mapfile,relink=False):
    # Only the already-selected final root link receives these flags. Never
    # modify dependency rustc invocations or global CARGO/RUSTFLAGS.
    target=final_target(part,package,args)
    if target is None:raise RuntimeError("not exact observed root link")
    extra=["-C","link-arg=-Wl,-Map,"+str(mapfile)]
    if part=="android" and target in ANDROID:
        if any("--build-id" in a for a in args):raise RuntimeError("ambiguous explicit Android build-id flag")
        extra+=["-C","link-arg=-Wl,--build-id=sha1"]
    if relink:
        if part!="android" or target not in ANDROID or any("dependency-file" in a or "default-config" in a for a in args):raise RuntimeError("ambiguous relink observation flags")
        extra+=["-C","link-arg=--no-default-config","-C","link-arg=-Wl,--dependency-file="+str(mapfile.parent/(target+".inputs.d"))]
    return args+extra


def capture_package_output(args,source,root,env):
    """Successful actual non-root Android rlib observation, not linked closure."""
    target=option(args,"--target");crate=option(args,"--crate-name");kind=option(args,"--crate-type")
    if target not in ANDROID or kind not in ("lib","rlib") or not crate or not re.fullmatch(r"[A-Za-z0-9_]+",crate):return
    out=Path(option(args,"--out-dir") or "").resolve();expected=source/"target"/target/"release"/"deps"
    if out!=expected:return
    extra=[]
    for i,a in enumerate(args):
        v=args[i+1] if a=="-C" and i+1<len(args) else a[2:] if a.startswith("-C") else ""
        if v.startswith("extra-filename="):extra.append(v.split("=",1)[1])
    if len(extra)!=1 or not re.fullmatch(r"-[0-9a-f]{16}",extra[0]):return
    binary=out/("lib"+crate+extra[0]+".rlib");manifest=Path(env.get("CARGO_MANIFEST_DIR", "")).resolve()/"Cargo.toml"
    if not binary.is_file() or binary.is_symlink() or not manifest.is_file() or manifest.is_symlink():return
    if not (0<binary.stat().st_size<=1<<30 and 0<manifest.stat().st_size<=2<<20):return
    cargo=Path(env["CARGO_HOME"]).resolve();bases=[("workspace",source),("cargo",cargo/"registry"/"src")];identity=None
    for label,base in bases:
        if manifest.is_relative_to(base):identity=label+"/"+manifest.relative_to(source if label=="workspace" else cargo).as_posix();break
    if identity is None:return
    name=env.get("CARGO_PKG_NAME", "");version=env.get("CARGO_PKG_VERSION", "")
    if not (re.fullmatch(r"[A-Za-z0-9_-]+",name) and re.fullmatch(r"[A-Za-z0-9_.+-]+",version)):return
    with binary.open("rb") as fp:binary_sha=hashlib.file_digest(fp,"sha256").hexdigest()
    data={"target":target,"package":name,"version":version,"manifestIdentity":identity,"manifestSha256":hashlib.sha256(manifest.read_bytes()).hexdigest(),"outputIdentity":"workspace/"+binary.relative_to(source).as_posix(),"outputBytes":binary.stat().st_size,"outputSha256":binary_sha,"scope":"ACTUAL_SUCCESSFUL_RUSTC_RLIB_CANDIDATE_NOT_LINKED_CLOSURE"}
    raw=json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()+b"\n";dest=root/"compiler-output-candidates";dest.mkdir(mode=0o700,exist_ok=True)
    path=dest/(hashlib.sha256(raw).hexdigest()+".json")
    try:
        with path.open("xb") as fp:fp.write(raw)
    except FileExistsError:
        if path.read_bytes()!=raw:raise RuntimeError("compiler output candidate conflict")

def main():
    if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.environ.get("GITHUB_REPOSITORY")!="blastmann/rillframe-nsh":raise RuntimeError("hosted public observer only")
    root=Path(os.environ["NSH_AUDIT_DIR"]).resolve();runner=Path(os.environ["RUNNER_TEMP"]).resolve()
    if root.parent!=runner or not root.is_dir() or root.is_symlink():raise RuntimeError("observer scope mismatch")
    part=os.environ["NSH_AUDIT_PART"]
    if part not in ("android","linux-cli"):raise RuntimeError("unexpected part")
    compiler,*args=sys.argv[1:];package=os.environ.get("CARGO_PKG_NAME","");version=os.environ.get("CARGO_PKG_VERSION","");target=final_target(part,package,args)
    root_witness=os.environ.get("NSH_AUDIT_ROOT_WITNESS")=="1"
    relink=os.environ.get("NSH_AUDIT_ROOT_RELINK")=="1"
    if relink:
        if not root_witness or part!="android":raise RuntimeError("relink witness scope mismatch")
        from android_0111_actual_relink_capture import read_preflight
        read_preflight(os.environ)
    child_env=None
    if target:
        if version!="0.11.1":raise RuntimeError("unexpected observed root package version")
        # Exclusive reservation prevents ambiguous duplicate final links. Map
        # is an observation side-effect, not a claim of byte equivalence.
        with (root/(target+".intent")).open("x",encoding="utf8") as f:f.write(package+"\n")
        mapfile=root/(target+".map")
        args=observed_arguments(part,package,args,mapfile,relink)
        if root_witness:
            from android_0111_root_link_witness import prepare
            source=Path(os.environ["NSH_AUDIT_SOURCE"]).resolve(strict=True)
            outdir=Path(option(args,"--out-dir") or "").resolve(strict=True)
            args,child_env,driver_pin=prepare(args,part,target,source,outdir,root,mapfile,os.environ)
    code=subprocess.run([compiler,*args],check=False,env=child_env).returncode
    if code:return code
    if relink and not target:capture_package_output(args,Path(os.environ["NSH_AUDIT_SOURCE"]).resolve(),root,os.environ)
    if target:
        if not mapfile.is_file() or mapfile.is_symlink() or not 0<mapfile.stat().st_size<=256<<20:raise RuntimeError("missing/oversized actual final map")
        with mapfile.open("rb") as f:sha=hashlib.file_digest(f,"sha256").hexdigest()
        source=Path(os.environ["NSH_AUDIT_SOURCE"]).resolve()
        linked=linked_output(args,source,target)
        with linked.open("rb") as f:linked_sha=hashlib.file_digest(f,"sha256").hexdigest()
        receipt=dict(target=target,package=package,version=version,mapSha256=sha,mapBytes=mapfile.stat().st_size,rootExit=0,linkedOutput=linked.relative_to(source).as_posix(),linkedBytes=linked.stat().st_size,linkedSha256=linked_sha)
        if root_witness:
            from android_0111_root_link_witness import validate_root_receipt
            direct=root/(target+".root-link.json")
            if not direct.is_file() or direct.is_symlink() or not 0<direct.stat().st_size<=1<<20:raise RuntimeError("missing exact final root witness")
            data=json.loads(direct.read_bytes())
            validate_root_receipt(data,target,source,receipt,driver_pin)
            receipt["rootDriverPin"]=driver_pin
            receipt["rootCodegenWitnessSha256"]=hashlib.sha256(direct.read_bytes()).hexdigest()
            if part=="linux-cli" and os.environ.get("NSH_LINUX_EFFECTIVE_AUDIT")=="1":
                from linux_0111_actual_link_trace import validate_effective
                effective=root/(target+".effective-linker.json")
                if not effective.is_file() or effective.is_symlink() or not 0<effective.stat().st_size<=1<<20:raise RuntimeError("missing effective linker receipt")
                raw=effective.read_bytes();validate_effective(json.loads(raw),data,Path(__file__).resolve().parent/"candidates/android-cli-0111-four-patches/linux-trace-preflight.json")
                receipt["effectiveLinkerAuditSha256"]=hashlib.sha256(raw).hexdigest()
            if relink:
                obs=root/(target+".relink-observation.json")
                if not obs.is_file() or obs.is_symlink() or not 0<obs.stat().st_size<=8<<20:raise RuntimeError("missing same-root relink observation")
                actual=json.loads(obs.read_bytes())
                if actual["rootWitnessSha256"]!=receipt["rootCodegenWitnessSha256"] or actual["originalOutput"]["sha256"]!=linked_sha or actual["releaseAuthorized"] is not False:raise RuntimeError("same-root relink observation differs")
                receipt["relinkObservationSha256"]=hashlib.sha256(obs.read_bytes()).hexdigest()
        with (root/(target+".json")).open("x",encoding="utf8") as f:json.dump(receipt,f,sort_keys=True)
    # Capture no raw compiler args, environment, or paths.
    return 0

if __name__=="__main__":raise SystemExit(main())
