"""Build an opt-in, versioned generic GTK ABI candidate; never publishes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import zipfile
from linux_desktop_contract import *

ROOT=Path(__file__).resolve().parent


def git(repo,*p):
    return run("git","-C",str(repo),*p)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-repo",required=True,type=Path)
    p.add_argument("--nsh-cli-archive",required=True,type=Path)
    p.add_argument("--out",required=True,type=Path)
    p.add_argument("--offline",action="store_true")
    p.add_argument("--native-link-dir",type=Path,help="local extracted GTK fixture only")
    a=p.parse_args()
    if sys.platform!="linux" or platform.machine()!="x86_64":
        p.error("native Linux x86_64 required")
    source_repo=a.source_repo.resolve(strict=True)
    pin=json.loads((ROOT/"linux-desktop-source.pin.json").read_bytes())
    if set(pin)!={"revision","tree","parent","publicBase","headerSha256","lockSha256"}:
        raise ValueError("unexpected source pin keys")
    if not all(GIT_RE.fullmatch(pin[k]) for k in ("revision","tree","parent","publicBase")):
        raise ValueError("malformed source pin")
    probed=git(source_repo,"show","-s","--format=%H%n%T%n%P",pin["revision"]).splitlines()
    if probed!=[pin[k] for k in ("revision","tree","parent")]:
        raise ValueError("candidate source does not match its exact reviewed tree and parent")
    if pin["publicBase"]!="29acd7feb7b72b107b8ef38583b5f7ffabeed1f8" or git(
        source_repo,"merge-base",pin["publicBase"],pin["revision"])!=pin["publicBase"]:
        raise ValueError("candidate source is not rooted in the reviewed public engine-only source")
    if digest(a.nsh_cli_archive)!=CLI_ARCHIVE_SHA:
        raise ValueError("not the exact published r4 Linux CLI distribution")
    hosted=os.environ.get("GITHUB_ACTIONS")=="true"
    receipt=None
    out=a.out.absolute()
    if hosted:
        run_id=os.environ.get("GITHUB_RUN_ID","")
        attempt=os.environ.get("GITHUB_RUN_ATTEMPT","")
        recipe=git(ROOT.parent,"rev-parse","HEAD")
        if (os.environ.get("GITHUB_REPOSITORY")!=REPO
            or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted"
            or os.environ.get("GITHUB_EVENT_NAME")!="workflow_dispatch"
            or os.environ.get("GITHUB_SHA")!=recipe
            or not re.fullmatch(r"[1-9][0-9]*",run_id)
            or not re.fullmatch(r"[1-9][0-9]*",attempt)
            or a.native_link_dir is not None):
            raise ValueError("hosted provenance, or local-only linker override, not allowed")
        receipt={"runId":int(run_id),"attempt":int(attempt),"recipe":recipe,"repository":REPO}
    out.mkdir(mode=0o700)
    source=out/"source"
    # Copy Git objects to an independent worktree; do not mutate producer or shared caches.
    subprocess.run(["git","clone","--no-hardlinks","--no-checkout",str(source_repo),str(source)],check=True)
    subprocess.run(["git","-C",str(source),"-c","core.autocrlf=false","checkout","--detach",pin["revision"]],check=True)
    header=source/"rillframe-dist/nsh_desktop_embed_v1.h"
    if git(source,"rev-parse","HEAD^{tree}")!=pin["tree"] or digest(header)!=pin["headerSha256"]             or digest(source/"Cargo.lock")!=pin["lockSha256"]:
        raise ValueError("source pin materialization differs")
    env=dict(os.environ,CARGO_TARGET_DIR=str(out/"target"),RUSTUP_TOOLCHAIN=RUST,LC_ALL="C")
    for key in list(env):
        if key.startswith("CARGO_PROFILE_") or key in {
          "RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","CARGO_BUILD_TARGET","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER"}:
            env.pop(key,None)
    paths=[(str(out),"/build/nsh-gtk"),(env.get("CARGO_HOME",str(Path.home()/".cargo")),"/build/cargo")]
    env["CARGO_ENCODED_RUSTFLAGS"]="\x1f".join(f"--remap-path-prefix={local}={staged}" for local,staged in paths)
    rust=run("rustc","--version",cwd=source,env=env)
    if not rust.startswith(f"rustc {RUST} "):
        raise ValueError(f"unexpected compiler: {rust}")
    gtk=run("pkg-config","--modversion","gtk4",env=env)
    cmd=["cargo","rustc","--locked","--release","--target",TARGET,"-p","nsh-platform-linux","--lib",
         "--crate-type","cdylib","--no-default-features","--features",",".join(FEATURES)]
    if a.offline: cmd.append("--offline")
    cmd.extend(["--","-C","strip=debuginfo"])
    if a.native_link_dir is not None:
        cmd.extend(["-L",f"native={a.native_link_dir.resolve(strict=True)}"])
    subprocess.run(cmd,cwd=source,env=env,check=True)
    binary=out/"target"/TARGET/"release/libnsh_platform_linux.so"
    machine=elf_receipt(binary)
    if git(source,"status","--porcelain","--untracked-files=all"):
        raise ValueError("build modified reviewed source")
    test=out/"native-smoke";test.mkdir(mode=0o700)
    (test/"app").mkdir(mode=0o700);(test/"data").mkdir(mode=0o700)
    with zipfile.ZipFile(a.nsh_cli_archive) as z:
        if z.namelist().count("bin/nsh")!=1: raise ValueError("ambiguous r4 CLI")
        with z.open("bin/nsh") as i,(test/"nsh").open("xb") as o:
            shutil.copyfileobj(i,o)
    cli=test/"nsh";cli.chmod(0o500)
    if digest(cli)!=CLI_SHA: raise ValueError("r4 CLI checksum mismatch")
    fixture=ROOT/"fixtures/linux-desktop-v1"
    for name in ("App.tsx","nsh.json"): shutil.copyfile(fixture/name,test/"app"/name)
    if run(str(cli),"--version",env=env)!="nsh 0.9.0 (00f0c4f)":
        raise ValueError("r4 CLI version does not match source pin")
    subprocess.run([str(cli),"build",".","--release","--out",str(test/"bundle")],cwd=test/"app",env=env,check=True)
    caller=test/"caller"
    subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-pthread","-I",str(header.parent),
                    "-o",str(caller),str(fixture/"protocol.c"),"-ldl"],check=True)
    runenv=env|{"GTK_A11Y":"none","GSK_RENDERER":"cairo"}
    if hosted:
        prefix=["xvfb-run","-a","--"]
    else:
        prefix=[]  # WSLg existing seat; the foreign caller always requests a hidden view
    subprocess.run([*prefix,str(caller),str(binary),str(test/"bundle/bundle.nshc"),str(test/"data")],
                   cwd=test,env=runenv,timeout=40,check=True)
    registry=Path(env.get("CARGO_HOME",str(Path.home()/".cargo")))/"registry/cache"
    notices=acknowledged_notices(registry)
    files={BINARY:binary,HEADER:header,"LICENSE-APACHE":source/"LICENSE-APACHE",**notices}
    manifest={"format":1,"purpose":KIND,"version":VERSION,"publishEligible":False,
              "abiMajor":ABI,"sourceRevision":pin["revision"],"sourceTree":pin["tree"],"publicBase":pin["publicBase"],
              "sourceParent":pin["parent"],"lockSha256":pin["lockSha256"],"headerSha256":pin["headerSha256"],
              "hosted":receipt,"target":TARGET,"rustc":rust,"features":FEATURES,"gtkBuildVersion":gtk,
              "elf":machine,"fixtureSha256":digest(test/"bundle/bundle.nshc"),"cliSha256":CLI_SHA,
              "licenseEvidence":LICENSE_EVIDENCE,
              "files":{n:({"sha256":hashlib.sha256(f).hexdigest(),"size":len(f)} if isinstance(f,bytes)
                          else {"sha256":digest(f),"size":f.stat().st_size}) for n,f in sorted(files.items())}}
    archive=out/ARCHIVE
    with zipfile.ZipFile(archive,"x") as z:
        for name,value in sorted(files.items()):
            put(z,name,value,executable=(name==BINARY))
        put(z,"provenance.json",(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode())
    archive.with_suffix(".zip.sha256").write_text(f"{digest(archive)}  {archive.name}\n")
    print(json.dumps({"archive":str(archive),"sha256":digest(archive),"hosted":receipt,"published":False},indent=2))


if __name__=="__main__": main()
