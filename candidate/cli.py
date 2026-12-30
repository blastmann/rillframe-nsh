"""Build a CLI only. No embedded services, automatic promotion or release."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from source import REV, VERSION, sha, verify


def build(root, out, *, frozen_four_patch=False, quickjs_path=False):
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_REPOSITORY") != "blastmann/rillframe-nsh":
        raise RuntimeError("build only in the independent repository's Actions")
    if type(frozen_four_patch) is not bool or type(quickjs_path) is not bool or (quickjs_path and not frozen_four_patch) or os.environ.get("NSH_USE_QUICKJS_PATH_LOCK","false") != ("true" if quickjs_path else "false"):
        raise ValueError("ambiguous lock mode")
    driver = None
    if frozen_four_patch:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rillframe-dist"))
        from linux_0111_frozen_cli import require_reviewed_linux_driver
        driver = require_reviewed_linux_driver(root,os.environ,quickjs_path=True) if quickjs_path else require_reviewed_linux_driver(root,os.environ)
    source=verify(root,frozen_four_patch=True,quickjs_path=True) if quickjs_path else verify(root,frozen_four_patch=frozen_four_patch)
    if platform.machine().lower() not in ("amd64", "x86_64") or sys.platform not in ("win32", "linux"):
        raise ValueError("only x64 Windows and Linux are supported")
    windows = sys.platform == "win32"
    target = root / "target"
    if driver is not None and (out.exists() or (target / "release" / "nsh").exists()):
        raise ValueError("Require fresh frozen Linux candidate output")
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_PROFILE_RELEASE_LTO="off",
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16", CARGO_PROFILE_RELEASE_OPT_LEVEL="2")
    for key in ("NSH_CHANNEL", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"):
        env.pop(key, None)
    def read(*cmd):
        return subprocess.check_output(cmd, cwd=root, env=env, text=True).strip()
    compiler = read("rustc", "--version")
    if not compiler.startswith("rustc 1.99.1 "):
        raise ValueError(compiler)
    paths = {root: "/src", Path.home(): "/home", Path(read("rustc", "--print", "sysroot")): "/rust"}
    flags = [f"--remap-path-prefix={p}={v}" for p, v in paths.items()]
    if windows:
        flags += ["-C", "link-arg=/PDBALTPATH:%_PDB%"]
        env["CL"] = " ".join(f'/pathmap:"{p}={v}"' for p, v in paths.items())
    if driver is not None:
        # This candidate explicitly selects the independently reviewed driver.
        # Historical implicit-driver output is not proof for this new build.
        flags += ["-C", "linker=" + driver["path"]]
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "nsh-cli", "--bin", "nsh"],
                   cwd=root, env=env, check=True)
    exe = target / "release" / ("nsh.exe" if windows else "nsh")
    if driver is not None:
        if (verify(root,frozen_four_patch=True,quickjs_path=True) if quickjs_path else verify(root,frozen_four_patch=True)) != source or (require_reviewed_linux_driver(root,os.environ,quickjs_path=True) if quickjs_path else require_reviewed_linux_driver(root,os.environ)) != driver:
            raise ValueError("Frozen Linux lock or driver changed before CLI invocation")
    actual = read(str(exe), "--version")
    if actual != f"nsh {VERSION} ({REV[:7]})":
        raise ValueError(actual)
    for command in ("check", "build", "test"):
        read(str(exe), command, "--help")
    after=verify(root,frozen_four_patch=True,quickjs_path=True) if quickjs_path else verify(root,frozen_four_patch=frozen_four_patch)
    if driver is not None:
        if after != source or (require_reviewed_linux_driver(root,os.environ,quickjs_path=True) if quickjs_path else require_reviewed_linux_driver(root,os.environ)) != driver:
            raise ValueError("Frozen Linux lock or driver changed during producer")
    out.mkdir(parents=True, exist_ok=False)
    shutil.copy2(exe, out)
    shutil.copy2(root / "LICENSE-APACHE", out)
    source.update(cliVersion=actual, rustc=compiler, target=sys.platform, cliSha256=sha(out / exe.name))
    if driver is not None:
        source.update(linuxDriverPin=driver["pin"],
                      linuxDriverObservationReceiptSha256=driver["observationReceiptSha256"])
    print(json.dumps(source))
    (out / "receipt.json").write_text(json.dumps(source, indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",type=Path)
    parser.add_argument("out",type=Path)
    parser.add_argument("--frozen-four-patch-lock",action="store_true")
    parser.add_argument("--quickjs-path-lock",action="store_true")
    args=parser.parse_args()
    build(args.source.resolve(),args.out.resolve(),frozen_four_patch=args.frozen_four_patch_lock,quickjs_path=args.quickjs_path_lock)
