"""Build a CLI only. No embedded services, automatic promotion or release."""
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from source import REV, VERSION, sha, verify


def build(root, out):
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_REPOSITORY") != "blastmann/rillframe-nsh":
        raise RuntimeError("build only in the independent repository's Actions")
    source = verify(root)
    if platform.machine().lower() not in ("amd64", "x86_64") or sys.platform not in ("win32", "linux"):
        raise ValueError("only x64 Windows and Linux are supported")
    windows = sys.platform == "win32"
    target = root / "target"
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
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "nsh-cli", "--bin", "nsh"],
                   cwd=root, env=env, check=True)
    exe = target / "release" / ("nsh.exe" if windows else "nsh")
    actual = read(str(exe), "--version")
    if actual != f"nsh {VERSION} ({REV[:7]})":
        raise ValueError(actual)
    for command in ("check", "build", "test"):
        read(str(exe), command, "--help")
    verify(root)
    out.mkdir(parents=True, exist_ok=False)
    shutil.copy2(exe, out)
    shutil.copy2(root / "LICENSE-APACHE", out)
    source.update(cliVersion=actual, rustc=compiler, target=sys.platform, cliSha256=sha(out / exe.name))
    print(json.dumps(source))
    (out / "receipt.json").write_text(json.dumps(source, indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
