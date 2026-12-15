#!/usr/bin/env python3
"""Build standalone Rillframe NSH packages without the application checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

REV = "6f67e33ef1525aff86c9b4b7f40c50f97405f2a2"
TREE = "90e745c7b4d6e6ef90354b630c3f5df66e99ba39"
ABIS = ["arm64-v8a", "armeabi-v7a", "x86_64"]


def run(*cmd, cwd, env=None, capture=False):
    return subprocess.run(cmd, cwd=cwd, env=env, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_zip(path, files):
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name, file in sorted(files.items()):
            if file.is_symlink() or not file.is_file():
                raise ValueError(f"Invalid input: {file}")
            archive.write(file, name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--android", action="store_true", help="also build the three-ABI Android host on Linux")
    args = parser.parse_args()
    out = args.out.resolve()
    windows = sys.platform == "win32"
    if not windows and not sys.platform.startswith("linux") or windows and args.android:
        parser.error("Windows x64 or Linux x64; --android requires Linux")
    if (os.environ.get("PROCESSOR_ARCHITECTURE") if windows else os.uname().machine) not in ("AMD64", "x86_64"):
        parser.error("x64 host required")
    root = Path(__file__).resolve().parents[1]
    tree = run("git", "rev-parse", REV + "^{tree}", cwd=root, capture=True).strip()
    if tree != TREE:
        raise RuntimeError("Unexpected pinned source tree")
    out.mkdir(parents=True, exist_ok=False)
    source = out / "source"
    run("git", "-c", "core.autocrlf=false", "worktree", "add", "--detach", str(source), REV, cwd=root)
    env = dict(os.environ, RUSTUP_TOOLCHAIN="1.99.1", CARGO_TARGET_DIR=str(out / "cargo"))
    for key in ("NSH_CHANNEL", "CARGO_PROFILE_RELEASE_LTO", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "CARGO_PROFILE_RELEASE_OPT_LEVEL"):
        env.pop(key, None)
    if not run("rustc", "--version", cwd=source, env=env, capture=True).startswith("rustc 1.99.1 "):
        raise RuntimeError("Expected Rust 1.99.1")
    cli_env = dict(env, CARGO_PROFILE_RELEASE_LTO="off",
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16", CARGO_PROFILE_RELEASE_OPT_LEVEL="2")
    run("cargo", "build", "--locked", "--release", "-p", "nsh-cli", "--bin", "nsh", cwd=source, env=cli_env)
    filename = "nsh.exe" if windows else "nsh"
    cli = out / "cargo" / "release" / filename
    version = run(str(cli), "--version", cwd=source, capture=True).strip()
    if version != f"nsh 0.9.0 ({REV[:7]})":
        raise RuntimeError(f"Unexpected CLI version: {version}")
    if args.android:
        abi = [flag for value in ABIS for flag in ("--abi", value)]
        run("cargo", "run", "--locked", "-p", "xtask", "--", "android", "--release", *abi, cwd=source, env=env)
    if run("git", "status", "--porcelain", cwd=source, capture=True).strip():
        raise RuntimeError("Build changed pinned source")
    files = {"bin/" + filename: cli, "LICENSE-APACHE": source / "LICENSE-APACHE"}
    if args.android:
        android = source / "target" / "android" / "release"
        for file in android.rglob("*"):
            if file.is_symlink():
                raise ValueError(f"Unexpected Android host link {file}")
            if file.is_file():
                files["runtime/android/release/" + file.relative_to(android).as_posix()] = file
        for name in ("classes.dex", *("lib/" + arch + "/libnsh.so" for arch in ABIS)):
            if "runtime/android/release/" + name not in files:
                raise RuntimeError(f"Android host missing {name}")
    manifest = out / "manifest.json"
    manifest.write_text(json.dumps({
        "format": 1, "sourceRevision": REV, "sourceTree": TREE, "cliVersion": version,
        "androidAbis": ABIS if args.android else [],
        "files": {name: {"sha256": digest(path), "bytes": path.stat().st_size} for name, path in sorted(files.items())},
    }, indent=2) + "\n", encoding="utf-8")
    files["manifest.json"] = manifest
    label = "windows-x64" if windows else "linux-x64-android" if args.android else "linux-x64"
    archive = out / f"rillframe-nsh-0.9.0-{label}.zip"
    write_zip(archive, files)
    print(f"{digest(archive)}  {archive.name}")


if __name__ == "__main__":
    main()
