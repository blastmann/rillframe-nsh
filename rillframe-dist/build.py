#!/usr/bin/env python3
"""Build standalone Rillframe NSH packages without the application checkout."""
import argparse
import io
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import zipfile

REV = "00f0c4f26f1b6df853d8039f6dff98053bfc8c40"
TREE = "013e422c13906fe2d2f89cf75e46d6129ff42ed1"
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


def verify_embedding(aar, abis=ABIS):
    required = {"AndroidManifest.xml", "classes.jar", "proguard.txt", "R.txt"}
    libraries = {f"jni/{abi}/libnsh.so" for abi in abis}
    directories = {"jni/", *(f"jni/{abi}/" for abi in abis)}
    with zipfile.ZipFile(aar) as package:
        names = package.namelist()
        if (len(set(names)) != len(names) or required | libraries != set(names) - directories):
            raise ValueError("unexpected Android embedding AAR layout")
        if b"usesCleartextTraffic" in package.read("AndroidManifest.xml"):
            raise ValueError("release AAR must not include development cleartext policy")
        with zipfile.ZipFile(io.BytesIO(package.read("classes.jar"))) as jar:
            if not {"com/longbridge/nsh/NshView.class", "com/longbridge/nsh/NshHostReply.class"} <= set(jar.namelist()):
                raise ValueError("missing prebuilt host bridge")
        for abi in abis:
            machine = dict(zip(ABIS, (183, 40, 62)))[abi]
            with package.open(f"jni/{abi}/libnsh.so") as handle:
                header = handle.read(65536)
            if header[:6] != b"\x7fELF" + bytes([1 if abi == "armeabi-v7a" else 2, 1]) or int.from_bytes(header[18:20], "little") != machine:
                raise ValueError(f"wrong ELF architecture for {abi}")
            if machine == 40:
                phoff, = struct.unpack_from("<I", header, 28)
                width, count = struct.unpack_from("<HH", header, 42)
                layout, offsets = "<I", (4, 8, 28)
            else:
                phoff, = struct.unpack_from("<Q", header, 32)
                width, count = struct.unpack_from("<HH", header, 54)
                layout, offsets = "<Q", (8, 16, 48)
            if not count or width < offsets[-1] + struct.calcsize(layout) or phoff + width * count > len(header):
                raise ValueError(f"invalid ELF program headers for {abi}")
            loads = 0
            for row in range(count):
                at = phoff + row * width
                if struct.unpack_from("<I", header, at)[0] != 1:
                    continue
                loads += 1
                offset, address, alignment = (struct.unpack_from(layout, header, at + i)[0] for i in offsets)
                if alignment < 16384 or (offset - address) % 16384:
                    raise ValueError(f"no 16 KiB ELF LOAD alignment for {abi}")
            if not loads:
                raise ValueError(f"missing ELF LOAD segments for {abi}")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--android", action="store_true", help="also build the three-ABI Android host on Linux")
    parser.add_argument("--android-embed", action="store_true", help="export a separate release embedding AAR")
    args = parser.parse_args()
    if args.android_embed and not args.android:
        parser.error("--android-embed requires --android")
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
    for key in ("NSH_CHANNEL", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_PROFILE_RELEASE_LTO", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "CARGO_PROFILE_RELEASE_OPT_LEVEL"):
        env.pop(key, None)
    # Do not embed the maintainer's filesystem layout into published tools.
    home = Path.home().resolve()
    registry = Path(env.get("CARGO_HOME", home / ".cargo")).resolve()
    sysroot = Path(run("rustc", "--print", "sysroot", cwd=source, env=env, capture=True).strip())
    remaps = {
        out: "/build/nsh-dist", registry: "/build/cargo", sysroot: "/build/rust", home: "/build/home",
    }
    rustflags = [f"--remap-path-prefix={path}={label}"
                 for path, label in sorted(remaps.items(), key=lambda x: -len(str(x[0])))]
    if windows:
        rustflags += ["-C", "link-arg=/PDBALTPATH:%_PDB%"]
        env["CL"] = " ".join(f'/pathmap:"{path}={label}"' for path, label in remaps.items())
    else:
        # Android xtask applies its own target flags; normalize native C/C++ paths too.
        extra = " ".join(f"-ffile-prefix-map={path}={label}" for path, label in remaps.items())
        env.update(CFLAGS=extra, CXXFLAGS=extra)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rustflags)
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
        with zipfile.ZipFile(android / "classes.jar") as jar:
            classes = set(jar.namelist())
            for component in ("PlaybackForegroundService", "DownloadForegroundService", "DownloadJobService"):
                if (f"dev/rillframe/android/services/{component}.class" not in classes
                        or f"com/longbridge/nsh/{component}.class" in classes):
                    raise ValueError(f"Unexpected Android service namespace: {component}")
        for file in android.rglob("*"):
            if file.is_symlink():
                raise ValueError(f"Unexpected Android host link {file}")
            if file.is_file():
                files["runtime/android/release/" + file.relative_to(android).as_posix()] = file
        for name in ("classes.dex", *("lib/" + arch + "/libnsh.so" for arch in ABIS)):
            if "runtime/android/release/" + name not in files:
                raise RuntimeError(f"Android host missing {name}")
    hosted = (os.environ.get("GITHUB_ACTIONS") == "true"
              and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
              and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-nsh")
    manifest = out / "manifest.json"
    manifest.write_text(json.dumps({
        "format": 1, "sourceRevision": REV, "sourceTree": TREE, "cliVersion": version,
        "androidAbis": ABIS if args.android else [],
        "githubActions": ({
            "repository": os.environ["GITHUB_REPOSITORY"],
            "runId": os.environ["GITHUB_RUN_ID"],
            "runAttempt": os.environ["GITHUB_RUN_ATTEMPT"],
            "recipeRevision": os.environ["GITHUB_SHA"],
        } if hosted else None),
        "files": {name: {"sha256": digest(path), "bytes": path.stat().st_size} for name, path in sorted(files.items())},
    }, indent=2) + "\n", encoding="utf-8")
    files["manifest.json"] = manifest
    label = "windows-x64" if windows else "linux-x64-android" if args.android else "linux-x64"
    archive = out / f"rillframe-nsh-0.9.0-{label}.zip"
    # Check the public payload, not build logs or the local Cargo tree.
    # NSH intentionally embeds a source diagnostic and generated C debug paths.
    # Those hosted runner paths are not user data. Local archives with host
    # paths remain non-publishable; release automation accepts only hosted runs.
    needles = [] if hosted else [value for path in remaps for value in (str(path), path.as_posix())]
    for name, file in files.items():
        if Path(name).suffix in (".exe", ".so", ".dbg") or name == "bin/nsh":
            data = file.read_bytes().lower()
            if any(search.lower().encode(codec) in data
                   for search in needles for codec in ("utf-8", "utf-16-le")):
                raise RuntimeError(f"Build path survived remapping in {name}; do not publish")
    write_zip(archive, files)
    print(f"{digest(archive)}  {archive.name}")

    if args.android_embed:
        run("cargo", "run", "--locked", "-p", "xtask", "--", "android-embed", "--no-dev", *abi, cwd=source, env=env)
        aar = source / "dist/nsh/embed/android/nsh.aar"
        verify_embedding(aar)
        entry = out / "android-embed"
        entry.mkdir()
        target = entry / "nsh.aar"
        with aar.open("rb") as src, target.open("xb") as dst:
            import shutil
            shutil.copyfileobj(src, dst)
        (entry / "provenance.json").write_text(json.dumps({
            "format": 1, "sourceRevision": REV, "sourceTree": TREE,
            "androidAbis": ABIS, "sha256": digest(target),
            "githubActions": json.loads(manifest.read_text(encoding="utf-8"))["githubActions"],
        }, indent=2) + "\n", encoding="utf-8")
        (entry / "LICENSE-APACHE").write_bytes((source / "LICENSE-APACHE").read_bytes())

if __name__ == "__main__":
    main()
