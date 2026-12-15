#!/usr/bin/env python3
"""Promote two pinned GitHub-hosted build artifacts, without rebuilding them."""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import subprocess
import tempfile
import time
import zipfile

REPO = "blastmann/rillframe-nsh"
RUN = "49439549867"
ATTEMPT = "1"
WORKFLOW = 454412015
RECIPE = "32f5f5875454d749007843d888248f1b67ca8a82"
SOURCE = "00f0c4f26f1b6df853d8039f6dff98053bfc8c40"
TREE = "013e422c13906fe2d2f89cf75e46d6129ff42ed1"
TAG = "nsh-0.9.0-r3"
ABIS = {"arm64-v8a": (2, 183), "armeabi-v7a": (1, 40), "x86_64": (2, 62)}
NAMES = ("rillframe-nsh-0.9.0-windows-x64", "rillframe-nsh-0.9.0-linux-x64-android")


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True).strip()


def gh_json(route):
    return json.loads(gh("api", f"repos/{REPO}/{route}"))


def elf_loads(data, abi):
    if data[:4] != b"\x7fELF" or data[5] != 1 or (data[4], struct.unpack_from("<H", data, 18)[0]) != ABIS[abi]:
        raise ValueError(f"Unexpected Android ELF identity: {abi}")
    if data[4] == 2:
        start, width, count = struct.unpack_from("<Q", data, 32)[0], *struct.unpack_from("<HH", data, 54)
        offsets = (8, 16, 48)
        layout = "<Q"
    else:
        start, width, count = struct.unpack_from("<I", data, 28)[0], *struct.unpack_from("<HH", data, 42)
        offsets = (4, 8, 28)
        layout = "<I"
    seen = 0
    for index in range(count):
        pos = start + index * width
        if struct.unpack_from("<I", data, pos)[0] != 1:
            continue
        offset, vaddr, alignment = (struct.unpack_from(layout, data, pos + off)[0] for off in offsets)
        if alignment < 16384 or offset % 16384 != vaddr % 16384:
            raise ValueError(f"Android PT_LOAD does not satisfy 16 KiB layout: {abi}")
        seen += 1
    if not seen:
        raise ValueError(f"No Android PT_LOAD: {abi}")


def valid_entry(info):
    name = info.filename
    path = PurePosixPath(name)
    return bool((re.fullmatch(r"[A-Za-z0-9._+/-]+", name)
                 or re.fullmatch(r"runtime/android/release/classes/(?:[A-Za-z0-9._+-]+/)*[A-Za-z0-9_$]+[.]class", name)) and str(path) == name
                and not path.is_absolute() and ".." not in path.parts and not info.is_dir()
                and stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG))


def verify_zip(path, android):
    cli = "bin/nsh" if android else "bin/nsh.exe"
    scope = "runtime/android/release/"
    with zipfile.ZipFile(path) as package:
        entries = package.infolist()
        names = [i.filename for i in entries]
        if (len(entries) > 20000 or sum(i.file_size for i in entries) > 2 * 1024**3
                or len(set(n.casefold() for n in names)) != len(names) or not all(map(valid_entry, entries))):
            raise ValueError(f"Invalid entry layout: {path.name}")
        if package.getinfo("manifest.json").file_size > 4 * 1024**2:
            raise ValueError("Oversized NSH manifest")
        m = json.loads(package.read("manifest.json"))
        actual = (m["format"], m["sourceRevision"], m["sourceTree"], m["cliVersion"], m["androidAbis"])
        expected = (1, SOURCE, TREE, "nsh 0.9.0 (00f0c4f)", list(ABIS) if android else [])
        if actual != expected or m["githubActions"] != {
            "repository": REPO, "runId": RUN, "runAttempt": ATTEMPT, "recipeRevision": RECIPE,
        }:
            raise ValueError("Package provenance mismatch")
        files = m["files"]
        needed = {cli, "LICENSE-APACHE"}
        if android:
            needed.update(scope + name for name in (
                "classes.dex", "classes.jar", "kotlin-stdlib.jar", "android-host-toolchain.txt",
                *(f"{dir}/{abi}/libnsh.so" for dir in ("lib", "symbols") for abi in ABIS),
            ))
        if not needed.issubset(files) or set(names) != {*files, "manifest.json"}:
            raise ValueError("Missing or unexpected package files")
        for name, record in files.items():
            if name not in {cli, "LICENSE-APACHE"} and not (android and name.startswith(scope)):
                raise ValueError(f"Unexpected payload: {name}")
            info = package.getinfo(name)
            with package.open(info) as file:
                checksum = hashlib.file_digest(file, "sha256").hexdigest()
            if info.file_size != record["bytes"] or checksum != record["sha256"]:
                raise ValueError(f"Payload checksum mismatch: {name}")
        if not package.read("LICENSE-APACHE").startswith(b"                                 Apache License"):
            if b"Apache License" not in package.read("LICENSE-APACHE")[:200]:
                raise ValueError("Missing NSH Apache notice")
        with package.open(cli) as file:
            if file.read(4)[:2] != (b"\x7fE" if android else b"MZ"):
                raise ValueError("Invalid CLI binary")
        if android:
            # The Linux CLI is used to assemble the Android APK. Run it on the
            # same baseline as application CI before publishing this dependency.
            with tempfile.TemporaryDirectory(prefix="nsh-ubuntu-baseline-") as d:
                exe = Path(d) / "nsh"
                exe.write_bytes(package.read(cli))
                exe.chmod(0o755)
                if subprocess.check_output([str(exe), "--version"], text=True).strip() != m["cliVersion"]:
                    raise ValueError("Packaged Linux CLI failed its Ubuntu 24.04 smoke check")
            with zipfile.ZipFile(io.BytesIO(package.read(scope + "classes.jar"))) as jar:
                classes = set(jar.namelist())
                for component in ("PlaybackForegroundService", "DownloadForegroundService", "DownloadJobService"):
                    if (f"dev/rillframe/android/services/{component}.class" not in classes
                            or f"com/longbridge/nsh/{component}.class" in classes):
                        raise ValueError(f"Unexpected service class in release: {component}")
            with package.open(scope + "classes.dex") as dex:
                if dex.read(4) != b"dex\n":
                    raise ValueError("Invalid host DEX")
            for abi in ABIS:
                with package.open(scope + f"lib/{abi}/libnsh.so") as library:
                    elf_loads(library.read(65536), abi)
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def main():
    if os.environ.get("GITHUB_REPOSITORY") != REPO or os.environ.get("GITHUB_REF_NAME") != "rillframe-nsh-0.9-services-release":
        raise RuntimeError("Only the dedicated release workflow may promote packages")
    deadline = time.monotonic() + 70 * 60
    while True:
        run = gh_json(f"actions/runs/{RUN}")
        if (run["head_sha"], run["workflow_id"], run["head_branch"], str(run["run_attempt"])) != (
                RECIPE, WORKFLOW, "rillframe-nsh-0.9-services", ATTEMPT):
            raise ValueError("Unexpected build run identity")
        if run["status"] == "completed":
            if run["conclusion"] != "success":
                raise ValueError("Pinned standalone build did not succeed")
            break
        if time.monotonic() > deadline:
            raise TimeoutError("Standalone build did not complete in time")
        time.sleep(60)
    with tempfile.TemporaryDirectory(prefix="nsh-release-") as dir:
        directory = Path(dir)
        paths = []
        digests = {}
        for name in NAMES:
            gh("run", "download", RUN, "--repo", REPO, "--name", name, "--dir", str(directory))
            path = directory / f"{name}.zip"
            digests[path.name] = "sha256:" + verify_zip(path, name.endswith("-android"))
            paths.append(path)
        notes = [
            f"Standalone dependency only, built by hosted GitHub Actions run {RUN} (attempt {ATTEMPT}).",
            f"NSH fork source: {SOURCE}; packaging recipe: {RECIPE}.",
            "Includes NSH toolchain and Android host, not the Rillframe app or its signing keys.",
            *(f"{name}: {digest}" for name, digest in digests.items()),
        ]
        existing = [item for item in gh_json("releases?per_page=100") if item["tag_name"] == TAG]
        if not existing:
            gh("release", "create", TAG, *(str(p) for p in paths), "--repo", REPO, "--target", RECIPE,
               "--draft", "--latest=false", "--title", "Rillframe Native Shell 0.9.0 r3", "--notes", "\n\n".join(notes))
            existing = [item for item in gh_json("releases?per_page=100") if item["tag_name"] == TAG]
        if len(existing) != 1:
            raise ValueError("Release tag missing or repeated")
        release = existing[0]
        remote = {a["name"]: a["digest"] for a in release["assets"] if a["state"] == "uploaded"}
        if release["target_commitish"] != RECIPE or remote != digests or len(release["assets"]) != len(paths):
            raise ValueError("Draft or published release has different assets or target")
        if release["draft"]:
            print(gh("release", "edit", TAG, "--repo", REPO, "--draft=false", "--latest=false"))
        verify = gh_json(f"releases/tags/{TAG}")
        ref = gh_json(f"git/ref/tags/{TAG}")
        if verify["draft"] or ref["object"]["sha"] != RECIPE:
            raise ValueError("Published release tag or state could not be verified")
        print(json.dumps(digests, indent=2))


if __name__ == "__main__":
    main()
