"""Build and regression-test the candidate Windows x64 desktop ABI DLL."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import zipfile

SOURCE = "4373ac78b82c41bd564884b4e43adb7fa4c51ec2"
TREE = "1fbbe10c35dbb2fc9f6da4aa10bbe477d9902ec5"
FEATURES = "desktop-embed,net,websocket,media,webp,svg,shader,crypto,zlib"
D3D11_SOURCE = SOURCE
D3D11_TREE = TREE
TARGET = "x86_64-pc-windows-msvc"
RUST = "1.99.1"


def hash_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


ESCAPE_PACKAGES = {
    "json-escape-simd-3.1.3": "d302fe9761f19c4123edfe82b66be55a08e54012403cd7e27f8a176538737954",
    "escape-simd-0.1.1": "f0440157235aa4badd45ea073af8de2ba44ffead74bf8a7833b215533c36f08e",
}
ESCAPE_NOTICES = {
    "LICENSE": "954a942f9846ed16e113c7f8fea4a3134d245cb5c40a70dd6aae45ff3a743973",
    "LICENSE-APACHE": "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
    "NOTICE": "4dd596e085d863cefb558a9338e38cbf94663e1c1235fba9c05579d1536c76ac",
}


def stage_pinned_escape_notices(registry_cache, output):
    """Only allowlisted exact texts from checksum-verified public crates."""
    canonical = {}
    for crate, expected_archive in sorted(ESCAPE_PACKAGES.items()):
        archives = sorted(registry_cache.glob(f"*/{crate}.crate"))
        if not archives:
            raise RuntimeError(f"No locked source archive cached: {crate}")
        for path in archives:
            if not path.is_file() or path.is_symlink() or path.stat().st_size > 4 * 1024 * 1024:
                raise RuntimeError(f"Unsafe cached archive: {crate}")
            if hash_file(path) != expected_archive:
                raise RuntimeError(f"Wrong locked archive digest: {crate}")
        with tarfile.open(archives[0], "r:gz") as archive:
            members = archive.getmembers()
            for text, expected_hash in ESCAPE_NOTICES.items():
                matches = [entry for entry in members if entry.name == f"{crate}/{text}"]
                if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= 16384:
                    raise RuntimeError(f"Missing or ambiguous pinned notice: {crate}/{text}")
                data = archive.extractfile(matches[0]).read(16385)
                if len(data) != matches[0].size or hashlib.sha256(data).hexdigest() != expected_hash:
                    raise RuntimeError(f"Wrong pinned notice digest: {crate}/{text}")
                prior = canonical.setdefault(text, data)
                if prior != data:
                    raise RuntimeError("Notice payloads are not identical")
    output.mkdir(exist_ok=False)
    files = {}
    for text, data in sorted(canonical.items()):
        path = output / text
        with path.open("xb") as stream:
            stream.write(data)
        files[f"licenses/escape-simd/{text}"] = path
    return files


def pe_machine(path):
    with path.open("rb") as stream:
        if stream.read(2) != b"MZ":
            raise ValueError("Not a PE binary")
        stream.seek(0x3c)
        offset, = struct.unpack("<I", stream.read(4))
        stream.seek(offset)
        signature, machine = struct.unpack("<4sH", stream.read(6))
        if signature != b"PE\0\0":
            raise ValueError("Invalid PE signature")
        return machine


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--d3d11-fixture", type=Path, help="opt into the D3D11 extension candidate")
    args = parser.parse_args()
    d3d11 = args.d3d11_fixture is not None
    features = FEATURES.replace("desktop-embed", "desktop-d3d11") if d3d11 else FEATURES
    if sys.platform != "win32" or os.environ.get("PROCESSOR_ARCHITECTURE") != "AMD64":
        parser.error("native Windows x64 required")
    repo = Path(__file__).resolve().parents[1]
    out = args.out.resolve()

    def git(*parts):
        return subprocess.check_output(["git", *parts], cwd=repo, text=True).strip()

    rev = git("rev-parse", D3D11_SOURCE if d3d11 else SOURCE)
    tree = git("rev-parse", rev + "^{tree}")
    if tree != (D3D11_TREE if d3d11 else TREE):
        raise RuntimeError("Unexpected pinned source tree")
    out.mkdir(parents=True, exist_ok=False)
    source = out / "source"
    subprocess.run(["git", "-c", "core.autocrlf=false", "worktree", "add", "--detach",
                    str(source), rev], cwd=repo, check=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / "cargo"),
               RUSTUP_TOOLCHAIN=RUST)
    for key in ("RUSTFLAGS", "CFLAGS", "CL", "CARGO_ENCODED_RUSTFLAGS",
                "CARGO_BUILD_TARGET", "CARGO_PROFILE_RELEASE_LTO",
                "CARGO_PROFILE_RELEASE_CODEGEN_UNITS"):
        env.pop(key, None)
    rust = subprocess.check_output(["rustc", "--version"], cwd=source, env=env, text=True).strip()
    if not rust.startswith(f"rustc {RUST} "):
        raise RuntimeError(f"Unexpected compiler: {rust}")
    rootmap = [(out, "/build/nsh-win-desktop"),
               (Path(env.get("CARGO_HOME", Path.home() / ".cargo")), "/build/cargo"),
               (Path.home(), "/build/home")]
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
        [f"--remap-path-prefix={p}={v}" for p, v in sorted(rootmap, key=lambda x: -len(str(x[0])))]
        + ["-C", "link-arg=/PDBALTPATH:%_PDB%"])
    env["CL"] = " ".join(f'/pathmap:"{p}={v}"' for p, v in rootmap)
    subprocess.run(["cargo", "rustc", "--locked", "--release", "--target", TARGET,
                    "-p", "nsh-platform-windows", "--lib", "--no-default-features", "--features", features,
                    "--crate-type", "cdylib"], cwd=source, env=env, check=True)
    dll = out / "cargo" / TARGET / "release" / "nsh_platform_windows.dll"
    if pe_machine(dll) != 0x8664:
        raise ValueError("Expected AMD64 PE")
    if d3d11:
        stage = out / "d3d11-test-data"
        stage.mkdir()
        testenv = dict(env, NSH_D3D11_FIXTURE_BUNDLE=str(args.d3d11_fixture.resolve()),
                       NSH_D3D11_FIXTURE_DATA=str(stage))
        proof = subprocess.check_output(["cargo", "test", "--locked", "--release", "--target", TARGET,
                        "-p", "nsh-platform-windows", "--lib", "--no-default-features",
                        "--features", features, "d3d_owner_lease", "--", "--ignored"], cwd=source, env=testenv, text=True)
        print(proof, end="")
        if "test result: ok. 1 passed; 0 failed;" not in proof:
            raise RuntimeError("Expected exactly one native D3D11 lease regression")
    status = subprocess.check_output(["git", "status", "--porcelain"], cwd=source, text=True)
    if status.strip():
        raise RuntimeError("Build modified pinned source")
    subprocess.run([sys.executable, str(repo / "rillframe-dist/test-desktop-embed.py"),
                    str(dll), str(args.fixture.resolve()),
                    *(["--expect-d3d11"] if d3d11 else [])], cwd=repo, check=True)
    header = source / "rillframe-dist/nsh_desktop_embed_v1.h"
    files = {"bin/nsh_platform_windows.dll": dll, "LICENSE-APACHE": source / "LICENSE-APACHE",
             "include/nsh_desktop_embed_v1.h": header}
    cache = Path(env.get("CARGO_HOME", Path.home() / ".cargo")) / "registry" / "cache"
    files.update(stage_pinned_escape_notices(cache, out / "attribution"))
    extensions = {}
    if d3d11:
        d3d_header = source / "rillframe-dist/nsh_windows_d3d11_target_v1.h"
        files["include/nsh_windows_d3d11_target_v1.h"] = d3d_header
        d3d_device_header = source / "rillframe-dist/nsh_windows_d3d11_target_v2.h"
        files["include/nsh_windows_d3d11_target_v2.h"] = d3d_device_header
        extensions["windowsD3D11Target"] = {"abiMajors": [1, 2],
                                                "borrowedHeaderSha256": hash_file(d3d_header),
                                                "deviceLeaseHeaderSha256": hash_file(d3d_device_header),
                                                "fixtureSha256": hash_file(args.d3d11_fixture.resolve())}
    hosted = os.environ.get("GITHUB_ACTIONS") == "true"
    receipt = None
    if hosted:
        run_id = os.environ.get("GITHUB_RUN_ID", "")
        attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
        recipe = git("rev-parse", "HEAD")
        if (os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
                or os.environ.get("GITHUB_REPOSITORY") != "blastmann/rillframe-nsh"
                or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
                or os.environ.get("GITHUB_SHA") != recipe
                or not run_id.isdecimal() or not attempt.isdecimal()
                or int(run_id) < 1 or int(attempt) < 1):
            raise RuntimeError("Hosted production lineage unavailable")
        receipt = {"runId": int(run_id), "attempt": int(attempt), "recipe": recipe}
    manifest = {
        "format": 1, "purpose": "desktop-abi-candidate", "publishEligible": False,
        "abiMajor": 1, "headerSha256": hash_file(header), "hosted": receipt,
        "fixtureSha256": hash_file(args.fixture.resolve()),
        "sourceRevision": rev, "sourceTree": tree, "rustc": rust, "target": TARGET,
        "features": features.split(","), "extensions": extensions,
        "lockSha256": hash_file(source / "Cargo.lock"),
        "licenseEvidence": {"scope": "NSH plus these exact supplemental notices only",
                            "fullThirdPartyNoticeBundle": False, "registryArchives": ESCAPE_PACKAGES},
        "files": {n: {"sha256": hash_file(p), "size": p.stat().st_size}
                  for n, p in sorted(files.items())},
    }
    suffix = "-d3d11" if d3d11 else ""
    archive = out / f"nsh-windows-x64-desktop-v1{suffix}-candidate.zip"
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as z:
        for name, path in sorted(files.items()):
            z.write(path, name)
        z.writestr("provenance.json", json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    archive.with_suffix(".zip.sha256").write_text(f"{hash_file(archive)}  {archive.name}\n", encoding="ascii")


if __name__ == "__main__":
    main()
