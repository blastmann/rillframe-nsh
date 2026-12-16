"""Verification-only Windows candidate archive/receipt checker; no uploads."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import zipfile

MODULE = Path(__file__).with_name("build-windows-desktop-candidate.py")
SPEC = importlib.util.spec_from_file_location("windows_desktop_candidate", MODULE)
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_json(raw):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            require(key not in out, "Duplicate manifest field")
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=unique)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--d3d11-fixture", type=Path)
    args = parser.parse_args()
    platform = args.d3d11_fixture is not None
    label = "-d3d11" if platform else ""
    archive = args.output / f"nsh-windows-x64-desktop-v1{label}-candidate.zip"
    source = POLICY.D3D11_SOURCE if platform else POLICY.SOURCE
    tree = POLICY.D3D11_TREE if platform else POLICY.TREE
    feature = POLICY.FEATURES.replace("desktop-embed", "desktop-d3d11") if platform else POLICY.FEATURES
    root = Path(__file__).resolve().parents[1]

    def git(*parts):
        return subprocess.check_output(["git", *parts], cwd=root)

    def source_hash(name):
        return digest(git("show", f"{source}:{name}"))

    def included_header(header):
        return source_hash("rillframe-dist/" + header)

    common = "nsh_desktop_embed_v1.h"
    files = {"bin/nsh_platform_windows.dll": None, "LICENSE-APACHE": source_hash("LICENSE-APACHE"),
             "include/" + common: included_header(common)}
    for name, expected in POLICY.ESCAPE_NOTICES.items():
        files[f"licenses/escape-simd/{name}"] = expected
    extension = {}
    if platform:
        v1, v2 = "nsh_windows_d3d11_target_v1.h", "nsh_windows_d3d11_target_v2.h"
        files["include/" + v1], files["include/" + v2] = included_header(v1), included_header(v2)
        extension = {"windowsD3D11Target": {
            "abiMajors": [1, 2], "borrowedHeaderSha256": files["include/" + v1],
            "deviceLeaseHeaderSha256": files["include/" + v2],
            "fixtureSha256": POLICY.hash_file(args.d3d11_fixture),
        }}
    receipt = None
    if os.environ.get("GITHUB_ACTIONS") == "true":
        require(os.environ["GITHUB_REPOSITORY"] == "blastmann/rillframe-nsh" and
                os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch" and
                os.environ["RUNNER_ENVIRONMENT"] == "github-hosted" and
                os.environ["GITHUB_SHA"] == git("rev-parse", "HEAD").decode().strip(),
                "Wrong hosted provenance")
        receipt = {"runId": int(os.environ["GITHUB_RUN_ID"]), "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
                   "recipe": os.environ["GITHUB_SHA"]}
        require(receipt["runId"] > 0 and receipt["attempt"] > 0, "Wrong hosted identity")
    with archive.open("rb") as stream:
        archive_hash = hashlib.file_digest(stream, "sha256").hexdigest()
        require(archive.with_suffix(".zip.sha256").read_text(encoding="ascii").strip() ==
                f"{archive_hash}  {archive.name}", "Wrong archive checksum receipt")
        stream.seek(0)
        with zipfile.ZipFile(stream) as z:
            info = z.infolist()
            require(len(info) == len(files) + 1 and set(z.namelist()) == set(files) | {"provenance.json"},
                    "Archive member closure")
            require(all(not f.is_dir() and 0 < f.file_size <= 64 * 1024 * 1024 for f in info), "Archive bounds")
            require(z.getinfo("provenance.json").file_size <= 65536 and z.testzip() is None, "Archive integrity")
            meta = read_json(z.read("provenance.json"))
            require(meta["publishEligible"] is False and meta["purpose"] == "desktop-abi-candidate",
                    "Receipt must remain non-publishable")
            require((meta["sourceRevision"], meta["sourceTree"], meta["target"], meta["features"], meta["hosted"])
                    == (source, tree, POLICY.TARGET, feature.split(","), receipt), "Wrong exact source/recipe")
            require(meta["abiMajor"] == 1 and meta["headerSha256"] == files["include/" + common]
                    and meta["extensions"] == extension and meta["fixtureSha256"] == POLICY.hash_file(args.fixture)
                    and meta["lockSha256"] == source_hash("Cargo.lock")
                    and meta["rustc"].startswith(f"rustc {POLICY.RUST} "), "Wrong ABI/toolchain/fixture")
            require(meta["licenseEvidence"]["fullThirdPartyNoticeBundle"] is False and
                    meta["licenseEvidence"]["registryArchives"] == POLICY.ESCAPE_PACKAGES, "Wrong notice claim")
            require(set(meta["files"]) == set(files), "Manifest closure")
            for name, fixed in files.items():
                data = z.read(name)
                h = digest(data)
                require(meta["files"][name] == {"sha256": h, "size": len(data)}
                        and (fixed is None or fixed == h), f"Wrong member identity: {name}")
                if name.endswith(".dll"):
                    offset, = struct.unpack_from("<I", data, 0x3c)
                    require(data[:2] == b"MZ" and struct.unpack_from("<4sH", data, offset) == (b"PE\0\0", 0x8664),
                            "Wrong engine format")
    print(json.dumps({"sha256": archive_hash, "publishEligible": False, "hosted": receipt}, sort_keys=True))


if __name__ == "__main__":
    main()
