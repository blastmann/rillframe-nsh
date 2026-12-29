"""Offline licensing evidence, never copies or asserts compliance."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tomllib

TARGET = "x86_64-pc-windows-msvc"
FEATURES = "desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib"
LIMIT = 4 * 1024 * 1024
NOTICE = re.compile(r"(licen[cs]e|copying|copyright|notice|unlicense)([-_. ].*)?\Z", re.I)
EMBEDDED = {
    "quickjs-jit-sys": ["quickjs/LICENSE"],
    "regex-syntax": ["src/unicode_tables/LICENSE-UNICODE"],
    "ring": ["src/polyfill/once_cell/LICENSE-APACHE", "src/polyfill/once_cell/LICENSE-MIT", "third_party/fiat/LICENSE"],
    "tracing-core": ["src/spin/LICENSE"],
    "zstd-sys": ["zstd/COPYING", "zstd/LICENSE"],
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hash_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def notice_path(name):
    path = PurePosixPath(name)
    if (path.is_absolute() or "\\" in name or ":" in name or path.as_posix() != name
            or ".." in path.parts or not path.parts):
        raise ValueError("Untrusted notice path")
    return name


def scan_archive(path, expected, prefix, declared, special):
    if hash_file(path) != expected:
        raise ValueError("Registry archive checksum mismatch")
    picks, missed = {}, set(filter(None, [declared])) | set(special)
    with tarfile.open(path, "r:gz") as archive:
        observed = set()
        for item in archive:
            if not item.name.startswith(prefix + "/"):
                continue
            name = item.name.removeprefix(prefix + "/")
            explicit = name in missed
            standard = "/" not in name and NOTICE.fullmatch(name) is not None
            if not explicit and not standard:
                continue
            notice_path(name)
            if name in observed or not item.isfile() or not 0 < item.size <= LIMIT:
                raise ValueError("Ambiguous or oversized notice member")
            observed.add(name)
            body = archive.extractfile(item).read(LIMIT + 1)
            if len(body) != item.size:
                raise ValueError("Truncated notice")
            picks[name] = {"sha256": sha(body), "size": len(body),
                           "selection": "explicit-reviewed-name" if explicit else "crate-root-candidate"}
            missed.discard(name)
    return picks, sorted(missed)


def cargo(root, *args):
    # Cargo metadata emits UTF-8 JSON regardless of the Windows ANSI code page.
    return subprocess.check_output(["cargo", *args], cwd=root, encoding="utf-8")


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root)


def graph(root, edges):
    raw = cargo(root, "tree", "--locked", "--offline", "--target", TARGET, "-p", "nsh-platform-windows",
                "--no-default-features", "--features", FEATURES, "--edges", edges, "--prefix", "none",
                "--format", "{p}")
    selected = set()
    for line in raw.splitlines():
        match = re.match(r"^(\S+) v([^\s]+)", line)
        if not match:
            raise ValueError(f"Unrecognized Cargo tree line: {line}")
        selected.add(match.groups())
    return selected


def supplement_matches(package, archive, prefix, rules, cache):
    """Match the known offline reference lock, but never collect/package those files."""
    result = []
    for rule in rules:
        key = f'{package["name"]}-{package["version"]}'
        if key not in rule.get("crates", []):
            continue
        kind = rule["type"]
        if kind not in {"upstream", "declaration", "reference"}:
            result.append({"type": kind, "status": "requires independent native review"})
            continue
        if kind in {"upstream", "declaration"}:
            repo = (package.get("repository") or "").removesuffix(".git").lower()
            if repo != ("https://github.com/" + rule["repo"]).lower():
                result.append({"type": kind, "status": "repository mismatch"})
                continue
            source_identity = False
            with tarfile.open(archive, "r:gz") as src:
                keypath = f"{prefix}/.cargo_vcs_info.json"
                members = [m for m in src if m.name == keypath]
                if len(members) == 1 and members[0].isfile() and members[0].size <= LIMIT:
                    version = json.load(src.extractfile(members[0]))
                    source_identity = version.get("git", {}).get("sha1") == rule["rev"]
                elif key == "mac-0.1.1" and kind == "declaration":
                    readmes = [m for m in src.getmembers() if m.name == f"{prefix}/README.md"]
                    if len(readmes) == 1 and readmes[0].isfile() and readmes[0].size <= LIMIT:
                        source_identity = sha(src.extractfile(readmes[0]).read(LIMIT + 1)) == rule["files"].get("README.md")
            if not source_identity:
                result.append({"type": kind, "status": "crate published revision not matched"})
                continue
        match = {"type": kind, "status": "verified offline reference (not packaged)", "files": {}}
        for name, expected in sorted(rule["files"].items()):
            notice_path(name)
            if not re.fullmatch(r"[0-9a-f]{64}", expected):
                raise ValueError("Invalid supplemental notice digest")
            file = cache / expected
            if not file.is_file() or file.is_symlink() or file.stat().st_size > LIMIT or hash_file(file) != expected:
                match["status"] = "offline reference missing or hashed differently"
                continue
            match["files"][name] = {"sha256": expected, "size": file.stat().st_size}
        result.append(match)
    return result

def cargo_metadata_arguments(offline):
    return ["metadata", *(["--offline"] if offline else []), "--locked", "--format-version", "1",
            "--filter-platform", TARGET, "--no-default-features",
            "--features", "nsh-platform-windows/" + FEATURES.replace(",", ",nsh-platform-windows/")]


def audit(root, rules=(), cache=None):
    rev = git(root, "rev-parse", "HEAD").decode().strip()
    tree = git(root, "rev-parse", "HEAD^{tree}").decode().strip()
    lock = git(root, "show", "HEAD:Cargo.lock")
    if (root / "Cargo.lock").read_bytes().replace(b"\r\n", b"\n") != lock:
        raise ValueError("Expected exact locked source")
    packages = tomllib.loads(lock.decode())["package"]
    meta = json.loads(cargo(root, *cargo_metadata_arguments(offline=True)))["packages"]
    normal = graph(root, "normal")
    both = graph(root, "normal,build")
    records = []
    for key in sorted(both):
        name, version = key
        chosen = [p for p in meta if (p["name"], p["version"]) == key]
        locked = [p for p in packages if (p["name"], p["version"]) == key]
        record = {"name": name, "version": version, "scope": "normal" if key in normal else "build-only",
                  "status": "unmatched", "reasons": []}
        records.append(record)
        if len(chosen) != 1 or len(locked) != 1 or chosen[0]["source"] != locked[0].get("source"):
            record["reasons"].append("ambiguous or absent metadata/lock source")
            continue
        pkg, pinned = chosen[0], locked[0]
        record.update({"source": pkg["source"], "declaredLicense": pkg["license"]})
        declared = pkg["license_file"]
        if not pkg["source"]:
            try:
                rel = Path(pkg["manifest_path"]).resolve().relative_to(root)
                # Local workspace notices are fixed Git blobs, never arbitrary filesystem docs.
                manifest = git(root, "show", "HEAD:" + rel.as_posix())
                declared_toml = tomllib.loads(manifest.decode())["package"].get("license")
                if declared_toml == {"workspace": True}:
                    declared_toml = tomllib.loads(git(root, "show", "HEAD:Cargo.toml").decode())["workspace"]["package"]["license"]
                if declared_toml != "Apache-2.0" or pkg["license"] != "Apache-2.0":
                    raise ValueError("No exact workspace license mapping")
                own = git(root, "show", "HEAD:LICENSE-APACHE")
                record.update(status="workspace-source-and-notice-matched", manifestSha256=sha(manifest),
                              notices={"LICENSE-APACHE": {"sha256": sha(own), "size": len(own)}})
            except (ValueError, subprocess.CalledProcessError):
                record["reasons"].append("workspace source/license not verified")
            continue
        if not pkg["source"].startswith("registry+") or not re.fullmatch(r"[0-9a-f]{64}", pinned.get("checksum", "")):
            record["reasons"].append("not a pinned registry archive")
            continue
        crate = Path(pkg["manifest_path"]).parent
        archive = crate.parent.parent.parent / "cache" / crate.parent.name / f"{name}-{version}.crate"
        record["sourceArchiveSha256"] = pinned["checksum"]
        try:
            if declared is not None:
                notice_path(declared)
            found, missed = scan_archive(archive, pinned["checksum"], f"{name}-{version}", declared,
                                         EMBEDDED.get(name, []))
            record.update(notices=found, missingExpectedNoticePaths=missed, sourceArchiveVerified=True)
            if cache is not None:
                record["supplements"] = supplement_matches(pkg, archive, f"{name}-{version}", rules, cache)
            if not pkg["license"] or not found or missed:
                record["reasons"].append("source verified but declared or expected notice evidence incomplete")
            else:
                record["status"] = "registry-source-and-notice-candidates-matched"
        except (OSError, ValueError, tarfile.TarError) as problem:
            record["reasons"].append(type(problem).__name__ + ": registry source or notice verification failed")
    return {"sourceRevision": rev, "sourceTree": tree, "cargoLockSha256": sha(lock),
            "target": TARGET, "features": FEATURES.split(","), "normalCount": len(normal),
            "normalAndBuildCount": len(both), "claim": "locked Cargo graph and source/license evidence; not linked BOM or compliance",
            "additionalNativeEvidenceRequired": ["embedded native/font and data inventories", "platform/system import classification",
                                                  "declared-license obligation and notice content review"],
            "packages": records}


def prepared_audit(root, rules=(), cache=None, prepare=False, run=subprocess.run):
    if prepare:
        # Only fetch metadata of this exact locked target and features.
        # The inventory and notice hashes are still generated offline.
        run(["cargo", *cargo_metadata_arguments(offline=False)], cwd=root,
            stdout=subprocess.DEVNULL, check=True)
    return audit(root, rules, cache)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--prepare-locked", action="store_true", help="warm the exact locked metadata cache, then audit offline")
    p.add_argument("--supplement-lock", type=Path)
    p.add_argument("--supplement-sha")
    p.add_argument("--supplement-cache", type=Path)
    args = p.parse_args()
    provided = [args.supplement_lock, args.supplement_sha, args.supplement_cache]
    if any(provided) and not all(provided):
        p.error("reference lock, exact digest and offline cache are all required together")
    rules = ()
    if all(provided):
        raw = args.supplement_lock.read_bytes()
        if len(raw) > LIMIT or sha(raw) != args.supplement_sha:
            raise ValueError("Unexpected supplement lock identity")
        rules = json.loads(raw)
    result = prepared_audit(args.source.resolve(), rules, args.supplement_cache, args.prepare_locked)
    result["supplementLockSha256"] = args.supplement_sha
    with args.output.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    unmatched = [f'{p["name"]} {p["version"]} ({p["scope"]})' for p in result["packages"] if p["status"] == "unmatched"]
    print(json.dumps({"normal": result["normalCount"], "normalAndBuild": result["normalAndBuildCount"],
                      "unmatched": unmatched}))


if __name__ == "__main__":
    main()
