"""Validate and project the exact Windows Cargo graph review report for CI.

This inventory is metadata only, not a linked BOM or legal/release approval.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat

SOURCE = "a8ebc845274f0780a5138e8e693568ec8ee54648"
TREE = "49ce52c51225badedced905e53923f578915b071"
LOCK = "1c2566cf97a4ee28fde21e17cc8461d9d18a587c6f323d21852e2f507f884042"
TARGET = "x86_64-pc-windows-msvc"
FEATURES = "desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib".split(",")
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
MAX_REPORT = 4 << 20
SHA = re.compile(r"[0-9a-f]{64}\Z")
KEY = re.compile(r"[0-9A-Za-z_.+-]{1,100}\Z")
REL = re.compile(r"[0-9A-Za-z_.+ /-]{1,255}\Z")
LICENSE = re.compile(r"[0-9A-Za-z_.+ ()/-]{1,200}\Z")
INCOMPLETE = "source verified but declared or expected notice evidence incomplete"
CLAIM = "locked Cargo graph and source/license evidence; not linked BOM or compliance"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def is_sha(value):
    return isinstance(value, str) and SHA.fullmatch(value) is not None


def safe_rel(path):
    if not isinstance(path, str) or not REL.fullmatch(path):
        return False
    relative = PurePosixPath(path)
    return bool(relative.parts) and not relative.is_absolute() and relative.as_posix() == path and all(
        part not in (".", "..") and not part.endswith((" ", ".")) for part in relative.parts
    )


def checked_input(path):
    path = Path(path)
    need(path.is_absolute() and ".." not in path.parts, "Explicit absolute scratch path required")
    for item in reversed((path, *path.parents)):
        info = item.lstat()
        need(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 1024,
             "Linked scratch input")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= MAX_REPORT,
         "Audit report outside bound")
    def ident(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_nlink)
    import os
    with path.open("rb") as stream:
        need(ident(os.fstat(stream.fileno())) == ident(before), "Audit report changed")
        raw = stream.read(MAX_REPORT + 1)
        need(len(raw) == before.st_size and ident(os.fstat(stream.fileno())) == ident(before)
             and ident(path.lstat()) == ident(before), "Audit report changed")
    return raw


def projection(raw):
    need(isinstance(raw, bytes) and 0 < len(raw) <= MAX_REPORT, "Audit report outside bound")
    def no_constant(_):
        raise ValueError("Non-finite JSON")
    report = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=no_constant)
    expected = dict(sourceRevision=SOURCE, sourceTree=TREE, cargoLockSha256=LOCK, target=TARGET,
                    features=FEATURES, normalCount=418, normalAndBuildCount=443, claim=CLAIM,
                    supplementLockSha256=None, additionalNativeEvidenceRequired=[
                        "embedded native/font and data inventories",
                        "platform/system import classification",
                        "declared-license obligation and notice content review"])
    need(isinstance(report, dict) and set(report) == set(expected) | {"packages"}
         and all(type(report[k]) is type(v) and report[k] == v for k, v in expected.items()),
         "Wrong exact audit metadata")
    packages = report["packages"]
    need(isinstance(packages, list) and len(packages) == 443, "Wrong graph size")
    rows, keys, count, workspace, normal = [], set(), 0, 0, 0
    for p in packages:
        need(isinstance(p, dict), "Wrong package row")
        base = {"name", "version", "scope", "status", "reasons", "source", "declaredLicense", "notices"}
        local = p.get("source") is None
        fields = base | ({"manifestSha256"} if local else {
            "sourceArchiveSha256", "sourceArchiveVerified", "missingExpectedNoticePaths"})
        need(set(p) == fields, "Unknown or incomplete package fields")
        name, version = p["name"], p["version"]
        need(isinstance(name, str) and KEY.fullmatch(name) and isinstance(version, str) and KEY.fullmatch(version),
             "Invalid package identity")
        key = (name, version)
        need(key not in keys, "Duplicate package identity")
        keys.add(key)
        need(p["scope"] in ("normal", "build-only"), "Wrong graph scope")
        normal += p["scope"] == "normal"
        declaration = p["declaredLicense"]
        need(declaration is None or isinstance(declaration, str) and LICENSE.fullmatch(declaration),
             "Invalid declared license metadata")
        notices = p["notices"]
        need(isinstance(notices, dict) and len(notices) <= 128, "Notice count outside bound")
        for path, item in notices.items():
            count += 1
            need(count <= 4096 and safe_rel(path) and isinstance(item, dict)
                 and set(item) == ({"sha256", "size"} if local else {"sha256", "size", "selection"})
                 and is_sha(item["sha256"]) and type(item["size"]) is int and 0 < item["size"] <= MAX_REPORT,
                 "Invalid notice digest/identity")
            if not local:
                need(item["selection"] in ("explicit-reviewed-name", "crate-root-candidate"), "Wrong candidate kind")
        if local:
            workspace += 1
            need(is_sha(p["manifestSha256"]) and p["status"] == "workspace-source-and-notice-matched"
                 and p["reasons"] == [] and declaration == "Apache-2.0" and set(notices) == {"LICENSE-APACHE"},
                 "Unverified workspace evidence")
            missing = []
        else:
            need(p["source"] == REGISTRY and p["sourceArchiveVerified"] is True and is_sha(p["sourceArchiveSha256"]),
                 "Unverified registry archive")
            missing = p["missingExpectedNoticePaths"]
            need(isinstance(missing, list) and len(missing) <= 128 and all(safe_rel(x) for x in missing)
                 and len(set(missing)) == len(missing) and not set(missing).intersection(notices),
                 "Bad missing-notice identity")
            incomplete = not declaration or not notices or bool(missing)
            need((p["status"], p["reasons"]) == (("unmatched", [INCOMPLETE]) if incomplete else
                 ("registry-source-and-notice-candidates-matched", [])), "Inconsistent evidence status")
        # Keep only schema-checked package-relative metadata and digests.
        rows.append(p)
    need(workspace == 10 and normal == 418, "Wrong workspace/graph count")
    return dict(schemaVersion=1, purpose="windows-desktop-cargo-notice-review-only",
                sourceRevision=SOURCE, sourceTree=TREE, cargoLockSha256=LOCK, target=TARGET,
                features=FEATURES, normalCount=418, normalAndBuildCount=443, workspaceCount=workspace,
                registryArchiveVerifiedCount=443-workspace, candidateNoticeCount=count,
                incompleteNoticePackages=[f'{p["name"]}-{p["version"]}' for p in rows if p["status"] == "unmatched"],
                originalAuditSha256=sha(raw), additionalNativeEvidenceRequired=expected["additionalNativeEvidenceRequired"],
                upstreamReferenceCorpusIncluded=False, specificDeclarationEvidenceIncluded=False,
                linkedBomVerified=False, noticePolicyApproved=False, publishEligible=False,
                releaseAuthorized=False, packages=sorted(rows, key=lambda p:(p["name"], p["version"])))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("audit", type=Path)
    cli.add_argument("out", type=Path)
    args = cli.parse_args()
    evidence = projection(checked_input(args.audit))
    raw = (json.dumps(evidence, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("ascii")
    need(len(raw) <= MAX_REPORT, "Projected report outside bound")
    with args.out.open("xb") as stream:
        stream.write(raw)
    print(json.dumps({"inventorySha256": sha(raw), "packageCount": 443, "publishEligible": False}, sort_keys=True))


if __name__ == "__main__":
    main()
