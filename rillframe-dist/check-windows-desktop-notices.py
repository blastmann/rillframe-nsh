"""Validate a locked Windows attribution report. Never publishes or flags a product eligible."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import tarfile

MAX_NOTICE = 4 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
SHA1 = re.compile(r"[0-9a-f]{40}\Z")
TOKEN = re.compile(r"[A-Za-z0-9.+_-]+\Z")
REFS = Path(__file__).with_name("windows-desktop-notice-refs.json")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_json(path):
    return json.loads(path.read_bytes().decode("utf-8-sig"))


def verify_refs(catalog, refs, cache):
    seen = set()
    results = {}
    for row in refs:
        key = row["key"]
        if not TOKEN.fullmatch(key) or key in seen or key not in catalog:
            raise ValueError("Invalid, duplicated or out-of-graph crate identity")
        seen.add(key)
        if catalog[key]["sourceArchiveSha256"] != row["archive"] or not catalog[key]["sourceArchiveVerified"]:
            raise ValueError(f"Locked registry digest differs for {key}")
        if not row["upstream"]:
            continue
        if not SHA1.fullmatch(row["rev"]):
            raise ValueError(f"Missing exact crate revision for {key}")
        registry = cache / (key + ".crate")
        if not registry.is_file() or registry.is_symlink() or getattr(registry.lstat(), "st_file_attributes", 0) & 1024:
            raise ValueError(f"Incorrect registry archive: {key}")
        with registry.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != row["archive"]:
                raise ValueError(f"Incorrect registry archive digest: {key}")
            stream.seek(0)
            with tarfile.open(fileobj=stream, mode="r:gz") as archive:
                matches = [x for x in archive if x.name == key + "/.cargo_vcs_info.json"]
                if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= MAX_NOTICE:
                    raise ValueError(f"Missing or invalid registry VCS identity: {key}")
                provenance = json.load(archive.extractfile(matches[0]))
        if provenance.get("git", {}).get("sha1") != row["rev"] or provenance.get("path_in_vcs", "") != row["path"]:
            raise ValueError(f"Wrong published crate VCS identity: {key}")
        reference = {}
        for name, expected in row["upstream"].items():
            rel = PurePosixPath(name)
            if rel.as_posix() != name or not rel.parts or any(not TOKEN.fullmatch(p) or p in (".", "..") for p in rel.parts):
                raise ValueError(f"Unsafe license reference: {name}")
            source = refs_cache_file(cache, key, *rel.parts)
            raw = source.read_bytes()
            if len(raw) != expected["size"] or not SHA256.fullmatch(expected["sha256"]) or sha(raw) != expected["sha256"]:
                raise ValueError(f"Incorrect license reference bytes: {key}/{name}")
            oid = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest()
            if not SHA1.fullmatch(expected["blob"]) or oid != expected["blob"]:
                raise ValueError(f"Incorrect Git blob identity: {key}/{name}")
            reference[name] = expected
        results[key] = {"repository": row["repo"], "revision": row["rev"], "notices": reference}
    return results


def refs_cache_file(root, key, *parts):
    path = root
    for part in ("references", key, *parts):
        path /= part
        if path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 1024:
            raise ValueError("Linked/reparse notice path")
    if not path.is_file() or not 0 < path.stat().st_size <= MAX_NOTICE:
        raise ValueError("Invalid notice size or kind")
    return path


def reconcile(bom, refs, cache):
    inventory = {}
    for item in bom["packages"]:
        key = f'{item["name"]}-{item["version"]}'
        if not TOKEN.fullmatch(key) or key in inventory:
            raise ValueError("Invalid or duplicate inventory key")
        inventory[key] = item
    confirmed = verify_refs(inventory, refs, cache)
    unresolved = sorted(k for k, r in inventory.items() if r["status"] == "unmatched" and k not in confirmed)
    return {
        "schemaVersion": 1,
        "purpose": "windows-desktop-notice-audit",
        "sourceRevision": bom["sourceRevision"],
        "sourceTree": bom["sourceTree"],
        "cargoLockSha256": bom["cargoLockSha256"],
        "registryNotices": sum(r["status"] == "registry-source-and-notice-candidates-matched" for r in inventory.values()),
        "workspaceNotices": sum(r["status"] == "workspace-source-and-notice-matched" for r in inventory.values()),
        "verifiedUpstreamReferences": confirmed,
        "unresolvedRegistryNotices": unresolved,
        "openReview": bom["additionalNativeEvidenceRequired"],
        "publishEligible": False,
    }


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bom", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--require-closed", action="store_true")
    args=parser.parse_args()
    result = reconcile(read_json(args.bom), read_json(REFS), args.cache)
    with args.output.open("x", encoding="utf-8", newline="\n") as dest:
        json.dump(result, dest, indent=2, sort_keys=True)
        dest.write("\n")
    if args.require_closed and not result["publishEligible"]:
        raise SystemExit("Windows distribution attribution gate is not closed")


if __name__ == "__main__":
    main()
