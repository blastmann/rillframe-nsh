"""Offline verifier for a future, explicit four-patch resolver-only receipt.
No Cargo invocation, source mutation, network or release authority here.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tarfile
import tomllib

SOURCE = "9b9260cd8ce04e797729e424c6188f79715bce85"
TREE = "e496987694122c944f96afd6172b954a14aa07db"
BASE_LOCK = "b1654ecddebcfddec14f23cce0442e708479602df4f28f6cbdbdf417a68e9cb0"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
PINS = {
    "crc32c": ("0.6.8", "0.6.9", "7f132a176423ee852e8f0a35d43088d1850966b50745be818a88b76f64b1c6cb"),
    "escape-simd": ("0.1.0", "0.1.1", "f0440157235aa4badd45ea073af8de2ba44ffead74bf8a7833b215533c36f08e"),
    "json-escape-simd": ("3.1.2", "3.1.3", "d302fe9761f19c4123edfe82b66be55a08e54012403cd7e27f8a176538737954"),
    "base-encode": ("0.3.1", "0.3.2", "7df6269e5b5f250be7b626d63a0c43c7bac66c27b99d21611b17b3c85c7bdfb8"),
}
TARGETS = {
    "aarch64-linux-android": ("nsh-platform-android", 463),
    "armv7-linux-androideabi": ("nsh-platform-android", 461),
    "x86_64-linux-android": ("nsh-platform-android", 467),
    "x86_64-unknown-linux-gnu": ("nsh-cli", 636),
}
RENAME = {(name, old, REGISTRY): (name, new, REGISTRY)
          for name, (old, new, _) in PINS.items()}

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":")).encode("ascii")

def bounded(path, max_bytes):
    require(path.is_file() and not path.is_symlink(), "MISSING_OR_ALIASED_INPUT")
    with path.open("rb") as f:
        raw = f.read(max_bytes + 1)
    require(0 < len(raw) <= max_bytes, "INPUT_SIZE")
    return raw

def unique(pairs):
    output = {}
    for key, value in pairs:
        require(key not in output, "DUPLICATE_JSON_KEY")
        output[key] = value
    return output

def identity(row):
    name, version, source = row["name"], row["version"], row.get("source") or ""
    require(isinstance(name, str) and bool(re.fullmatch(r"[A-Za-z0-9_-]+", name))
            and isinstance(version, str) and bool(re.fullmatch(r"[0-9][0-9A-Za-z.+_-]*", version))
            and source in ("", REGISTRY), "INVALID_PACKAGE_IDENTITY")
    return name, version, source

def lock_rows(lock):
    require(type(lock.get("version")) is int and lock["version"] == 4
            and set(lock) == {"version", "package"}, "LOCK_FORMAT")
    rows = {}
    for row in lock["package"]:
        key = identity(row)
        require(key not in rows, "DUPLICATE_LOCK_IDENTITY")
        if key[2]:
            require(bool(re.fullmatch("[0-9a-f]{64}", row.get("checksum", ""))),
                    "INVALID_REGISTRY_CHECKSUM")
        else:
            require("checksum" not in row, "WORKSPACE_CHECKSUM")
        require(set(row) <= {"name", "version", "source", "checksum", "dependencies"},
                "UNKNOWN_LOCK_FIELD")
        rows[key] = row
    return rows

def dep_identity(raw, rows):
    require(isinstance(raw, str), "INVALID_DEPENDENCY")
    matched = re.fullmatch(r"([A-Za-z0-9_-]+)(?: ([^ ()]+))?(?: \(([^()]+)\))?", raw)
    require(matched is not None, "INVALID_DEPENDENCY")
    name, version, source = matched.groups()
    found = [key for key in rows if key[0] == name and
             (version is None or key[1] == version) and
             (source is None or key[2] == source)]
    require(len(found) == 1, "UNRESOLVED_OR_AMBIGUOUS_LOCK_DEPENDENCY")
    return found[0]

def lock_edges(row, rows, mapping):
    deps = [mapping.get(key, key) for key in
            (dep_identity(raw, rows) for raw in row.get("dependencies", []))]
    require(len(deps) == len(set(deps)), "DUPLICATE_LOCK_EDGE")
    return sorted(deps)

def verify_locks(old, new, expected_count=(852, 809)):
    a, b = lock_rows(old), lock_rows(new)
    require((len(a), sum(bool(k[2]) for k in a)) == expected_count, "OLD_LOCK_INVENTORY")
    require(set(RENAME) <= set(a) and not (set(RENAME.values()) & set(a)),
            "OLD_PATCH_IDENTITIES")
    expected = {RENAME.get(k, k) for k in a}
    require(set(b) == expected, "UNEXPECTED_LOCK_IDENTITY_DELTA")
    for key, row in a.items():
        dest = RENAME.get(key, key)
        actual = b[dest]
        checksum = PINS[key[0]][2] if key in RENAME else row.get("checksum")
        require(actual.get("checksum") == checksum, "CHANGED_OR_UNPINNED_CHECKSUM")
        require(lock_edges(row, a, RENAME) == lock_edges(actual, b, {}),
                "UNEXPECTED_LOCK_EDGE_DELTA")
    return a, b

def graph(meta, rows, root, mapping):
    require(meta.get("version") == 1 and isinstance(meta.get("resolve"), dict),
            "METADATA_FORMAT")
    packages, keys = {}, set()
    for row in meta["packages"]:
        key = identity(row)
        ident = row["id"]
        require(isinstance(ident, str) and ident not in packages and key not in keys
                and key in rows, "INVALID_METADATA_PACKAGE")
        packages[ident] = key
        keys.add(key)
    nodes = {}
    for node in meta["resolve"]["nodes"]:
        ident = node["id"]
        require(ident in packages and ident not in nodes, "INVALID_METADATA_NODE")
        nodes[ident] = node
    require(bool(nodes), "EMPTY_METADATA")
    roots = [pid for pid, key in packages.items() if key == (root, "0.11.1", "")]
    require(len(roots) == 1 and roots[0] in nodes, "MISSING_SELECTED_ROOT")
    # All declared node IDs must be consistent, including non-selected nodes.
    for node in nodes.values():
        deps = node["deps"]
        require(isinstance(deps, list) and isinstance(node["dependencies"], list),
                "INVALID_METADATA_DEPS")
        require(set(node["dependencies"]) == {d["pkg"] for d in deps}
                and all(d["pkg"] in nodes for d in deps), "UNRESOLVED_METADATA_EDGE")
        require(len(node["dependencies"]) == len(set(node["dependencies"])),
                "DUPLICATE_METADATA_DEP_ID")
    selected, pending = {}, roots[:]
    while pending:
        ident = pending.pop()
        if ident in selected:
            continue
        n = nodes[ident]
        key = packages[ident]
        features = n["features"]
        require(isinstance(features, list) and all(isinstance(f,str) for f in features)
                and len(set(features)) == len(features), "INVALID_METADATA_FEATURES")
        edges = []
        for dep in n["deps"]:
            require(isinstance(dep["name"], str) and isinstance(dep["dep_kinds"], list)
                    and bool(dep["dep_kinds"]), "INVALID_METADATA_EDGE")
            kinds = []
            for kind in dep["dep_kinds"]:
                require(set(kind) == {"kind", "target"}
                        and kind["kind"] in (None, "normal", "build", "dev")
                        and (kind["target"] is None or isinstance(kind["target"], str)),
                        "INVALID_DEPENDENCY_KIND")
                k = kind["kind"] or "normal"
                if k != "dev":
                    kinds.append([k, kind["target"] or ""])
            if kinds:
                require(len({tuple(k) for k in kinds}) == len(kinds), "DUPLICATE_EDGE_KIND")
                target = packages[dep["pkg"]]
                require(target in [dep_identity(raw, rows) for raw in rows[key].get("dependencies", [])],
                        "METADATA_EDGE_NOT_LOCKED")
                edges.append([dep["name"], mapping.get(target, target), sorted(kinds)])
                pending.append(dep["pkg"])
        require(len({canonical(e) for e in edges}) == len(edges), "DUPLICATE_SELECTED_EDGE")
        selected[ident] = [mapping.get(key, key), sorted(features), sorted(edges)]
    return sorted(selected.values())

def verify_graph(old, new, old_rows, new_rows, root, expected_count):
    a = graph(old, old_rows, root, RENAME)
    b = graph(new, new_rows, root, {})
    require(len(a) == expected_count and len(b) == expected_count, "SELECTED_GRAPH_COUNT")
    require(a == b, "UNEXPECTED_SELECTED_GRAPH_DELTA")
    return {"root":root, "count":len(a), "canonicalGraphSha256":sha(canonical(a)),
            "newPatchIdentities":sorted([row[0][0] for row in a if row[0] in RENAME.values()])}

def archive_candidate(cache, name, new, digest):
    files = list(cache.glob("*/" + name + "-" + new + ".crate"))
    require(len(files) == 1 and not files[0].parent.is_symlink(), "PATCH_ARCHIVE_AMBIGUOUS")
    raw = bounded(files[0], 32 << 20)
    require(sha(raw) == digest, "PATCH_ARCHIVE_CHECKSUM")
    prefix = name + "-" + new + "/"
    notices, seen, count, size, manifest = [], set(), 0, 0, None
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for member in tar:
            count += 1
            size += member.size
            require(count <= 15000 and 0 <= size <= 128 << 20, "PATCH_ARCHIVE_EXPANDED_BOUND")
            require(member.name.startswith(prefix) and not member.name.startswith("/")
                    and not re.search(r"[\x00-\x1f\x7f\\]",member.name)
                    and all(x not in (".", "..", "") for x in member.name.rstrip("/").split("/"))
                    and member.name not in seen and (member.isfile() or member.isdir()),
                    "PATCH_ARCHIVE_MEMBER")
            seen.add(member.name)
            short = member.name[len(prefix):]
            if short == "Cargo.toml" and member.isfile():
                require(0 < member.size <= 1 << 20, "PATCH_MANIFEST_BOUND")
                manifest = tomllib.loads(tar.extractfile(member).read(member.size + 1).decode("utf-8"))["package"]
            if (member.isfile() and "/" not in short and
                re.match(r"^(LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT)(?:[._-]|$)",short,re.I)):
                require(0 < member.size <= 2 << 20, "PATCH_NOTICE_BOUND")
                data = tar.extractfile(member).read(member.size + 1)
                require(len(data) == member.size, "PATCH_NOTICE_SIZE")
                notices.append({"path":short,"bytes":len(data),"sha256":sha(data)})
    require(manifest is not None and manifest.get("name")==name and manifest.get("version")==new
            and isinstance(manifest.get("license"),str) and bool(manifest["license"]), "PATCH_MANIFEST_IDENTITY")
    require(bool(notices), "PATCH_ROOT_NOTICE_MISSING")
    if name=="base-encode":
        require(any(x["path"]=="LICENSE" and x["bytes"]==1071 and x["sha256"]=="77244d72878245d467fafaf19b7d654687012f40b953ec237686288a3ad89ee6" for x in notices), "BASE_ENCODE_NOTICE_IDENTITY")
    return {"package":name,"version":new,"archiveSha256":digest,"archiveBytes":len(raw),
            "noticeCandidates":sorted(notices,key=lambda v:v["path"]),"declaredLicense":manifest["license"],"rightsApproved":False}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--old-lock", type=Path, required=True)
    p.add_argument("--new-lock", type=Path, required=True)
    p.add_argument("--metadata", type=Path)
    p.add_argument("--cache", type=Path)
    p.add_argument("--out", type=Path)
    p.add_argument("--check-lock-only", action="store_true")
    args = p.parse_args()
    old, new = (bounded(f, 1 << 20) for f in (args.old_lock,args.new_lock))
    require(len(old) == 218725 and sha(old) == BASE_LOCK, "BASE_LOCK_IDENTITY")
    a,b = verify_locks(tomllib.loads(old.decode()), tomllib.loads(new.decode()))
    if args.check_lock_only:
        require(args.metadata is None and args.cache is None and args.out is None, "AMBIGUOUS_MODE")
        print("FOUR_PATCH_LOCK_DELTA_ONLY_OK")
        return
    require(all(x is not None for x in (args.metadata,args.cache,args.out)), "RECEIPT_INPUTS_ABSENT")
    graphs = {}
    for target,(root,count) in TARGETS.items():
        docs = [json.loads(bounded(args.metadata / (side + "-" + target + ".json"), 64 << 20),
                           object_pairs_hook=unique) for side in ("old","new")]
        graphs[target] = verify_graph(*docs,a,b,root,count)
    require(set().union(*(set(g["newPatchIdentities"]) for g in graphs.values())) == set(PINS),
            "PATCH_NOT_SELECTED_ANY_TARGET")
    archives = [archive_candidate(args.cache,name,new,digest) for name,(_,new,digest) in PINS.items()]
    recipe = os.environ.get("GITHUB_SHA","")
    recipe_tree = os.environ.get("NSH_RESOLVER_EXPECTED_TREE","")
    run = os.environ.get("GITHUB_RUN_ID","")
    require(bool(re.fullmatch("[0-9a-f]{40}",recipe)) and bool(re.fullmatch("[0-9a-f]{40}",recipe_tree)) and bool(re.fullmatch("[1-9][0-9]{1,19}",run)) and os.environ.get("GITHUB_RUN_ATTEMPT")=="1", "RECEIPT_RUN_IDENTITY")
    report = {"schema":1,"recipe":recipe,"recipeTree":recipe_tree,"run":run,"attempt":1,"scope":"FOUR_PATCH_LOCK_RESOLUTION_ONLY",
              "source":SOURCE,"tree":TREE,"oldLockSha256":sha(old),"newLockSha256":sha(new),
              "oldLockRows":len(a),"newLockRows":len(b),"selectedGraphs":graphs,"sourceCandidates":archives,
              "domMigration":"NOT_REQUESTED_SEPARATE_REVIEW","build":"NOT_RUN","native":"NOT_RUN",
              "relink":"NOT_RUN","rightsApproved":False,"releaseAuthorized":False,
              "consumerDefaultChanged":False}
    with args.out.open("xb") as f:
        f.write(canonical(report) + b"\n")

if __name__ == "__main__":
    main()
