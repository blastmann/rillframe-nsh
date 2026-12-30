"""Verify exact no-build linked source/notice candidate evidence; never release authorization."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import zipfile

MANIFEST = "linux-0111-frozen-linked-source-coverage-candidates.json"
ZIP = "linux-0111-frozen-linked-source-objects.zip"
MANIFEST_SHA = "fdb8992f02c5d10f8fc90685e281f896df837fbe55a7fb30c7a21b281375f7c5"
ZIP_SHA = "5ec48ea99e92dfdc9c48fe629b918ade09f43a6fa58dfa81f67f9f373e9eadec"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def need(condition, label):
    if not condition:
        raise ValueError(label)

def validate(root, *, cli=None, material=None):
    raw = (root / MANIFEST).read_bytes()
    need(len(raw) == 78873 and sha(raw) == MANIFEST_SHA, "manifest identity")
    doc = json.loads(raw)
    need(all(doc[k] is False for k in ("linkedClosureApproved", "rightsApproved",
         "releaseAuthorized", "consumerDefaultAuthorized")) and doc["relinkStatus"] == "NOT_RUN",
         "candidate authority")
    pack = (root / ZIP).read_bytes()
    need(len(pack) == 812698 and sha(pack) == ZIP_SHA, "object archive identity")
    expected = {r["sha256"]: r["bytes"] for r in doc["objectsZip"]["objects"]}
    need(len(expected) == 30 and sum(expected.values()) == 881290, "object count")
    with zipfile.ZipFile(root / ZIP) as z:
        infos = z.infolist()
        need(len(infos) == len(expected) and {i.filename for i in infos} == set(expected), "object set")
        for i in infos:
            need(stat.S_ISREG(i.external_attr >> 16) and i.file_size == expected[i.filename],
                 "object shape")
            need(sha(z.read(i)) == i.filename, "object checksum")
    groups = doc["conservativeMultiVersionCoverage"]["groups"]
    versions = {i for g in groups for i in g["packageIds"]}
    need(len(groups) == 14 and len(versions) == 33 and
         sum(len(g["observedRlibRows"]) for g in groups) == 25 and
         all(g["versionPerRlibProven"] is False for g in groups), "conservative coverage")
    for g in groups:
        rows = g["allExactRegistryCandidates"]
        need({r["package"] + "@" + r["version"] for r in rows} == set(g["packageIds"])
             and all(r["noticeCandidates"] and r["declaredLicense"] == g["declaredLicense"] for r in rows)
             and set(g["noticeSha256Union"]) == {n["sha256"] for r in rows for n in r["noticeCandidates"]},
             "conservative notice union")
    rust = doc["rustSystemSource"]
    need(len(rust["rustSourceRows"]) == 14 and len(rust["systemCrtRows"]) == 5
         and len(rust["rustOnlyArchives"]) == 4 and sum(r["size"] for r in rust["rustOnlyArchives"]) == 770203,
         "Rust source candidates")
    for r in rust["rustOnlyArchives"]:
        need(expected[r["sha256"]] == r["size"] and all(expected[n["sha256"]] == n["size"]
             for n in r["noticeCandidates"]), "Rust archive and notice objects")
    if material is not None:
        b = material.read_bytes()
        need(sha(b) == doc["actualMaterialSha256"], "actual material identity")
        target = json.loads(b)["targets"]["x86_64-unknown-linux-gnu"]
        observed = {r["identity"]:r for r in target["linkedMaterialObservations"]["files"]}
        need(all(observed[r["observed"]["identity"]] == r["observed"] for r in rust["rustSourceRows"])
             and all(observed[r["identity"]] == r for r in rust["systemCrtRows"]), "actual sysroot/CRT rows")
        graph = {r["package"] + "@" + r["version"]:r for r in target["declaredNormalBuildGraph"]}
        need(all(graph[r["package"] + "@" + r["version"]] == r
             for g in groups for r in g["allExactRegistryCandidates"]), "actual registry candidates")
    if cli is not None:
        b = cli.read_bytes()
        need(len(b) == doc["actualCliBytes"] and sha(b) == doc["actualCliSha256"], "actual CLI identity")
        e = doc["embedded"]
        for r in [e["font"], e["emoji"], *e["llrtAssets"]]:
            positions = r["exactFullByteFileOffsets"]
            need(len(positions) == r["occurrences"] and len(set(positions)) == len(positions),
                 "embedded count")
            need(all(0 <= p <= len(b) - r["bytes"] and sha(b[p:p+r["bytes"]]) == r["sha256"]
                     for p in positions), "embedded actual byte match")
            example = b[positions[0]:positions[0]+r["bytes"]]
            need(b.count(example) == len(positions), "embedded complete match count")
    return doc

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cli", type=Path)
    p.add_argument("--material", type=Path)
    args = p.parse_args()
    validate(Path(__file__).resolve().parent, cli=args.cli, material=args.material)
    print("LINUX_LINKED_SOURCE_CANDIDATES_MATCH_RELEASE_BLOCKED")

if __name__ == "__main__":
    main()
