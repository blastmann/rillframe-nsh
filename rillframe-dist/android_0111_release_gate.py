#!/usr/bin/env python3
"""Independent Android/CLI 0.11.1 intake; no publishing, tag or default operations."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import zipfile

REPO = "blastmann/rillframe-nsh"
TAG = "nsh-android-v0.11.1-r1"  # Proposed independent namespace, not reserved.
RECIPE = "8fc0559353ab37abfd9d658bf4da084c2a85138a"
TREE = "f427b7ee8bd4d70e7eb3d163406b3885cdc78423"
RUN = 52673869493
UPSTREAM = "9b9260cd8ce04e797729e424c6188f79715bce85"
UPSTREAM_TREE = "e496987694122c944f96afd6172b954a14aa07db"
LOCK = "b1654ecddebcfddec14f23cce0442e708479602df4f28f6cbdbdf417a68e9cb0"
NATIVE_RECEIPT = "b7b234336ace127aafd30e7340b8100f817ba5ff479053f799bfc4f047b72453"
ARTS = {
    "android": (18210143284, "candidate-0.11.1-android-1", 75583236, "98b6239ed348fb2bf6c53c525c554018aeb1be9b8fbb465afdc2ef621f8b5f40"),
    "cli": (18209062158, "candidate-0.11.1-linux-cli-1", 44686287, "ea0485f6730905ee108796c9dc5d8a5722ffbc0d70c6567e3dca1369981ba9d3"),
}
MEMBERS = {
    "android": {"android/LICENSE-APACHE": 10297, "android/candidate.json": 16024, "android/nsh.aar": 75720874},
    "cli": {"cli/LICENSE-APACHE": 10297, "cli/receipt.json": 660, "cli/nsh": 146509416},
}
PINS = {
    "android/candidate.json": "161dc709e4aa880d045965722a4428a01cd4d400cf6867dab18ad06e1fd607b4",
    "android/nsh.aar": "5313d6f41330bb9a7ab06ae71739fec860602ae07a2941bc72b9123846803b7e",
    "cli/receipt.json": "9821aeeba9651c44b269d137bb4f19c564937234aa1c99facdc1b53dd65477a4",
    "cli/nsh": "2dbee6b6378af849f93d63262dfb25f8bde29fbdb7dc17dc98ca21991b7a50cd",
}
LICENSE = "ec75427ad955e3c740f22e7dc3f6db6fc5b2cc1d9135c2af91cece8dd47a2d38"
KOTLIN = "1bcc74e8ce84e2c25eaafde10f1248349cce3062b6e36978cbeec610db1e930a"
TARGETS = {"android:arm64-v8a", "android:armeabi-v7a", "android:x86_64", "linux-cli:x86_64"}
EVIDENCE = {"source-inventory.json", "graph.json", "bom.json", "notice-manifest.json", "rebuild.md"}


def need(ok, label):
    if not ok:
        raise ValueError(label)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value, "duplicate JSON key")
        value[key] = item
    return value


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs)


def full_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def read_file(path, size_limit, expected=None):
    path = Path(path)
    need(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= size_limit, "missing or oversized input")
    with path.open("rb") as stream:
        raw = stream.read(size_limit + 1)
    need(len(raw) <= size_limit and (expected is None or digest(raw) == expected), "input digest mismatch")
    return raw


def check_artifact_meta(kind, meta):
    aid, name, n, sha = ARTS[kind]
    run = meta.get("workflow_run", {})
    need((meta.get("id"), meta.get("name"), meta.get("size_in_bytes"), meta.get("digest"), meta.get("expired")) ==
         (aid, name, n, "sha256:" + sha, False) and run.get("id") == RUN and run.get("head_sha") == RECIPE,
         "wrong artifact metadata")


def check_run(meta):
    need((meta.get("id"), meta.get("head_sha"), meta.get("run_attempt"), meta.get("conclusion"), meta.get("event"), meta.get("path")) ==
         (RUN, RECIPE, 1, "success", "push", ".github/workflows/nsh-0111-candidate.yml"), "wrong producer run")


def wrapper(raw, kind):
    _, _, n, sha = ARTS[kind]
    need(len(raw) == n and digest(raw) == sha, "wrong archive identity")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        names = [i.filename for i in infos]
        need(len(names) == len(set(names)) == len({n.casefold() for n in names}) and set(names) == set(MEMBERS[kind]), "wrapper inventory mismatch")
        for i in infos:
            path = PurePosixPath(i.filename)
            need(not i.is_dir() and not path.is_absolute() and ".." not in path.parts and "\\" not in i.orig_filename and
                 not stat.S_ISLNK(i.external_attr >> 16) and i.file_size == MEMBERS[kind][i.filename], "wrapper member mismatch")
        result = {n: archive.read(n) for n in names}
    for name, data in result.items():
        need(digest(data) == (LICENSE if name.endswith("LICENSE-APACHE") else PINS[name]), "wrapper member digest mismatch")
    return result


def candidate_receipt(info):
    need((info.get("repository"), info.get("tag"), info.get("commit"), info.get("tree"), info.get("cargoLockSha256"),
          info.get("recipe"), info.get("run"), info.get("attempt"), info.get("candidateOnly"), info.get("licenseSha256")) ==
         ("longbridge/nsh", "v0.11.1", UPSTREAM, UPSTREAM_TREE, LOCK, RECIPE, str(RUN), "1", True, LICENSE), "candidate receipt mismatch")


def verify_candidates(android, cli, native):
    a, c = wrapper(android, "android"), wrapper(cli, "cli")
    ar, cr = parse(a["android/candidate.json"]), parse(c["cli/receipt.json"])
    candidate_receipt(ar); candidate_receipt(cr)
    need(ar.get("aarSha256") == PINS["android/nsh.aar"] and ar.get("minSdk") == 28 and
         ar.get("abis") == ["arm64-v8a", "armeabi-v7a", "x86_64"] and ar.get("externalKotlinStdlib") == {"version": "2.1.20", "sha256": KOTLIN} and
         "packaged-lifecycle-jvm" in ar.get("checks", []) and "com/longbridge/nsh/ViewLifetime.class" in ar.get("classes", []), "Android candidate contract")
    need(cr.get("cliSha256") == PINS["cli/nsh"] and cr.get("target") == "linux" and cr.get("cliVersion") == "nsh 0.11.1 (9b9260c)", "CLI candidate contract")
    need(digest(native) == NATIVE_RECEIPT, "native receipt digest mismatch")
    nr = parse(native)
    fixture = nr["fixture"]
    need(nr["producer"]["recipe"] == RECIPE and nr["producer"]["androidArtifact"]["aarSha256"] == PINS["android/nsh.aar"] and
         nr["producer"]["linuxCliArtifact"]["exeSha256"] == PINS["cli/nsh"] and fixture["run"] == 52678325049 and fixture["result"] == "PASS" and
         len(fixture["observedOrderedCases"]) == 7 and fixture["teardown"]["forcedKillCount"] == 0 and fixture["teardown"]["portsEmpty"] is True,
         "native candidate binding")
    return {"tagProposal": TAG, "producer": RECIPE, "candidateInputStatus": "PASS", "nativeFixtureStatus": "PASS", "releaseStatus": "BLOCKED", "publishAuthorized": False}


def material_id(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+:/@-]{0,191}", value) is not None and ".." not in value


def material_map(rows):
    need(isinstance(rows, list) and 0 < len(rows) <= 20000, "material inventory bound")
    result = {}
    for row in rows:
        key = row.get("id")
        need(material_id(key) and key not in result, "invalid duplicate material")
        result[key] = row
    return result


def verify_material_objects(directory, expected):
    need(directory.is_dir() and not directory.is_symlink(), "missing material objects")
    rows = list(directory.iterdir())
    need(len(rows) <= 40000 and {p.name for p in rows} == expected, "source/notice object inventory mismatch")
    total = 0
    for path in rows:
        need(path.is_file() and not path.is_symlink() and full_digest(path.name), "invalid material object")
        size = path.stat().st_size
        total += size
        need(0 < size <= 256 << 20 and total <= 2 << 30, "material object byte cap")
        with path.open("rb") as stream:
            need(hashlib.file_digest(stream, "sha256").hexdigest() == path.name, "material object digest mismatch")
    return expected


def verify_review_evidence(review_raw, reviewed_sha, files, *, verify_objects):
    """An external independent exact review is required; this is not a license decision."""
    need(full_digest(reviewed_sha) and digest(review_raw) == reviewed_sha and set(files) == EVIDENCE, "exact reviewed evidence required")
    review = parse(review_raw)
    need(set(review) == {"schema", "scope", "recipe", "tree", "producerRun", "nativeReceiptSha256", "evidenceSha256", "independentReview"} and
         review["schema"] == 1 and review["scope"] == "android-cli-release-evidence-only" and review["recipe"] == RECIPE and review["tree"] == TREE and
         review["producerRun"] == RUN and review["nativeReceiptSha256"] == NATIVE_RECEIPT and review["independentReview"] == "GO" and
         review["evidenceSha256"] == {key: digest(val) for key, val in files.items()}, "review identity mismatch")
    src = material_map(parse(files["source-inventory.json"]))
    graph = parse(files["graph.json"])
    need(set(graph) == TARGETS, "exact four graph targets")
    used = set()
    for target, row in graph.items():
        need(isinstance(row,list) and row and len(row) == len(set(row)) and set(row) <= set(src), "incomplete graph target")
        used.update(row)
    bom = material_map(parse(files["bom.json"]))
    notices = material_map(parse(files["notice-manifest.json"]))
    need(used == set(src) == set(bom) == set(notices), "graph/source/BOM/notice coverage mismatch")
    for key in src:
        need(set(src[key]) == {"id", "sourceSha256"} and full_digest(src[key]["sourceSha256"]), "unverified source material")
        need(set(bom[key]) == {"id", "sourceSha256", "licenseId"} and bom[key]["sourceSha256"] == src[key]["sourceSha256"] and
             isinstance(bom[key]["licenseId"], str) and bom[key]["licenseId"].strip() and bom[key]["licenseId"] not in {"UNKNOWN", "NOASSERTION", "UNRESOLVED"}, "unresolved BOM material")
        need(set(notices[key]) == {"id", "noticeSha256"} and full_digest(notices[key]["noticeSha256"]), "unverified notice material")
    need(len(files["rebuild.md"].strip()) >= 100, "missing rebuild instructions")
    expected_objects = {row["sourceSha256"] for row in src.values()} | {row["noticeSha256"] for row in notices.values()}
    need(verify_objects(expected_objects) == expected_objects, "source/notice actual object proof missing")
    # This validates coverage structure and reviewed digests only. Actual linked
    # source bytes, corresponding source, redistribution rights and origin must
    # be independently checked before the review digest is approved.
    return {"reviewedCoverage": "PASS", "materials": len(src), "targets": sorted(graph), "publishAuthorized": False}


def verify_candidate_attestation(path, *, runner=subprocess.run):
    """Verify origin of exact candidate ZIP; not retrospective packaging authority."""
    cmd = ["gh", "attestation", "verify", str(path), "--repo", REPO,
           "--signer-workflow", REPO + "/.github/workflows/nsh-0111-candidate.yml",
           "--signer-digest", RECIPE, "--source-digest", RECIPE,
           "--source-ref", "refs/heads/codex/nsh-0.11.1-clean-candidate",
           "--deny-self-hosted-runners", "--predicate-type", "https://slsa.dev/provenance/v1", "--format", "json"]
    result = runner(cmd, capture_output=True, timeout=60, check=False)
    need(result.returncode == 0 and 0 < len(result.stdout) <= 2 << 20, "candidate origin attestation missing or invalid")
    decoded = parse(result.stdout)
    need(isinstance(decoded, list) and bool(decoded), "empty candidate origin attestation")
    return "PASS"

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--android", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--native-receipt", type=Path, required=True)
    parser.add_argument("--offline-candidate-only", action="store_true", help="verify exact bytes only; never release clearance")
    parser.add_argument("--review-directory", type=Path)
    parser.add_argument("--review-sha")
    parser.add_argument("--require-attestation", action="store_true", help="verify exact producer origin; no publishing")
    args = parser.parse_args()
    if not args.offline_candidate_only:
        for kind, (aid, *_rest) in ARTS.items():
            check_artifact_meta(kind, parse(subprocess.check_output(["gh", "api", f"repos/{REPO}/actions/artifacts/{aid}"])))
        check_run(parse(subprocess.check_output(["gh", "api", f"repos/{REPO}/actions/runs/{RUN}"])))
    result = verify_candidates(read_file(args.android, ARTS["android"][2]), read_file(args.cli, ARTS["cli"][2]), read_file(args.native_receipt, 1 << 20))
    if args.review_directory is not None and args.review_sha is not None:
        d = args.review_directory
        need(d.is_dir() and not d.is_symlink() and {x.name for x in d.iterdir()} == EVIDENCE | {"review.json", "materials"}, "exact evidence directory required")
        result.update(verify_review_evidence(read_file(d / "review.json", 1 << 20), args.review_sha,
                                            {n: read_file(d / n, 16 << 20) for n in EVIDENCE},
                                            verify_objects=lambda expected: verify_material_objects(d / "materials", expected)))
    elif args.review_directory is not None or args.review_sha is not None:
        raise ValueError("review directory and independent digest required together")
    # No old artifact attestation is available, and a structural receipt is not
    # permission to publish. A separately reviewed official package workflow
    # must perform the actual artifact attestation and verify signer, digest and
    # source identity; this preflight intentionally never promotes a release.
    attestation = 'NOT_RUN'
    if args.require_attestation:
        need(not args.offline_candidate_only, 'attestation requires actual producer verification')
        verify_candidate_attestation(args.android); verify_candidate_attestation(args.cli)
        attestation = 'PASS'
    result.update(attestationStatus=attestation, blocker="OFFICIAL_ATTESTED_PACKAGE_AND_INDEPENDENT_REDISTRIBUTION_GATE", publishAuthorized=False)
    print(json.dumps(result, sort_keys=True))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
