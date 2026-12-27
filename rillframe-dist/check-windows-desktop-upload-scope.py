"""Verification only: binds future approved upload scope; cannot upload or attest."""
import argparse
from io import BytesIO
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import zipfile

HERE = Path(__file__).resolve().parent
M = runpy.run_path(str(HERE / "build-windows-desktop-release.py"))
ENVIRONMENT = "windows-desktop-artifact-approval"
HEX = re.compile(r"[0-9a-f]{64}\Z")
OUT_NAMES = {M["ARCHIVE"], M["ARCHIVE"] + ".sha256", M["BOM"], M["RECEIPT"]}
MAX_PAYLOAD = 96 << 20


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha_pin(value):
    require(isinstance(value, str) and HEX.fullmatch(value), "Expected exact SHA-256 commitment")
    return value


def approval(identity, policy_sha, dll_sha):
    # This authorizes a specific input and binary, never a tag/Release. The
    # signed output receipt later identifies the precise resulting ZIP bytes.
    return {"schemaVersion": 1, "purpose": "windows-desktop-artifact-egress-only",
            "repository": M["REPOSITORY"], "workflowPath": M["WORKFLOW"],
            "recipeHeadSha": identity["recipeHeadSha"], "sourceRevision": M["SOURCE"],
            "sourceTree": M["TREE"], "cargoLockSha256": M["LOCK"],
            "reviewPolicySha256": sha_pin(policy_sha), "engineDllSha256": sha_pin(dll_sha),
            "expectedOutputArtifact": "nsh-windows-x64-desktop-v1-d3d11-release-input",
            "environment": ENVIRONMENT}


def checked_policy(recipe, expected):
    f = HERE / "windows-desktop-release-policy.json"
    require(f.is_file() and not f.is_symlink() and 0 < f.stat().st_size <= 2 << 20,
            "Reviewed policy is absent or invalid; egress denied")
    raw = f.read_bytes()
    stored = subprocess.check_output(["git", "show", f"{recipe}:rillframe-dist/{f.name}"], cwd=M["REPO"])
    require(raw == stored and M["sha"](raw) == sha_pin(expected), "Reviewed policy commitment mismatch")
    parsed = M["read_json"](raw)
    require(parsed.get("completeThirdPartyNoticeBundle") is True and parsed.get("sourceReviewed") is True,
            "Reviewed policy does not permit complete closure")
    return raw


def scope(identity, raw_policy, dll_sha, commitment):
    expected = approval(identity, M["sha"](raw_policy), dll_sha)
    require(M["sha"](M["json_bytes"](expected)) == sha_pin(commitment), "Wrong immutable upload approval commitment")
    return expected


def gh_read(path):
    raw = subprocess.check_output(["gh", "api", "--method", "GET", f"repos/{M['REPOSITORY']}/{path}"],
                                  stderr=subprocess.PIPE, timeout=15)
    return M["read_json"](raw)


def environment_ok(get=gh_read):
    route = f"environments/{ENVIRONMENT}"
    env, branches = get(route), get(route + "/deployment-branch-policies")
    require(env.get("name") == ENVIRONMENT and env.get("deployment_branch_policy") ==
            {"protected_branches": False, "custom_branch_policies": True}, "Protected upload environment absent")
    reviewers = [rule for rule in env.get("protection_rules", []) if rule.get("type") == "required_reviewers"]
    require(len(reviewers) == 1 and reviewers[0].get("prevent_self_review") is True and reviewers[0].get("reviewers"),
            "Independent reviewers/self-review restriction required")
    rules = branches.get("branch_policies", [])
    require(branches.get("total_count") == len(rules) == 1 and
            (rules[0].get("type"), rules[0].get("name")) == ("branch", "main"), "Only main may reach artifact approval")


def unused_scope(identity, get=gh_read):
    # Single permitted egress attempt per reviewed recipe, not per actor/input
    # field. A partial attestation/upload must be investigated before any new
    # reviewed recipe can proceed. Workflow concurrency serializes these reads.
    workflow_id = M["WORKFLOW"].split("/")[-1]
    prior = get(f"actions/workflows/{workflow_id}/runs?branch=main&event=workflow_dispatch&head_sha={identity['recipeHeadSha']}&per_page=100")
    runs = prior.get("workflow_runs", [])
    require(prior.get("total_count") == len(runs) and
            any(r.get("id") == identity["runId"] for r in runs), "Cannot prove unconsumed exact workflow history")
    restricted = {"Attest exact engine ZIP and its authenticated receipt",
                  "Upload stable Windows desktop release input"}
    for run in runs:
        rid = run.get("id")
        require(type(rid) is int and rid > 0 and run.get("head_sha") == identity["recipeHeadSha"],
                "Unexpected prior run identity")
        if rid == identity["runId"]:
            continue
        require(run.get("status") == "completed", "Concurrent invocation of this approved recipe")
        attempts = get(f"actions/runs/{rid}/jobs?filter=all&per_page=100")
        jobs = attempts.get("jobs", [])
        require(attempts.get("total_count") == len(jobs), "Partial prior job history; do not repeat")
        for job in jobs:
            for step in job.get("steps", []):
                require(not (step.get("name") in restricted and step.get("status") not in {"queued", "pending"}
                             and step.get("conclusion") != "skipped"),
                        "This reviewed recipe already attempted artifact egress")
        artifacts = get(f"actions/runs/{rid}/artifacts?per_page=1")
        require(artifacts.get("total_count") == 0, "This reviewed recipe already has an artifact")

def verify_input(directory, identity, raw_policy, reviewed_scope, *, release_source=None, expected_exports=None):
    require({p.name for p in directory.iterdir()} == OUT_NAMES, "Unexpected stable upload files")
    names = OUT_NAMES
    ext = {name: M["trusted_file"](directory, name, MAX_PAYLOAD if name == M["ARCHIVE"] else 2 << 20)
           for name in names}
    exact = {**identity, "reviewPolicySha256": reviewed_scope["reviewPolicySha256"]}
    archive, bom, receipt, checksum = (
        ext[M["ARCHIVE"]], ext[M["BOM"]], ext[M["RECEIPT"]], ext[M["ARCHIVE"] + ".sha256"])
    require(checksum == f"{M['sha'](archive)}  {M['ARCHIVE']}\n".encode("ascii"), "Wrong archive checksum record")
    claims = M["read_json"](receipt)
    expected_receipt = {"schemaVersion": 1, "purpose": M["PURPOSE"], "publishEligible": False, **exact,
                        "files": {n: M["file_entry"](v) for n, v in ext.items() if n != M["RECEIPT"]}}
    require(claims == expected_receipt and claims.get("publishEligible") is False and
            all(type(claims.get(f)) is int for f in ("schemaVersion", "runId", "runAttempt")), "Wrong receipt or content commitments")
    policy = M["read_json"](raw_policy)
    with zipfile.ZipFile(BytesIO(archive)) as z:
        rows = z.infolist()
        allowed = {*policy["staticMembers"], M["BOM"], M["DLL"], "provenance.json"}
        require(len(rows) == len(allowed) and {i.filename for i in rows} == allowed and
                sum(i.file_size for i in rows) <= MAX_PAYLOAD, "Wrong ZIP closure")
        for i in rows:
            limit = 64 << 20 if i.filename == M["DLL"] else 2 << 20 if i.filename in {M["BOM"], "provenance.json"} else 512 << 10
            require(i.orig_filename == i.filename and not i.is_dir() and 0 < i.file_size <= limit and
                    (i.flag_bits & 1) == 0 and stat.S_IFMT(i.external_attr >> 16) in {stat.S_IFREG, 0} and
                    i.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}, "Invalid ZIP member")
        inside = {i.filename: z.read(i) for i in rows}
    manifest = M["read_json"](inside.pop("provenance.json"))
    expected_manifest = {"schemaVersion": 1, "purpose": M["PURPOSE"], "provenance": exact,
                         "target": M["TARGET"], "abiMajor": 1, "features": M["FEATURES"], "bomSha256": M["sha"](bom),
                         "files": {n: M["file_entry"](v) for n, v in inside.items()}}
    require(manifest == expected_manifest and type(manifest.get("schemaVersion")) is int and
            type(manifest.get("abiMajor")) is int and all(type(manifest["provenance"].get(f)) is int for f in ("runId", "runAttempt")),
            "Wrong manifest or ZIP member commitments")
    require(inside.pop(M["BOM"]) == bom, "Internal and external BOM differ")
    dll = inside.pop(M["DLL"])
    require(M["sha"](dll) == reviewed_scope["engineDllSha256"], "Engine DLL has drifted from approved byte pin")
    M["PATHS"]["require_no_private_paths"](dll)
    inspect = runpy.run_path(str(HERE / "windows-desktop-pe.py"))["inspect"]
    pe = inspect(dll) if expected_exports is None else inspect(dll, expected_exports=expected_exports)
    bom_object = M["read_json"](bom)
    M["reviewed_legal"](policy, bom_object, bom, inside, set(bom_object["packages"]),
                         release_source=release_source)
    return {"archiveSha256": M["sha"](archive), "receiptSha256": M["sha"](receipt), "dllSha256": pe["sha256"]}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("phase", choices=["preflight", "verify"])
    cli.add_argument("--directory", type=Path)
    subjects = cli.add_mutually_exclusive_group()
    subjects.add_argument("--emit-subjects", type=Path)
    subjects.add_argument("--compare-subjects", type=Path)
    args = cli.parse_args()
    identity = M["hosted_identity"]()
    policy = checked_policy(identity["recipeHeadSha"], os.environ.get("NSH_APPROVED_POLICY_SHA256", ""))
    key = scope(identity, policy, os.environ.get("NSH_APPROVED_DLL_SHA256", ""),
                os.environ.get("NSH_APPROVED_EGRESS_SHA256", ""))
    environment_ok()
    unused_scope(identity)
    if args.phase == "verify":
        if not args.directory:
            cli.error("--directory required for verify")
        checked = verify_input(args.directory, identity, policy, key)
        subjects_data = (
            f'{checked["archiveSha256"]}  {M["ARCHIVE"]}\n'
            f'{checked["receiptSha256"]}  {M["RECEIPT"]}\n'
        ).encode("ascii")
        if args.emit_subjects:
            with args.emit_subjects.open("xb") as dest:
                dest.write(subjects_data)
        if args.compare_subjects:
            require(not args.compare_subjects.is_symlink() and args.compare_subjects.read_bytes() == subjects_data,
                    "Current upload bytes differ from attested subjects")
        print(M["json_bytes"](checked).decode("ascii"), end="")
    else:
        print("Exact upload policy, invocation and visible environment protections verified; no upload attempted")


if __name__ == "__main__":
    main()
