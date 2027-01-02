"""Dormant Windows 0.11.1 package intake shape checks.

This module does not read files, authenticate Actions, package or publish.
Even a perfectly shaped declaration has no production authority. A future
independent hosted verifier must validate actual retained bytes and receipts.
"""
from dataclasses import dataclass
import re

HASH = re.compile("[0-9a-f]{64}")
GIT = re.compile("[0-9a-f]{40}")
TARGET = "x86_64-pc-windows-msvc"
PRODUCT = "nsh-windows-desktop-0.11.1-candidate"
# Existing public workflow's actual same-job observation artifact contracts.
SAME_JOB = {
    "layout": ("nsh-windows-0111-standard-native-layout-only", ("native-layout.json",)),
    "source_first": ("nsh-windows-0111-standard-source-first-only", ("standard-source-first.json",)),
    "producer": ("nsh-windows-0111-producer-observation-only", (
        "producer-evidence.json", "cargo-review.json", "workspace-asset-candidates.json", "SHA256SUMS")),
    "source_native": ("nsh-windows-0111-standard-native-source-only", (
        "standard-user-native-plan.json", "standard-user-source-evidence.json")),
    "foreign_native": ("nsh-windows-0111-standard-native-foreign-only", (
        "summary.json", "test-desktop-embed.json", "test-desktop-host-r2.json", "test-desktop-host-r3.json")),
}
# Separate later review classes; these need not run in the original producer job
# but a real verifier must bind their raw subject to the same candidate.
OPTIONAL_SAME_JOB_FILES = {"source_first": {"source-first-git-core-observation.json"}}
PRODUCT_SAME_JOB = {**SAME_JOB, "producer": ("nsh-windows-0111-product-replay-observation-only",
    ("producer-evidence.json","cargo-review.json","workspace-asset-candidates.json","SHA256SUMS",
     "product-fullpath-replay.json","product-replay-structural-review.json","standard-source-first.json",
     "product-layout.json","product-layout-step.json"))}

def same_job_contract(same):
    producer=same.get("producer") if type(same) is dict else None
    if type(producer) is dict and producer.get("artifact")==PRODUCT_SAME_JOB["producer"][0]:
        return PRODUCT_SAME_JOB
    return SAME_JOB
LATER = {"linked_source_closure", "notices_rights", "runtime_redistribution",
         "clean_relink", "immutable_candidate_retention"}
IDENTITY = {"sourceCommit", "sourceTree", "recipeCommit", "recipeTree",
            "runId", "attempt", "jobId", "target", "lockSha256",
            "toolchainSha256", "featuresSha256", "profileSha256", "linkFlagsSha256",
            "dllSha256", "cliSha256"}
DIGEST_FIELDS = {"rawTransportSha256", "policySha256", "bomSha256", "sourceClosureSha256"}

@dataclass(frozen=True)
class Intake:
    state: str
    reasons: tuple[str, ...]
    production_authority: bool = False
    may_package: bool = False
    may_release: bool = False
    may_update_consumer: bool = False

def reject(reason):
    return Intake("DENIED", (reason,))

def fields(value, names):
    return type(value) is dict and set(value) == set(names)

def digest(value):
    return type(value) is str and HASH.fullmatch(value) is not None

def git_id(value):
    return type(value) is str and GIT.fullmatch(value) is not None

def positive(value):
    return type(value) is int and 0 < value < 2**63

def identity_ok(value):
    if not fields(value, IDENTITY):
        return False
    return (all(git_id(value[k]) for k in ("sourceCommit", "sourceTree", "recipeCommit", "recipeTree"))
            and all(positive(value[k]) for k in ("runId", "attempt", "jobId"))
            and value["attempt"] == 1 and value["target"] == TARGET
            and all(digest(value[k]) for k in IDENTITY if k.endswith("Sha256")))

def file_record(record):
    return (fields(record, ("bytes", "sha256")) and positive(record["bytes"])
            and record["bytes"] <= 1 << 34 and digest(record["sha256"]))

def inspect_intake(declaration, expected_identity):
    """Compare declaration to separately supplied expected identity; shape only.

    expected_identity must eventually come from a trusted official reader.
    Supplying it (or matching hashes or fabricated PASS strings) cannot grant
    authority. No package/write/runtime operation is available in this module.
    """
    if not identity_ok(expected_identity):
        return reject("EXPECTED_IDENTITY_MISSING_OR_INVALID")
    if not fields(declaration, ("schema", "product", "identity", "rawCandidate", "sameJob", "later", "inputs")):
        return reject("UNKNOWN_OR_MISSING_DECLARATION")
    if type(declaration["schema"]) is not int or declaration["schema"] != 1 or declaration["product"] != PRODUCT:
        return reject("SCHEMA_OR_PRODUCT")
    candidate = declaration["identity"]
    if not identity_ok(candidate) or candidate != expected_identity:
        return reject("CANDIDATE_IDENTITY_MISMATCH")
    raw = declaration["rawCandidate"]
    if not fields(raw, ("artifactId", "files")) or not positive(raw["artifactId"]):
        return reject("RAW_CANDIDATE_MISSING")
    if not fields(raw["files"], ("engineDll", "sameSourceCli")) or not all(file_record(r) for r in raw["files"].values()):
        return reject("RAW_DISTINCT_BINARY_RECORDS_REQUIRED")
    if (raw["files"]["engineDll"]["sha256"] != candidate["dllSha256"]
        or raw["files"]["sameSourceCli"]["sha256"] != candidate["cliSha256"]
        or candidate["dllSha256"] == candidate["cliSha256"]):
        return reject("RAW_SUBJECT_HASH_MISMATCH")
    same = declaration["sameJob"]
    if not fields(same, SAME_JOB):
        return reject("SAME_JOB_EVIDENCE_INCOMPLETE")
    used = {raw["artifactId"]}
    for role, (name, required_files) in same_job_contract(same).items():
        row = same[role]
        if not fields(row, ("artifact", "artifactId", "identity", "files")):
            return reject("SAME_JOB_RECEIPT_FIELDS")
        if row["artifact"] != name or not positive(row["artifactId"]) or row["artifactId"] in used:
            return reject("SAME_JOB_ARTIFACT_IDENTITY")
        used.add(row["artifactId"])
        if not identity_ok(row["identity"]) or row["identity"] != candidate:
            return reject("CROSS_CANDIDATE_OR_RUN_RECEIPT")
        if (type(row["files"]) is not dict or not set(required_files) <= set(row["files"])
            or not set(row["files"]) <= set(required_files) | OPTIONAL_SAME_JOB_FILES.get(role, set())
            or not all(file_record(r) for r in row["files"].values())):
            return reject("SAME_JOB_RECEIPT_FILE_INCOMPLETE")
    later = declaration["later"]
    if not fields(later, LATER):
        return reject("LATER_REVIEW_INCOMPLETE")
    for row in later.values():
        if not fields(row, ("identity", "proofRecipeCommit", "proofRunId", "receipt")):
            return reject("LATER_REVIEW_FIELDS")
        if not identity_ok(row["identity"]) or row["identity"] != candidate:
            return reject("LATER_REVIEW_SUBJECT_MISMATCH")
        if not git_id(row["proofRecipeCommit"]) or not positive(row["proofRunId"]) or not file_record(row["receipt"]):
            return reject("LATER_REVIEW_PROVENANCE_INCOMPLETE")
    if not fields(declaration["inputs"], DIGEST_FIELDS) or not all(digest(x) for x in declaration["inputs"].values()):
        return reject("PACKAGE_INPUT_COMMITMENTS_INCOMPLETE")
    # This is intentionally not a permission, verifier or release switch.
    return Intake("SHAPE_VALID_NOT_ADMITTED", ("OFFICIAL_PROOF_VERIFIER_NOT_IMPLEMENTED",
        "RETAINED_BINARY_AND_RECEIPT_BYTES_NOT_VERIFIED", "RIGHTS_RELINK_AND_PACKAGING_REVIEW_REQUIRED"))
