"""Read-only independent review of the actual 52033257906 quarantine pair.

Use the original official Actions transport bytes, never a re-zipped receipt.
No build, payload acquisition, file extraction, release or adoption operation.
"""
import json
import re
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
LANE = runpy.run_path(str(HERE / "windows-desktop-candidate-quarantine-lane.py"))
need, exact, sha = (LANE[k] for k in ("need", "exact", "sha"))
REPO, WORKFLOW = LANE["REPO"], LANE["WORKFLOW"]
RUN, JOB = 52033257906, 160884537878
RECIPE = "cf13aadbd9488b6e47c10ba35358c20e22e056ba"
SOURCE = "a8ebc845274f0780a5138e8e693568ec8ee54648"
TREE = "49ce52c51225badedced905e53923f578915b071"
LOCK = "1c2566cf97a4ee28fde21e17cc8461d9d18a587c6f323d21852e2f507f884042"
GRAPH = "71dbaaefab205e1ff615c4cb4cb48c7d4b75ff8b76eebc35464524810d087b2e"
IDENTITY = dict(repository=REPO, workflowPath=WORKFLOW, sourceRef="refs/heads/main",
                runId=RUN, runAttempt=1, recipeHeadSha=RECIPE, sourceRevision=SOURCE,
                sourceTree=TREE, cargoLockSha256=LOCK)
PINS = tuple(dict(run=RUN, head=RECIPE, branch="main", event="workflow_dispatch", workflow=WORKFLOW, **p)
             for p in (
    dict(role="link", artifact=17945669885, name="nsh-windows-desktop-link-review-only",
         zipBytes=7451, zipSha="2c387c34e6d75b0335faf90657d6ae3961d21d9c9a8f868513334a3f55704903",
         expires="2027-01-03T01:04:36Z", member="link-review-only.json", innerBytes=32844,
         innerSha="a7c18d74ae6d991194720f212393df8f0b86a67558ec439ca8fe8a63bdccd511"),
    dict(role="quarantine", artifact=17946261488, name="nsh-windows-desktop-candidate-quarantine-review-only",
         zipBytes=1550, zipSha="fc63c3b699c0e4292ff0fb86a5d89a601d6805f9a2a327e03e1477d8363a85d3",
         expires="2027-01-03T01:04:37Z", member="candidate-quarantine-review-only.json", innerBytes=3180,
         innerSha="6b01fbebd71e6006c03a173120ea6a9d340f55a0a179d6a8c30da3ff82134f1c"),
))
STEPS = {
    3: "Validate candidate quarantine mode",
    4: "Regenerate exact plan from three fixed prior sanitized receipts (no raw payload)",
    7: "Review link witness parser fixtures",
    8: "Review explicit prelink parser fixtures",
    9: "Build native Windows DLL and inspect release evidence",
    10: "Upload only sanitized linked review metadata",
    11: "Upload only exact sanitized candidate quarantine receipt",
}


def verify_job(job):
    exact(job, dict(id=JOB, run_id=RUN, run_attempt=1, head_sha=RECIPE,
                    name="windows-desktop-release-build", status="completed",
                    conclusion="success", labels=["windows-2025"], runner_group_name="GitHub Actions"))
    rows = job.get("steps")
    need(type(rows) is list and 0 < len(rows) <= 64, "Job step list")
    by_number = {}
    for step in rows:
        number = step.get("number")
        need(type(number) is int and number not in by_number, "Ambiguous job step")
        by_number[number] = step
    for number, name in STEPS.items():
        exact(by_number.get(number), dict(name=name, status="completed", conclusion="success"))


def check_receipts(link, quarantine):
    """Semantic cross-check only. Successful result is not byte authentication."""
    negatives = dict.fromkeys(LANE["NEGATIVE"], False)
    exact(link, dict(**IDENTITY, schemaVersion=1, purpose="windows-desktop-actual-link-review-metadata-only",
                     cargoGraphSha256=GRAPH, unboundCargoEvents=0, outsideGraphCompilerArtifactPackageCount=0,
                     **dict.fromkeys(("actualLinkClosureVerified", "linkedBomVerified",
                     "completeToolchainIdentityVerified", "noticePolicyApproved", "publishEligible",
                     "releaseAuthorized", "binaryIncluded", "rawCargoEventsIncluded", "rawMapIncluded",
                     "archiveBasenameProvesExactLinkerInputIdentity", "cargoGraphIsLinkMembership",
                     "fatLtoPerCrateMembershipComplete"), False)))
    exact(quarantine, dict(**IDENTITY, schemaVersion=2, purpose="hosted-candidate-quarantine-review-metadata-only",
                           reviewedPlanSha256=LANE["PLAN_SHA"], graphPackageCount=443,
                           registryArchiveCount=433, noticeFileCount=844, workspaceManifestCount=10,
                           rawPayloadIncluded=False, rawPayloadUploadAuthorized=False,
                           sdkOrCrtPayloadIncluded=False, fullWorkspaceSourceArchiveIncluded=False,
                           distributionRightsReviewed=False, **negatives))
    pe = link["peReview"]
    exact(pe, dict(machine="AMD64", size=46042112,
                   sha256=quarantine["candidateDllSha256"], linkMapSha256=link["linkMapSha256"],
                   exports=["nsh_desktop_embed_query_v1", "nsh_windows_d3d11_target_query_v1",
                            "nsh_windows_d3d11_target_query_v2"], delayImports=[]))
    need(LANE["digest"](pe["sha256"]) and LANE["digest"](pe["linkMapSha256"]),
         "PE identity digest")
    imports = pe.get("imports")
    need(type(imports) is list and len(imports) == 42 and
         all(type(name) is str and re.fullmatch(r"[a-z0-9_.-]+\.dll", name) for name in imports) and
         len(set(imports)) == 42 and "vcruntime140.dll" in imports, "PE import observation")
    packages = link.get("cargoGraphPackagesWithCompilerArtifactEvent")
    need(type(packages) is list and len(packages) == 443 and
         all(type(row) is list and len(row) == 2 and
             all(type(v) is str and 0 < len(v) <= 150 for v in row) for row in packages) and
         len(set(map(tuple, packages))) == 443, "Cargo event package count")
    native = quarantine["nativeRegressionWitness"]
    exact(native, dict(schemaVersion=1, purpose="same-run-native-regression-observation",
                       runId=RUN, runAttempt=1, recipeHeadSha=RECIPE,
                       candidateDllBytes=pe["size"], candidateDllSha256=pe["sha256"],
                       genericAbiExitCode=0, d3d11Test=LANE["D3D_TEST"], d3d11PassCount=1,
                       d3d11FailureCount=0, rawNativeTestOutputIncluded=False, releaseAuthorized=False))
    need(set(native) == {"schemaVersion", "purpose", "runId", "runAttempt", "recipeHeadSha",
             "candidateDllBytes", "candidateDllSha256", "genericAbiExitCode", "d3d11Test",
             "d3d11PassCount", "d3d11FailureCount", "d3d11StdoutSha256",
             "rawNativeTestOutputIncluded", "releaseAuthorized"} and
         LANE["digest"](native["d3d11StdoutSha256"]) and
         quarantine["nativeRegressionWitnessSha256"] == sha(LANE["canonical"](native)),
         "Native regression commitment")
    workspace = quarantine["workspaceTrackedContent"]
    exact(workspace, dict(schemaVersion=1, readMode="post-build-worktree-raw-bytes",
                          trackedFileCount=3906, trackedPayloadBytes=81574825,
                          inventoryBytes=836791, sourceArchiveIncluded=False,
                          sourceCorrespondenceVerified=False, completeSourceVerified=False))
    archive = quarantine["workspaceSourceArchive"]
    exact(archive, dict(schemaVersion=1, format="deterministic-gzip-ustar-v1",
                        sourceArchiveStaged=True, rawArchiveUploaded=False,
                        inventorySha256=workspace["inventorySha256"], plainBytes=84602880,
                        compressedBytes=26318992))
    need(set(archive) == {"schemaVersion", "format", "sourceArchiveStaged", "rawArchiveUploaded",
                          "inventorySha256", "plainBytes", "compressedBytes",
                          "plainSha256", "compressedSha256"} and
         all(LANE["digest"](d) for d in (workspace["inventorySha256"], archive["plainSha256"],
             archive["compressedSha256"], quarantine["materialManifestSha256"])) and
         type(quarantine.get("materialBytes")) is int and archive["compressedBytes"] + pe["size"] <
         quarantine["materialBytes"] <= 184 * 1024**2, "Workspace and material commitments")
    pre = link["explicitPrelinkWitness"]
    exact(pre, dict(archiveListComplete=False, librarySearchResolved=False,
                    completeLtoMembershipProven=False, noticePolicyApproved=False,
                    linkExitCode=0, rawArgumentsIncluded=False, rawResponseIncluded=False,
                    rawNativeDiagnosticsIncluded=False, unresolvedArchiveArguments=18,
                    unparsedResponseFiles=0))
    runpy.run_path(str(HERE / "observe-windows-desktop-prelink.py"))["validate_unresolved_projection"](pre)
    direct = pre.get("directArchiveInputs")
    need(type(direct) is list and len(direct) == 17, "Direct archive observation count")
    for ordinal, row in enumerate(direct, start=5):
        exact(row, {"ordinal": ordinal})
        need(set(row) == {"ordinal", "basename", "bytes", "sha256"} and
             type(row["basename"]) is str and
             re.fullmatch(r"[a-z0-9_.+-]{1,180}\.(?:lib|rlib)", row["basename"]) and
             type(row["bytes"]) is int and 0 < row["bytes"] <= 512 * 1024**2 and
             LANE["digest"](row["sha256"]), "Direct archive observation identity")
    exact(link["mapRows"], dict(addressRows=239985, rowsWithoutArchiveOrigin=239985,
                                unparsedAddressRows=0, publicSectionObserved=True,
                                staticSectionObserved=True))
    return dict(candidateDllSha256=pe["sha256"], candidateDllBytes=pe["size"],
                nativeRegressionWitnessSha256=quarantine["nativeRegressionWitnessSha256"],
                materialManifestSha256=quarantine["materialManifestSha256"],
                materialBytes=quarantine["materialBytes"], workspaceSourceArchive=archive,
                graphPackageCount=443, directArchiveInputsObserved=17,
                unresolvedArchiveArguments=18, mapRowsWithoutArchiveOrigin=239985,
                explicitSearchConfigurationCoverageComplete=False, **negatives,
                actualLinkClosureVerified=False, distributionRightsReviewed=False,
                durableRawHandoffVerified=False, rawPayloadIncluded=False,
                rawPayloadUploadAuthorized=False, fullWorkspaceSourceArchiveIncluded=False,
                independentRawNativeLogVerified=False, appAdoptionAuthorized=False)


def acquire_review(gh):
    """Use the already-authenticated, trusted GitHub CLI read transport only."""
    prefix = f"repos/{REPO}/actions"
    def get(endpoint, limit):
        raw = gh(f"{prefix}/{endpoint}", limit=limit)
        need(type(raw) is bytes and 0 < len(raw) <= limit, "GET bound")
        return LANE["parse"](raw)
    run = get(f"runs/{RUN}", 256 * 1024)
    jobs = get(f"runs/{RUN}/jobs?per_page=100", 256 * 1024)
    need(type(jobs.get("total_count")) is int and jobs["total_count"] == 1 and
         type(jobs.get("jobs")) is list and len(jobs["jobs"]) == 1, "Exact hosted job population")
    verify_job(jobs["jobs"][0])
    assets = get(f"runs/{RUN}/artifacts?per_page=100", 128 * 1024)
    need(type(assets.get("total_count")) is int and assets["total_count"] == 2 and
         type(assets.get("artifacts")) is list and len(assets["artifacts"]) == 2,
         "Unexpected raw or missing CI artifacts")
    raws = {}
    for pin in PINS:
        matched = [a for a in assets["artifacts"] if a.get("id") == pin["artifact"]]
        need(len(matched) == 1, "Missing or duplicated official artifact")
        LANE["verify_prior"](pin, run, matched[0])
        # The exact separate official artifact metadata must also agree.
        asset = get(f"artifacts/{pin['artifact']}", 128 * 1024)
        LANE["verify_prior"](pin, run, asset)
        raw = gh(f"{prefix}/artifacts/{pin['artifact']}/zip", limit=pin["zipBytes"])
        inner = LANE["unpack_prior"](pin, raw)
        raws[pin["role"]] = LANE["parse"](inner)
        need(LANE["canonical"](raws[pin["role"]]) == inner, "Noncanonical public receipt")
    evidence = check_receipts(raws["link"], raws["quarantine"])
    return dict(schemaVersion=1, purpose="original-ci-metadata-review-only", **IDENTITY,
                jobId=JOB, originalOfficialMetadataVerified=True,
                artifacts=[dict(role=p["role"], id=p["artifact"], transportSha256=p["zipSha"],
                                receiptSha256=p["innerSha"]) for p in PINS], **evidence)


def main():
    # Existing bounded read-only wrapper, no URL or alternate trust input.
    gh = runpy.run_path(str(HERE / "project-windows-desktop-notice-supplement.py"))["gh"]
    print(json.dumps(acquire_review(gh), ensure_ascii=True, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("paired_candidate_receipt_review_refused_or_expired")
