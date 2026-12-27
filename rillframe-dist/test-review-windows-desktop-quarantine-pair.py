"""Offline synthetic tests of paired metadata review. No network or build."""
import copy
import io
from pathlib import Path
import runpy
import stat
import unittest
from unittest.mock import patch
import zipfile

M = runpy.run_path(str(Path(__file__).with_name("review-windows-desktop-quarantine-pair.py")))
L = M["LANE"]
H = "a" * 64
REPO = dict(id=L["REPO_ID"], full_name=M["REPO"])


def receipts():
    common = M["IDENTITY"]
    negatives = dict.fromkeys(L["NEGATIVE"], False)
    native = dict(schemaVersion=1, purpose="same-run-native-regression-observation",
                  runId=M["RUN"], runAttempt=1, recipeHeadSha=M["RECIPE"], candidateDllBytes=46042112,
                  candidateDllSha256=H, genericAbiExitCode=0, d3d11Test=L["D3D_TEST"],
                  d3d11PassCount=1, d3d11FailureCount=0, d3d11StdoutSha256=H,
                  rawNativeTestOutputIncluded=False, releaseAuthorized=False)
    q = dict(**common, schemaVersion=2, purpose="hosted-candidate-quarantine-review-metadata-only",
             reviewedPlanSha256=L["PLAN_SHA"], graphPackageCount=443, registryArchiveCount=433,
             noticeFileCount=844, workspaceManifestCount=10, rawPayloadIncluded=False,
             rawPayloadUploadAuthorized=False, sdkOrCrtPayloadIncluded=False,
             fullWorkspaceSourceArchiveIncluded=False, distributionRightsReviewed=False, **negatives,
             candidateDllSha256=H, nativeRegressionWitness=native,
             nativeRegressionWitnessSha256=L["sha"](L["canonical"](native)),
             workspaceTrackedContent=dict(schemaVersion=1, readMode="post-build-worktree-raw-bytes",
                 trackedFileCount=3906, trackedPayloadBytes=81574825, inventoryBytes=836791,
                 sourceArchiveIncluded=False, sourceCorrespondenceVerified=False,
                 completeSourceVerified=False, inventorySha256=H),
             workspaceSourceArchive=dict(schemaVersion=1, format="deterministic-gzip-ustar-v1",
                 sourceArchiveStaged=True, rawArchiveUploaded=False, inventorySha256=H,
                 plainBytes=84602880, compressedBytes=26318992, plainSha256=H, compressedSha256=H),
             materialManifestSha256=H, materialBytes=136599319)
    link = dict(**common, schemaVersion=1, purpose="windows-desktop-actual-link-review-metadata-only",
                cargoGraphSha256=M["GRAPH"], unboundCargoEvents=0, outsideGraphCompilerArtifactPackageCount=0,
                **dict.fromkeys(("actualLinkClosureVerified", "linkedBomVerified",
                   "completeToolchainIdentityVerified", "noticePolicyApproved", "publishEligible",
                   "releaseAuthorized", "binaryIncluded", "rawCargoEventsIncluded", "rawMapIncluded",
                   "archiveBasenameProvesExactLinkerInputIdentity", "cargoGraphIsLinkMembership",
                   "fatLtoPerCrateMembershipComplete"), False),
                cargoGraphPackagesWithCompilerArtifactEvent=[[f"crate{i}", "1.0.0"] for i in range(443)],
                linkMapSha256=H, peReview=dict(machine="AMD64", size=46042112, sha256=H,
                    linkMapSha256=H, exports=["nsh_desktop_embed_query_v1",
                    "nsh_windows_d3d11_target_query_v1", "nsh_windows_d3d11_target_query_v2"], delayImports=[],
                    imports=[f"test{i}.dll" for i in range(41)] + ["vcruntime140.dll"]),
                explicitPrelinkWitness=dict(archiveListComplete=False, librarySearchResolved=False,
                    completeLtoMembershipProven=False, noticePolicyApproved=False, linkExitCode=0,
                    rawArgumentsIncluded=False, rawResponseIncluded=False, rawNativeDiagnosticsIncluded=False,
                    unresolvedArchiveArguments=18, unparsedResponseFiles=0,
                    directArchiveInputs=[dict(ordinal=i, basename=f"libfixture{i}.rlib",
                        bytes=1, sha256=H) for i in range(5, 22)],
                    unresolvedArchiveArgumentRows=[dict(ordinal=i, role="unresolved_operand",
                        pathForm="bare", basename="kernel32.lib", resolutionVerified=False)
                        for i in range(18)]),
                mapRows=dict(addressRows=239985, rowsWithoutArchiveOrigin=239985,
                    unparsedAddressRows=0, publicSectionObserved=True, staticSectionObserved=True))
    return link, q


def fixture():
    link, q = receipts()
    prefix = f'repos/{M["REPO"]}/actions'
    response, assets, pins = {}, [], []
    for old, value in zip(M["PINS"], (link, q)):
        inner = L["canonical"](value)
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as z:
            info = zipfile.ZipInfo(old["member"])
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            z.writestr(info, inner)
        zipraw = raw.getvalue()
        p = dict(old, zipBytes=len(zipraw), zipSha=L["sha"](zipraw),
                 innerBytes=len(inner), innerSha=L["sha"](inner))
        pins.append(p)
        artifact = dict(id=p["artifact"], name=p["name"], expired=False, size_in_bytes=p["zipBytes"],
                        digest="sha256:" + p["zipSha"], expires_at=p["expires"],
                        workflow_run=dict(id=M["RUN"], head_sha=M["RECIPE"], head_branch="main",
                                          repository_id=L["REPO_ID"], head_repository_id=L["REPO_ID"]))
        assets.append(artifact)
        response[f'{prefix}/artifacts/{p["artifact"]}'] = L["canonical"](artifact)
        response[f'{prefix}/artifacts/{p["artifact"]}/zip'] = zipraw
    response[f'{prefix}/runs/{M["RUN"]}'] = L["canonical"](dict(
        id=M["RUN"], head_sha=M["RECIPE"], head_branch="main", event="workflow_dispatch",
        path=M["WORKFLOW"], status="completed", conclusion="success", run_attempt=1,
        repository=REPO, head_repository=REPO))
    response[f'{prefix}/runs/{M["RUN"]}/jobs?per_page=100'] = L["canonical"](dict(
        total_count=1, jobs=[dict(id=M["JOB"], run_id=M["RUN"], run_attempt=1, head_sha=M["RECIPE"],
            name="windows-desktop-release-build", status="completed", conclusion="success",
            labels=["windows-2025"], runner_group_name="GitHub Actions",
            steps=[dict(number=n, name=s, status="completed", conclusion="success")
                   for n, s in M["STEPS"].items()])]))
    response[f'{prefix}/runs/{M["RUN"]}/artifacts?per_page=100'] = L["canonical"](
        dict(total_count=2, artifacts=assets))
    return pins, response


class Pair(unittest.TestCase):
    def test_synthetic_semantic_consistency_is_not_authorization(self):
        result = M["check_receipts"](*receipts())
        self.assertTrue(all(result[k] is False for k in L["NEGATIVE"]))
        self.assertFalse(result["durableRawHandoffVerified"])
        self.assertFalse(result["independentRawNativeLogVerified"])
        self.assertFalse(result["rawPayloadIncluded"])
        self.assertFalse(result["appAdoptionAuthorized"])
        self.assertFalse(result["explicitSearchConfigurationCoverageComplete"])
        self.assertNotIn("originalOfficialMetadataVerified", result)

    def test_mismatched_or_promoted_receipts_refused(self):
        for mutate in (
            lambda l,q: q.update(runAttempt=2),
            lambda l,q: l.update(recipeHeadSha="b"*40),
            lambda l,q: q.update(candidateDllSha256="b"*64),
            lambda l,q: l["peReview"].update(size=1),
            lambda l,q: q["nativeRegressionWitness"].update(d3d11PassCount=2),
            lambda l,q: q["nativeRegressionWitness"].update(d3d11StdoutSha256="b"*64),
            lambda l,q: q["workspaceSourceArchive"].update(inventorySha256="b"*64),
            lambda l,q: q["workspaceSourceArchive"].update(rawArchiveUploaded=True),
            lambda l,q: q["workspaceSourceArchive"].update(rawPath="private"),
            lambda l,q: l["peReview"]["imports"].pop(),
            lambda l,q: l["cargoGraphPackagesWithCompilerArtifactEvent"].pop(),
            lambda l,q: l["explicitPrelinkWitness"]["directArchiveInputs"][0].update(basename="C:\\foo.lib"),
            lambda l,q: q["workspaceTrackedContent"].update(completeSourceVerified=True),
            lambda l,q: q.update(materialBytes=200),
            lambda l,q: q.update(releaseAuthorized=True),
            lambda l,q: l.update(actualLinkClosureVerified=True),
            lambda l,q: l["mapRows"].update(rowsWithoutArchiveOrigin=1),
            lambda l,q: l["explicitPrelinkWitness"].update(librarySearchResolved=True),
            lambda l,q: l["explicitPrelinkWitness"]["unresolvedArchiveArgumentRows"][0].update(
                privatePath="C:\\private\\lib"),
        ):
            l, q = receipts()
            mutate(l, q)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                M["check_receipts"](l, q)

    def test_pair_only_gets_exact_bounded_original_artifacts(self):
        pins, response = fixture()
        called = []
        def gh(path, limit):
            called.append(path)
            raw = response[path]
            self.assertLessEqual(len(raw), limit)
            return raw
        fn = M["acquire_review"]
        with patch.dict(fn.__globals__, PINS=pins):
            result = fn(gh)
        self.assertTrue(result["originalOfficialMetadataVerified"])
        self.assertEqual(len(called), 7)
        self.assertEqual(set(called), set(response))
        self.assertFalse(result["publishEligible"])

    def test_api_identity_population_and_bytes_fail_closed(self):
        pins, orig = fixture()
        fn = M["acquire_review"]
        for needle, change in (
            ("/jobs?", lambda v: v["jobs"][0]["steps"][-1].update(conclusion="skipped")),
            ("/jobs?", lambda v: v["jobs"][0].update(run_attempt=2)),
            ("/artifacts?", lambda v: v.update(total_count=3)),
            ("/artifacts?", lambda v: v["artifacts"][0].update(expired=True)),
            ("/artifacts/17945669885", lambda v: v.update(digest="sha256:" + H)),
        ):
            response = copy.deepcopy(orig)
            key = next(k for k in response if needle in k and not k.endswith("/zip"))
            decoded = L["parse"](response[key])
            change(decoded)
            response[key] = L["canonical"](decoded)
            with self.subTest(needle=needle), patch.dict(fn.__globals__, PINS=pins), self.assertRaises(ValueError):
                fn(lambda endpoint, limit: response[endpoint])
        response = dict(orig)
        key = next(k for k in response if k.endswith("/17946261488/zip"))
        response[key] = b"x" + response[key][1:]
        with patch.dict(fn.__globals__, PINS=pins), self.assertRaises(ValueError):
            fn(lambda endpoint, limit: response[endpoint])


if __name__ == "__main__":
    unittest.main()
