"""Pure synthetic shape tests, not proof of actual candidate/material distribution."""
import copy
import runpy
from pathlib import Path
import unittest
M=runpy.run_path(str(Path(__file__).with_name("project-windows-desktop-candidate-materials.py")))
H="1"*64

def fixture():
    identity={"sourceRevision":M["SOURCE"],"sourceTree":M["TREE"],"cargoLockSha256":M["LOCK"]};neg={k:False for k in M["NEGATIVE"]}
    inv=dict(**identity,schemaVersion=1,purpose="windows-desktop-cargo-notice-review-only",target=M["TARGET"],features=M["FEATURES"],normalCount=418,
             normalAndBuildCount=443,workspaceCount=10,registryArchiveVerifiedCount=433,candidateNoticeCount=815,originalAuditSha256=M["GRAPH"],packages=[],
             **{k:False for k in ("linkedBomVerified","noticePolicyApproved","publishEligible","releaseAuthorized")})
    stage=dict(**identity,schemaVersion=1,purpose="windows-desktop-private-notice-stage-review-metadata-only",graphRows=443,workspaceRows=10,registryRows=433,
               originalCandidateCount=815,upstreamReferenceCount=22,normalReviewFiles=837,specificReviewFiles=7,allStagedReviewFiles=844,normalCandidateRows=441,
               stageBytes=4468294,privateStageRecreatedAndRehashed=True,rawNoticePayloadIncluded=False,rawStageRetained=False,stagedInventorySha256=H,packages={},registryArchives={},
               **{k:False for k in ("linkedBomVerified","noticePolicyApproved","publishEligible","releaseAuthorized")})
    refs=[("hexf-parse","0.2.1"),("mac","0.1.1")];names=[(x,"1.0.0") for x in sorted(M["WORKSPACE"])]+refs+[(f"crate{i}","1.0.0") for i in range(431)]
    # 10 workspace +431 registry normal rows; distribute 374 extra original notices.
    for i,(name,version) in enumerate(names):
        local=i<10;count=0 if i in (10,11) else (2 if 12<=i<386 else 1)
        notices={f"LICENSE-{j}":dict(size=1,sha256=H,selection="crate-root-candidate") for j in range(count)}
        if local:notices={"LICENSE-APACHE":dict(size=1,sha256=H)}
        row=dict(name=name,version=version,scope="normal" if i<418 else "build-only",declaredLicense="Apache-2.0",source=None if local else M["REGISTRY"],notices=notices)
        key=name+"-"+version
        if local:row["manifestSha256"]=H
        else:
            row.update(sourceArchiveSha256=H,sourceArchiveVerified=True,missingExpectedNoticePaths=[])
            stage["registryArchives"][key]=dict(compressedBytes=1,plainBytes=2,sha256=H)
        inv["packages"].append(row)
        stage["packages"][key]=dict(normalCount=count+(1 if 12<=i<34 else 0),specificReviewCount=1 if 10<=i<17 else 0,inventorySha256=H)
    link=dict(**identity,schemaVersion=1,purpose="windows-desktop-actual-link-review-metadata-only",recipeHeadSha=M["RECIPE"],runId=51930837038,runAttempt=1,
              repository="blastmann/rillframe-nsh",sourceRef="refs/heads/main",cargoGraphSha256=M["GRAPH"],unboundCargoEvents=0,outsideGraphCompilerArtifactPackageCount=0,
              binaryIncluded=False,rawCargoEventsIncluded=False,rawMapIncluded=False,cargoGraphPackagesWithCompilerArtifactEvent=[list(x) for x in names],
              explicitPrelinkWitness=dict(argumentCount=61,unresolvedArchiveArguments=18,archiveListComplete=False,librarySearchResolved=False,completeLtoMembershipProven=False,
                  noticePolicyApproved=False,rawArgumentsIncluded=False,rawResponseIncluded=False,rawNativeDiagnosticsIncluded=False,linkExitCode=0,directArchiveInputs=[{}]*17),
              peReview=dict(machine="AMD64",sha256=H,size=123,imports=["vcruntime140.dll","api-ms-win-crt-heap-l1-1-0.dll"]+[f"test{i}.dll" for i in range(40)]),**neg)
    return inv,stage,link

def project(values):
    inv,stage,link=copy.deepcopy(values);canonical=M["canonical"];raw=canonical(inv);stage["inventorySha256"]=M["sha"](raw)
    values=(raw,canonical(stage),canonical(link));pins={k:M["sha"](v) for k,v in zip(("inventory","stage","link"),values)}
    return M["plan"](*values,pins=pins)

class CandidatePlan(unittest.TestCase):
    def test_conservative_shape(self):
        result=project(fixture());self.assertEqual(len(result["packages"]),443);self.assertEqual(sum(r["scope"]=="build-only" for r in result["packages"]),25)
        self.assertEqual(result["nativeReview"]["unresolvedArchiveArgumentCount"],18);self.assertIsNone(result["nativeReview"]["unresolvedArchiveArgumentRows"])
        self.assertTrue(all(not p["policyReviewed"] and not p["actualLinkedMembershipProven"] for p in result["packages"]))
        self.assertTrue(all(result[k] is False for k in ("sourceCompletenessVerified","sourceCorrespondenceVerified","releaseAuthorized","promotionAuthorized","binaryIncluded","rawNoticeIncluded")))
        runtime=next(x for x in result["nativeReview"]["platformImports"] if x["name"]=="vcruntime140.dll");self.assertTrue(runtime["requiresPrerequisitePolicy"])
        self.assertEqual(runtime["distributionDisposition"],"not_approved_not_bundled")
    def test_pin_drift(self):
        with self.assertRaisesRegex(ValueError,"prior metadata bytes differ"):M["plan"](b"{}",b"{}",b"{}")
    def test_invalid_population_and_claims(self):
        for mut in (lambda i,s,l:i["packages"].pop(),lambda i,s,l:s["packages"].pop(next(iter(s["packages"]))),lambda i,s,l:l["cargoGraphPackagesWithCompilerArtifactEvent"].pop(),
                    lambda i,s,l:s.update(noticePolicyApproved=True),lambda i,s,l:l["explicitPrelinkWitness"].update(librarySearchResolved=True),lambda i,s,l:l["explicitPrelinkWitness"].update(unresolvedArchiveArguments=0),
                    lambda i,s,l:i["packages"][12].update(source="registry+https://wrong.example/"),lambda i,s,l:i["packages"][12]["notices"].update({"../secret":dict(size=1,sha256=H,selection="crate-root-candidate")}),
                    lambda i,s,l:s["registryArchives"]["crate0-1.0.0"].update(sha256="2"*64)):
            i,s,l=fixture();mut(i,s,l)
            with self.assertRaises(ValueError):project((i,s,l))

if __name__=="__main__":unittest.main()
