"""Offline synthetic material gate tests; no actual SDK, DLL or source download."""
import copy
import os
from pathlib import Path
import runpy
import tempfile
import unittest
M=runpy.run_path(str(Path(__file__).with_name("assemble-windows-desktop-candidate-quarantine.py")))
H="1"*64

def fixture():
    ident=dict(sourceRevision=M["SOURCE"],sourceTree=M["TREE"],cargoLockSha256=M["LOCK"],repository="blastmann/rillframe-nsh",workflowPath=M["WORKFLOW"],sourceRef="refs/heads/main",runAttempt=1,runId=123,recipeHeadSha="1"*40)
    common={k:ident[k] for k in ("sourceRevision","sourceTree","cargoLockSha256")};neg={k:False for k in M["NEGATIVE"]};dll=b"synthetic not a PE"
    rows=[]
    for i in range(443):
        rows.append(dict(name=f"crate{i}",version="1.0.0",scope="normal" if i<418 else "build-only",source=dict(kind="workspace_git") if i<10 else dict(kind="locked_registry_archive",archiveSha256=H),policyReviewed=False,actualLinkedMembershipProven=False))
    plan=dict(**common,schemaVersion=1,purpose="windows-desktop-candidate-material-plan-metadata-only",target=M["TARGET"],features=M["FEATURES"],packages=rows,stage=dict(files=844,bytes=4468294,actualRawStageRetained=False,inventorySha256=H),**neg)
    inv=dict(**common,schemaVersion=1,purpose="windows-desktop-cargo-notice-review-only",normalAndBuildCount=443,normalCount=418,originalAuditSha256=M["GRAPH"],packages=rows)
    link=dict(**ident,schemaVersion=1,purpose="windows-desktop-actual-link-review-metadata-only",cargoGraphSha256=M["GRAPH"],unboundCargoEvents=0,outsideGraphCompilerArtifactPackageCount=0,rawMapIncluded=False,rawCargoEventsIncluded=False,binaryIncluded=False,actualLinkClosureVerified=False,linkedBomVerified=False,noticePolicyApproved=False,publishEligible=False,releaseAuthorized=False,linkMapSha256=H,peReview=dict(machine="AMD64",size=len(dll),sha256=M["sha"](dll),exports=sorted(M["EXPORTS"]),imports=[f"test{i:02}.dll" for i in range(42)],delayImports=[],linkMapSha256=H),explicitPrelinkWitness=dict(linkExitCode=0,archiveListComplete=False,librarySearchResolved=False,completeLtoMembershipProven=False,noticePolicyApproved=False,unresolvedArchiveArguments=1,unresolvedArchiveArgumentRows=[dict(resolutionVerified=False)]),cargoGraphPackagesWithCompilerArtifactEvent=[[r["name"],r["version"]] for r in rows])
    return plan,inv,link,dll,ident

def validate(values):
    p,i,l,d,identity=values;raw=tuple(M["canonical"](x) for x in (p,i,l))
    return M["validate_inputs"](*raw,d,identity,plan_sha=M["sha"](raw[0]),inventory_sha=M["sha"](raw[1]))

class Quarantine(unittest.TestCase):
    def test_binding_and_negative_flags(self):
        p,roles,registry=validate(fixture());self.assertEqual((len(roles),len(registry)),(443,433));self.assertTrue(all(p[k] is False for k in M["NEGATIVE"]))
    def test_stale_run_attempt_binary_and_promote_rejected(self):
        for mutate in (lambda p,i,l,d,id:l.update(runId=124),lambda p,i,l,d,id:id.update(runAttempt=2),lambda p,i,l,d,id:l["peReview"].update(sha256=H),
                       lambda p,i,l,d,id:p.update(promotionAuthorized=True),lambda p,i,l,d,id:l.update(releaseAuthorized=True),lambda p,i,l,d,id:l["explicitPrelinkWitness"].update(unresolvedArchiveArgumentRows=[]),
                       lambda p,i,l,d,id:l["explicitPrelinkWitness"]["unresolvedArchiveArgumentRows"][0].update(resolutionVerified=True),lambda p,i,l,d,id:p["packages"].pop(),lambda p,i,l,d,id:l["cargoGraphPackagesWithCompilerArtifactEvent"].pop()):
            values=fixture();mutate(*values)
            with self.assertRaises(ValueError):validate(values)
    def test_exact_actual_pe_maps_and_forged_tables_rejected(self):
        _,_,link,dll,_=fixture();review=copy.deepcopy(link["peReview"]);actual=dict(review);actual.pop("linkMapSha256")
        canonical=M["canonical"];bind=M["validate_pe_binding"]
        self.assertEqual(bind(actual,dll,canonical(review),canonical(link),H),review)
        for mutate in (lambda a,r,l:r["imports"].pop(),lambda a,r,l:l["peReview"]["imports"].__setitem__(0,"evil.dll"),
                       lambda a,r,l:r.update(delayImports=["evil.dll"]),lambda a,r,l:r.update(extra=True),lambda a,r,l:l["peReview"].pop("exports"),
                       lambda a,r,l:l.update(linkMapSha256="2"*64),lambda a,r,l:r.update(linkMapSha256="2"*64),
                       lambda a,r,l:l["peReview"].update(delayImports=["evil.dll"])):
            a,r,l=copy.deepcopy((actual,review,link));mutate(a,r,l)
            with self.assertRaises(ValueError):bind(a,dll,canonical(r),canonical(l),H)

    def test_aggregate_preflight_and_each_write_refuses_before_creating_path(self):
        raw=b"1234";obs=dict(compressedBytes=4,plainBytes=9,sha256=M["sha"](raw));registry={"crate-1":dict(archiveSha256=obs["sha256"],compressedBytes=4,plainBytes=9)}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);budget=M["WriteBudget"](3);sink=M["ArchiveSink"](root,registry,budget)
            with self.assertRaisesRegex(ValueError,"pre-write cap"):M["known_preflight"](budget,registry,2,{"x":(b"x",1)})
            self.assertEqual(list(root.iterdir()),[])
            with self.assertRaisesRegex(ValueError,"pre-write cap"):sink("crate-1",raw,obs)
            self.assertEqual(list(root.iterdir()),[])
            with self.assertRaisesRegex(ValueError,"pre-write cap"):M["put"](root,"metadata/receipt.json",raw,4,budget)
            self.assertEqual(list(root.iterdir()),[])
            budget=M["WriteBudget"](5);sink=M["ArchiveSink"](root,registry,budget);sink("crate-1",raw,obs)
            with self.assertRaisesRegex(ValueError,"pre-write cap"):M["put"](root,"manifest.json",b"xy",2,budget)
            self.assertEqual([x.name for x in root.iterdir()],["crate-1.crate"])
            self.assertEqual(budget.used,4)

    def test_archive_hash_missing_extra_and_change(self):
        raw=b"synthetic pinned bytes";observed=dict(compressedBytes=len(raw),plainBytes=99,sha256=M["sha"](raw));registry={"crate0-1.0.0":dict(archiveSha256=observed["sha256"],compressedBytes=len(raw),plainBytes=99)}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);sink=M["ArchiveSink"](root,registry,M["WriteBudget"]())
            with self.assertRaisesRegex(ValueError,"absent"):sink.verify()
            with self.assertRaisesRegex(ValueError,"raw bytes differ"):sink("crate0-1.0.0",b"x"*len(raw),observed)
            sink("crate0-1.0.0",raw,observed);sink.verify()
            with self.assertRaises(ValueError):sink("crate0-1.0.0",raw,observed)
            p=root/"crate0-1.0.0.crate";p.write_bytes(b"x"*len(raw))
            with self.assertRaisesRegex(ValueError,"changed"):sink.verify()
    def test_material_paths_links_and_exact_set(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);declared={"a/file":M["put"](root,"a/file",b"x",1,M["WriteBudget"]())}
            self.assertEqual(M["verify_material_set"](root,declared),1)
            for name in ("../escape","C:/external","a/../x","NUL.txt","a/aliased.","a\\escape"):
                with self.assertRaises(ValueError):M["put"](root,name,b"x",1,M["WriteBudget"]())
            other=root/"a"/"hardlinked";os.link(root/"a"/"file",other)
            with self.assertRaises(ValueError):M["read"](root,"a/file",1)
            with self.assertRaises(ValueError):M["verify_material_set"](root,declared)
            other.unlink();(root/"a"/"file").unlink()
            with self.assertRaisesRegex(ValueError,"absent"):M["verify_material_set"](root,declared)

if __name__=="__main__":unittest.main()
