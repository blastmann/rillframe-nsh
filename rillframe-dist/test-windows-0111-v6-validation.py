"""Synthetic v6 mutations of actual historical v5 receipt; not v6 execution."""
import copy,hashlib,json,runpy,tempfile,unittest,os
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-v6-validation.py"))
HIST=HERE/"producer-evidence-history/52686722349"
sha=lambda b:hashlib.sha256(b).hexdigest()

def historical():
    raw=(HIST/"producer-evidence.json").read_bytes()
    assert sha(raw)=="e433c833bd2229964c0b6f95ae9763bc6fb493710160242aaa5423166bf0519f"
    return json.loads(raw)

def synthetic_parents(access):
    identity=access["token"]["impersonation"]["identitySha256"]
    rows=[]
    for i,mask in enumerate((0x1200a9,0x1200af)):
        rows.append({"ordinal":i,"heldIdentitySha256":sha(str(i).encode()),"impersonationIdentitySha256":identity,"securityDescriptorSha256":sha(b"sd"),"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":mask,"readOnlyCandidate":i==0})
    return {"schema":"windows-0111-stage-parent-access-v1","candidateParentCount":2,"rows":rows,"allReadOnlyCandidate":False,"nativeLoadAuthorized":False,"completeTrustVerified":False}

def synthetic_direct(r):
    tool=r["toolchainObservation"];mp=r["runtimeObservationPartial"]["linkProvenance"];link=r["toolchainPreflight"]["tools"]["link.exe"]
    return {"schema":"windows-0111-direct-root-link-v1","arguments":{"argumentCount":4,"argumentEncoding":"ordered-json-string-list-v1","argumentSha256":sha(b"args"),"responseFiles":[],"directArchiveInputs":[{"ordinal":1,"basename":"foo.rlib","bytes":8,"sha256":sha(b"foo")}],"unresolvedArchiveArguments":0,"unresolvedArchiveArgumentRows":[],"unparsedResponseFiles":0,"archiveListComplete":False,"librarySearchResolved":False},"expandedArgumentSha256":sha(b"expanded"),"linkerExecutable":{"bytes":link["size"],"sha256":link["sha256"]},"linkExitCode":0,"linkerDiagnostic":{"bytes":tool["linkLogSize"],"sha256":tool["linkLogSha256"]},"rootDll":{"bytes":r["dll"]["size"],"sha256":r["dll"]["sha256"]},"map":{"bytes":mp["mapSize"],"sha256":mp["mapSha256"]},"rawArgumentsIncluded":False,"rawResponseIncluded":False,"rawNativeDiagnosticsIncluded":False,"completeProvenanceVerified":False,"nativeLoadAuthorized":False,"proxyExecutable":{"bytes":8,"sha256":sha(b"proxy")},"compilerExecutable":{"bytes":8,"sha256":sha(b"compiler")},"compilerVersion":"rustc 1.99.1 (58cf8f9c3 2026-10-13)","verboseProjection":{"rawSha256":tool["linkLogSha256"],"searchingRows":0,"loadedRows":0,"unparsedLoadedRows":0,"loadedRowHashes":[],"fh4AdjacentCausalCandidates":0,"completeLinkedClosureVerified":False},"mapProjection":{"publicSectionObserved":True,"staticSectionObserved":False,"addressRows":1,"unparsedAddressRows":0,"rowsWithoutArchiveOrigin":1,"archiveOriginNameHashes":[],"completeLinkedClosureVerified":False}}

def synthetic_v6():
    r=historical();r["directRootLink"]=synthetic_direct(r);r["stagedCandidate"]={"status":"PROTECTED_DACL_STAGED_BYTES_MATCH","sha256":r["dllSha256"],"size":r["dll"]["size"],"nativeLoadAuthorized":False,"completeTrustVerified":False};r["toolchainObservation"]["actualLinkerInvocationObserved"]=True
    return r

class TestV6(unittest.TestCase):
    def test_historical_raw_members_unchanged(self):
        expected={"producer-evidence.json":"e433c833bd2229964c0b6f95ae9763bc6fb493710160242aaa5423166bf0519f","cargo-review.json":"975e9b34f9def9ff3e6e0cf7a53c391b91665a3106b2caa4f92101e7a0719cff","workspace-asset-candidates.json":"4172b2c8e3738e1472fa2cfec3dac729e3bf3187d0736d423598ed26cf9c0c2c","SHA256SUMS":"68c4bdc4bca4d5d61bef7ae3fef5c4a50bd27bb31fd9d39d2624577cc7ec922c"}
        self.assertEqual({f.name for f in HIST.iterdir()},set(expected));self.assertEqual({name:sha((HIST/name).read_bytes()) for name in expected},expected)
        r=historical();self.assertFalse(r["toolchainObservation"]["actualLinkerInvocationObserved"]);self.assertEqual(r["linkedMaterialObservation"]["receipt"]["loadedRows"],0)
    def test_actual_v5_access_plus_synthetic_same_token_parent_rows(self):
        r=historical();access=r["restrictedAccessObservation"]["receipt"];data={"access":access,"stageParents":synthetic_parents(access)}
        M["validate_stage_access"](data,r["recipeHeadSha"],str(r["runId"]),r["dllSha256"])
        self.assertFalse(data["stageParents"]["allReadOnlyCandidate"])
        for mutate in (lambda d:d.update(stageParents=None),lambda d:d["stageParents"].update(allReadOnlyCandidate=True),lambda d:d["stageParents"]["rows"][0].update(impersonationIdentitySha256="0"*64),lambda d:d["stageParents"]["rows"][1].update(heldIdentitySha256=d["stageParents"]["rows"][0]["heldIdentitySha256"]),lambda d:d["stageParents"]["rows"][1].update(readOnlyCandidate=True),lambda d:d["stageParents"].update(nativeLoadAuthorized=True)):
            bad=copy.deepcopy(data);mutate(bad)
            with self.assertRaises(ValueError):M["validate_stage_access"](bad,r["recipeHeadSha"],str(r["runId"]),r["dllSha256"])
    def test_synthetic_direct_positive_and_all_still_held(self):
        r=synthetic_v6();M["validate_v6"](r);self.assertFalse(r["directRootLink"]["completeProvenanceVerified"]);self.assertFalse(r["stagedCandidate"]["completeTrustVerified"])
    def test_synthetic_direct_crossproof_negatives(self):
        for mutate in (lambda r:r.update(directRootLink=None),lambda r:r.update(stagedCandidate=None),lambda r:r["directRootLink"]["rootDll"].update(sha256="0"*64),lambda r:r["stagedCandidate"].update(sha256="0"*64),lambda r:r["toolchainObservation"].update(actualLinkerInvocationObserved=False),lambda r:r["directRootLink"]["linkerDiagnostic"].update(sha256="0"*64),lambda r:r["linkedMaterialObservation"]["receipt"].update(loadedRows=1),lambda r:r["directRootLink"]["mapProjection"].update(rowsWithoutArchiveOrigin=0),lambda r:r["directRootLink"].update(nativeLoadAuthorized=True),lambda r:r["directRootLink"]["map"].update(sha256="0"*64),lambda r:r["directRootLink"]["compilerExecutable"].update(bytes=True)):
            r=synthetic_v6();mutate(r)
            with self.assertRaises(ValueError):M["validate_v6"](r)
    def test_stage_coherence_failure_boundaries(self):
        r=synthetic_v6();r.update(status="PRODUCER_OBSERVATION_FAILED",failedStage="locked-dll",directRootLink=None,stagedCandidate=None,dll=None);M["validate_v6"](r)
        r["directRootLink"]=synthetic_direct(historical())
        with self.assertRaises(ValueError):M["validate_v6"](r)
        r=synthetic_v6();r.update(status="PRODUCER_OBSERVATION_FAILED",failedStage="static-pe",stagedCandidate=None,dll=None,toolchainObservation=None,runtimeObservationPartial=None,linkedMaterialObservation={"status":"NOT_RUN","receipt":None});M["validate_v6"](r)
    def test_partial_capture_crossproof_positive_and_resealed_negatives(self):
        gate=runpy.run_path(str(HERE/"windows-0111-toolchain-observation.py"))
        for stage,count in (("parse-observed-indicators",6),("tool-identity-after",13),("guard-material-recheck",13)):
            r=synthetic_v6();completed={k:r["toolchainObservation"][k] for k in gate["CAPTURE_PROGRESS"][:count]}
            r.update(status="PRODUCER_OBSERVATION_FAILED",failedStage="toolchain-link-observation",toolchainObservation=None,toolchainLinkFailure={"stage":stage,"reason":"VALIDATION_FAILED","completed":completed,"nativeLoadAuthorized":False})
            gate["validate_capture_failure"](r["toolchainLinkFailure"]);M["validate_v6"](r)
            for key,value in [("linkLogSha256","0"*64),("linkLogSize",completed["linkLogSize"]+1)]+([("peIntFh4",not completed["peIntFh4"])] if "peIntFh4" in completed else []):
                bad=copy.deepcopy(r);bad["toolchainLinkFailure"]["completed"][key]=value
                # The historical standalone shape validator alone accepts
                # these syntactically valid values; v6 crossbinding refuses.
                gate["validate_capture_failure"](bad["toolchainLinkFailure"])
                with self.assertRaises(ValueError):M["validate_v6"](bad)
    def test_staged_helper_scope_only(self):
        helper=runpy.run_path(str(HERE/"windows-0111-trust-observation-helper.py"));r=historical();recipe=r["recipeHeadSha"];runid=str(r["runId"]);digest=r["dllSha256"]
        env={"GITHUB_ACTIONS":"true","RUNNER_OS":"Windows","GITHUB_EVENT_NAME":"workflow_dispatch","RF_EXPECTED_RECIPE_SHA":recipe,"RF_EXPECTED_RECIPE_TREE":r["recipeTree"],"GITHUB_WORKFLOW_REF":"blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_SHA":recipe,"GITHUB_RUN_ID":runid,"GITHUB_REPOSITORY":"blastmann/rillframe-nsh","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake"}
        with tempfile.TemporaryDirectory() as t:
            work=Path(t).resolve()/f"nsh-0111-producer-{runid}";work.mkdir()
            with patch.dict(os.environ,env,clear=True),patch.object(Path,"cwd",return_value=work):
                self.assertEqual(helper["prepare"](["access-stage",recipe,runid,str(work/"restricted-candidate"/"nsh_platform_windows.dll"),digest]),("access-stage",recipe,runid))
                with self.assertRaises(ValueError):helper["prepare"](["access-stage",recipe,runid,str(work/"foreign"/"nsh_platform_windows.dll"),digest])
if __name__=="__main__":unittest.main()
