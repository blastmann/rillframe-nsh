"""Synthetic official-record fixtures only; root runs tests, never real CI."""
import copy,io,json,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
import windows_0111_verified_input as V
from windows_0111_package_adapter import HEADERS,ROOT_LICENSE,ROOT_LICENSE_BYTES,ROOT_LICENSE_SHA256,BOM,ARCHIVE,RECEIPT,DLL,CLI,RAW_MANIFEST,FALSE_FIELDS as RAW_FALSE,TRANSPORT_MAP,json_bytes
from test_windows_0111_package_intake_contract import fixture


def archive(members):
    raw=io.BytesIO()
    with zipfile.ZipFile(raw,"w",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
        for name,data in sorted(members.items()):
            info=zipfile.ZipInfo(name,(1980,1,1,0,0,0));info.create_system=3;info.external_attr=0o100644<<16;z.writestr(info,data)
    return raw.getvalue()


def scenario(notice_count=1, raw_filename="candidate.zip", raw_step="Retain reviewed raw candidate transport (not Release)", retained_artifact_id=419, retained_expiry="2027-01-09T00:00:00Z"):
    d,i=fixture();cli=b"synthetic original CLI";dll=b"synthetic original DLL"
    recipe="a"*40;tree="b"*40;review="c"*40;review_tree="d"*40;package="e"*40;package_tree="f"*40
    profile={"opt-level":3,"lto":"fat","codegen-units":1};cargo_toml=b'[profile.release]\nopt-level=3\nlto="fat"\ncodegen-units=1\n'
    cargo_lock=b"synthetic Cargo.lock";lock=V.sha(cargo_lock);flags="9"*64
    producer=dict(schema="nsh-windows-0111-producer-observation-v6",status="IMPORT_REVIEW_REQUIRED",failedStage=None,
        combinedSourceRevision=V.SOURCE,combinedSourceTree=V.SOURCE_TREE,cargoLockSha256=lock,target=V.TARGET,features=V.FEATURES,
        recipeHeadSha=recipe,recipeTree=tree,runId=101,runAttempt=1,recipeRef="refs/heads/"+V.PRODUCER_BRANCH,repository=V.REPO,cHeaderChecks="3/3 passed",
        cli={"size":len(cli),"sha256":V.sha(cli)},dll={"size":len(dll),"sha256":V.sha(dll)},
        directRootLink={"schema":"windows-0111-direct-root-link-v1","linkExitCode":0,"rootDll":V.declaration_entry(dll),
            "expandedArgumentSha256":flags,"compilerExecutable":{"synthetic":True},"compilerVersion":"synthetic"},
        toolchainPreflight={"synthetic":"preflight"},toolchainObservation={"synthetic":"observation"},
        **dict.fromkeys(("publishEligible","noticePolicyApproved","linkedBomVerified","releaseAuthorized","sourceCompletenessVerified","sourceCorrespondenceVerified","relinkVerified","promotionAuthorized","completeToolchainIdentityVerified"),False))
    i.update(sourceCommit=V.SOURCE,sourceTree=V.SOURCE_TREE,recipeCommit=recipe,recipeTree=tree,runId=101,attempt=1,jobId=201,target=V.TARGET,
        lockSha256=lock,featuresSha256=V.sha(V.canonical(V.FEATURES)),profileSha256=V.sha(V.canonical(profile)),linkFlagsSha256=flags,
        toolchainSha256=V.sha(V.canonical({"toolchainPreflight":producer["toolchainPreflight"],"toolchainObservation":producer["toolchainObservation"],
            "compilerExecutable":producer["directRootLink"]["compilerExecutable"],"compilerVersion":producer["directRootLink"]["compilerVersion"]})),
        dllSha256=V.sha(dll),cliSha256=V.sha(cli))
    d["identity"]=copy.deepcopy(i);d["rawCandidate"]["artifactId"]=301
    d["rawCandidate"]["files"]={"engineDll":V.declaration_entry(dll),"sameSourceCli":V.declaration_entry(cli)}
    layout=V.canonical({"synthetic":"layout"});source_first={"synthetic":"source compile"}
    producer_raw=V.canonical(producer);graph=V.canonical({"sourceRevision":V.SOURCE,"sourceTree":V.SOURCE_TREE,"cargoLockSha256":lock,
        "target":V.TARGET,"features":V.FEATURES,"normalAndBuildCount":1,"packages":[{"synthetic":"package"}]})
    workspace=V.canonical({"synthetic":"workspace"});checks={"producer-evidence.json":producer_raw,"cargo-review.json":graph,"workspace-asset-candidates.json":workspace}
    checks["SHA256SUMS"]="".join(f"{V.sha(v)}  {n}\n" for n,v in sorted(checks.items())).encode()
    r={"recipeHead":recipe,"recipeTree":tree,"runId":101};common={**r,"source":V.SOURCE,"tree":V.SOURCE_TREE,"lockSha256":lock,
        "cli":V.declaration_entry(cli),"dll":V.declaration_entry(dll)}
    plan=V.canonical({"status":"NOT_ADMITTED","currentSameRun":{"candidatePlan":common,"currentLayoutReceiptSha256":V.sha(layout),
        "originalProducerReceiptSha256":V.sha(producer_raw),"exactGraphSha256":V.sha(graph)}})
    source=V.canonical({"schema":3,"status":"SOURCE_FIXTURES_PENDING_EXTERNAL_CALLER","planSha256":V.sha(plan),"externalCallerVerified":False,
        "hardwareAcceptance":False,"releaseAuthorized":False,"source":{"sourceCompile":source_first,"nativeCandidateDllUsedBySourceTests":False,
        "sourceTests":{"passed":27,"failed":0,"ignored":0,"names":[f"synthetic{i}" for i in range(27)]},
        "d3d":{"status":"ACTUAL_SOURCE_D3D_FIXTURE_PENDING_CALLER","result":{"passed":1,"failed":0,"ignored":0},"hardwareAcceptance":False}}})
    foreign={};foreign_summary=[]
    for case in ("test-desktop-embed.py","test-desktop-host-r2.py","test-desktop-host-r3.py"):
        raw=V.canonical({**r,"schema":9,"status":"STANDARD_USER_NATIVE_FOREIGN_PENDING_EXTERNAL_CALLER","candidateLoaded":True,
            "externalCallerVerified":False,"releaseAuthorized":False,"typedForeign":{"claim":{"case":case,"candidateSha256":V.sha(dll),
            "candidateSize":len(dll),"nativePlanSha256":V.sha(plan),"sourceObservationSha256":V.sha(source)},
            "result":{"case":case,"candidateSha256":V.sha(dll),"foreignAbiPass":True,"hardwareAcceptance":False,"releaseAuthorized":False}}})
        foreign[case.removesuffix(".py")+".json"]=raw;foreign_summary.append({"case":case,"receiptSha256":V.sha(raw),"status":"STANDARD_USER_NATIVE_FOREIGN_PENDING_EXTERNAL_CALLER"})
    foreign["summary.json"]=V.canonical({"schema":1,"scope":"SAME_RUN_STANDARD_USER_NATIVE_ONLY","status":"PENDING_EXTERNAL_CALLER","recipe":r,
        "sourceSha256":V.sha(source),"planSha256":V.sha(plan),"layoutSha256":V.sha(layout),"foreign":foreign_summary,
        **dict.fromkeys(("externalCallerVerified","hardwareAcceptance","releaseAuthorized","actualProductUiAcceptance","rightsApproved","packageApproved","retentionAuthorized"),False)})
    same={"layout":{"native-layout.json":layout},"source_first":{"standard-source-first.json":V.canonical(source_first)},"producer":checks,
        "source_native":{"standard-user-native-plan.json":plan,"standard-user-source-evidence.json":source},"foreign_native":foreign}
    transport_members={"nsh.exe":cli,"nsh_platform_windows.dll":dll}
    for index,(role,(_,names)) in enumerate(V.SAME_JOB.items(),302):
        d["sameJob"][role].update(artifactId=index,identity=copy.deepcopy(i),files={n:V.declaration_entry(v) for n,v in same[role].items()})
        transport_members.update({TRANSPORT_MAP[role,n]:v for n,v in same[role].items()})
    transport_members[RAW_MANIFEST]=V.canonical({"schema":1,"status":"CANDIDATE_TRANSPORT_PENDING_EXTERNAL_CALLER","recipe":r,
        "source":V.SOURCE,"sourceTree":V.SOURCE_TREE,"lockSha256":lock,"files":{n:V.declaration_entry(v) for n,v in transport_members.items()},**dict.fromkeys(RAW_FALSE,False)})
    transport=archive(transport_members);notice="licenses/native-components/SYNTHETIC.txt";static={n:("synthetic "+n).encode() for n in HEADERS|{notice}}
    static[ROOT_LICENSE]=(Path(__file__).resolve().parent.parent/ROOT_LICENSE).read_bytes()
    bom=json_bytes({"schemaVersion":2,"sourceRevision":V.SOURCE,"sourceTree":V.SOURCE_TREE,"target":V.TARGET,"packages":{"synthetic":[notice]},"nativeNotices":[notice]})
    policy=json_bytes({"schemaVersion":2,"sourceRevision":V.SOURCE,"sourceTree":V.SOURCE_TREE,"target":V.TARGET,"lockSha256":lock,"featuresSha256":i["featuresSha256"],"bomSha256":V.sha(bom),"staticMembers":{n:V.sha(v) for n,v in static.items()}})
    closure=V.canonical({"synthetic":"closure"});d["inputs"]={"rawTransportSha256":V.sha(transport),"policySha256":V.sha(policy),"bomSha256":V.sha(bom),"sourceClosureSha256":V.sha(closure)}
    producer_names={V.RAW_ROLE:V.RAW_ARTIFACT,**{r:n for r,(n,_) in V.SAME_JOB.items()}}
    archives={V.RAW_ROLE:archive({raw_filename:transport}),**{r:archive(v) for r,v in same.items()}}
    role_ids={r:j for j,r in enumerate(sorted(V.LATER),401)};role_ids["immutable_candidate_retention"]=retained_artifact_id;expiry=retained_expiry;reviewer=998
    actual={"linked_source_closure":{"selectedLinkedMembers":1,"unresolvedSelectedMembers":0,"sourceClosureSha256":d["inputs"]["sourceClosureSha256"],"sourceArchiveInventorySha256":"1"*64},
        "notices_rights":{"reviewPolicySha256":d["inputs"]["policySha256"],"bomSha256":d["inputs"]["bomSha256"],"noticeCount":notice_count,"reviewerUserId":reviewer,"rightsReviewEvidenceSha256":"2"*64},
        "runtime_redistribution":{"redistributableComponents":1,"runtimeInventorySha256":"3"*64,"runtimeRedistributionReviewSha256":"4"*64},
        "clean_relink":{"cleanRelinkExitCode":0,"sourceClosureSha256":d["inputs"]["sourceClosureSha256"],"relinkOutputSha256":"5"*64,"relinkTranscriptSha256":"6"*64,"relinkPolicySha256":"7"*64},
        "immutable_candidate_retention":{"originalRawArtifactId":301,"rawTransportSha256":V.sha(transport),"retainedTransportSha256":V.sha(transport)}}
    for role,e in actual.items():
        proof=V.canonical({"schemaVersion":1,"purpose":"windows-0111-independent-review-proof","role":role,"identity":i,"inputs":d["inputs"],"actualEvidence":e})
        receipt=V.canonical({"schemaVersion":1,"purpose":"windows-0111-independent-review-receipt","role":role,"identity":i,"inputs":d["inputs"],
            "proofRecipeCommit":review,"proofRunId":102,"proofJobId":202,"proofSha256":V.sha(proof),"outcome":"ACTUAL_ROLE_VERIFIED",**dict.fromkeys(V.FALSE_FIELDS,False)})
        d["later"][role]={"identity":copy.deepcopy(i),"proofRecipeCommit":review,"proofRunId":102,"receipt":V.declaration_entry(receipt)}
        items={"receipt.json":receipt,"proof.json":proof}
        if role=="immutable_candidate_retention":items["retained-candidate.zip"]=transport
        archives[role]=archive(items)
    workflow1=b"synthetic reviewed producer workflow";workflow2=b"synthetic reviewed independent workflow"
    # GitHub assigns the enclosing artifact ID/expiry only after receipt and
    # retained bytes are frozen. The independently approved later policy pins it.
    retained=archives["immutable_candidate_retention"]
    admission=V.canonical({"schemaVersion":1,"purpose":"windows-0111-official-package-intake-review","intakeDeclarationSha256":V.sha(V.canonical(d)),
        "producer":{"recipeCommit":recipe,"recipeTree":tree,"workflowSha256":V.sha(workflow1)},"review":{"recipeCommit":review,"recipeTree":review_tree,"workflowSha256":V.sha(workflow2)},
        "reviewRunId":102,"reviewerUserId":reviewer,"retentionArtifact":{"id":retained_artifact_id,"bytes":len(retained),"sha256":V.sha(retained),"expiresAt":expiry},**dict.fromkeys(V.FALSE_FIELDS,False)})
    records={"git/ref/heads/main":{"object":{"sha":package}},**{f"git/commits/{h}":{"sha":h,"tree":{"sha":t}} for h,t in ((recipe,tree),(review,review_tree),(package,package_tree),(V.SOURCE,V.SOURCE_TREE))}}
    def record_run(run,head,branch,name,job,steps,actor):
        records[f"actions/runs/{run}"]={"id":run,"run_attempt":1,"workflow_id":V.WORKFLOW_ID,"head_branch":branch,"head_sha":head,"event":"workflow_dispatch","path":V.WORKFLOW,"status":"completed","conclusion":"success","repository":{"id":V.REPO_ID},"head_repository":{"id":V.REPO_ID},"actor":{"id":actor},"triggering_actor":{"id":actor}}
        records[f"actions/runs/{run}/attempts/1/jobs?per_page=100"]={"total_count":1,"jobs":[{"id":job,"name":name,"run_id":run,"run_attempt":1,"head_sha":head,"status":"completed","conclusion":"success","steps":[{"name":s,"status":"completed","conclusion":"success"} for s in steps]}]}
    record_run(101,recipe,V.PRODUCER_BRANCH,V.PRODUCER_JOB,201,(V.PRODUCER_STEPS-{"Retain reviewed raw candidate transport (not Release)"})|{raw_step},996);record_run(102,review,"main",V.REVIEW_JOB,202,V.REVIEW_REQUIRED,997)
    def artifact(run,head,branch,role,name,n):
        raw=archives[role];return {"id":n,"name":name,"expired":False,"expires_at":expiry,"size_in_bytes":len(raw),"digest":"sha256:"+V.sha(raw),
          "workflow_run":{"id":run,"head_sha":head,"head_branch":branch,"repository_id":V.REPO_ID,"head_repository_id":V.REPO_ID}}
    prodids={V.RAW_ROLE:301,**{r:d["sameJob"][r]["artifactId"] for r in V.SAME_JOB}}
    records["actions/runs/101/artifacts?per_page=100"]={"total_count":6,"artifacts":[artifact(101,recipe,V.PRODUCER_BRANCH,r,n,prodids[r]) for r,n in producer_names.items()]}
    records["actions/runs/102/artifacts?per_page=100"]={"total_count":5,"artifacts":[artifact(102,review,"main",r,V.review_artifact(r),role_ids[r]) for r in V.LATER]}
    records[f"environments/{V.REVIEW_ENV}"]={"name":V.REVIEW_ENV,"deployment_branch_policy":{"protected_branches":False,"custom_branch_policies":True},"protection_rules":[{"type":"required_reviewers","prevent_self_review":True,"reviewers":[{"id":reviewer}]}]}
    records[f"environments/{V.REVIEW_ENV}/deployment-branch-policies"]={"total_count":1,"branch_policies":[{"type":"branch","name":"main"}]}
    records["actions/runs/102/approvals"]=[{"state":"approved","user":{"id":reviewer},"environments":[{"name":V.REVIEW_ENV}]}]
    contents={(V.WORKFLOW,recipe):workflow1,(V.WORKFLOW,review):workflow2,(V.REVIEW_POLICY,package):admission,("Cargo.toml",V.SOURCE):cargo_toml,("Cargo.lock",V.SOURCE):cargo_lock}
    def attest(raw,head):
        uri=f"https://github.com/{V.REPO}/{V.WORKFLOW}@refs/heads/main";repo=f"https://github.com/{V.REPO}"
        cert={"issuer":"https://token.actions.githubusercontent.com","subjectAlternativeName":uri,"buildSignerURI":uri,"buildSignerDigest":head,"buildConfigURI":uri,"buildConfigDigest":head,"runnerEnvironment":"github-hosted","sourceRepositoryURI":repo,"sourceRepositoryDigest":head,"sourceRepositoryRef":"refs/heads/main","sourceRepositoryIdentifier":str(V.REPO_ID),"sourceRepositoryOwnerIdentifier":str(V.OWNER_ID),"sourceRepositoryVisibilityAtSigning":"public","buildTrigger":"workflow_dispatch","runInvocationURI":repo+"/actions/runs/102/attempts/1"}
        return [{"verificationResult":{"signature":{"certificate":cert},"verifiedTimestamps":[{}],"statement":{"_type":"https://in-toto.io/Statement/v1","predicateType":V.PREDICATE,"subject":[{"name":"receipt.json","digest":{"sha256":V.sha(raw)}}]}}}]
    return d,archives,policy,bom,closure,static,records,contents,attest,package,package_tree,V.sha(admission),lock


class OfficialSynthetic(unittest.TestCase):
    def run_fixture(self,f):
        d,a,p,b,c,s,records,contents,attest,recipe,tree,review_sha,lock=f
        with patch.object(V,"LOCK",lock):
            return V._verify_and_render(d,a,p,b,c,s,package_recipe=recipe,package_tree=tree,approved_review_policy_sha=review_sha,
                get=lambda path:copy.deepcopy(records[path]),exact_content=lambda get,path,rev,maximum:contents[path,rev],attest=attest)
    def test_synthetic_complete_proof_binding(self):
        result=self.run_fixture(scenario())
        with zipfile.ZipFile(io.BytesIO(result[ARCHIVE])) as z:
            self.assertEqual(z.read(DLL),b"synthetic original DLL");self.assertEqual(z.read(CLI),b"synthetic original CLI")
            self.assertEqual(V.declaration_entry(z.read(ROOT_LICENSE)),{"bytes":ROOT_LICENSE_BYTES,"sha256":ROOT_LICENSE_SHA256})
        receipt=json.loads(result[RECEIPT]);self.assertFalse(receipt["releaseAuthorized"] or receipt["publishEligible"] or receipt["consumerLockAuthorized"])
    def test_attested_rights_count_must_match_exact_package_notices(self):
        # Every synthetic receipt, policy and outer artifact is rebound to the
        # changed claim; reject even a matching attestation with a wrong count.
        for wrong in (2,True):
            with self.subTest(count=wrong),self.assertRaisesRegex(ValueError,"Actual rights notice count"):
                self.run_fixture(scenario(notice_count=wrong))
    def test_reviewed_producer_filename_and_step_are_exact(self):
        for opts in ({"raw_filename":"windows-0111-raw-candidate.zip"},{"raw_step":"Upload exact reviewed raw candidate transport"}):
            with self.subTest(opts=opts),self.assertRaises(ValueError):self.run_fixture(scenario(**opts))
    def test_post_upload_retention_identity_not_part_of_own_proof(self):
        role="immutable_candidate_retention";name=V.review_artifact(role)
        first=scenario();second=scenario(retained_artifact_id=420,retained_expiry="2027-01-10T00:00:00Z")
        self.assertEqual(first[1][role],second[1][role]);self.assertEqual(first[0],second[0]);self.assertNotEqual(first[11],second[11])
        self.run_fixture(first);self.run_fixture(second)
        for field,value in (("id",421),("expires_at","2027-01-11T00:00:00Z"),("expired",True),("name","other"),("size_in_bytes",1),("digest","sha256:"+"0"*64)):
            f=list(scenario());row=next(a for a in f[6]["actions/runs/102/artifacts?per_page=100"]["artifacts"] if a["name"]==name);row[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):self.run_fixture(f)
        f=list(scenario());row=next(a for a in f[6]["actions/runs/102/artifacts?per_page=100"]["artifacts"] if a["name"]==name);row["workflow_run"]["id"]=999
        with self.assertRaises(ValueError):self.run_fixture(f)
    def test_no_policy_or_wrong_official_outer_digest(self):
        f=list(scenario());del f[7][V.REVIEW_POLICY,f[9]]
        with self.assertRaises((KeyError,ValueError)):self.run_fixture(f)
        f=list(scenario());f[6]["actions/runs/101/artifacts?per_page=100"]["artifacts"][0]["digest"]="sha256:"+"0"*64
        with self.assertRaises(ValueError):self.run_fixture(f)
    def test_nonpass_job_and_same_actor_review_denied(self):
        f=list(scenario());f[6]["actions/runs/101/attempts/1/jobs?per_page=100"]["jobs"][0]["steps"][0]["conclusion"]="skipped"
        with self.assertRaises(ValueError):self.run_fixture(f)
        f=list(scenario());f[6]["actions/runs/102"]["actor"]["id"]=998
        with self.assertRaises(ValueError):self.run_fixture(f)
    def test_missing_later_receipt_or_bad_attestation_denied(self):
        f=list(scenario());del f[1]["clean_relink"]
        with self.assertRaises(ValueError):self.run_fixture(f)
        f=list(scenario());original=f[8]
        def wrong(raw,head):
            row=original(raw,head);row[0]["verificationResult"]["signature"]["certificate"]["runInvocationURI"]="wrong";return row
        f[8]=wrong
        with self.assertRaises(ValueError):self.run_fixture(f)
    def test_retention_bytes_differ_even_if_official_outer_digest_matches(self):
        f=list(scenario());role="immutable_candidate_retention";name=V.review_artifact(role)
        raw=f[1][role]
        with zipfile.ZipFile(io.BytesIO(raw)) as z:items={n:z.read(n) for n in z.namelist()}
        items["retained-candidate.zip"]+=b"changed";f[1][role]=archive(items)
        row=next(a for a in f[6]["actions/runs/102/artifacts?per_page=100"]["artifacts"] if a["name"]==name)
        row["size_in_bytes"]=len(f[1][role]);row["digest"]="sha256:"+V.sha(f[1][role])
        # Even a subsequently approved policy pin matching the changed outer
        # archive cannot override the original inner transport commitment.
        key=(V.REVIEW_POLICY,f[9]);admission=json.loads(f[7][key]);admission["retentionArtifact"].update(bytes=len(f[1][role]),sha256=V.sha(f[1][role]));f[7][key]=V.canonical(admission);f[11]=V.sha(f[7][key])
        with self.assertRaisesRegex(ValueError,"Original retained candidate bytes changed"):self.run_fixture(f)

if __name__=="__main__":unittest.main()
