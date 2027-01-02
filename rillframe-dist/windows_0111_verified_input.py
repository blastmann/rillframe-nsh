"""Future main package-only official input verifier; no CLI or workflow activation.

Reuse the reviewed GET-only/authenticated gh session, not the legacy r4 role
or its policy. Production entry requires an independently approved committed
policy, exact original Actions ZIPs and actual attestations of later receipts.
The package adapter returns candidate bytes, never release authority.
"""
from __future__ import annotations
import io
import json
from pathlib import Path
import runpy
import stat
import tempfile
import tomllib
import zipfile

from windows_0111_package_adapter import (canonical, sha, read, bounded, raw_members,
    render_package, declaration_entry, META, MAX_TOTAL, need, HEADERS, ROOT_LICENSE)
from windows_0111_package_intake_contract import (inspect_intake, SAME_JOB, LATER,
    OPTIONAL_SAME_JOB_FILES, positive, digest, git_id)

HERE = Path(__file__).resolve().parent
REPO = "blastmann/rillframe-nsh"
REPO_ID = 1493890331
OWNER_ID = 2032369
WORKFLOW_ID = 470318517
WORKFLOW = ".github/workflows/rillframe-windows-desktop-release-r2.yml"
PRODUCER_BRANCH = "dot/windows-0111-notice-candidate-intake"
PRODUCER_JOB = "observe-windows-0111-producer"
REVIEW_JOB = "review-windows-0111-package-input"
REVIEW_ENV = "windows-desktop-0111-package-review"
REVIEW_POLICY = "rillframe-dist/windows-0111-official-intake-review-policy.json"
SOURCE = "fdb1e991146ce5cd8cdb0c43b82997183abb104a"
SOURCE_TREE = "0ac582c5ae91db5cd29ac6fc92043eeb9ca89f7c"
LOCK = "4417a2b850fec4fea659715cbe6a492040fde86a2d882fb7d459cb4b383f9a9f"
TARGET = "x86_64-pc-windows-msvc"
FEATURES = "desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib".split(",")
RAW_ARTIFACT = "nsh-windows-0111-raw-candidate-transport"
RAW_FILENAME = "candidate.zip"  # reviewed #55 V3 producer upload basename
RAW_ROLE = "rawCandidate"
ROLES = {RAW_ROLE, *SAME_JOB, *LATER}
ACTIONS_CAP = 350 << 20
FALSE_FIELDS = {"publishEligible", "releaseAuthorized", "consumerLockAuthorized"}
PRODUCER_STEPS = {
    "Require exact independently reviewed non-main recipe",
    "Separate current CPWL native-layout preflight",
    "Upload sanitized current standard native layout evidence",
    "Observe locked graph, same-source CLI and Windows DLL/ABI evidence",
    "Upload only sanitized standard source-first compile metadata",
    "Upload only sanitized observation metadata (never DLL or package)",
    "Upload sanitized standard native source proof only",
    "Exact current standard-user three foreign fixtures",
    "Upload sanitized standard-user foreign proof only",
    "Retain reviewed raw candidate transport (not Release)",  # reviewed #55 V3 candidate mode
}
REVIEW_STEPS = {"linked_source_closure": "Verify actual selected linked source closure",
    "notices_rights": "Review exact notices and source rights",
    "runtime_redistribution": "Verify runtime redistribution materials",
    "clean_relink": "Verify actual clean relink evidence",
    "immutable_candidate_retention": "Retain exact original candidate bytes"}
REVIEW_REQUIRED = set(REVIEW_STEPS.values()) | {"Attest exact independent review receipts",
    "Upload exact independent review evidence"}
PREDICATE = "https://slsa.dev/provenance/v1"


def same(actual, expected, why):
    # Exact canonical JSON comparison, including primitive types.
    need(canonical(actual) == canonical(expected), why)


def exact_fields(value, keys, why):
    need(type(value) is dict and set(value) == set(keys), why)


def false_fields(row):
    need(all(row.get(k) is False for k in FALSE_FIELDS), "Unexpected formal authority")


def review_artifact(role):
    return "nsh-windows-0111-review-" + role.replace("_", "-")


def recipe_pins(get, exact_content, role):
    exact_fields(role, ("recipeCommit", "recipeTree", "workflowSha256"), "Exact recipe pins")
    need(git_id(role["recipeCommit"]) and git_id(role["recipeTree"]) and digest(role["workflowSha256"]), "Recipe pin format")
    c = get("git/commits/" + role["recipeCommit"])
    same((c.get("sha"), c.get("tree", {}).get("sha")), (role["recipeCommit"], role["recipeTree"]), "Official recipe tree differs")
    workflow = exact_content(get, WORKFLOW, role["recipeCommit"], 128 << 10)
    need(sha(workflow) == role["workflowSha256"], "Independently reviewed workflow bytes differ")


def load_review_policy(get, exact_content, package_recipe, package_tree, approved_sha, declaration):
    need(git_id(package_recipe) and git_id(package_tree) and digest(approved_sha), "Reviewed package recipe and policy pins required")
    c = get("git/commits/" + package_recipe)
    same((c.get("sha"), c.get("tree", {}).get("sha")), (package_recipe, package_tree), "Package recipe tree differs")
    # Exact current main only; no older arbitrary commit as a policy authority.
    ref = get("git/ref/heads/main")
    same(ref.get("object", {}).get("sha"), package_recipe, "Reviewed package recipe no longer exact main")
    raw = exact_content(get, REVIEW_POLICY, package_recipe, META)
    need(sha(raw) == approved_sha, "Independently approved committed intake policy differs")
    policy = read(raw)
    need(raw == canonical(policy), "Canonical reviewed intake policy")
    exact_fields(policy, {"schemaVersion", "purpose", "intakeDeclarationSha256", "producer", "review", "reviewRunId", "reviewerUserId", "retentionArtifact"} | FALSE_FIELDS,
                 "Exact reviewed intake policy shape")
    same((policy["schemaVersion"], policy["purpose"], policy["intakeDeclarationSha256"]),
         (1, "windows-0111-official-package-intake-review", sha(canonical(declaration))), "Reviewed exact declaration differs")
    need(positive(policy["reviewRunId"]) and positive(policy["reviewerUserId"]), "Independent review IDs")
    false_fields(policy)
    retained=policy["retentionArtifact"]
    exact_fields(retained,{"id","bytes","sha256","expiresAt"},"Exact post-upload retention pin")
    need(positive(retained["id"]) and retained["id"]!=declaration[RAW_ROLE]["artifactId"] and positive(retained["bytes"])
         and digest(retained["sha256"]) and type(retained["expiresAt"]) is str and bool(retained["expiresAt"]),
         "Actual post-upload retention pin invalid")
    recipe_pins(get, exact_content, policy["producer"])
    recipe_pins(get, exact_content, policy["review"])
    need(policy["producer"]["recipeCommit"] != policy["review"]["recipeCommit"] and policy["review"]["recipeCommit"] != package_recipe,
         "Producer, prior independent review and package recipe must differ")
    return policy


def official_run(get, run_id, recipe, branch, job_name, required_steps):
    need(positive(run_id), "Official positive run ID required")
    run = get(f"actions/runs/{run_id}")
    expected = {"id": run_id, "run_attempt": 1, "workflow_id": WORKFLOW_ID,
                "head_branch": branch, "head_sha": recipe, "event": "workflow_dispatch",
                "path": WORKFLOW, "status": "completed", "conclusion": "success"}
    same({k:run.get(k) for k in expected}, expected, "Official run scope or terminal differs")
    same((run.get("repository",{}).get("id"), run.get("head_repository",{}).get("id")), (REPO_ID, REPO_ID), "Official repository differs")
    actors = [run.get(name,{}).get("id") for name in ("actor","triggering_actor")]
    need(all(positive(a) for a in actors), "Unknown actual run actors")
    jobs = get(f"actions/runs/{run_id}/attempts/1/jobs?per_page=100")
    rows = jobs.get("jobs")
    need(type(rows) is list and type(jobs.get("total_count")) is int and jobs["total_count"] == len(rows) <= 100,
         "Incomplete official job listing")
    active = [j for j in rows if j.get("conclusion") != "skipped"]
    need(len(active)==1 and active[0].get("name")==job_name, "Unexpected executed job scope")
    job = active[0]
    need(positive(job.get("id")), "Official job ID absent")
    expected_job = {"run_id":run_id,"run_attempt":1,"head_sha":recipe,"status":"completed","conclusion":"success"}
    same({k:job.get(k) for k in expected_job}, expected_job, "Official job identity differs")
    steps = job.get("steps")
    need(type(steps) is list and len(steps)<=100, "Official step listing missing")
    for name in required_steps:
        matching=[s for s in steps if s.get("name")==name]
        need(len(matching)==1 and matching[0].get("status")=="completed" and matching[0].get("conclusion")=="success",
             "Required actual successful step missing: "+name)
    return job["id"],set(actors)


def official_artifacts(get, run_id, recipe, branch, archives, role_names, ids=None):
    listing=get(f"actions/runs/{run_id}/artifacts?per_page=100")
    rows=listing.get("artifacts")
    need(type(rows) is list and type(listing.get("total_count")) is int and listing["total_count"]==len(rows)==len(role_names)
         and {r.get("name") for r in rows}==set(role_names.values()), "Exact official artifact inventory")
    need(set(archives)==set(role_names), "Exact outer archive roles")
    out={}
    for role,name in role_names.items():
        row=next(r for r in rows if r["name"]==name)
        raw=archives[role];bounded(raw,ACTIONS_CAP if role in (RAW_ROLE,"immutable_candidate_retention") else 32<<20)
        need(positive(row.get("id")) and row.get("expired") is False, "Expired or unknown official artifact")
        if ids is not None:same(row["id"],ids[role],"Official artifact ID differs")
        same((row.get("size_in_bytes"),row.get("digest")),(len(raw),"sha256:"+sha(raw)),"Official outer archive digest/size differs")
        w=row.get("workflow_run",{})
        expected={"id":run_id,"head_sha":recipe,"head_branch":branch,"repository_id":REPO_ID,"head_repository_id":REPO_ID}
        same({k:w.get(k) for k in expected},expected,"Wrong official artifact run/repository")
        out[role]=row
    need(len({r["id"] for r in out.values()})==len(out),"Duplicate artifact ID")
    return out


def members(raw, caps):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist()
        need(len(rows)==len(caps) and {i.filename for i in rows}==set(caps)
             and sum(i.file_size for i in rows)<=sum(caps.values()),"Exact outer archive members")
        for i in rows:
            need(i.orig_filename==i.filename and not i.is_dir() and 0<i.file_size<=caps[i.filename]
                 and not i.flag_bits&1 and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG)
                 and i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED),"Invalid outer archive member")
        out={i.filename:z.read(i) for i in rows}
        need(all(len(out[i.filename])==i.file_size for i in rows),"Outer member byte length differs")
        return out


def producer_inputs(get, exact_content, declaration, policy, archives):
    i=declaration["identity"];p=policy["producer"]
    same((i["recipeCommit"],i["recipeTree"]),(p["recipeCommit"],p["recipeTree"]),"Producer reviewed recipe differs")
    job,actors=official_run(get,i["runId"],p["recipeCommit"],PRODUCER_BRANCH,PRODUCER_JOB,PRODUCER_STEPS)
    same(job,i["jobId"],"Independent candidate job differs")
    role_names={RAW_ROLE:RAW_ARTIFACT,**{r:n for r,(n,_) in SAME_JOB.items()}}
    ids={RAW_ROLE:declaration[RAW_ROLE]["artifactId"],**{r:declaration["sameJob"][r]["artifactId"] for r in SAME_JOB}}
    official_artifacts(get,i["runId"],p["recipeCommit"],PRODUCER_BRANCH,archives,role_names,ids)
    transport=members(archives[RAW_ROLE],{RAW_FILENAME:MAX_TOTAL})[RAW_FILENAME]
    same_job={}
    for role,(_,required) in SAME_JOB.items():
        names=set(declaration["sameJob"][role]["files"])
        need(set(required)<=names<=set(required)|OPTIONAL_SAME_JOB_FILES.get(role,set()),"Unexpected same-job members")
        same_job[role]=members(archives[role],{n:META for n in names})
    files=raw_members(transport)
    producer=read(same_job["producer"]["producer-evidence.json"])
    graph=read(same_job["producer"]["cargo-review.json"])
    source=get("git/commits/"+SOURCE)
    same((source.get("sha"),source.get("tree",{}).get("sha")),(SOURCE,SOURCE_TREE),"Combined source Git identity differs")
    lock=exact_content(get,"Cargo.lock",SOURCE,2<<20)
    need(sha(lock)==LOCK,"Official source Cargo.lock differs")
    profile=tomllib.loads(exact_content(get,"Cargo.toml",SOURCE,META).decode("utf-8"))["profile"]["release"]
    same({k:profile.get(k) for k in ("opt-level","lto","codegen-units")},{"opt-level":3,"lto":"fat","codegen-units":1},"Fixed source release profile differs")
    expected={"schema":"nsh-windows-0111-producer-observation-v6","status":"IMPORT_REVIEW_REQUIRED","failedStage":None,
        "combinedSourceRevision":SOURCE,"combinedSourceTree":SOURCE_TREE,"cargoLockSha256":LOCK,"target":TARGET,
        "features":FEATURES,"recipeHeadSha":p["recipeCommit"],"recipeTree":p["recipeTree"],"runId":i["runId"],"runAttempt":1,
        "recipeRef":"refs/heads/"+PRODUCER_BRANCH,"repository":REPO,"cHeaderChecks":"3/3 passed"}
    same({k:producer.get(k) for k in expected},expected,"Actual producer evidence identity or terminal differs")
    for k in ("publishEligible","noticePolicyApproved","linkedBomVerified","releaseAuthorized","sourceCompletenessVerified",
              "sourceCorrespondenceVerified","relinkVerified","promotionAuthorized","completeToolchainIdentityVerified"):
        need(producer.get(k) is False,"Producer false authority changed")
    expected_graph={"sourceRevision":SOURCE,"sourceTree":SOURCE_TREE,"cargoLockSha256":LOCK,"target":TARGET,"features":FEATURES}
    same({k:graph.get(k) for k in expected_graph},expected_graph,"Actual selected graph differs")
    need(type(graph.get("packages")) is list and positive(graph.get("normalAndBuildCount"))
         and graph["normalAndBuildCount"]==len(graph["packages"]),"Actual selected graph incomplete")
    for role,name in (("cli","nsh.exe"),("dll","nsh_platform_windows.dll")):
        same({"bytes":producer[role]["size"],"sha256":producer[role]["sha256"]},declaration_entry(files[name]),"Original producer binary bytes differ")
    direct=producer["directRootLink"]
    same((direct.get("schema"),direct.get("linkExitCode"),direct.get("rootDll")),
         ("windows-0111-direct-root-link-v1",0,declaration_entry(files["nsh_platform_windows.dll"])),"Direct root link differs")
    need(digest(direct.get("expandedArgumentSha256")) and type(producer.get("toolchainPreflight")) is dict
         and type(producer.get("toolchainObservation")) is dict and type(direct.get("compilerExecutable")) is dict
         and type(direct.get("compilerVersion")) is str,"Actual tool/link identity incomplete")
    identity={"sourceCommit":SOURCE,"sourceTree":SOURCE_TREE,"recipeCommit":p["recipeCommit"],"recipeTree":p["recipeTree"],
        "runId":i["runId"],"attempt":1,"jobId":job,"target":TARGET,"lockSha256":LOCK,
        "toolchainSha256":sha(canonical({"toolchainPreflight":producer["toolchainPreflight"],"toolchainObservation":producer["toolchainObservation"],
            "compilerExecutable":direct["compilerExecutable"],"compilerVersion":direct["compilerVersion"]})),
        "featuresSha256":sha(canonical(FEATURES)),"profileSha256":sha(canonical(profile)),"linkFlagsSha256":direct["expandedArgumentSha256"],
        "dllSha256":sha(files["nsh_platform_windows.dll"]),"cliSha256":sha(files["nsh.exe"])}
    same(identity,i,"Declaration not derived from authenticated actual producer records")
    need(inspect_intake(declaration,identity).state=="SHAPE_VALID_NOT_ADMITTED","Derived intake shape differs")
    verify_native_receipts(same_job,identity,files)
    return identity,transport,same_job,actors


def verify_native_receipts(rows,i,files):
    """Independent exact scope and pending positive fixture cross-links, not UI/hardware PASS."""
    plan_raw=rows["source_native"]["standard-user-native-plan.json"]
    source_raw=rows["source_native"]["standard-user-source-evidence.json"]
    plan,source,summary=map(read,(plan_raw,source_raw,rows["foreign_native"]["summary.json"]))
    recipe={"recipeHead":i["recipeCommit"],"recipeTree":i["recipeTree"],"runId":i["runId"]}
    current=plan["currentSameRun"];common=current["candidatePlan"]
    same((common.get("cli"),common.get("dll")),(declaration_entry(files["nsh.exe"]),declaration_entry(files["nsh_platform_windows.dll"])),"Actual plan original binaries differ")
    checksum_rows={n:v for n,v in rows["producer"].items() if n!="SHA256SUMS"}
    checksums="".join(f"{sha(v)}  {n}\n" for n,v in sorted(checksum_rows.items())).encode("ascii")
    need(rows["producer"]["SHA256SUMS"]==checksums,"Exact producer artifact checksum inventory")
    same({k:common[k] for k in recipe},recipe,"Actual plan recipe differs")
    same((plan.get("status"),common.get("source"),common.get("tree"),common.get("lockSha256")),("NOT_ADMITTED",SOURCE,SOURCE_TREE,LOCK),"Actual plan identity")
    same((current.get("currentLayoutReceiptSha256"),current.get("originalProducerReceiptSha256"),current.get("exactGraphSha256")),
        (sha(rows["layout"]["native-layout.json"]),sha(rows["producer"]["producer-evidence.json"]),sha(rows["producer"]["cargo-review.json"])),"Actual plan evidence links")
    same((source.get("schema"),source.get("status"),source.get("planSha256")),(3,"SOURCE_FIXTURES_PENDING_EXTERNAL_CALLER",sha(plan_raw)),"Actual source observation scope")
    s=source["source"];tests=s["sourceTests"];d3d=s["d3d"]
    same((tests.get("passed"),tests.get("failed"),tests.get("ignored")),(27,0,0),"Actual source fixture count")
    need(type(tests["names"]) is list and len(tests["names"])==len(set(tests["names"]))==27,"Source fixture names")
    same((d3d.get("status"),d3d["result"].get("passed"),d3d["result"].get("failed"),d3d["result"].get("ignored")),
        ("ACTUAL_SOURCE_D3D_FIXTURE_PENDING_CALLER",1,0,0),"Actual WARP fixture result")
    need(s.get("nativeCandidateDllUsedBySourceTests") is False and canonical(s["sourceCompile"])==rows["source_first"]["standard-source-first.json"],"Source executable fixture evidence differs")
    for row in (source,summary):need(row.get("externalCallerVerified") is False and row.get("hardwareAcceptance") is False and row.get("releaseAuthorized") is False,"Pending evidence authority differs")
    need(d3d.get("hardwareAcceptance") is False and all(summary.get(k) is False for k in ("actualProductUiAcceptance","rightsApproved","packageApproved","retentionAuthorized")),"Pending native/rights authority differs")
    same((summary.get("schema"),summary.get("scope"),summary.get("status"),summary.get("recipe"),summary.get("sourceSha256"),summary.get("planSha256"),summary.get("layoutSha256")),
        (1,"SAME_RUN_STANDARD_USER_NATIVE_ONLY","PENDING_EXTERNAL_CALLER",recipe,sha(source_raw),sha(plan_raw),sha(rows["layout"]["native-layout.json"])),"Actual foreign summary differs")
    cases=("test-desktop-embed.py","test-desktop-host-r2.py","test-desktop-host-r3.py")
    need(type(summary.get("foreign")) is list and len(summary["foreign"])==3,"Actual foreign fixtures absent")
    for case,item in zip(cases,summary["foreign"]):
        raw=rows["foreign_native"][case.removesuffix(".py")+".json"];v=read(raw)
        same(item,{"case":case,"receiptSha256":sha(raw),"status":"STANDARD_USER_NATIVE_FOREIGN_PENDING_EXTERNAL_CALLER"},"Foreign summary receipt link")
        same((v.get("schema"),v.get("status"),{k:v[k] for k in recipe}),(9,"STANDARD_USER_NATIVE_FOREIGN_PENDING_EXTERNAL_CALLER",recipe),"Actual foreign run identity")
        claim=v["typedForeign"]["claim"];result=v["typedForeign"]["result"]
        same((claim.get("case"),claim.get("candidateSha256"),claim.get("candidateSize"),claim.get("nativePlanSha256"),claim.get("sourceObservationSha256")),(case,i["dllSha256"],len(files["nsh_platform_windows.dll"]),sha(plan_raw),sha(source_raw)),"Actual foreign binary link")
        same((result.get("case"),result.get("candidateSha256"),result.get("foreignAbiPass"),result.get("hardwareAcceptance"),result.get("releaseAuthorized")),(case,i["dllSha256"],True,False,False),"Actual foreign ABI result")
        need(v.get("candidateLoaded") is True and v.get("externalCallerVerified") is False and v.get("releaseAuthorized") is False,"Pending foreign authority differs")

def independent_approval(get, run_id, reviewer, actors):
    route=f"environments/{REVIEW_ENV}"
    env=get(route);branches=get(route+"/deployment-branch-policies")
    same((env.get("name"),env.get("deployment_branch_policy")),
        (REVIEW_ENV,{"protected_branches":False,"custom_branch_policies":True}),"Independent review environment absent")
    rules=[r for r in env.get("protection_rules",[]) if r.get("type")=="required_reviewers"]
    need(len(rules)==1 and rules[0].get("prevent_self_review") is True and rules[0].get("reviewers"),"Independent reviewer configuration absent")
    rows=branches.get("branch_policies")
    need(type(rows) is list and type(branches.get("total_count")) is int and branches["total_count"]==len(rows)==1
         and rows[0].get("type")=="branch" and rows[0].get("name")=="main","Only main review environment branch allowed")
    approvals=get(f"actions/runs/{run_id}/approvals")
    need(type(approvals) is list and len(approvals)<=100,"Missing actual protected review history")
    scoped=[r for r in approvals if type(r.get("environments")) is list and any(e.get("name")==REVIEW_ENV for e in r["environments"])]
    need(len(scoped)==1 and scoped[0].get("state")=="approved" and positive(scoped[0].get("user",{}).get("id"))
         and scoped[0]["user"]["id"]==reviewer and reviewer not in actors,"Exact independent actual protected reviewer absent")


def verified_review_statement(rows, recipe, run_id, raw):
    uri=f"https://github.com/{REPO}/{WORKFLOW}@refs/heads/main";repo_uri=f"https://github.com/{REPO}"
    need(type(rows) is list and len(rows)==1,"Exactly one officially verified review attestation required")
    result=rows[0].get("verificationResult",{});cert=result.get("signature",{}).get("certificate",{})
    expected={"issuer":"https://token.actions.githubusercontent.com","subjectAlternativeName":uri,
        "buildSignerURI":uri,"buildSignerDigest":recipe,"buildConfigURI":uri,"buildConfigDigest":recipe,
        "runnerEnvironment":"github-hosted","sourceRepositoryURI":repo_uri,"sourceRepositoryDigest":recipe,
        "sourceRepositoryRef":"refs/heads/main","sourceRepositoryIdentifier":str(REPO_ID),
        "sourceRepositoryOwnerIdentifier":str(OWNER_ID),"sourceRepositoryVisibilityAtSigning":"public",
        "buildTrigger":"workflow_dispatch","runInvocationURI":f"{repo_uri}/actions/runs/{run_id}/attempts/1"}
    same({k:cert.get(k) for k in expected},expected,"Wrong cryptographically verified review certificate identity")
    statement=result.get("statement",{})
    need(type(result.get("verifiedTimestamps")) is list and bool(result["verifiedTimestamps"]),"Verified timestamp absent")
    same((statement.get("_type"),statement.get("predicateType"),statement.get("subject")),
        ("https://in-toto.io/Statement/v1",PREDICATE,[{"name":"receipt.json","digest":{"sha256":sha(raw)}}]),"Wrong review attestation subject")


def role_proof(role, proof, declaration, reviewer, notice_count):
    """Exact future reviewer result shape; trusted reviewed run/attestation is mandatory.

    No synthesized rights verdict here. Actual role workflows must produce these
    material/result commitments from the real source/relink/rights review.
    """
    exact_fields(proof,{"schemaVersion","purpose","role","identity","inputs","actualEvidence"},"Exact role proof shape")
    same((proof["schemaVersion"],proof["purpose"],proof["role"],proof["identity"],proof["inputs"]),
         (1,"windows-0111-independent-review-proof",role,declaration["identity"],declaration["inputs"]),"Role proof subject differs")
    e=proof["actualEvidence"];inputs=declaration["inputs"]
    if role=="linked_source_closure":
        exact_fields(e,{"selectedLinkedMembers","unresolvedSelectedMembers","sourceClosureSha256","sourceArchiveInventorySha256"},"Linked closure evidence fields")
        need(positive(e["selectedLinkedMembers"]) and type(e["unresolvedSelectedMembers"]) is int and e["unresolvedSelectedMembers"]==0
             and e["sourceClosureSha256"]==inputs["sourceClosureSha256"] and digest(e["sourceArchiveInventorySha256"]),"Actual linked source closure incomplete")
    elif role=="notices_rights":
        exact_fields(e,{"reviewPolicySha256","bomSha256","noticeCount","reviewerUserId","rightsReviewEvidenceSha256"},"Notices/rights evidence fields")
        same((e["reviewPolicySha256"],e["bomSha256"],e["reviewerUserId"]),(inputs["policySha256"],inputs["bomSha256"],reviewer),"Exact independent rights subject")
        need(positive(e["noticeCount"]) and e["noticeCount"]==notice_count and digest(e["rightsReviewEvidenceSha256"]),"Actual rights notice count or review proof differs")
    elif role=="runtime_redistribution":
        exact_fields(e,{"redistributableComponents","runtimeInventorySha256","runtimeRedistributionReviewSha256"},"Runtime redistribution fields")
        need(positive(e["redistributableComponents"]) and digest(e["runtimeInventorySha256"]) and digest(e["runtimeRedistributionReviewSha256"]),"Actual runtime redistribution proof absent")
    elif role=="clean_relink":
        exact_fields(e,{"cleanRelinkExitCode","sourceClosureSha256","relinkOutputSha256","relinkTranscriptSha256","relinkPolicySha256"},"Actual clean relink fields")
        same((e["cleanRelinkExitCode"],e["sourceClosureSha256"]),(0,inputs["sourceClosureSha256"]),"Actual clean relink result differs")
        need(all(digest(e[k]) for k in ("relinkOutputSha256","relinkTranscriptSha256","relinkPolicySha256")),"Actual relink evidence digests absent")
    elif role=="immutable_candidate_retention":
        exact_fields(e,{"originalRawArtifactId","rawTransportSha256","retainedTransportSha256"},"Exact pre-upload retention fields")
        same((e["originalRawArtifactId"],e["rawTransportSha256"],e["retainedTransportSha256"]),
             (declaration[RAW_ROLE]["artifactId"],inputs["rawTransportSha256"],inputs["rawTransportSha256"]),"Exact maintained raw retention differs")
    else:
        raise ValueError("Unknown review role")


def later_inputs(get, attest, declaration, policy, archives, producer_actors, transport, notice_count):
    review=policy["review"];recipe=review["recipeCommit"];run_id=policy["reviewRunId"]
    need(run_id!=declaration["identity"]["runId"],"Independent later review run required")
    for role,row in declaration["later"].items():
        same((row["proofRecipeCommit"],row["proofRunId"]),(recipe,run_id),"Exact consolidated independent review run differs")
    job,actors=official_run(get,run_id,recipe,"main",REVIEW_JOB,REVIEW_REQUIRED)
    independent_approval(get,run_id,policy["reviewerUserId"],producer_actors|actors)
    official=official_artifacts(get,run_id,recipe,"main",archives,{r:review_artifact(r) for r in LATER})
    # This metadata exists only after upload. Bind it through the separately
    # approved later committed policy, never through bytes inside this artifact.
    row=official["immutable_candidate_retention"]; retained=archives["immutable_candidate_retention"]
    same({"id":row["id"],"bytes":len(retained),"sha256":sha(retained),"expiresAt":row.get("expires_at")},
         policy["retentionArtifact"],"Exact post-upload retention artifact differs")
    receipts={}
    for role in sorted(LATER):
        caps={"receipt.json":META,"proof.json":META}
        if role=="immutable_candidate_retention":caps["retained-candidate.zip"]=MAX_TOTAL
        data=members(archives[role],caps);raw=data["receipt.json"];proof_raw=data["proof.json"]
        same(declaration_entry(raw),declaration["later"][role]["receipt"],"Independent official receipt commitment differs")
        row,proof=read(raw),read(proof_raw)
        need(raw==canonical(row) and proof_raw==canonical(proof),"Canonical independent review records required")
        exact_fields(row,{"schemaVersion","purpose","role","identity","inputs","proofRecipeCommit","proofRunId","proofJobId","proofSha256","outcome"}|FALSE_FIELDS,
                     "Exact independent role receipt fields")
        same((row["schemaVersion"],row["purpose"],row["role"],row["identity"],row["inputs"],row["proofRecipeCommit"],row["proofRunId"],row["proofJobId"],row["proofSha256"],row["outcome"]),
             (1,"windows-0111-independent-review-receipt",role,declaration["identity"],declaration["inputs"],recipe,run_id,job,sha(proof_raw),"ACTUAL_ROLE_VERIFIED"),"Actual independent review receipt differs")
        false_fields(row)
        role_proof(role,proof,declaration,policy["reviewerUserId"],notice_count)
        if role=="immutable_candidate_retention":need(data["retained-candidate.zip"]==transport,"Original retained candidate bytes changed")
        verified_review_statement(attest(raw,recipe),recipe,run_id,raw)
        receipts[role]=raw
    return receipts


def _verify_and_render(declaration, archives, policy_bytes, bom, source_closure, static_members, *,
                       package_recipe, package_tree, approved_review_policy_sha, get, exact_content, attest):
    """Private source-test seam; only actual trusted session calls production façade."""
    need(type(declaration) is dict and type(archives) is dict and set(archives)==ROLES,"Exact declaration and artifact transport paths")
    # Initial shape check is not trusted identity; derive independently below.
    need(inspect_intake(declaration,declaration.get("identity")).state=="SHAPE_VALID_NOT_ADMITTED","Declaration shape invalid")
    snapshot=canonical(declaration);declaration=json.loads(snapshot)
    review=load_review_policy(get,exact_content,package_recipe,package_tree,approved_review_policy_sha,declaration)
    identity,transport,same_job,actors=producer_inputs(get,exact_content,declaration,review,{r:archives[r] for r in {RAW_ROLE,*SAME_JOB}})
    need(type(static_members) is dict,"Exact package static member mapping required")
    # The V3 renderer confirms the same static set, root Apache pin and full
    # BOM notice closure. Bind the separately attested count to that exact set.
    notice_count=len(set(static_members)-HEADERS-{ROOT_LICENSE})
    later=later_inputs(get,attest,declaration,review,{r:archives[r] for r in LATER},actors,transport,notice_count)
    # Exact immutable reviewed bytes already authenticated above. Renderer still
    # performs byte/shape/post-review mutation checks and returns candidate bytes.
    expected=(snapshot,canonical(identity),transport,tuple((r,tuple(sorted(m.items()))) for r,m in sorted(same_job.items())),
              tuple(sorted(later.items())),policy_bytes,bom,source_closure,tuple(sorted(static_members.items())))
    def bound_verifier(*args):
        need(args==expected,"Renderer input changed after official verification")
        return None
    return render_package(declaration,identity,transport,same_job,later,policy_bytes,bom,source_closure,static_members,
                          verify_official_review=bound_verifier)


def render_from_official_inputs(declaration, archives, policy_bytes, bom, source_closure, static_members, *,
                                package_recipe, package_tree, approved_review_policy_sha, gh_executable, gh_sha256):
    """Trusted future hosted package-only entry: fixed official GET+attestation.

    No caller-supplied verifier, trust root, API response, credential or Boolean
    success parameter. `archives` contains original Actions transport ZIP bytes
    obtained separately by the reviewed caller. No writing, publishing or build.
    The future exact policy/workflow and actual proof artifacts are not present
    today: this entry must fail closed until independently reviewed and produced.
    """
    old=runpy.run_path(str(HERE/"verify-windows-desktop-attested-input.py"))
    def attest(raw,recipe):
        bounded(raw,META)
        uri=f"https://github.com/{REPO}/{WORKFLOW}@refs/heads/main"
        with tempfile.TemporaryDirectory(prefix="nsh-0111-review-attestation-") as tmp:
            path=Path(tmp)/"receipt.json"
            with path.open("xb") as stream:stream.write(raw)
            result=old["gh_json"](["attestation","verify",str(path),"--hostname","github.com","--repo",REPO,
                "--cert-identity",uri,"--signer-digest",recipe,"--source-ref","refs/heads/main","--source-digest",recipe,
                "--deny-self-hosted-runners","--predicate-type",PREDICATE,"--format","json","--limit","10"])
            need(old["local_file"](path,META)==raw,"Verified receipt staged bytes changed")
            return result
    with old["gh_session"](gh_executable,gh_sha256):
        return _verify_and_render(declaration,archives,policy_bytes,bom,source_closure,static_members,
            package_recipe=package_recipe,package_tree=package_tree,approved_review_policy_sha=approved_review_policy_sha,
            get=old["api"],exact_content=old["exact_content"],attest=attest)
