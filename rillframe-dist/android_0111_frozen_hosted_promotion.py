"""Exact hosted frozen candidate assembly and separate one-shot no-overwrite versioned publication."""
import argparse, io, os, re, stat, subprocess, tempfile, zipfile
from pathlib import Path
import android_0111_frozen_promotion as FP
P=FP.P
need=P.need
REF="refs/heads/codex/nsh-0.11.1-clean-candidate"
ARTIFACT="frozen-schema2-android-cli-candidate"
ADMITTED_STAGING={"releaseId":504291937,"assetId":973087945,"stagingTag":"nsh-0111-source-intake-c87a864d2e1934c9","name":"review-source-only.zip","bytes":228487839,"sha256":"c87a864d2e1934c99436b8c51ec7dd094aef8df817f743952748bf838dd21fce","members":5380,"claimSha256":"cdf5f92f16cb8cf744d207d1440b6350bbeef7792c57c3d9c96dcfd5cecadd02"}
ADMITTED_PUBLICATION=None
CAP=512<<20

def gh(path,raw=False,limit=2<<20):
    b=P.bounded_output(["gh","api",*(["-H","Accept: application/octet-stream"] if raw else []),f"repos/{P.REPO}"+("/"+path if path else "")],limit=limit,timeout=180)
    return b if raw else P.parse(b)

def scope(mode,env):
    need(env["GITHUB_REPOSITORY"]==P.REPO and env["GITHUB_EVENT_NAME"]=="workflow_dispatch" and env["GITHUB_RUN_ATTEMPT"]=="1" and env["GITHUB_WORKFLOW_REF"]==P.REPO+"/"+P.WORKFLOW+"@"+env["GITHUB_REF"],"exact hosted workflow")
    need(env["GITHUB_REF"]==(REF if mode=="candidate" else "refs/heads/main") and env["RUNNER_ENVIRONMENT"]=="github-hosted" and env["GITHUB_JOB"]==("frozen-candidate" if mode=="candidate" else "frozen-publication"),"exact hosted role/ref")
    need(tuple(env[k] for k in ("FROZEN_CANDIDATE","FROZEN_PUBLISH","LEGACY_PUBLISH","RELEASE_ANDROID_EMBED"))==(("true","false","false","false") if mode=="candidate" else ("false","true","false","false")),"exclusive dispatch role")
    head=subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip();tree=subprocess.check_output(["git","rev-parse","HEAD^{tree}"],text=True).strip()
    need(P.hex40(head) and P.hex40(tree) and head==env["GITHUB_SHA"]==env["RELEASE_RECIPE"] and tree==env["RELEASE_TREE"] and env["RELEASE_ATTEMPT"]=="1","exact checkout head/tree")

def member_cap(n):
    if n in {"claim.json","native-fixture.json","review/review.json"}:return 1<<20
    if n=="pair-inputs.json":return 65536
    if n=="native.log":return 8<<20
    if n in {"review/"+x for x in P.REVIEW_FILES}:return 32<<20
    return 256<<20 if re.fullmatch(r"review/materials/[a-f0-9]{64}",n) else 0

def unpack(raw,directory,allowed,*,count,total_cap=CAP):
    need(len(raw)<=CAP,"bounded ZIP")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist();names=[x.filename for x in rows]
        need(type(count) is int and len(rows)==count==len(set(names)) and 0<count<=40020,"exact ZIP member count")
        total=0
        for row in rows:
            n=row.filename;cap=allowed(n);total+=row.file_size
            need(cap and n==row.orig_filename and not row.is_dir() and not row.flag_bits&1 and row.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and stat.S_IFMT(row.external_attr>>16) in (0,stat.S_IFREG) and 0<row.file_size<=cap and total<=total_cap,"unapproved ZIP member")
            path=directory/n;path.parent.mkdir(parents=True,exist_ok=True)
            with z.open(row) as src,path.open("xb") as dst:
                size=0
                while chunk:=src.read(1<<20):
                    size+=len(chunk);need(size<=row.file_size,"member overflow");dst.write(chunk)
                need(size==row.file_size,"member truncation")
            if n.startswith("review/materials/"):need(P.sha_file(path)==path.name,"source object digest mismatch")
    return set(names)

def blob(route,pin,api=gh):
    P.shape(pin,"bytes sha256")
    need(P.positive(pin["bytes"]) and pin["bytes"]<=CAP and P.hex64(pin["sha256"]),"bounded exact transport pin")
    raw=api(route,raw=True,limit=pin["bytes"])
    need(len(raw)==pin["bytes"] and P.sha(raw)==pin["sha256"],"transport identity mismatch")
    return raw

def staging(root,pin,api=gh):
    P.shape(pin,"releaseId assetId stagingTag name bytes sha256 members claimSha256")
    need(P.positive(pin["assetId"]) and P.positive(pin["releaseId"]) and re.fullmatch(r"nsh-0111-source-intake-[a-f0-9]{16}",pin["stagingTag"]) and pin["name"]=="review-source-only.zip" and pin["claimSha256"]==FP.APPROVED_FINAL_CLAIM_SHA and P.hex64(pin["claimSha256"]),"exact admitted review bundle")
    repo=api("");need(repo["full_name"]==P.REPO and repo["private"] is False,"exact public repository")
    release=api(f'releases/{pin["releaseId"]}');asset=api(f'releases/assets/{pin["assetId"]}')
    need(release["id"]==pin["releaseId"] and release["draft"] is True and release["tag_name"]==pin["stagingTag"] and {x["id"] for x in release["assets"]}=={pin["assetId"]},"exact isolated draft source intake")
    need((asset["id"],asset["name"],asset["size"],asset["state"],asset["digest"])==(pin["assetId"],pin["name"],pin["bytes"],"uploaded","sha256:"+pin["sha256"]),"exact staged asset identity")
    names=unpack(blob(f'releases/assets/{pin["assetId"]}',{k:pin[k] for k in ("bytes","sha256")},api),root,member_cap,count=pin["members"])
    required={"claim.json","pair-inputs.json","native-fixture.json","native.log","review/review.json"}|{"review/"+n for n in P.REVIEW_FILES}
    need(required<=names and all(n in required or n.startswith("review/materials/") for n in names),"exact source-only intake scope")
    c,_=FP.admit_claim(root/"claim.json")
    pair_raw=P.G.read_file(root/"pair-inputs.json",65536,c["pairInputSha256"])
    pair,_=FP.bind_pair(c,pair_raw)
    return c,pair

BRIDGE_ARTIFACT="frozen-schema2-source-intake-973087945"
BRIDGE_STEPS=("Read exact reviewed source-only draft with isolated token","Retain exact reviewed source-only bridge artifact")

def bridge_job(jobs,run):
    need(type(jobs) is list and len(jobs)<=6 and len({j["name"] for j in jobs})==len(jobs),"exact hosted bridge job inventory")
    matches=[j for j in jobs if j["name"]=="frozen-source-intake"]
    need(len(matches)==1,"exact unique bridge job")
    j=matches[0]
    need(P.positive(j["id"]) and j["run_id"]==run and j["status"]=="completed" and j["conclusion"]=="success","exact actual source bridge job")
    for step in BRIDGE_STEPS:P.job_step(j,step)
    return j

def bridge_staging(root,env,pin,api=gh):
    ident=env["SOURCE_BRIDGE_ARTIFACT_ID"];run=env["GITHUB_RUN_ID"]
    need(re.fullmatch("[1-9][0-9]{0,19}",ident) is not None and re.fullmatch("[1-9][0-9]{0,19}",run) is not None,"exact same-workflow bridge identifiers")
    ident=int(ident);run=int(run);head=env["GITHUB_SHA"]
    actual=api(f"actions/runs/{run}")
    need((actual["id"],actual["head_sha"],actual["head_branch"],actual["workflow_id"],actual["path"],actual["event"],actual["run_attempt"],actual["status"])==(run,head,REF.removeprefix("refs/heads/"),P.WORKFLOW_ID,P.WORKFLOW,"workflow_dispatch",1,"in_progress"),"exact same-run bridge origin")
    jobs=api(f"actions/runs/{run}/attempts/1/jobs?per_page=100")
    need(jobs["total_count"]==len(jobs["jobs"]),"exact complete bridge job inventory")
    bridge=bridge_job(jobs["jobs"],run)
    candidates=[j for j in jobs["jobs"] if j["name"]=="frozen-candidate"]
    need(len(candidates)==1 and candidates[0]["run_id"]==run and candidates[0]["status"]=="in_progress" and all(j["id"] in (bridge["id"],candidates[0]["id"]) or (j["name"] in {"invalid-frozen-mode","validate","publish","frozen-publication"} and j["status"]=="completed" and j["conclusion"]=="skipped") for j in jobs["jobs"]),"exact candidate/bridge exclusive job scope")
    a=api(f"actions/artifacts/{ident}")
    need((a["id"],a["name"],a["expired"],a["workflow_run"]["id"],a["workflow_run"]["head_sha"])==(ident,BRIDGE_ARTIFACT,False,run,head) and P.positive(a["size_in_bytes"]) and a["size_in_bytes"]<=CAP and type(a["digest"]) is str and a["digest"].startswith("sha256:") and P.hex64(a["digest"][7:]),"exact same-run source bridge wrapper")
    # The source ZIP itself remains the independently reviewed immutable digest;
    # the new Actions wrapper metadata identifies only its actual transport.
    bridge=root/"bridge";bridge.mkdir()
    wrapper=blob(f"actions/artifacts/{ident}/zip",{"bytes":a["size_in_bytes"],"sha256":a["digest"][7:]},api)
    names=unpack(wrapper,bridge,lambda n:{"source-intake-observation.json":65536,"review-source-only.zip":pin["bytes"]}.get(n,0),count=2)
    need(names=={"source-intake-observation.json","review-source-only.zip"},"exact bridge source-only members")
    raw=P.G.read_file(bridge/"source-intake-observation.json",65536);r=P.parse(raw)
    P.shape(r,"schema scope run recipe requestedTree release asset repositoryMutationPerformed releaseAuthorized")
    need(P.pack(r)==raw and type(r["schema"]) is int and r["schema"]==1 and r["scope"]=="OWNED_FIXED_GET_ONLY_DRAFT_SOURCE_BRIDGE_NOT_RELEASE" and type(r["run"]) is int and r["run"]==run and r["recipe"]==head and r["requestedTree"]==env["RELEASE_TREE"] and r["repositoryMutationPerformed"] is False and r["releaseAuthorized"] is False,"exact actual bridge receipt scope")
    rel=r["release"];asset=r["asset"]
    P.shape(rel,"id tag_name target_commitish draft published_at assets")
    P.shape(asset,"id name state size digest")
    need(rel["target_commitish"]=="490c58c3fc9d7147eb9223cd81ac7964358b586c" and rel["published_at"] is None,"isolated source-only draft target")
    # Only the exact reviewed draft fields/underlying bytes are supplied from
    # the same-run bridge; repository and producer API calls remain read-only.
    def local(route,raw=False,limit=2<<20):
        if route=="":return api(route)
        if route==f'releases/{pin["releaseId"]}' and not raw:return rel
        if route==f'releases/assets/{pin["assetId"]}':
            return P.G.read_file(bridge/"review-source-only.zip",pin["bytes"],pin["sha256"]) if raw else asset
        raise ValueError("unapproved bridge source route")
    stage=root/"stage";stage.mkdir()
    c,p=staging(stage,pin,local)
    return c,p,stage

def candidate(output,env,api=gh):
    need(type(ADMITTED_STAGING) is dict and P.hex64(FP.APPROVED_FINAL_CLAIM_SHA),"candidate not admitted")
    scope("candidate",env)
    with tempfile.TemporaryDirectory(prefix="nsh-source-intake-") as td:
        root=Path(td);c,p,root=bridge_staging(root,env,ADMITTED_STAGING,api)
        need(p["upstream"]==FP.F.QUICKJS_UPSTREAM and set(c["rebuildProducers"])=={"linux"},"exact deterministic three producer wrapper scope")
        need(env["RELEASE_RUN"]==str(ADMITTED_STAGING["assetId"]) and env["RELEASE_SOURCE"]==p["upstream"]["commit"] and env["RELEASE_TAG"]==c["releaseIdentity"]["tagProposal"],"exact candidate dispatch identity")
        args=["--claim",str(root/"claim.json"),"--pair",str(root/"pair-inputs.json"),"--native-receipt",str(root/"native-fixture.json"),"--native-log",str(root/"native.log"),"--review-directory",str(root/"review"),"--candidate-output",str(output)]
        for role,kind,producer in [("android","android",p["producers"]["android"]),("linux","linux",p["producers"]["linux"])]+[(k+"-rebuild",k,v) for k,v in c["rebuildProducers"].items()]:
            FP.F.online_identity(kind,producer,api)
            path=root/(role+".zip");path.write_bytes(blob(f'actions/artifacts/{producer["artifactId"]}/zip',{"bytes":producer["zipBytes"],"sha256":producer["zipSha256"]},api))
            args+=["--"+role+"-artifact",str(path)]
        FP.main(args)
        verify_files(output,c["releaseIdentity"],FP.APPROVED_FINAL_CLAIM_SHA)
    return 0

def verify_files(root,identity,claim_sha):
    FP.promotion_identity(identity);names=identity["assets"]
    need({x.name for x in root.iterdir()}==set(names.values()) and all(x.is_file() and not x.is_symlink() for x in root.iterdir()),"exact five candidate files")
    rows={x.name:{"bytes":x.stat().st_size,"sha256":P.sha_file(x)} for x in root.iterdir()};need(all(0<x["bytes"]<=CAP for x in rows.values()),"candidate asset bounds")
    raw=P.G.read_file(root/names["manifest"],1<<20);m=P.parse(raw)
    P.shape(m,"schema scope tagProposal upstream producerPair pairInputSha256 pairSha256 promotionClaimSha256 nativeFixtureReceiptSha256 independentReviewSha256 assets kotlinStdlib androidMinSdk androidAbis rollback formalReleaseAuthorized publishAuthorized consumerDefaultAuthorized")
    need(P.pack(m)==raw and m["schema"]==2 and m["scope"]=="frozen-android-cli-promotion-candidate-only" and m["tagProposal"]==identity["tagProposal"] and m["promotionClaimSha256"]==claim_sha and all(m[k] is False for k in ("formalReleaseAuthorized","publishAuthorized","consumerDefaultAuthorized")) and m["assets"]=={names[k]:rows[names[k]] for k in ("androidAar","linuxCli","evidence")},"candidate manifest preserved")
    need((root/names["checksums"]).read_bytes()=="".join(v["sha256"]+"  "+n+"\n" for n,v in sorted(rows.items()) if n!=names["checksums"]).encode("ascii"),"exact candidate checksum manifest")
    need(all(P.hex64(m[k]) for k in ("pairInputSha256","pairSha256","nativeFixtureReceiptSha256","independentReviewSha256")),"exact candidate manifest review/fixture digests")
    return rows

def candidate_online(pin,api=gh):
    run=api(f'actions/runs/{pin["run"]}');job=api(f'actions/jobs/{pin["job"]}');art=api(f'actions/artifacts/{pin["artifactId"]}');commit=api(f'commits/{pin["recipe"]}')
    need((run["id"],run["head_sha"],run["head_branch"],run["workflow_id"],run["path"],run["event"],run["run_attempt"],run["status"],run["conclusion"])==(pin["run"],pin["recipe"],REF.removeprefix("refs/heads/"),P.WORKFLOW_ID,P.WORKFLOW,"workflow_dispatch",1,"completed","success"),"exact completed candidate run")
    need((job["id"],job["run_id"],job["name"],job["status"],job["conclusion"])==(pin["job"],pin["run"],"frozen-candidate","completed","success"),"exact candidate job")
    jobs=api(f'actions/runs/{pin["run"]}/attempts/1/jobs?per_page=100');others={"invalid-frozen-mode","validate","publish","frozen-publication"}
    bridge=bridge_job(jobs["jobs"],pin["run"])
    need(jobs["total_count"]==len(jobs["jobs"]) and 2<=jobs["total_count"]<=6 and len({j["name"] for j in jobs["jobs"]})==jobs["total_count"] and sum(j["id"]==pin["job"] and j["name"]=="frozen-candidate" for j in jobs["jobs"])==1 and bridge["id"]!=pin["job"] and all(j["id"] in (pin["job"],bridge["id"]) or (j["name"] in others and j["status"]=="completed" and j["conclusion"]=="skipped") for j in jobs["jobs"]),"candidate plus fixed bridge only exact actual job scope")
    for n in ("Assemble exact reviewed frozen candidate","Attest five candidate assets","Retain exact five candidate assets"):P.job_step(job,n)
    need((art["id"],art["name"],art["size_in_bytes"],art["digest"],art["expired"],art["workflow_run"]["id"],art["workflow_run"]["head_sha"])==(pin["artifactId"],ARTIFACT,pin["zipBytes"],"sha256:"+pin["zipSha256"],False,pin["run"],pin["recipe"]),"exact candidate wrapper")
    need(commit["sha"]==pin["recipe"] and commit["commit"]["tree"]["sha"]==pin["tree"],"exact candidate tree")

def verify_crypto(path,pin,runner=P.bounded_output):
    raw=runner(["gh","attestation","verify",str(path),"--repo",P.REPO,"--signer-workflow",P.REPO+"/"+P.WORKFLOW,"--signer-digest",pin["recipe"],"--source-digest",pin["recipe"],"--source-ref",REF,"--deny-self-hosted-runners","--predicate-type","https://slsa.dev/provenance/v1","--format","json"],limit=2<<20,timeout=90)
    rows=P.parse(raw);need(type(rows) is list and 0<len(rows)<=16,"bounded verified attestations")
    invocation=f'https://github.com/{P.REPO}/actions/runs/{pin["run"]}/attempts/1'
    matches=[x["verificationResult"]["statement"] for x in rows if x["verificationResult"]["statement"]["predicate"]["runDetails"]["metadata"]["invocationId"]==invocation]
    need(len(matches)==1,"exact candidate invocation attestation")
    s=matches[0];d=s["predicate"]["buildDefinition"]
    need(s["predicateType"]=="https://slsa.dev/provenance/v1" and len(s["subject"])==5 and len({x["name"] for x in s["subject"]})==5 and {x["name"]:x["digest"] for x in s["subject"]}=={n:{"sha256":v["sha256"]} for n,v in pin["assets"].items()} and d["externalParameters"]["workflow"]=={"path":P.WORKFLOW,"ref":REF,"repository":"https://github.com/"+P.REPO} and d["resolvedDependencies"]==[{"uri":"git+https://github.com/"+P.REPO+"@"+REF,"digest":{"gitCommit":pin["recipe"]}}] and d["internalParameters"]["github"]["runner_environment"]=="github-hosted","exact five candidate signed subjects")

def mutation(args):
    return P.bounded_output(["gh",*args],limit=2<<20,timeout=300)

def platform_immutability_observation(release,tag,recipe,assets):
    # GitHub platform immutability is a separate observed property; neither a
    # successful one-shot publication nor fixed consumer hashes imply it.
    value=release.get("immutable")
    platform="ENFORCED" if value is True else "NOT_ENFORCED" if value is False else "UNKNOWN"
    need(release["tag_name"]==tag and release["draft"] is False and P.positive(release["id"]) and len(release["assets"])==len(assets)==5,"exact published release observation")
    return {"scope":"ONE_SHOT_VERSIONED_PUBLICATION_OBSERVATION","releaseId":release["id"],"tag":tag,"tagCommit":recipe,"assets":{a["name"]:{**assets[a["name"]],"assetId":a["id"]} for a in release["assets"]},"platformImmutable":platform,"overwritePerformed":False,"consumerDefaultChanged":False}

def publication_self(env,api):
    run_id=env["GITHUB_RUN_ID"];need(re.fullmatch(r"[1-9][0-9]{0,19}",run_id) is not None,"exact publication run identity");run_id=int(run_id)
    run=api(f"actions/runs/{run_id}")
    need((run["id"],run["head_sha"],run["head_branch"],run["workflow_id"],run["path"],run["event"],run["run_attempt"],run["status"])==(run_id,env["GITHUB_SHA"],"main",P.WORKFLOW_ID,P.WORKFLOW,"workflow_dispatch",1,"in_progress"),"exact actual main publication run")
    rows=api(f"actions/runs/{run_id}/attempts/1/jobs?per_page=100");jobs=rows["jobs"];matches=[j for j in jobs if j["name"]=="frozen-publication"]
    need(rows["total_count"]==len(jobs) and 1<=len(jobs)<=6 and len({j["name"] for j in jobs})==len(jobs) and len(matches)==1 and P.positive(matches[0]["id"]) and matches[0]["run_id"]==run_id and matches[0]["status"]=="in_progress" and all(j["name"]=="frozen-publication" or (j["name"] in {"invalid-frozen-mode","validate","publish","frozen-candidate","frozen-source-intake"} and j["status"]=="completed" and j["conclusion"]=="skipped") for j in jobs),"exact actual main publication job scope")
    return {"recipe":env["GITHUB_SHA"],"tree":env["RELEASE_TREE"],"run":run_id,"job":matches[0]["id"],"workflowId":P.WORKFLOW_ID,"ref":"refs/heads/main","attempt":1}

def official_publication_receipt(final,pin,manifest,publication):
    verify_published_scope(final)
    observed=platform_immutability_observation(final,pin["releaseIdentity"]["tagProposal"],pin["recipe"],pin["assets"])
    candidate={k:pin[k] for k in ("run","job","recipe","tree","artifactId","zipBytes","zipSha256","claimSha256")}
    candidate["candidateManifestSha256"]=pin["assets"][pin["releaseIdentity"]["assets"]["manifest"]]["sha256"]
    for k in ("pairInputSha256","pairSha256","nativeFixtureReceiptSha256","independentReviewSha256"):
        need(P.hex64(manifest[k]),"exact candidate manifest authority bind");candidate[k]=manifest[k]
    need(candidate["claimSha256"]==manifest["promotionClaimSha256"] and observed["platformImmutable"]=="ENFORCED","actual publication proof scope")
    return {"schema":2,"scope":"official-frozen-android-cli-publication-observation-v2","repository":P.REPO,"tag":observed["tag"],"releaseId":observed["releaseId"],"tagCommit":observed["tagCommit"],"immutable":True,"draft":False,"prerelease":False,"assets":observed["assets"],"candidate":candidate,"publication":publication,"consumerDefaultChanged":False}

def require_platform_immutable(api):
    # Existing formal consumer requires official immutable=true. Never enable
    # the repository-wide setting as a side effect of a package promotion.
    row=api("immutable-releases")
    need(type(row) is dict and row.get("enabled") is True and type(row.get("enforced_by_owner")) is bool,"repository immutable releases not enabled or unknown")

def verify_published_scope(final):
    need(final.get("draft") is False and final.get("prerelease") is False and final.get("immutable") is True,"official release must be non-draft non-prerelease and platform immutable")

def publish(env,api=gh,mutate=mutation,output=None):
    need(type(ADMITTED_PUBLICATION) is dict and type(ADMITTED_STAGING) is dict,"publication not admitted")
    scope("publication",env);pin=ADMITTED_PUBLICATION
    need(isinstance(output,Path),"fresh publication receipt path required")
    need(not output.exists() and not output.is_symlink() and output.parent.is_dir(),"fresh publication receipt required")
    P.shape(pin,"run job artifactId recipe tree zipBytes zipSha256 claimSha256 releaseIdentity assets")
    need(pin["claimSha256"]==FP.APPROVED_FINAL_CLAIM_SHA==ADMITTED_STAGING["claimSha256"] and P.hex64(pin["claimSha256"]) and env["RELEASE_RUN"]==str(pin["run"]) and env["RELEASE_SOURCE"]==pin["recipe"] and env["RELEASE_TAG"]==pin["releaseIdentity"]["tagProposal"] and all(P.positive(pin[k]) for k in ("run","job","artifactId")),"exact reviewed publication identity")
    require_platform_immutable(api)
    publication=publication_self(env,api)
    candidate_online(pin,api)
    with tempfile.TemporaryDirectory(prefix="nsh-publish-exact-") as td:
        root=Path(td);fp=FP.promotion_identity(pin["releaseIdentity"]);names=fp["assets"]
        extracted=unpack(blob(f'actions/artifacts/{pin["artifactId"]}/zip',{"bytes":pin["zipBytes"],"sha256":pin["zipSha256"]},api),root,lambda n:pin["assets"].get(n,{}).get("bytes",0) if n in names.values() else 0,count=5,total_cap=CAP)
        need(extracted==set(names.values()) and verify_files(root,fp,pin["claimSha256"])==pin["assets"],"exact reviewed five candidate files")
        manifest=P.parse(P.G.read_file(root/names["manifest"],1<<20,pin["assets"][names["manifest"]]["sha256"]))
        for n in sorted(extracted):verify_crypto(root/n,pin)
        tag=fp["tagProposal"];need(tag!=ADMITTED_STAGING["stagingTag"],"never publish source intake")
        need(api(f"git/matching-refs/tags/{tag}")==[],"version tag already exists")
        for page in range(1,11):
            releases=api(f"releases?per_page=100&page={page}");need(type(releases) is list and len(releases)<=100 and all(r["tag_name"]!=tag for r in releases),"version release already exists")
            if len(releases)<100:break
        else:raise ValueError("version releases not fully enumerable")
        require_platform_immutable(api)
        mutate(["api","--method","POST",f"repos/{P.REPO}/git/refs","-f","ref=refs/tags/"+tag,"-f","sha="+pin["recipe"]])
        mutate(["release","create",tag,"--repo",P.REPO,"--verify-tag","--draft","--prerelease=false","--title",tag,"--notes","Exact independently verified NSH Android/Linux candidate assets. Windows remains separate."])
        mutate(["release","upload",tag,*[str(root/n) for n in sorted(extracted)],"--repo",P.REPO])
        release=api("releases/tags/"+tag);ref=api("git/ref/tags/"+tag)
        need(release["draft"] is True and release["tag_name"]==tag and ref["object"]["type"]=="commit" and ref["object"]["sha"]==pin["recipe"],"exact draft release and tag")
        def assets(r):
            need(len(r["assets"])==5,"exact five release assets")
            return {a["name"]:{"bytes":a["size"],"sha256":a["digest"].removeprefix("sha256:")} for a in r["assets"] if a["state"]=="uploaded" and a["digest"].startswith("sha256:")}
        need(assets(release)==pin["assets"],"exact draft asset digests")
        require_platform_immutable(api)
        mutate(["release","edit",tag,"--repo",P.REPO,"--draft=false","--latest=false"])
        final=api("releases/tags/"+tag);ref=api("git/ref/tags/"+tag);verify_published_scope(final);need(final["id"]==release["id"] and assets(final)==pin["assets"] and {a["id"] for a in final["assets"]}=={a["id"] for a in release["assets"]} and ref["object"]["type"]=="commit" and ref["object"]["sha"]==pin["recipe"],"exact official release identity")
        receipt=official_publication_receipt(final,pin,manifest,publication)
        with output.open("xb") as f:f.write(P.pack(receipt))
        print(P.pack(receipt).decode("ascii"),end="")
    return 0

if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("mode",choices=("candidate","publication"));parser.add_argument("--output",type=Path);a=parser.parse_args()
    if a.mode=="candidate":need(a.output is not None,"candidate output required");candidate(a.output,os.environ)
    else:need(a.output is not None,"publication receipt output required");publish(os.environ,output=a.output)
