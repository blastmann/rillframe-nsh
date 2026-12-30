#!/usr/bin/env python3
"""Dormant schema2 package candidate gate for the frozen Android/Linux pair.
No publish, tag creation, release mutation, private lock or default operation.
Exact independently reviewed claim admits candidate assembly only; never publication.
"""
import argparse,hashlib,re,tempfile
from pathlib import Path
import android_0111_cross_run_promotion as P
import android_0111_frozen_pair_inputs as F

APPROVED_FINAL_CLAIM_SHA="cdf5f92f16cb8cf744d207d1440b6350bbeef7792c57c3d9c96dcfd5cecadd02"
need=P.need
ROLLBACK={"policy":"retain-previous-official-android-cli-and-independent-windows-release","consumerLockMutation":False,"windowsSeparate":True}
TARGETS={t:(kind,old) for kind,rows in P.ARCHES.items() for old,t in rows.items()}

def promotion_identity(row):
    """Names are explicitly reviewed input, never a reserved/existing release."""
    P.shape(row,"version revision tagProposal assets")
    need(row["version"]==F.UPSTREAM["version"] and P.positive(row["revision"]) and row["revision"]<=999999,"explicit version proposal")
    rev=str(row["revision"]);v=row["version"]+"-r"+rev
    expected={"androidAar":"nsh-android-"+v+".aar","linuxCli":"nsh-linux-x64-"+v+".zip","evidence":"nsh-android-cli-"+v+"-evidence.zip","manifest":"candidate-manifest.json","checksums":"SHA256SUMS"}
    need(row["tagProposal"]=="nsh-android-v"+v and row["assets"]==expected,"exact explicitly reviewed proposal names")
    return row

def claim_shape(raw,expected):
    need(P.hex64(expected) and P.sha(raw)==expected,"exact reviewed frozen promotion claim digest")
    c=P.parse(raw);need(P.pack(c)==raw,"canonical promotion claim")
    P.shape(c,"schema scope pairInputSha256 producerPairSha256 fixture reviewSha256 releaseIdentity rollback rebuildProducers formalReleaseAuthorized publishAuthorized consumerDefaultAuthorized")
    need(type(c["schema"]) is int and c["schema"]==2 and c["scope"]=="frozen-android-cli-promotion-candidate-claim" and all(P.hex64(c[k]) for k in ("pairInputSha256","producerPairSha256","reviewSha256")) and c["rollback"]==ROLLBACK and all(c[k] is False for k in ("formalReleaseAuthorized","publishAuthorized","consumerDefaultAuthorized")),"frozen candidate claim scope")
    promotion_identity(c["releaseIdentity"])
    f=c["fixture"];P.shape(f,"recipe tree run job receiptSha256 logSha256 logBytes")
    need(P.hex40(f["recipe"]) and P.hex40(f["tree"]) and P.positive(f["run"]) and P.positive(f["job"]) and P.positive(f["logBytes"]) and f["logBytes"]<=8<<20 and P.hex64(f["receiptSha256"]) and P.hex64(f["logSha256"]),"exact new native fixture claim")
    need(type(c["rebuildProducers"]) is dict and set(c["rebuildProducers"])<={"android","linux"},"explicit optional independent rebuild inputs")
    return c

def admit_claim(path):
    # Mandatory first boundary; no callback/online API/output before exact pin.
    need(P.hex64(APPROVED_FINAL_CLAIM_SHA),"frozen formal candidate execution not admitted")
    raw=P.G.read_file(path,1<<20,APPROVED_FINAL_CLAIM_SHA)
    return claim_shape(raw,APPROVED_FINAL_CLAIM_SHA),raw

def bind_pair(c,raw):
    p=F.read_pair(raw,c["pairInputSha256"]);a,l=(p["producers"][k] for k in ("android","linux"));f=c["fixture"]
    need(F.final_android_profile(a) and len(a["subjects"])==8 and len(l["subjects"])==5,"final 8+5 actual producer subjects required, not historical Android pair")
    need(F.pair_marker(p)["producerPairSha256"]==c["producerPairSha256"],"frozen fixture pair digest")
    need(f["run"]>max(a["run"],l["run"]) and f["job"] not in (a["job"],l["job"]) and f["recipe"] not in (a["recipe"],l["recipe"]),"new exact same-pair native run after final producers")
    # Reuse the unchanged strict legacy material/native validators with this
    # explicit schema2 pair and its new canonical digest, never an old pair.
    full={"schema":2,"scope":"frozen-android-cli-cross-run-candidate-pair","upstream":p["upstream"],"producers":p["producers"],"fixture":f}
    for kind,pin in c["rebuildProducers"].items():
        derived={**p,"producers":{**p["producers"],kind:pin}};b=P.pack(derived);F.read_pair(b,P.sha(b))
        old=p["producers"][kind];need(all(pin[k] not in (a[k],l[k]) for k in ("run","job","artifactId","zipSha256")) and pin["run"]>old["run"] and pin["productSha256"]==old["productSha256"],"independent rebuild must be distinct and exact byte-identical")
    return p,full

def online_api(path):
    return P.parse(P.bounded_output(["gh","api",f"repos/{P.REPO}/{path}"],limit=2<<20,timeout=60))

def verify_producer(kind,pin,path,temp,api=online_api):
    F.online_identity(kind,pin,api)
    artifact=F.verify_artifact(kind,P.G.read_file(path,pin["zipBytes"],pin["zipSha256"]),pin,temp)
    statements=F.verify_attestations(artifact,pin)
    need(set(statements)==set(pin["subjects"]),"all actual producer attestations required")
    return artifact,statements

def producer_identity(pin):return {k:pin[k] for k in ("recipe","tree","run","job","artifactId")}

def checked_effective_probes(row,quick):
    if not quick and "effectiveAliasBindings" not in row:
        return all(P.hex64(x) for x in row.values())
    P.shape(row,"effectiveAliasBindings environmentSha256 firstEffectiveArgvSha256 firstSha256 secondEffectiveArgvSha256 secondSha256")
    need(all(P.hex64(v) for k,v in row.items() if k!="effectiveAliasBindings"),"exact effective probe digests")
    aliases=row["effectiveAliasBindings"];need(type(aliases) is list and len(aliases)==5,"exact NDK alias witness count")
    for a in aliases:
        P.shape(a,"canonicalPathTokenSha256 lexicalPathTokenSha256 role")
        need(P.hex64(a["canonicalPathTokenSha256"]) and P.hex64(a["lexicalPathTokenSha256"]) and a["canonicalPathTokenSha256"]!=a["lexicalPathTokenSha256"] and a["role"] in ("search-directory","direct-input"),"actual NDK alias identity")
    need(sum(a["role"]=="search-directory" for a in aliases)==3 and len({a["lexicalPathTokenSha256"] for a in aliases})==5 and len({a["canonicalPathTokenSha256"] for a in aliases})==5,"exact NDK alias role/identity inventory")
    return True

def checked_same_root(artifact,target,pin,original,proof_digest):
    # The source-approved producer's strict reader validated the attested
    # sidecar. Rebind exactly here. After-first discovery remains explicitly
    # distinguished; the independent approved material/relink review must
    # separately accept that actual evidence, never assert pre-first holds.
    name="evidence/"+target+".relink-observation.json";path=artifact["subjectFiles"][name];raw=P.G.read_file(path,8<<20,pin["subjects"][name]["sha256"]);row=P.parse(raw)
    t=artifact["reportJson"]["targets"][target];ref=t["relinkObservation"];direct=t["rootCodegenWitness"]["actualDirectDriverWitness"]
    P.shape(row,"schema scope target preflightSha256 rootWitnessSha256 originalOutput plan firstTrace rightsApproved linkedClosureApproved releaseAuthorized actualRelink status effectiveProbes firstDependencySha256 dependencyCount heldDependencyInventory newlyDiscoveredAfterFirstPathTokens firstDepfileObservedOpenPathTokens librarySelectionCandidates preFirstDependencyHoldComplete firstMapDependencyMatchedPathTokens secondTrace secondExit secondDepfileObservedOpenPathTokens dependencyComparison secondMapDependencyMatchedPathTokens mapComparison secondOutput secondMapSha256 secondObservedDependencySha256")
    pre_name="evidence/android-relink-preflight.json";pre=P.G.read_file(artifact["subjectFiles"][pre_name],65536,pin["subjects"][pre_name]["sha256"]);pf=P.parse(pre);pref=artifact["reportJson"]["relinkPreflight"]
    need(type(row["schema"]) is int and row["schema"]==1 and P.pack(pf)==pre and P.sha(pre)==row["preflightSha256"]==pref["sha256"] and P.file_row(pre)=={"bytes":pref["bytes"],"sha256":pref["sha256"]} and pf["recipe"]==pin["recipe"] and pf["tree"]==pin["tree"] and pf["run"]==str(pin["run"]) and pf["attempt"]=="1" and pf["productLinkerInvoked"] is False and pf["releaseAuthorized"] is False,"actual same-run relink preflight binding")
    plan=row["plan"];bp=plan["basePlan"];need(plan["target"]==bp["target"]==target and bp["originalArgvSha256"]==direct["argvSha256"] and bp["originalArgumentCount"]==direct["argumentCount"] and plan["releaseAuthorized"] is False and bp["releaseAuthorized"] is False and checked_effective_probes(row["effectiveProbes"],F.quickjs_profile("android",pin)),"actual relink exact driver argument plan")
    need(P.pack(row)==raw and P.sha(raw)==proof_digest==ref["sha256"] and P.file_row(raw)=={"bytes":ref["bytes"],"sha256":ref["sha256"]} and row["scope"]=="ACTUAL_ANDROID_FIRST_ROOT_RELINK_OBSERVATION_NOT_RELEASE" and row["target"]==target and row["rootWitnessSha256"]==P.sha(P.pack(direct))==t["actualMap"]["rootCodegenWitnessSha256"] and row["originalOutput"]==direct["linkedOutput"] and row["originalOutput"]["sha256"]==original,"exact same-root reproduction source binding")
    need(row["actualRelink"] in ("BYTE_MATCH_CANDIDATE","BYTE_MATCH_AFTER_FIRST_DISCOVERY_CANDIDATE") and row["status"]=="OBSERVED_NOT_INDEPENDENT_REVIEW" and type(row["preFirstDependencyHoldComplete"]) is bool and row["preFirstDependencyHoldComplete"] is (row["actualRelink"]=="BYTE_MATCH_CANDIDATE") and type(row["newlyDiscoveredAfterFirstPathTokens"]) is list and row["preFirstDependencyHoldComplete"]==(not row["newlyDiscoveredAfterFirstPathTokens"]) and row["secondOutput"]=={"bytes":direct["linkedOutput"]["bytes"],"sha256":original} and type(row["secondExit"]) is int and row["secondExit"]==0 and all(row[k] is False for k in ("linkedClosureApproved","rightsApproved","releaseAuthorized")),"actual exact-byte relink candidate required")
    for x in (row["firstTrace"],row["secondTrace"]):
        t=x["trace"];need(x["status"]=="OBSERVED" and type(x["tracerExit"]) is int and type(x["returnedExit"]) is int and x["tracerExit"]==x["returnedExit"]==0 and x["groupAbsent"] is True and x["driverOutput"]["status"]=="BOUNDED_HASH_ONLY" and t["scope"]=="OWNED_ACTUAL_EXEC_AND_OPEN_PATH_OBSERVATION_NOT_LINKED_CLOSURE" and t["lineage"] and t["successfulExecs"] and t["openedPathCount"]==len(t["openedPathTokens"]) and t["openedPathInventorySha256"]==P.sha(P.pack(t["openedPathTokens"])) and P.hex64(x["tracerCommandSha256"]),"actual relink trace/drain required")
    need(row["firstTrace"]["tracerCommandSha256"]!=row["secondTrace"]["tracerCommandSha256"],"actual distinct same-root invocations")
    inv=row["heldDependencyInventory"];tokens={x["pathTokenSha256"] for x in inv["inputs"]};d=row["dependencyComparison"]
    need(tokens and len(tokens)==row["dependencyCount"]==d["inputCount"] and set(row["firstDepfileObservedOpenPathTokens"])==set(row["secondDepfileObservedOpenPathTokens"])==tokens and d["heldInventorySha256"]==P.sha(P.pack(inv)) and d["firstDependencySha256"]==row["firstDependencySha256"] and d["secondDependencySha256"]==row["secondObservedDependencySha256"] and row["firstMapDependencyMatchedPathTokens"]==row["secondMapDependencyMatchedPathTokens"] and row["mapComparison"]["linkedClosureApproved"] is False and all(tokens<=set(x["trace"]["openedPathTokens"]) for x in (row["firstTrace"],row["secondTrace"])) and P.hex64(row["secondMapSha256"]) and P.hex64(row["mapComparison"]["observedMapInputsSha256"]),"actual relink input/map proof required")
    discovered=row["newlyDiscoveredAfterFirstPathTokens"];need(discovered==sorted(set(discovered)) and all(P.hex64(x) and x in tokens for x in discovered),"exact after-first-discovered path set")
    return ("PRE_FIRST_HELD" if row["preFirstDependencyHoldComplete"] else "AFTER_FIRST_DISCOVERY_REVIEWED",discovered)

def verify_reproduction(c,pair,artifacts,rebuilds,files,material_dir):
    """Only actual exact-byte observed same-root relink or independent rebuilt
    producer artifact, never a user-written PASS / effective-linker-only row.
    Existing review MUST independently approve corresponding source and linked rights.
    """
    rows=P.parse(files["relink-receipt.json"]);need(set(rows)==set(TARGETS),"exact four reproduction targets")
    used_rebuild=set()
    for t,(kind,old) in TARGETS.items():
        x=rows[t];P.shape(x,"result originalSha256 rebuiltOrRelinkedSha256 proofSha256")
        original=artifacts[kind]["targetProduct"][old];need(x["result"]=="PASS" and x["originalSha256"]==x["rebuiltOrRelinkedSha256"]==original and P.hex64(x["proofSha256"]),"actual exact byte reproduction digest")
        raw=P.G.read_file(material_dir/x["proofSha256"],1<<20,x["proofSha256"]);q=P.parse(raw);need(P.pack(q)==raw,"canonical reproduction proof")
        P.shape(q,"schema scope method target producer originalSha256 reproducedSha256 evidenceSha256 inputHistory discoveredAfterFirstPathTokens independentReview releaseAuthorized")
        pin=pair["producers"][kind];need(type(q["schema"]) is int and q["schema"]==2 and q["scope"]=="exact-frozen-root-byte-reproduction-not-release" and q["target"]==t and q["producer"]==producer_identity(pin) and q["originalSha256"]==q["reproducedSha256"]==original and P.hex64(q["evidenceSha256"]) and q["independentReview"]=="GO" and q["releaseAuthorized"] is False,"independent exact reproduction proof scope")
        if q["method"]=="SAME_ROOT_RELINK":
            need(kind=="android","no reviewed Linux same-root receipt schema yet")
            history,discovered=checked_same_root(artifacts[kind],old,pin,original,q["evidenceSha256"])
            need(q["inputHistory"]==history and q["discoveredAfterFirstPathTokens"]==discovered,"independently reviewed input history must match actual, never relabel discovery")
        elif q["method"]=="INDEPENDENT_REBUILD":
            need(q["inputHistory"]=="SEPARATE_ACTUAL_REBUILD" and q["discoveredAfterFirstPathTokens"]==[] and kind in rebuilds and q["evidenceSha256"]==P.sha(P.pack(c["rebuildProducers"][kind])) and rebuilds[kind]["targetProduct"][old]==original and rebuilds[kind]["lockSelection"]==artifacts[kind]["lockSelection"],"actual independently verified exact rebuild missing")
            used_rebuild.add(kind)
        else:raise ValueError("unknown/unverified reproduction method")
    need(used_rebuild==set(rebuilds)==set(c["rebuildProducers"]),"unexpected or unused rebuild inputs")


def evidence_dir(d):
    need(d.is_dir() and not d.is_symlink() and {x.name for x in d.iterdir()}==P.REVIEW_FILES|{"review.json","materials"},"exact independent review directory")
    return P.G.read_file(d/"review.json",1<<20),{n:P.G.read_file(d/n,32<<20) for n in P.REVIEW_FILES}

def package_candidate(out,c,claim_raw,pair_raw,full,review_raw,fixture_raw,files,materials,objects,artifacts,attestations,rebuilds,rebuild_attestations):
    """Only called after actual checks; still candidate assets and no publish.
    Final package attestation and explicit actual promotion separate.
    """
    need(P.hex64(APPROVED_FINAL_CLAIM_SHA) and claim_shape(claim_raw,APPROVED_FINAL_CLAIM_SHA)==c,"frozen candidate assembly not admitted")
    need(not out.exists() and not out.is_symlink(),"fresh candidate package directory")
    names=c["releaseIdentity"]["assets"];pair=full["producers"]
    # Re-hash every actual attested source subject immediately before package.
    ev={**files,"pair.json":P.pack(full),"pair-inputs.json":pair_raw,"promotion-claim.json":claim_raw,"review.json":review_raw,"native-fixture.json":fixture_raw,"LICENSE-APACHE":artifacts["android"]["license"]}
    def bind(kind,pin,a,statements,prefix):
        need(P.sha(a["license"])==P.G.LICENSE and set(a["subjectFiles"])==set(statements)==set(pin["subjects"]),"verified producer input/attestations missing")
        product=F.names(kind)[0]
        for n,path in a["subjectFiles"].items():
            need(path.is_file() and not path.is_symlink() and path.stat().st_size==pin["subjects"][n]["bytes"] and P.sha_file(path)==pin["subjects"][n]["sha256"],"verified producer subject changed before assembly")
            if n!=product:ev[prefix+"/"+n]=path
            ev[prefix+"/attestation/"+Path(n).name+".json"]=statements[n]
        for n,path in a["maps"].items():
            target=n.removeprefix(kind+"-").removesuffix(".map.gz");need(P.sha_file(path)==a["reportJson"]["targets"][target]["retainedPublicMap"]["gzipSha256"],"verified map changed before assembly");ev[prefix+"/maps/"+n]=path
    for kind,a in artifacts.items():bind(kind,pair[kind],a,attestations[kind],"producer/"+kind)
    for kind,a in rebuilds.items():bind(kind,c["rebuildProducers"][kind],a,rebuild_attestations[kind],"rebuild/"+kind)
    ev.update({"materials/"+h:materials/h for h in objects})
    out.mkdir(mode=0o700);aar=out/names["androidAar"];aar.write_bytes(artifacts["android"]["product"].read_bytes());need(P.sha_file(aar)==pair["android"]["productSha256"],"assembled AAR changed")
    cli=out/names["linuxCli"];P.deterministic_zip(cli,{"nsh":artifacts["linux"]["product"],"LICENSE-APACHE":artifacts["linux"]["license"]})
    import zipfile
    with zipfile.ZipFile(cli) as z:
        with z.open("nsh") as f:need(hashlib.file_digest(f,"sha256").hexdigest()==pair["linux"]["productSha256"],"assembled Linux payload changed")
    evidence=out/names["evidence"];P.deterministic_zip(evidence,ev)
    assets={p.name:{"bytes":p.stat().st_size,"sha256":P.sha_file(p)} for p in (aar,cli,evidence)}
    manifest={"schema":2,"scope":"frozen-android-cli-promotion-candidate-only","tagProposal":c["releaseIdentity"]["tagProposal"],"upstream":full["upstream"],"producerPair":P.pair_producers(full),"pairInputSha256":P.sha(pair_raw),"pairSha256":P.sha(P.pack(full)),"promotionClaimSha256":P.sha(claim_raw),"nativeFixtureReceiptSha256":P.sha(fixture_raw),"independentReviewSha256":P.sha(review_raw),"assets":assets,"kotlinStdlib":{"version":"2.1.20","sha256":P.G.KOTLIN},"androidMinSdk":28,"androidAbis":["arm64-v8a","armeabi-v7a","x86_64"],"rollback":ROLLBACK,"formalReleaseAuthorized":False,"publishAuthorized":False,"consumerDefaultAuthorized":False}
    mf=out/names["manifest"];mf.write_bytes(P.pack(manifest));sums={**assets,mf.name:{"bytes":mf.stat().st_size,"sha256":P.sha_file(mf)}};(out/names["checksums"]).write_text("".join(v["sha256"]+"  "+n+"\n" for n,v in sorted(sums.items())),encoding="ascii",newline="\n")
    return manifest

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("claim","pair","android-artifact","linux-artifact","native-receipt","native-log","review-directory"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--android-rebuild-artifact",type=Path);p.add_argument("--linux-rebuild-artifact",type=Path);p.add_argument("--candidate-output",type=Path);a=p.parse_args(argv)
    c,claim_raw=admit_claim(a.claim) # hard-false default: no payload read or API
    pair_raw=P.G.read_file(a.pair,65536,c["pairInputSha256"]);pair,full=bind_pair(c,pair_raw)
    paths={"android":a.android_artifact,"linux":a.linux_artifact};rbpaths={k:v for k,v in (("android",a.android_rebuild_artifact),("linux",a.linux_rebuild_artifact)) if v is not None};need(set(rbpaths)==set(c["rebuildProducers"]),"exact rebuild artifact inputs")
    with tempfile.TemporaryDirectory(prefix="nsh-frozen-formal-candidate-") as tmp:
        root=Path(tmp);artifacts={};attesters={};rebuilds={};rbattesters={}
        for kind,path in paths.items():
            work=root/kind;work.mkdir(mode=0o700);artifacts[kind],attesters[kind]=verify_producer(kind,pair["producers"][kind],path,work)
        need(artifacts["android"]["lockSelection"]==artifacts["linux"]["lockSelection"],"exact same frozen lock evidence")
        for kind,path in rbpaths.items():
            work=root/("rebuild-"+kind);work.mkdir(mode=0o700);rebuilds[kind],rbattesters[kind]=verify_producer(kind,c["rebuildProducers"][kind],path,work)
        fixture_raw=P.G.read_file(a.native_receipt,1<<20,c["fixture"]["receiptSha256"]);log=P.G.read_file(a.native_log,8<<20,c["fixture"]["logSha256"]);P.verify_fixture(full,fixture_raw,log,online_api,P.fixture_log_transport)
        review_raw,files=evidence_dir(a.review_directory);materials=a.review_directory/"materials"
        coverage=P.material_review(review_raw,c["reviewSha256"],full,artifacts,files,lambda objects:P.G.verify_material_objects(materials,objects))
        verify_reproduction(c,pair,artifacts,rebuilds,files,materials)
        if a.candidate_output:package_candidate(a.candidate_output,c,claim_raw,pair_raw,full,review_raw,fixture_raw,files,materials,coverage["objects"],artifacts,attesters,rebuilds,rbattesters)
    print("FROZEN_SCHEMA2_PACKAGE_CANDIDATE_VALIDATED_RELEASE_BLOCKED")
    return 0

if __name__=="__main__":raise SystemExit(main())
