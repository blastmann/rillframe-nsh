"""Prospective exact helper baseline policy. No admission or Win32 execution."""
import hashlib,json,re,runpy
from pathlib import Path,PurePosixPath
HERE=Path(__file__).resolve().parent
H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
N=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
HISTORY=HERE/"producer-evidence-history/52704752875/host-pins.json"
HISTORY_SHA="18fea416a796dfeb2cd06e75416a9a20cf77af586452782f333c82ffbd4ba240"
HEAD="3764e6738a76c5b441884bede3c50fd813171871"
TREE="a27305db8b8dbcf8cbd56cdcb703aad72a04d209"
def need(v,m):
    if not v:raise ValueError(m)
def canon(v):return H["canonical"](v)
def sha(v):return hashlib.sha256(v).hexdigest()
def pinned_history():
    raw=HISTORY.read_bytes()
    need(len(raw)==124720 and sha(raw)==HISTORY_SHA,"immutable host NONPASS history")
    old=json.loads(raw);prior=H["baseline"]()
    need(raw==canon(old) and old["schema"]=="windows-0111-native-host-preflight-v2" and old["runId"]==52704752875 and old["runAttempt"]==1 and old["recipeHead"]==HEAD and old["recipeTree"]==TREE,"host history identity")
    need(old["stage"]=="complete" and old["unknownMapped"]==0 and old["ownMappedCount"]==58 and len(old["modules"])==78,"historical observation completeness")
    view={**old,"schema":"windows-0111-native-host-preflight-v3","bannerObservation":H["derive_banner_observation"](old,prior),"helperScope":H["derive_helper_scope"](old),"setupActionProbeScope":H["SETUP_PROBE_SCOPE"],"comparison":H["derive_comparison"](old,prior)}
    H["validate"](view,prior)
    need(not old["comparison"]["toolchainMatchesPrior"] and all(v for k,v in view["comparison"].items() if k!="toolchainMatchesPrior"),"exact stable identity and historical banner nonpass")
    return old,prior,view
def project():
    old,prior,view=pinned_history()
    rows=[]
    for r in old["modules"]:
        o=r["observation"]
        need(r["status"]=="OBSERVED" and H["coherent_signature"](o["signature"]) and o["restrictedAccess"]["readOnlyCandidate"] is True,"unreviewed static module")
        rows.append({"base":r["base"],"relative":r["relative"],"sha256":o["sha256"],"size":o["size"],"signatureSha256":sha(canon(o["signature"])),"accessMask":o["restrictedAccess"]["maximumAllowedMappedAccess"],"directImport":r["directImport"],"historicalOrdinaryMapped":r["ownMapped"]})
    # Scope is exact to the observed static files, not a full transitive or
    # same-machine current FileId claim. Re-observe all required files held.
    rows.sort(key=lambda r:(r["base"],r["relative"]))
    names=set(prior["directImports"])-set(old["virtualImports"])
    conflicts=[{"base":r["base"],"relative":r["relative"],"sha256":r["sha256"],"systemSha256":next(x["sha256"] for x in rows if x["base"]=="system32" and x["relative"]==PurePosixPath(r["relative"]).name)} for r in rows if r["historicalOrdinaryMapped"] and r["base"]!="system32" and PurePosixPath(r["relative"]).name in names]
    tools={n:{"sha256":o["sha256"],"size":o["size"],"scope":"PROSPECTIVE_HELPER_ONLY" if n=="python" else "OUTER_BUILD_ONLY","signatureSha256":sha(canon(o["signature"])),"accessMask":o["restrictedAccess"]["maximumAllowedMappedAccess"]} for n,o in old["tools"].items()}
    return {"schema":"windows-0111-native-owner-policy-proposal-v1","status":"SOURCE_ONLY_NOT_ADMITTED","historical":{"run":52704752875,"job":163112414971,"attempt":1,"head":HEAD,"tree":TREE,"receiptSha256":HISTORY_SHA,"terminal":"NONPASS_IMMUTABLE"},"source":N["SOURCE"],"tree":N["TREE"],"lockSha256":N["LOCK"],"target":N["TARGET"],"features":N["FEATURES"].split(","),"stableToolchain":H["stable_toolchain_projection"](old["toolchainObservation"]),"bannerObservation":view["bannerObservation"],"tools":tools,"staticModulePins":rows,"directConcrete":sorted(names),"directVirtual":old["virtualImports"],"runtime":prior["runtime"],"historicalOrdinaryDirectCollisions":conflicts,"requiredHelperArgv":["-I","-S","-B"],"restrictedHelperBaselineRequiredBeforeCargo":True,"restrictedHelperBaselineExecuted":False,"nativeLoadAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False,"sourceTests":list(N["CASES"]),"d3dFixture":N["D3D"],"d3dScope":"CONDITIONAL_HOSTED_WARP_NOT_PHYSICAL_GPU","foreignCases":list(N["FOREIGN"])}
def validate_proposal(raw):
    need(type(raw) is bytes and 0<len(raw)<=128<<10,"proposal bound")
    need(raw==canon(project()),"exact prospective static policy projection")
    return json.loads(raw)
def baseline_verdict(proposal,rows):
    """Pure row comparison, NOT proof that a restricted child actually ran.
    Only a separate exact owned child capture may later supply real rows.
    """
    need(proposal==project(),"exact policy proposal")
    need(type(rows) is list and 0<len(rows)<=192,"bounded module census")
    pins={(r["base"],r["relative"]):r for r in proposal["staticModulePins"]}
    observed=set();conflicts=[]
    for r in rows:
        need(type(r) is dict and set(r)=={"base","relative","sha256","size","signatureSha256","accessMask","identitySha256","mappedBackingVerified"},"exact baseline row")
        k=r["base"],r["relative"];p=pins.get(k)
        need(k not in observed and p is not None and all(type(r[n]) is type(p[n]) and r[n]==p[n] for n in ("sha256","size","signatureSha256","accessMask")),"unreviewed/duplicate baseline module")
        need(type(r["identitySha256"]) is str and re.fullmatch("[0-9a-f]{64}",r["identitySha256"]) and r["mappedBackingVerified"] is True,"actual backing identity required")
        observed.add(k)
        if r["base"]!="system32" and PurePosixPath(r["relative"]).name in proposal["directConcrete"]:conflicts.append(list(k))
    need(("python","python.exe") in observed,"exact interpreter mapping missing")
    return {"status":"DIRECT_BASENAME_COLLISION" if conflicts else "STATIC_ROWS_COMPATIBLE_RESTRICTED_CAPTURE_STILL_REQUIRED","mappedCount":len(rows),"collisions":sorted(conflicts),"restrictedHelperBaselineExecuted":False,"nativeLoadAuthorized":False}
def require_pre_cargo_baseline(policy):
    # Exact typed baseline owner is separate from full native authority.
    # Neither a policy proposal nor a caller bool can bypass immutable admission.
    validate_proposal((HERE/"windows-0111-native-owner-policy-proposal.json").read_bytes())
    raw,proposal=N["RESTRICT"]["require_baseline_admission"]()
    return validate_proposal(raw)

def verify_current_toolchain(tc,proposal):
    need(H["stable_toolchain_projection"](tc)==proposal["stableToolchain"],"baseline current stable toolchain")
    for n,row in tc["tools"].items():
        b=proposal["bannerObservation"]["tools"][n]
        need(row["bannerSha256"] in (b["priorSha256"],b["observedSha256"]),"baseline unreviewed banner")

def verify_owned_receipt(result,proposal,identity,owner_sha,policy):
    """Pure strict verification of source-owned pending receipt, not execution
    authority or proof of the external workflow's ultimate caller exit.
    """
    require_keys={"startupPrerequisites","schema","mode","status","recipeHead","recipeTree","runId","runAttempt","proposalSha256","ownerAdmissionSha256","claim","capture","collisionVerdict","toolchainObservation","heldToolRows","ownerScope","setupActionProbeScope","actualRestrictedChildCaptured","cargoInvokedBeforeBaseline","nativeLoadAuthorized","candidateLoaded","releaseAuthorized","retentionAuthorized"}
    need(type(result) is dict and set(result)==require_keys and type(result["schema"]) is int and result["schema"]==4 and result["mode"]=="pre-cargo-restricted-helper-baseline" and type(result["runAttempt"]) is int and result["runAttempt"]==1 and result["recipeHead"]==identity["recipeHeadSha"] and result["recipeTree"]==identity["recipeTree"] and type(result["runId"]) is int and result["runId"]==identity["runId"] and result["proposalSha256"]==sha(canon(proposal)) and result["ownerAdmissionSha256"]==owner_sha and result["ownerScope"]==policy["scope"] in ("windows-0111-hosted-restricted-helper-baseline-only","windows-0111-hosted-synthetic-native-only") and result["setupActionProbeScope"]==H["SETUP_PROBE_SCOPE"] and result["actualRestrictedChildCaptured"] is True and all(result[k] is False for k in ("cargoInvokedBeforeBaseline","nativeLoadAuthorized","candidateLoaded","releaseAuthorized","retentionAuthorized")),"baseline receipt identity/authority")
    r=N["RESTRICT"];claim=result["claim"];cap=result["capture"]
    r["validate_baseline_claim"](canon(claim),claim["nonce"])
    need(claim["sourcePins"]==policy["restrictedSourcePins"] and all(claim[k]==result[k] for k in ("recipeHead","recipeTree","runId","proposalSha256","ownerAdmissionSha256")),"baseline exact claim identity")
    r["baseline_pin_match"](proposal,claim["modulePins"])
    probe=r["validate_prerequisites"](result["startupPrerequisites"],complete=True,module_pins=claim["modulePins"])
    need(probe["tokenEffectiveStateSha256"]==claim["childEffectiveStateSha256"],"startup same-token effective state")
    r["validate_owned_ui"](probe["ownedUI"],complete=True)
    need(probe["ownedUI"]["childStarted"] is True and probe["ownedUI"]["childDrained"] is True,"owned UI closed only after actual child drain")
    need(claim["desktopBindingSha256"]==sha(canon(probe["ownedUI"]["binding"])),"owned UI actual child binding")
    need(canon(cap)==canon(r["verify_baseline_capture"](canon(cap["child"]),b"",cap["job"],claim)),"baseline exact capture")
    verdict=baseline_verdict(proposal,cap["child"]["modules"])
    need(canon(result["collisionVerdict"])==canon(verdict) and result["status"]==("OWNED_BASELINE_COLLISION" if verdict["collisions"] else "OWNED_BASELINE_COMPATIBLE_PENDING_EXTERNAL_CALLER"),"baseline collision verdict")
    verify_current_toolchain(result["toolchainObservation"],proposal)
    tools=result["heldToolRows"]
    need(type(tools) is dict and set(tools)==set(proposal["tools"]),"baseline held tool inventory")
    for n,row in tools.items():
        p=proposal["tools"][n]
        need(type(row) is dict and set(row)=={"sha256","size","scope","identitySha256"} and all(type(row[k]) is type(p[k]) and row[k]==p[k] for k in ("sha256","size","scope")) and H["digest"](row["identitySha256"]),"baseline held tool identity")
    py=next(x for x in claim["modulePins"] if (x["base"],x["relative"])==("python","python.exe"))
    need(all(tools["python"][k]==py[k] for k in ("sha256","size","identitySha256")) and claim["parentImageSha256"]==py["sha256"],"baseline held same interpreter")
    return verdict
