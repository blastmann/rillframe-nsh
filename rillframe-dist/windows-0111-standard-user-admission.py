"""Immutable source-only harmless hosted owner policy gate; no native/release."""
import hashlib,json,runpy
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
R=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
POLICY_SHA256='caf7b479783776332b112917c9025a20fc2978a74843e2cbf625fae7344ee642'
PROPOSAL_SHA256="caf7b479783776332b112917c9025a20fc2978a74843e2cbf625fae7344ee642"
REVIEWED_BASE="5dce6ba09749b736210b77038a2f54f0efb8b584"
REVIEWED_TREE="e61b6cfec0cd8cfa86892e79f118a96f8f53ecce"
SOURCE_NAMES=set("windows-0111-standard-user-contract.py windows-0111-standard-user-account.py windows-0111-standard-user-scope.py windows-0111-standard-user-child.py windows-0111-standard-user-job.py windows-0111-standard-user-owner.py windows-0111-standard-user-runtime.py windows-0111-standard-user-stage.py windows-0111-standard-user-caller.py windows-0111-restricted-access-observation.py windows-0111-restricted-native-candidate.py windows-0111-native-owner-policy-proposal.json windows-0111-held-signature-observation.py windows-0111-native-host-preflight.py".split())
def need(ok):G["need"](ok,"STANDARD_USER_PREFLIGHT_POLICY_NONPASS")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def ordinary(p):
    need(p.resolve(strict=True)==p and p.is_file() and all(not x.is_symlink() and not getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (p,*p.parents)))
    raw=p.read_bytes();need(0<len(raw)<=1<<20);return raw
def project():
    raw=ordinary(HERE/"producer-evidence-history/52721133852/native-baseline-evidence.json")
    need(len(raw)==74214 and sha(raw)==G["RESTRICTED_RECEIPT"])
    history=json.loads(raw);need(history["runId"]==G["RESTRICTED_RUN"] and history["status"]=="PRE_CARGO_RESTRICTED_BASELINE_NONPASS" and history["cargoInvoked"] is False and history["candidateLoaded"] is False)
    prior_raw=ordinary(HERE/"producer-evidence-history/52727797385/standard-user-preflight.json")
    need(len(prior_raw)==734 and sha(prior_raw)=="d85cc5261cce9e3dcb95a21d5c09e2774641e611b8357dcd6e1521a1ed709e37")
    prior=json.loads(prior_raw);need(prior["runId"]==52727797385 and prior["status"]=="STANDARD_USER_PREFLIGHT_NONPASS" and prior["failureBoundary"]=="account-membership" and prior["accountCleanupVerified"] is False and prior["cargoInvoked"] is False and prior["candidateLoaded"] is False)
    diagnostic_raw=ordinary(HERE/"producer-evidence-history/52729481921/standard-user-preflight.json")
    need(len(diagnostic_raw)==1230 and sha(diagnostic_raw)=="3cc0982d79073d1dd3fbb5360b81db9d420fd1afa6b90f82c00db6f117e55897")
    diagnostic=json.loads(diagnostic_raw);account=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
    need(diagnostic["runId"]==52729481921 and diagnostic["status"]=="STANDARD_USER_PREFLIGHT_NONPASS" and diagnostic["failureBoundary"]=="account-membership" and diagnostic["accountCleanupVerified"] is True and diagnostic["accountCleanupStage"]=="EXACT_SID_DELETED_ABSENT" and account["empty_membership"](diagnostic["membershipDiagnostic"]) and diagnostic["cargoInvoked"] is False and diagnostic["candidateLoaded"] is False)
    token_raw=ordinary(HERE/"producer-evidence-history/52730726113/standard-user-preflight.json")
    need(len(token_raw)==2377 and sha(token_raw)=="4a22d28ca4b8b6d76940a9796acf55159188d86e5f8b48d3a6f9ac6895e187e4")
    token_prior=json.loads(token_raw);need(token_prior["runId"]==52730726113 and token_prior["status"]=="STANDARD_USER_PREFLIGHT_NONPASS" and token_prior["failureBoundary"]=="token" and token_prior["accountCleanupVerified"] is True and token_prior["cargoInvoked"] is False and token_prior["candidateLoaded"] is False)
    account["validate_provisioning"](token_prior["membershipProvisioning"],complete=True)
    observed_raw=ordinary(HERE/"producer-evidence-history/52731874708/standard-user-preflight.json")
    need(len(observed_raw)==3100 and sha(observed_raw)=="3233f1f821bffabb5a1f24c8ac8547caee18c7f1568504522daadcd5028458f8")
    observed=json.loads(observed_raw);need(observed["runId"]==52731874708 and observed["status"]=="STANDARD_USER_PREFLIGHT_NONPASS" and observed["failureBoundary"]=="token" and observed["accountCleanupVerified"] is True and observed["accountCleanupStage"]=="EXACT_SID_DELETED_ABSENT" and observed["cargoInvoked"] is False and observed["candidateLoaded"] is False)
    account["validate_provisioning"](observed["membershipProvisioning"],complete=True)
    token=account["validate_token_diagnostic"](observed["tokenDiagnostic"])
    need(token["schema"]==1 and token["failedPredicates"]==["exact-privilege-policy"] and token["privilegePolicyMatched"] is False and token["privilegeRows"]==[{"name":n,"attributes":f,"lookupError":None} for n,f in G["PRIVILEGE_ROWS"]])
    # Evaluate the same sanitized observed facts only against the prospective
    # exact profile, without rewriting or relabeling the historical receipt.
    prospective={**token,"schema":2,"expectedPrivilegeNames":list(account["PRIVILEGE_NAMES"]),"privilegePolicyMatched":True}
    need(account["derive_token_predicates"](prospective)==[])
    material_raw=ordinary(HERE/"producer-evidence-history/52732697299/standard-user-preflight.json")
    need(len(material_raw)==2430 and sha(material_raw)=="997a5048812f55d731a4d69de5a8cd2540631b944445bbc4e594a78677113b51")
    material_prior=json.loads(material_raw);need(material_prior["runId"]==52732697299 and material_prior["status"]=="STANDARD_USER_PREFLIGHT_NONPASS" and material_prior["failureBoundary"]=="STANDARD_USER_HOST_MATERIAL_NONPASS" and material_prior["tokenDiagnostic"] is None and material_prior["accountCleanupVerified"] is True and material_prior["cargoInvoked"] is False and material_prior["candidateLoaded"] is False)
    account["validate_provisioning"](material_prior["membershipProvisioning"],complete=True)
    access_raw=ordinary(HERE/"producer-evidence-history/52733792358/standard-user-preflight.json")
    need(len(access_raw)==2741 and sha(access_raw)=="192b7d3dfe556d77571db7d20282c95c5ec3a2296f61cdb822378dbdf55b2681")
    access_prior=json.loads(access_raw);need(access_prior["runId"]==52733792358 and access_prior["status"]=="STANDARD_USER_PREFLIGHT_NONPASS" and access_prior["failureBoundary"]=="STANDARD_USER_HOST_MATERIAL_NONPASS" and access_prior["accountCleanupVerified"] is True and access_prior["cargoInvoked"] is False and access_prior["candidateLoaded"] is False)
    account["validate_provisioning"](access_prior["membershipProvisioning"],complete=True)
    diag=R["validate_material_diagnostic"](access_prior["materialDiagnostic"]);need(diag["stage"]=="module-access" and diag["rowIndex"]==0 and diag["access"]=={"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":0x1301bf} and not R["read_only_mask"](diag["access"],False))
    owner_raw=ordinary(HERE/"producer-evidence-history/52735640681/standard-user-preflight.json")
    need(len(owner_raw)==2029 and sha(owner_raw)=="7640b9e8bd8e42bed9bc18fd9e940fd229bf25e5656def5bde3f82301d2e7182")
    owner_prior=json.loads(owner_raw);need(owner_prior["runId"]==52735640681 and owner_prior["status"]=="STANDARD_USER_PREFLIGHT_NONPASS" and owner_prior["failureBoundary"]=="STANDARD_USER_PREFLIGHT_OWNER_NONPASS" and owner_prior["accountCleanupVerified"] is False and owner_prior["accountCleanupStage"]=="UNVERIFIED" and owner_prior["tokenDiagnostic"] is None and owner_prior["materialDiagnostic"] is None and owner_prior["cargoInvoked"] is False and owner_prior["candidateLoaded"] is False)
    account["validate_provisioning"](owner_prior["membershipProvisioning"]);need(owner_prior["membershipProvisioning"]["removeStatus"] is None and owner_prior["membershipProvisioning"]["accountDeletedAbsent"] is False)
    hold_raw=ordinary(HERE/"producer-evidence-history/52737169656/standard-user-preflight.json")
    need(len(hold_raw)==2462 and sha(hold_raw)=="d1cf0a0476fbc0e6da185a09c74653d2b789c09b88b0fffd5d613ac89e1441f6")
    hold_prior=json.loads(hold_raw);need(hold_prior["runId"]==52737169656 and hold_prior["status"]=="STANDARD_USER_PREFLIGHT_NONPASS" and hold_prior["failureBoundary"]=="STANDARD_USER_PREFLIGHT_OWNER_NONPASS" and hold_prior["accountCleanupVerified"] is False and hold_prior["cargoInvoked"] is False and hold_prior["candidateLoaded"] is False)
    account["validate_provisioning"](hold_prior["membershipProvisioning"])
    stage=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"))
    old=stage["validate_lifecycle"](hold_prior["ownerDiagnostic"]);need(old["firstFailure"]=={"phase":"runtime-dir-hold","role":"directory","index":0,"reportedError":None} and old["jobCalled"] is False and old["knownDirectories"]==0 and old["knownFiles"]==0 and old["knownWork"]==2 and old["removedWork"]==1 and old["resourcesComplete"] is False)
    stdlib_raw=ordinary(HERE/"producer-evidence-history/52738555064/standard-user-preflight.json")
    need(len(stdlib_raw)==3229 and sha(stdlib_raw)=="ea9bb4ca59173c7a400c4bb9b7e2dd331d4fd3f3bd4422a2f2e1e3b47a181c5c")
    stdlib_prior=json.loads(stdlib_raw);need(stdlib_prior["runId"]==52738555064 and stdlib_prior["status"]=="STANDARD_USER_PREFLIGHT_NONPASS" and stdlib_prior["failureBoundary"]=="STANDARD_USER_HOST_MATERIAL_NONPASS" and stdlib_prior["accountCleanupVerified"] is True and stdlib_prior["cargoInvoked"] is False and stdlib_prior["candidateLoaded"] is False)
    account["validate_provisioning"](stdlib_prior["membershipProvisioning"],complete=True)
    lifecycle=stage["validate_lifecycle"](stdlib_prior["ownerDiagnostic"]);diag=R["validate_material_diagnostic"](stdlib_prior["materialDiagnostic"])
    need(diag["stage"]=="stdlib-hold" and diag["rowIndex"]==129 and lifecycle["materialBeforeCleanup"]==diag and lifecycle["jobCalled"] is False and lifecycle["knownFiles"]==lifecycle["removedFiles"]==140 and lifecycle["knownDirectories"]==lifecycle["removedDirectories"]==19 and lifecycle["knownWork"]==lifecycle["removedWork"]==2 and lifecycle["resourcesComplete"] is True and lifecycle["cleanupFailure"] is None)
    profile_raw=ordinary(HERE/"producer-evidence-history/52740095977/standard-user-preflight.json")
    need(len(profile_raw)==2487 and sha(profile_raw)=="d7c224825601cdfdd06595ccb3d4fcf5269cfefd2e2f9df5468e3d14b37349eb")
    profile_prior=json.loads(profile_raw);need(profile_prior["runId"]==52740095977 and profile_prior["status"]=="STANDARD_USER_PREFLIGHT_NONPASS" and profile_prior["failureBoundary"]=="STANDARD_USER_PREFLIGHT_OWNER_NONPASS" and profile_prior["accountCleanupVerified"] is False and profile_prior["cargoInvoked"] is False and profile_prior["candidateLoaded"] is False)
    account["validate_provisioning"](profile_prior["membershipProvisioning"]);life=stage["validate_lifecycle"](profile_prior["ownerDiagnostic"])
    need(life["firstFailure"]["phase"]=="profile" and life["cleanupFailure"]["phase"]=="account-dependent-close" and life["knownFiles"]==life["removedFiles"]==175 and life["knownDirectories"]==life["removedDirectories"]==33 and life["knownWork"]==life["removedWork"]==2 and life["jobCalled"] is False and life["resourcesComplete"] is False)
    pins=R["historical_module_pins"]();python=next(x for x in pins if x["base"]=="python" and x["relative"]=="python.exe")
    return {"schema":1,"scope":"windows-0111-hosted-standard-user-harmless-preflight-only","reviewedBase":REVIEWED_BASE,"reviewedTree":REVIEWED_TREE,"source":G["SOURCE"],"sourceTree":G["SOURCE_TREE"],"lockSha256":G["LOCK"],"restrictedBaseline":{"status":"NOT_PASS","runId":G["RESTRICTED_RUN"],"jobId":G["RESTRICTED_JOB"],"artifactId":G["RESTRICTED_ARTIFACT"],"receiptSha256":G["RESTRICTED_RECEIPT"]},"previousStandardUserNonpass":{"runId":52727797385,"jobId":163189395112,"artifactId":18229759072,"receiptSha256":"d85cc5261cce9e3dcb95a21d5c09e2774641e611b8357dcd6e1521a1ed709e37","failureBoundary":"account-membership","accountCleanupVerified":False},"previousEmptyMembershipNonpass":{"runId":52729481921,"jobId":163195096766,"artifactId":18230329946,"receiptSha256":"3cc0982d79073d1dd3fbb5360b81db9d420fd1afa6b90f82c00db6f117e55897","status":"NOT_PASS","directGroups":0,"includingIndirectGroups":0,"accountCleanupVerified":True},"previousTokenNonpass":{"runId":52730726113,"jobId":163199311591,"artifactId":18231164922,"receiptSha256":"4a22d28ca4b8b6d76940a9796acf55159188d86e5f8b48d3a6f9ac6895e187e4","status":"NOT_PASS","membershipProvisioningComplete":True,"accountCleanupVerified":True},"previousExactPrivilegeNonpass":{"runId":52731874708,"jobId":163203178765,"artifactId":18232607659,"receiptSha256":"3233f1f821bffabb5a1f24c8ac8547caee18c7f1568504522daadcd5028458f8","status":"NOT_PASS","failedPredicates":["exact-privilege-policy"],"accountCleanupVerified":True},"previousHostMaterialNonpass":{"runId":52732697299,"jobId":163205974048,"artifactId":18233238893,"receiptSha256":"997a5048812f55d731a4d69de5a8cd2540631b944445bbc4e594a78677113b51","status":"NOT_PASS","failureBoundary":"STANDARD_USER_HOST_MATERIAL_NONPASS","accountCleanupVerified":True},"previousToolcacheAccessNonpass":{"runId":52733792358,"jobId":163209654524,"artifactId":18234205830,"receiptSha256":"192b7d3dfe556d77571db7d20282c95c5ec3a2296f61cdb822378dbdf55b2681","status":"NOT_PASS","moduleIndex":0,"mappedAccess":0x1301bf,"accountCleanupVerified":True},"previousOwnedStageNonpass":{"runId":52735640681,"jobId":163215953013,"artifactId":18234491504,"receiptSha256":"7640b9e8bd8e42bed9bc18fd9e940fd229bf25e5656def5bde3f82301d2e7182","status":"NOT_PASS","failureBoundary":"STANDARD_USER_PREFLIGHT_OWNER_NONPASS","accountCleanupVerified":False},"previousRootHoldNonpass":{"runId":52737169656,"jobId":163221068357,"artifactId":18234549815,"receiptSha256":"d1cf0a0476fbc0e6da185a09c74653d2b789c09b88b0fffd5d613ac89e1441f6","status":"NOT_PASS","firstFailure":"runtime-dir-hold","accountCleanupVerified":False},"previousStdlibHoldNonpass":{"runId":52738555064,"jobId":163225712080,"artifactId":18236106797,"receiptSha256":"ea9bb4ca59173c7a400c4bb9b7e2dd331d4fd3f3bd4422a2f2e1e3b47a181c5c","status":"NOT_PASS","rowIndex":129,"accountCleanupVerified":True},"previousProfileNonpass":{"runId":52740095977,"jobId":163230862962,"artifactId":18236686357,"receiptSha256":"d7c224825601cdfdd06595ccb3d4fcf5269cfefd2e2f9df5468e3d14b37349eb","status":"NOT_PASS","firstFailure":"profile","accountCleanupVerified":False},"membershipProvisioning":{"scope":account["PROVISION_SCOPE"],"groupSid":account["GROUP_USERS"],"freshAccountOnly":True,"noOtherGroups":True,"requireActualEmpty":True},"python":{"sha256":python["sha256"],"size":python["size"],"versionFamily":"3.12","arguments":["-I","-S","-B"]},"modulePins":pins,"privilegeNames":list(account["PRIVILEGE_NAMES"]),"privilegeRows":[{"name":n,"attributes":f} for n,f in G["PRIVILEGE_ROWS"]],"sourcePins":{n:sha(ordinary(HERE/n)) for n in sorted(SOURCE_NAMES)},"stdlibProvenance":"CURRENT_HOST_OWNED_READONLY_COPY_ONLY","profileCallerRequirements":{"requiredPrivileges":["SeBackupPrivilege","SeRestorePrivilege"],"administratorOrLocalSystem":True,"readOnlyObservation":True,"enablePrivileges":False},"exactEmptyStdlibMarker":{"relative":stage["EMPTY_STDLIB"],"size":0,"sha256":stage["EMPTY_SHA"],"upstreamGitBlob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","requiredActualEof":True},"ownedStage":{"maximumBytes":64<<20,"maximumFiles":651,"maximumDirectories":256,"pythonModuleCount":11,"system32Copied":False,"freshUserReadExecuteOnly":True,"originalAclChanged":False},"maxStdlibRows":512,"maxStdlibBytes":32<<20,"maxChildSeconds":30,"maxChildStreamBytes":4096,"accountScope":"FRESH_OWNED_LOCAL_STANDARD_USER_DISPOSABLE_HOSTED_WINDOWS_ONLY_WITH_EXACT_OWNED_BUILTIN_USERS_MEMBERSHIP","cargoAuthorized":False,"nativeLoadAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False}
def verify(raw):
    need(type(raw) is bytes and 0<len(raw)<=128<<10 and raw==G["canonical"](project()))
    return json.loads(raw)
def require_hosted(env):
    G["require_context"](env)
    G["need"](POLICY_SHA256 is not None,"STANDARD_USER_PREFLIGHT_BACKEND_NOT_ADMITTED")
    raw=ordinary(HERE/"windows-0111-standard-user-policy-proposal.json")
    need(POLICY_SHA256==PROPOSAL_SHA256==sha(raw))
    return verify(raw)
