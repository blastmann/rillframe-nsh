"""Immutable source-only harmless hosted owner policy gate; no native/release."""
import hashlib,json,runpy
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
R=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
POLICY_SHA256='2facf173cddfbbe0478849a5338a4ecad3657693638652ef6254078403570ba4'
PROPOSAL_SHA256="2facf173cddfbbe0478849a5338a4ecad3657693638652ef6254078403570ba4"
REVIEWED_BASE="5dce6ba09749b736210b77038a2f54f0efb8b584"
REVIEWED_TREE="e61b6cfec0cd8cfa86892e79f118a96f8f53ecce"
SOURCE_NAMES=set("windows-0111-standard-user-contract.py windows-0111-standard-user-account.py windows-0111-standard-user-scope.py windows-0111-standard-user-child.py windows-0111-standard-user-job.py windows-0111-standard-user-owner.py windows-0111-standard-user-runtime.py windows-0111-standard-user-caller.py windows-0111-restricted-access-observation.py windows-0111-restricted-native-candidate.py windows-0111-native-owner-policy-proposal.json windows-0111-held-signature-observation.py windows-0111-native-host-preflight.py".split())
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
    pins=R["historical_module_pins"]();python=next(x for x in pins if x["base"]=="python" and x["relative"]=="python.exe")
    return {"schema":1,"scope":"windows-0111-hosted-standard-user-harmless-preflight-only","reviewedBase":REVIEWED_BASE,"reviewedTree":REVIEWED_TREE,"source":G["SOURCE"],"sourceTree":G["SOURCE_TREE"],"lockSha256":G["LOCK"],"restrictedBaseline":{"status":"NOT_PASS","runId":G["RESTRICTED_RUN"],"jobId":G["RESTRICTED_JOB"],"artifactId":G["RESTRICTED_ARTIFACT"],"receiptSha256":G["RESTRICTED_RECEIPT"]},"previousStandardUserNonpass":{"runId":52727797385,"jobId":163189395112,"artifactId":18229759072,"receiptSha256":"d85cc5261cce9e3dcb95a21d5c09e2774641e611b8357dcd6e1521a1ed709e37","failureBoundary":"account-membership","accountCleanupVerified":False},"previousEmptyMembershipNonpass":{"runId":52729481921,"jobId":163195096766,"artifactId":18230329946,"receiptSha256":"3cc0982d79073d1dd3fbb5360b81db9d420fd1afa6b90f82c00db6f117e55897","status":"NOT_PASS","directGroups":0,"includingIndirectGroups":0,"accountCleanupVerified":True},"membershipProvisioning":{"scope":account["PROVISION_SCOPE"],"groupSid":account["GROUP_USERS"],"freshAccountOnly":True,"noOtherGroups":True,"requireActualEmpty":True},"python":{"sha256":python["sha256"],"size":python["size"],"versionFamily":"3.12","arguments":["-I","-S","-B"]},"modulePins":pins,"privilegeNames":sorted(runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))["PRIVILEGE_NAMES"]),"sourcePins":{n:sha(ordinary(HERE/n)) for n in sorted(SOURCE_NAMES)},"stdlibProvenance":"CURRENT_HOST_MATERIAL_OBSERVATION_ONLY","maxStdlibRows":512,"maxStdlibBytes":32<<20,"maxChildSeconds":30,"maxChildStreamBytes":4096,"accountScope":"FRESH_OWNED_LOCAL_STANDARD_USER_DISPOSABLE_HOSTED_WINDOWS_ONLY_WITH_EXACT_OWNED_BUILTIN_USERS_MEMBERSHIP","cargoAuthorized":False,"nativeLoadAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False}
def verify(raw):
    need(type(raw) is bytes and 0<len(raw)<=128<<10 and raw==G["canonical"](project()))
    return json.loads(raw)
def require_hosted(env):
    G["require_context"](env)
    G["need"](POLICY_SHA256 is not None,"STANDARD_USER_PREFLIGHT_BACKEND_NOT_ADMITTED")
    raw=ordinary(HERE/"windows-0111-standard-user-policy-proposal.json")
    need(POLICY_SHA256==PROPOSAL_SHA256==sha(raw))
    return verify(raw)
