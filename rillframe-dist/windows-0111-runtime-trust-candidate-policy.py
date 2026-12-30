"""Candidate-only verifier for future exact runtime trust receipts. Does not open or load a DLL, trust a signer, or authorize execution."""
import re
HEX=re.compile(r"[0-9a-f]{64}\Z");COMMIT=re.compile(r"[0-9a-f]{40}\Z")
# Exact previously observed hosted bytes; a different file requires independent new review.
RUNTIME_SHA="a14b4a42a2c6df04d6d53a8340816023d953406f7f3d94996c7cab30c414ff63"
RUNTIME_SIZE=50544
RUNTIME_VERSION="14.52.37029.0"
LEAF_SUBJECT="CN=Microsoft Windows Software Compatibility Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
LEAF_ISSUER="CN=Microsoft Windows Third Party Component CA 2013, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
LEAF_OBSERVED_SHA1="FD696F80D310D74E24DCE1F5120B8C00C67DE42A"
# Published Microsoft PKI audit inventory DER SHA256 pin candidates, not runtime trust approval.
INTERMEDIATE_SHA256="8ef01bb5e07987053659e039e5a72580c88c444bc1a31ab412ce81a4ad53044e"
ROOT_SHA256="df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e"
ROOT_SUBJECT="CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
CODE_SIGNING="1.3.6.1.5.5.7.3.3"
ACTION="00AAC56B-CD44-11d0-8CC2-00C04FC295EE"
# File/dir MAXIMUM_ALLOWED results must be concrete mapped access masks (no generic bits).
DANGEROUS=0x10000|0x40000|0x80000|0x2|0x4|0x10|0x40|0x100|0xF0000000|0x01000000
REQUIRED_READ=0x1|0x80|0x20000
REQUIRED_EXECUTE=0x20
ROLES={"runtime-file","system32-directory","windows-directory","candidate-file","candidate-directory"}
PRIVILEGES={"SeTakeOwnershipPrivilege","SeRestorePrivilege","SeBackupPrivilege","SeDebugPrivilege","SeImpersonatePrivilege","SeCreateTokenPrivilege","SeAssignPrimaryTokenPrivilege","SeTcbPrivilege","SeLoadDriverPrivilege","SeSecurityPrivilege"}

def need(ok,msg):
    if not ok:raise ValueError(msg)

def shape(x,keys):
    need(type(x) is dict and set(x)==set(keys.split()),"Unexpected candidate proof fields")

def digest(x):return type(x) is str and HEX.fullmatch(x) is not None

def identity(doc,recipe,run_id):
    need(type(recipe) is str and COMMIT.fullmatch(recipe) and type(run_id) is str and re.fullmatch(r"[1-9][0-9]{0,18}",run_id),"Expected exact reviewed recipe/run identity")
    need(doc["recipe"]==recipe and doc["runId"]==run_id and doc["nativeLoadAuthorized"] is False and doc["completeTrustVerified"] is False,"Candidate proof may not authorize native loading")

def verify_certificate_candidate(doc,recipe,run_id):
    shape(doc,"recipe runId nativeLoadAuthorized completeTrustVerified runtime trust chain")
    identity(doc,recipe,run_id)
    runtime=doc["runtime"]
    shape(runtime,"sha256 size version machine canonicalHeldSystem32Handle noShareWriteDelete sameHeldIdentityBeforeAfter sameHeldBytesBeforeAfter")
    need(runtime["sha256"]==RUNTIME_SHA and runtime["size"]==RUNTIME_SIZE and runtime["version"]==RUNTIME_VERSION and runtime["machine"]=="AMD64" and all(runtime[k] is True for k in ("canonicalHeldSystem32Handle","noShareWriteDelete","sameHeldIdentityBeforeAfter","sameHeldBytesBeforeAfter")),"Different or unbound held runtime bytes")
    trust=doc["trust"];shape(trust,"actionGuid winVerifyTrustLongStatus mode noUI wholeChainRevocation revocationChecked authentiCodePolicyPassed timestampPolicyPassed heldRuntimeSha256 catalog")
    need(trust["actionGuid"].casefold()==ACTION.casefold() and type(trust["winVerifyTrustLongStatus"]) is int and trust["winVerifyTrustLongStatus"]==0 and trust["heldRuntimeSha256"]==RUNTIME_SHA and all(trust[k] is True for k in ("noUI","wholeChainRevocation","revocationChecked","authentiCodePolicyPassed","timestampPolicyPassed")),"Held runtime signature policy not verified")
    need(trust["mode"] in ("embedded","catalog"),"Unknown WinVerifyTrust mode")
    if trust["mode"]=="embedded":need(trust["catalog"] is None,"Embedded proof carries catalog claim")
    else:
        catalog=trust["catalog"];shape(catalog,"sha256 memberHashSha256 memberTag calcedFromHeldRuntimeHandle exactCatalogMember matchedHeldCatalogIdentity catalogWinVerifyTrustLongStatus")
        # Catalog membership hash can be an Authenticode/catalog digest, not the raw whole-file SHA.
        need(digest(catalog["sha256"]) and digest(catalog["memberHashSha256"]) and catalog["memberTag"]==catalog["memberHashSha256"].upper() and all(catalog[k] is True for k in ("calcedFromHeldRuntimeHandle","exactCatalogMember","matchedHeldCatalogIdentity")) and type(catalog["catalogWinVerifyTrustLongStatus"]) is int and catalog["catalogWinVerifyTrustLongStatus"]==0,"Catalog membership/trust not verified")
    chain=doc["chain"];shape(chain,"fromVerifiedWinTrustState actualOrderedDerSha256 leafSubject leafIssuer leafObservedSha1 leafEnhancedKeyUsage intermediateSubject intermediateIssuer rootSubject chainPolicyPassed")
    need(chain["fromVerifiedWinTrustState"] is True and chain["chainPolicyPassed"] is True,"Chain not from actual verified state")
    pins=chain["actualOrderedDerSha256"]
    need(type(pins) is list and len(pins)==3 and all(digest(x) for x in pins) and len(set(pins))==3 and pins[1:]==[INTERMEDIATE_SHA256,ROOT_SHA256],"Unreviewed actual certificate chain")
    # Leaf DER SHA256 is collected for review and never inferred from SHA1/name alone.
    need(chain["leafSubject"]==LEAF_SUBJECT and chain["leafIssuer"]==LEAF_ISSUER and chain["leafObservedSha1"]==LEAF_OBSERVED_SHA1 and chain["intermediateSubject"]==LEAF_ISSUER and chain["intermediateIssuer"]==ROOT_SUBJECT and chain["rootSubject"]==ROOT_SUBJECT,"Observed exact signer/issuer identity differs")
    eku=chain["leafEnhancedKeyUsage"];need(type(eku) is list and eku==sorted(set(eku)) and CODE_SIGNING in eku and all(type(x) is str and re.fullmatch(r"[0-9]+(?:\.[0-9]+)+",x) for x in eku),"Actual code-signing EKU missing")
    return {"status":"CERTIFICATE_CANDIDATE_REVIEW_REQUIRED","runtimeSha256":RUNTIME_SHA,"leafDerSha256":pins[0],"intermediateDerSha256":pins[1],"rootDerSha256":pins[2],"nativeLoadAuthorized":False,"completeTrustVerified":False}

def verify_child_preload_candidate(doc,recipe,run_id,expected_candidate_sha):
    shape(doc,"recipe runId nativeLoadAuthorized completeTrustVerified runtimeSha256 candidateSha256 token access search postLoadModule")
    identity(doc,recipe,run_id)
    need(doc["runtimeSha256"]==RUNTIME_SHA and digest(expected_candidate_sha) and doc["candidateSha256"]==expected_candidate_sha,"Combined candidate/runtime bytes differ")
    token=doc["token"];shape(token,"actualRestrictedChildTokenIdentitySha256 restrictedPrimaryToken adminGroupNotEnabled impersonationDerivedFromSameChildToken removedPrivileges privilegesRemovedNotMerelyDisabled")
    tid=token["actualRestrictedChildTokenIdentitySha256"]
    need(digest(tid) and all(token[k] is True for k in ("restrictedPrimaryToken","adminGroupNotEnabled","impersonationDerivedFromSameChildToken","privilegesRemovedNotMerelyDisabled")) and type(token["removedPrivileges"]) is list and set(token["removedPrivileges"])==PRIVILEGES and len(token["removedPrivileges"])==len(PRIVILEGES),"Restricted child token not proven")
    rows=doc["access"];need(type(rows) is list and len(rows)==len(ROLES),"Effective access scope incomplete");seen=set()
    for row in rows:
        shape(row,"role tokenIdentitySha256 exactHeldFileOrParentIdentity securityDescriptorSha256 accessCheckApiSuccess accessStatus maximumAllowedMappedAccess")
        role=row["role"];mask=row["maximumAllowedMappedAccess"]
        need(role in ROLES and role not in seen and row["tokenIdentitySha256"]==tid and row["exactHeldFileOrParentIdentity"] is True and digest(row["securityDescriptorSha256"]) and row["accessCheckApiSuccess"] is True and row["accessStatus"] is True and type(mask) is int and 0<=mask<=0xffffffff and mask&DANGEROUS==0 and (mask&(REQUIRED_READ|REQUIRED_EXECUTE))==(REQUIRED_READ|REQUIRED_EXECUTE),"Child effective access not read-only/traverse")
        seen.add(role)
    need(seen==ROLES,"Effective access rows missing")
    search=doc["search"];shape(search,"sameChildTokenIdentitySha256 canonicalCandidatePath defaultSearchSystem32Only noUserSearchDirs noAmbientSearchForCandidate candidateDirCollision preexistingRuntimeDisposition preexistingRuntimeSha256")
    need(search["sameChildTokenIdentitySha256"]==tid and all(search[k] is True for k in ("canonicalCandidatePath","defaultSearchSystem32Only","noUserSearchDirs","noAmbientSearchForCandidate")) and search["candidateDirCollision"] is False,"Controlled child search not proven")
    disposition=search["preexistingRuntimeDisposition"]
    need(disposition in ("absent","exact-held-system32") and search["preexistingRuntimeSha256"]==(None if disposition=="absent" else RUNTIME_SHA),"Preexisting conflicting runtime")
    need(doc["postLoadModule"]=="NOT_RUN","Post-load identity is not a pre-load proof")
    return {"status":"PRELOAD_CANDIDATE_REVIEW_REQUIRED","runtimeSha256":RUNTIME_SHA,"candidateSha256":expected_candidate_sha,"nativeLoadAuthorized":False,"completeTrustVerified":False,"postLoadModule":"NOT_RUN"}
