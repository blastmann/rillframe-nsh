"""Strict source-only v6 receipt checks. No trust, binary or rights authority."""
from pathlib import Path
import runpy,re
HERE=Path(__file__).resolve().parent
CAP=64<<20

def need(ok,reason):
    if not ok:raise ValueError(reason)
def h(v):return type(v) is str and re.fullmatch(r"[0-9a-f]{64}",v) is not None
def n(v,lo,hi):return type(v) is int and lo<=v<=hi
def exact(v,keys):return type(v) is dict and set(v)==set(keys.split())

def validate_stage_access(data,recipe,runid,candidate):
    need(exact(data,"access stageParents"),"staged access shape")
    old=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));access=data["access"];old["validate_access_observation"](access,recipe,runid,candidate)
    parents=data["stageParents"]
    need((parents is not None)==(access["stage"]=="complete"),"parent access execution coherence")
    if parents is None:return
    need(exact(parents,"schema candidateParentCount rows allReadOnlyCandidate nativeLoadAuthorized completeTrustVerified") and parents["schema"]=="windows-0111-stage-parent-access-v1" and parents["nativeLoadAuthorized"] is False and parents["completeTrustVerified"] is False and type(parents["allReadOnlyCandidate"]) is bool and n(parents["candidateParentCount"],1,16),"parent access identity")
    rows=parents["rows"];need(type(rows) is list and len(rows)==parents["candidateParentCount"],"parent access rows")
    identity=access["token"]["impersonation"]["identitySha256"]
    seen=set()
    for i,row in enumerate(rows):
        need(exact(row,"ordinal heldIdentitySha256 impersonationIdentitySha256 securityDescriptorSha256 accessCheckApiSuccess accessStatus maximumAllowedMappedAccess readOnlyCandidate") and type(row["ordinal"]) is int and row["ordinal"]==i and h(row["heldIdentitySha256"]) and row["heldIdentitySha256"] not in seen and row["impersonationIdentitySha256"]==identity and h(row["securityDescriptorSha256"]) and all(type(row[k]) is bool for k in ("accessCheckApiSuccess","accessStatus","readOnlyCandidate")) and n(row["maximumAllowedMappedAccess"],0,0xffffffff),"parent access row")
        need((row["accessCheckApiSuccess"] or not row["accessStatus"]) and (row["accessCheckApiSuccess"] or row["maximumAllowedMappedAccess"]==0) and row["readOnlyCandidate"]==bool(row["accessCheckApiSuccess"] and row["accessStatus"] and old["mapped_readonly"](row["maximumAllowedMappedAccess"])),"parent access classification")
        seen.add(row["heldIdentitySha256"])
    need(parents["allReadOnlyCandidate"]==all(r["readOnlyCandidate"] for r in rows),"parent access summary")

def validate_direct_projection(direct,tools,dll):
    # Existing historical v6 default never accepts product-v2.
    return _validate_direct_projection(direct,tools,dll,product=False)

def validate_product_direct_projection(direct,tools,dll):
    # Shape only, no actual/rights/release authority. Explicit independent
    # product replay validator must bind the actual sidecar and source receipt.
    return _validate_direct_projection(direct,tools,dll,product=True)

def _validate_direct_projection(direct,tools,dll,*,product):
    proof=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"))
    need(type(direct) is dict and all(k in direct for k in ("proxyExecutable","compilerExecutable","compilerVersion","verboseProjection","mapProjection")),"direct projection fields")
    base={k:v for k,v in direct.items() if k not in ("proxyExecutable","compilerExecutable","compilerVersion","verboseProjection","mapProjection")}
    linker=tools["tools"]["link.exe"];proof["validate_direct_receipt"](base,{"bytes":linker["size"],"sha256":linker["sha256"]},product=product)
    need(proof["file_meta"](direct["proxyExecutable"],CAP) and proof["file_meta"](direct["compilerExecutable"],CAP) and direct["compilerVersion"]=="rustc 1.99.1 (58cf8f9c3 2026-10-13)","direct tool identity")
    if dll is not None:need(direct["rootDll"]=={"bytes":dll["size"],"sha256":dll["sha256"]},"direct DLL identity")
    v=direct["verboseProjection"]
    need(exact(v,"rawSha256 searchingRows loadedRows unparsedLoadedRows loadedRowHashes fh4AdjacentCausalCandidates completeLinkedClosureVerified") and v["rawSha256"]==direct["linkerDiagnostic"]["sha256"] and v["completeLinkedClosureVerified"] is False and n(v["searchingRows"],0,1_000_000) and n(v["loadedRows"],0,1_000_000) and n(v["unparsedLoadedRows"],0,v["loadedRows"]) and n(v["fh4AdjacentCausalCandidates"],0,v["loadedRows"]-v["unparsedLoadedRows"]),"direct verbose projection")
    hashes=v["loadedRowHashes"];need(type(hashes) is list and len(hashes)<=min(8192,v["loadedRows"]-v["unparsedLoadedRows"]) and all(h(x) for x in hashes) and hashes==sorted(set(hashes)),"direct verbose rows")
    m=direct["mapProjection"];need(exact(m,"publicSectionObserved staticSectionObserved addressRows unparsedAddressRows rowsWithoutArchiveOrigin archiveOriginNameHashes completeLinkedClosureVerified") and m["publicSectionObserved"] is True and type(m["staticSectionObserved"]) is bool and m["completeLinkedClosureVerified"] is False and n(m["addressRows"],1,1_000_000) and n(m["unparsedAddressRows"],0,m["addressRows"]) and n(m["rowsWithoutArchiveOrigin"],0,m["addressRows"]-m["unparsedAddressRows"]),"direct map projection")
    rows=m["archiveOriginNameHashes"];need(type(rows) is list and len(rows)<=4096 and all(type(r) is list and len(r)==2 and h(r[0]) and n(r[1],1,m["addressRows"]) for r in rows) and len({r[0] for r in rows})==len(rows) and sum(r[1] for r in rows)+m["rowsWithoutArchiveOrigin"]+m["unparsedAddressRows"]==m["addressRows"],"direct map rows")

def validate_v6(receipt):
    return _validate_v6(receipt,product=False)

def validate_product_v6(receipt):
    """Full v6 envelope checks, with explicitly product-v2 direct projection."""
    need(receipt.get("directRootLink") is not None,"product direct receipt required")
    return _validate_v6(receipt,product=True)

def _validate_v6(receipt,*,product):
    direct=receipt["directRootLink"];staged=receipt["stagedCandidate"]
    dll=receipt["dll"];stage=receipt["failedStage"];status=receipt["status"]
    # A captured link is required after locked-dll; static PE/stage may fail
    # having already captured the direct linker receipt but no admitted PE.
    before={"runtime-system-preflight","toolchain-preflight","same-source-cli","same-version-fixtures","locked-dll"}
    need((direct is not None)==(stage not in before),"direct link stage coherence")
    need((staged is not None)==(dll is not None),"staged product stage coherence")
    if direct is None:return
    if product:validate_product_direct_projection(direct,receipt["toolchainPreflight"],dll)
    else:validate_direct_projection(direct,receipt["toolchainPreflight"],dll)
    if staged is not None:
        need(exact(staged,"status sha256 size nativeLoadAuthorized completeTrustVerified") and staged["status"]=="PROTECTED_DACL_STAGED_BYTES_MATCH" and staged["sha256"]==dll["sha256"] and type(staged["size"]) is int and staged["size"]==dll["size"] and staged["nativeLoadAuthorized"] is False and staged["completeTrustVerified"] is False,"stage product identity")
    tool=receipt["toolchainObservation"]
    if tool is not None:
        need(tool["actualLinkerInvocationObserved"] is True and tool["verboseCausalRows"]==direct["verboseProjection"]["fh4AdjacentCausalCandidates"] and tool["linkLogSha256"]==direct["linkerDiagnostic"]["sha256"] and tool["linkLogSize"]==direct["linkerDiagnostic"]["bytes"],"direct/toolchain cross-proof")
    # A failed capture may contain already-completed observations. Bind
    # those exact direct-link and PE INT witnesses as strictly as the final
    # successful capture. Absence is governed by validate_capture_failure;
    # never let a contradictory completed digest hide behind a failure status.
    failure=receipt["toolchainLinkFailure"]
    if failure is not None:
        done=failure["completed"]
        if "linkLogSha256" in done or "linkLogSize" in done:
            need(done.get("linkLogSha256")==direct["linkerDiagnostic"]["sha256"] and type(done.get("linkLogSize")) is int and done["linkLogSize"]==direct["linkerDiagnostic"]["bytes"],"partial direct/toolchain log cross-proof")
        if "peIntFh4" in done:
            runtime=receipt["runtimeObservation"]
            need(dll is not None and direct["rootDll"]=={"bytes":dll["size"],"sha256":dll["sha256"]} and type(done["peIntFh4"]) is bool and done["peIntFh4"]==(runtime is not None and "__CxxFrameHandler4" in runtime["symbols"]),"partial direct/PE INT cross-proof")
    linked=receipt["linkedMaterialObservation"]
    if linked["status"]=="REVIEW_REQUIRED":
        r=linked["receipt"];need(r["linkLogSha256"]==direct["linkerDiagnostic"]["sha256"] and r["linkLogSize"]==direct["linkerDiagnostic"]["bytes"] and r["mapSha256"]==direct["map"]["sha256"] and r["mapSize"]==direct["map"]["bytes"],"direct/linked cross-proof")
        if not r["truncated"]:need(r["loadedRows"]==direct["verboseProjection"]["loadedRows"] and r["unparsedLoadedRows"]==direct["verboseProjection"]["unparsedLoadedRows"],"direct/linked loaded rows")
    partial=receipt["runtimeObservationPartial"]
    if partial is not None:
        m=partial["linkProvenance"];need(m["mapSha256"]==direct["map"]["sha256"] and m["mapSize"]==direct["map"]["bytes"],"direct/runtime map")
    need(status in ("IMPORT_REVIEW_REQUIRED","PROVENANCE_REVIEW_REQUIRED","PRODUCER_OBSERVATION_FAILED"),"v6 no native authority")
