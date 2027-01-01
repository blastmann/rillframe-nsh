"""Dormant narrow evidence planning, not a launcher or an authorization gate.

The current elevated listing receipt remains NONPASS. No dynamic module
allowlist, no account creation, no loading, no test body, no workflow selector.
"""
import hashlib
import io
import json
import re
import zipfile
from pathlib import PureWindowsPath

HEAD="48732203d8abcae4b3d4bd0ed725ad5781e2b0ec"
TREE="3171ae40219c858d9afc3d56c5999e9d80448d9e"
RUN,JOB,ARTIFACT=53168024169,164643450366,18415057555
ARCHIVE="392c40b7243ea3115d246fb1248c79fddab4b7b6049d60592ce22c355727267b"
SOURCE="bba6afb7a1b7d913224198b1c54357cbe3e7be430c1a77e69968bcf5e87deea4"
LISTING="8d19e9e3979ab5048e3e020b71a921d76e39fdcc75a5f6997dba57a5d4404a1f"
STDOUT="2754d9fe293b279cf4a6ceca562c2a67d0eba61cfc9ec0398efab62c6f1731c6"


def need(condition):
    if not condition:raise ValueError("source mapping followup guard")


def sha(raw):return hashlib.sha256(raw).hexdigest()
def canon(row):return json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()+b"\n"
def digest(row):return sha(canon(row))
def ordinary_digest(value):return type(value) is str and re.fullmatch("[a-f0-9]{64}",value) is not None


def historical(raw, mapping, listing, native):
    """Raw archive is fixed; validate the actual prior listing and NONPASS."""
    need(type(raw) is bytes and len(raw)==17384 and sha(raw)==ARCHIVE)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(sorted(z.namelist())==["source-listing-only.json","standard-source-first.json"])
        f,l=z.read("standard-source-first.json"),z.read("source-listing-only.json")
    need(len(f)==45168 and len(l)==7967 and sha(f)==SOURCE and sha(l)==LISTING)
    a,b=map(native["strict_json"],(f,l));need(native["canonical"](a)==f and native["canonical"](b)==l)
    keys="repository workflowPath recipeRef recipeHeadSha recipeTree validatedSourceRevision validatedSourceTree sourceRunId sourceRunAttempt runId runAttempt cargoLockSha256 combinedSourceRevision combinedSourceTree combinedResolverReceiptSha256".split()
    identity={k:a[k] for k in keys}
    # Caller supplies only the prior exact listing parser under listing+mapping mode.
    listing["validate"](b,identity,native)
    need((a["recipeHeadSha"],a["recipeTree"],a["runId"],a["runAttempt"])==(HEAD,TREE,RUN,1))
    need(a["failedStage"] is None and a["testExecutionAuthorized"] is False and b["sourceFirstSha256"]==SOURCE and b["testExe"]==a["compile"]["actualTestExe"])
    need(b["status"]=="NONPASS" and b["failedStage"]=="mapping")
    c,m=b["listing"],b["mapping"];mapping["validate"](m,c)
    need(c["rootExitCode"]==0 and c["jobTotalProcesses"]==1 and c["jobActiveProcesses"]==0 and c["naturalDrain"] is True and c["stderrBytes"]==0 and c["stdoutBytes"]==2177 and c["stdoutSha256"]==STDOUT)
    _,pins,direct=mapping["inventory"]();need(len(pins)==70 and len(direct)==36)
    missing=[sorted(pins)[i] for i in m["missingRequiredIndexes"]]
    need(missing==["comctl32.dll"] and m["attempts"]==503 and len(m["mappedIndexes"])==48 and len(m["unknownPathDigests"])==12)
    need(m["primaryToken"]["elevated"] is m["primaryToken"]["adminEnabled"] is True)
    return {"scope":"SOURCE_MAPPING_HISTORICAL_NONPASS_ONLY","runId":RUN,"jobId":JOB,"artifactId":ARTIFACT,"sourceFirstSha256":SOURCE,"listingSha256":LISTING,"listingInventoryObserved":28,"mappingAttempts":503,"mappedCount":48,"missingRequired":missing,"unknownCount":12,"primaryTokenElevated":True,"primaryTokenAdminEnabled":True,"comctlActivationContext":"NOT_OBSERVED","ordinaryRootProven":False,"runtimeTrustAuthorized":False,"testExecutionAuthorized":False,"releaseAuthorized":False}


def ordinary_child_pending(contract,supervisor,child,account_sid_hash,supervisor_root,child_root):
    """Projection only, must be supplied from actual handles by a future owner.

    Both CPWL supervisor and its exact suspended child require independently
    checked ordinary primary token rows. Child inherits same logon/session;
    unlike separate CPWL logon, logon SID is not expected to change here.
    """
    contract["validate_token"](supervisor,account_sid_hash)
    contract["validate_token"](child,account_sid_hash)
    need(supervisor==child)
    for root in (supervisor_root,child_root):
        need(type(root) is dict and set(root)=={"pid","creation"} and type(root["pid"]) is int and 0<root["pid"]<=0xffffffff and type(root["creation"]) is str and re.fullmatch("[1-9][0-9]{0,19}",root["creation"]))
    need(supervisor_root["pid"]!=child_root["pid"] and int(child_root["creation"])>=int(supervisor_root["creation"]))
    return {"scope":"ORDINARY_SOURCE_ROOT_PENDING_EXTERNAL_CALLER","supervisorTokenSha256":digest(supervisor),"childTokenSha256":digest(child),"supervisorRootSha256":digest(supervisor_root),"childRootSha256":digest(child_root),"externalCallerVerified":False,"ordinaryRootProven":False,"runtimeTrustAuthorized":False,"testExecutionAuthorized":False}


COMMON_CONTROLS_DIR=re.compile(r"amd64_microsoft\.windows\.common-controls_6595b64144ccf1df_[0-9]+(?:\.[0-9]+){3}_none_[a-f0-9]{16}",re.ASCII|re.IGNORECASE)


def candidate_path(system_root,assembly_directory):
    """One known-role *candidate* path from bounded activation-context roster.

    No filesystem probing, wildcard glob, path leakage, or admission. The
    future held-file observer must still verify canonical final paths, physical
    identity, signed bytes and actual mapping/IAT backing against this role.
    """
    need(type(system_root) is str and re.fullmatch(r"[A-Za-z]:\\Windows",system_root,re.ASCII|re.IGNORECASE) is not None)
    need(type(assembly_directory) is str and COMMON_CONTROLS_DIR.fullmatch(assembly_directory) is not None)
    return PureWindowsPath(system_root)/"WinSxS"/assembly_directory/"comctl32.dll"


def comctl_pending(*,system_root,assembly_directory,mapped_path,manifest_sha,context_sha,expected_root,observed_root,mapped_file,held_file,iat_backing):
    """Require exact single role projection; never credit unknown module rows.

    These values are future evidence, not claims that current run supplied it.
    Native mapping and IAT ownership must bind same physical file, not basename.
    """
    expected=candidate_path(system_root,assembly_directory)
    need(type(mapped_path) is str and mapped_path.isascii() and mapped_path.casefold()==str(expected).casefold())
    need(all(ordinary_digest(x) for x in (manifest_sha,context_sha,expected_root,observed_root)) and expected_root==observed_root)
    for row in (mapped_file,held_file,iat_backing):
        need(type(row) is dict and set(row)=={"identitySha256","sha256","bytes"} and ordinary_digest(row["identitySha256"]) and ordinary_digest(row["sha256"]) and type(row["bytes"]) is int and 0<row["bytes"]<=32<<20)
    need(mapped_file==held_file==iat_backing)
    return {"scope":"COMCTL_CONTEXT_ROLE_PENDING_EXTERNAL_CALLER","rootSha256":expected_root,"manifestSha256":manifest_sha,"contextSha256":context_sha,"directorySha256":digest(assembly_directory.casefold()),"heldFile":held_file,"externalCallerVerified":False,"signatureTrustVerified":False,"runtimeTrustAuthorized":False,"testExecutionAuthorized":False,"releaseAuthorized":False}
