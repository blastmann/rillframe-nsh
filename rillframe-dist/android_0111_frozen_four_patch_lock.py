"""Frozen candidate selection only. Existing producer still uses upstream lock.
No Cargo, file writes, producer activation or release authority.
"""
from pathlib import Path
import json
import tomllib

import android_0111_four_patch_resolver as resolver

CANDIDATE_LOCK = "0b58cd784cf0d8ab668538f6f6a476515331dba3afc38f7dbc514fcbe74d14b4"
RECEIPT_SHA = "fdcd6edf875ba4c853f3e8a7fc25d5aa946facac0a1b23a8765b0b9ba9455ab6"
RECIPE = "c69bcdb121adf92ed3e7c18d471b1f1db6d0ea5e"
RECIPE_TREE = "1337bdb0d162a58d4980853965e002b50c3bee43"
RUN = "52722704409"
JOB = "163172201872"
ARTIFACT = "18229705153"
ARTIFACT_SHA = "a00949473ce29a741e2ba52b55282093556184efcf3ca73a846c1dbce4e87c80"
GRAPH_SHA = {
    "aarch64-linux-android": "c4dce6ab36918df435666d3e4ab510f9e934680c21678f56ea6322fd8f6c7f7b",
    "armv7-linux-androideabi": "5829f75ea22430a9fca7405766371ad9987f48d718228cda0d12a676113c1e3a",
    "x86_64-linux-android": "c3cf08d357a0b3f8c6fdfed67d8de7a89c4ce01a065f8ccf4497384e34e27299",
    "x86_64-unknown-linux-gnu": "f3a7dc98d19ea7375294f325e7c349a94c8e9ef3d76fa113e33f57091c112a55",
}
MATERIAL = Path(__file__).resolve().parent / "candidates" / "android-cli-0111-four-patches"

def verify_original(raw):
    resolver.require(type(raw) is bytes and len(raw)==218725 and
                     resolver.sha(raw)==resolver.BASE_LOCK, "ORIGINAL_LOCK_IDENTITY")

def verify_frozen_candidate(original, candidate, receipt):
    verify_original(original)
    resolver.require(type(candidate) is bytes and len(candidate)==218725 and
                     resolver.sha(candidate)==CANDIDATE_LOCK, "FROZEN_CANDIDATE_LOCK_IDENTITY")
    resolver.require(type(receipt) is bytes and len(receipt)==3509 and
                     resolver.sha(receipt)==RECEIPT_SHA, "FROZEN_RESOLVER_RECEIPT_IDENTITY")
    old, new = resolver.verify_locks(tomllib.loads(original.decode("utf8")),
                                     tomllib.loads(candidate.decode("utf8")))
    row = json.loads(receipt, object_pairs_hook=resolver.unique)
    expected = {"schema":1,"scope":"FOUR_PATCH_LOCK_RESOLUTION_ONLY",
                "recipe":RECIPE,"recipeTree":RECIPE_TREE,"run":RUN,"attempt":1,
                "source":resolver.SOURCE,"tree":resolver.TREE,"oldLockSha256":resolver.BASE_LOCK,
                "newLockSha256":CANDIDATE_LOCK,"oldLockRows":len(old),"newLockRows":len(new),
                "domMigration":"NOT_REQUESTED_SEPARATE_REVIEW",
                "build":"NOT_RUN","native":"NOT_RUN","relink":"NOT_RUN"}
    resolver.require(all(row.get(k)==v for k,v in expected.items()) and
                     all(row.get(k) is False for k in
                         ("consumerDefaultChanged","rightsApproved","releaseAuthorized")),
                     "FROZEN_RESOLVER_RECEIPT_SCOPE")
    resolver.require(set(row["selectedGraphs"])==set(resolver.TARGETS),
                     "FROZEN_RESOLVER_RECEIPT_TARGETS")
    for target,(root,count) in resolver.TARGETS.items():
        graph = row["selectedGraphs"][target]
        pins = set(resolver.PINS) if root=="nsh-cli" else set(resolver.PINS)-{"base-encode"}
        resolver.require(graph=={"root":root,"count":count,
                                 "canonicalGraphSha256":GRAPH_SHA[target],
                                 "newPatchIdentities":sorted(pins)}, "FROZEN_RESOLVER_GRAPH_IDENTITY")
    sources = row["sourceCandidates"]
    resolver.require(len(sources)==4 and {x["package"] for x in sources}==set(resolver.PINS),
                     "FROZEN_RESOLVER_ARCHIVE_INVENTORY")
    for source in sources:
        _,version,checksum=resolver.PINS[source["package"]]
        resolver.require(source["version"]==version and source["archiveSha256"]==checksum and
                         source["rightsApproved"] is False and bool(source["noticeCandidates"]),
                         "FROZEN_RESOLVER_ARCHIVE_IDENTITY")
    # This verifies the actual retained resolver receipt, not independent replay
    # of raw target metadata, linked materials, native behavior or rights.
    return {"mode":"FROZEN_CANDIDATE_ONLY","lockSha256":CANDIDATE_LOCK,
            "receiptSha256":RECEIPT_SHA,"resolverRun":RUN,"resolverJob":JOB,
            "resolverArtifact":ARTIFACT,"resolverArtifactSha256":ARTIFACT_SHA,
            "producerActivated":False,"build":"NOT_RUN","native":"NOT_RUN",
            "relink":"NOT_RUN","rightsApproved":False,"releaseAuthorized":False}

def select_lock(original, *, candidate_only=False, expected_candidate_sha256=None):
    """Pure byte selection, default old. Future producer must explicitly opt in.

    Existing observer is deliberately not wired to this function. A future
    independently reviewed producer may select these exact bytes without
    running the resolver, and must separately bind all source/material/report
    identity checks to that candidate. Never infer opt-in from a file existing.
    """
    resolver.require(type(candidate_only) is bool, "AMBIGUOUS_CANDIDATE_OPT_IN")
    verify_original(original)
    if not candidate_only:
        resolver.require(expected_candidate_sha256 is None, "AMBIGUOUS_CANDIDATE_OPT_IN")
        return original, {"mode":"UPSTREAM_DEFAULT","lockSha256":resolver.BASE_LOCK,
                          "producerActivated":False,"releaseAuthorized":False}
    resolver.require(expected_candidate_sha256==CANDIDATE_LOCK, "UNREVIEWED_CANDIDATE_PIN")
    candidate = resolver.bounded(MATERIAL / "Cargo.lock", 1 << 20)
    receipt = resolver.bounded(MATERIAL / "resolver-receipt.json", 1 << 20)
    return candidate, verify_frozen_candidate(original,candidate,receipt)
