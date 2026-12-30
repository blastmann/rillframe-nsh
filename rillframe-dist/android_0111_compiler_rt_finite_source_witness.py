"""Exact finite compiler-rt source candidate witness; no build or release admission."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile

HERE = Path(__file__).parent
RECEIPT = "android-0111-compiler-rt-finite-source-witness.json"
PREVIOUS = "android-linux-0111-rust-src-native-member-witness.json"
LICENSE_ARCHIVE = "linux-0111-rust-library-attribution-objects.zip"
RECEIPT_SHA = "ca4ebf018950a244bebfd5095183693521f446c4db1d357abbd35fbb7e0743f2"
PREVIOUS_SHA = "dbb885e84a62be2e02c3ca923d22335e49b9ac06a88b009354288aac136ee000"
PREFIX = "compiler-rt/lib/builtins/"
def sha(b):
    return hashlib.sha256(b).hexdigest()
def need(value, label):
    if not value:
        raise ValueError(label)
def canonical(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"
def exact_object(raw, row):
    need(len(raw) == row.get("size", row.get("bytes")) and sha(raw) == row["sha256"], "source bytes")
    need(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["gitBlob"], "git blob identity")
def mapped_source(target, member):
    name = member.split("-", 1)[1]
    if target == "aarch64-linux-android":
        if name == "aarch64.o":
            return PREFIX + "cpu_model/aarch64.c"
        if re.fullmatch(r"lse_(cas|ldadd|ldclr|ldeor|ldset|swp)[1248]_acq_rel\.o", name):
            return PREFIX + "aarch64/lse.S"
    if target == "armv7-linux-androideabi" and name in {"aeabi_div0.o", "divsi3.o", "udivmodsi4.o", "udivsi3.o"}:
        return PREFIX + "arm/" + name[:-1] + ("c" if name == "aeabi_div0.o" else "S")
    raise ValueError("unexpected selected native member")
def validate(raw, previous, license_zip, object_dirs=()):
    need(len(raw) == 21196 and sha(raw) == RECEIPT_SHA, "exact finite receipt")
    need(sha(previous) == PREVIOUS_SHA, "unchanged prior actual member witness")
    d = json.loads(raw)
    need(canonical(d) == raw, "canonical receipt")
    need(d["scope"] == "EXACT_COMPILER_RT_SOURCE_CANDIDATES_NOT_COMPILED_CORRESPONDENCE" and
         d["targetScope"] == "ANDROID_ARM64_ARMV7_CONSERVATIVE_COMMON_AND_ANDROID_SOURCE_CANDIDATES_NOT_ACTUAL_PREPROCESSOR_TRACE" and
         all(d[k] is False for k in ("actualCompiledSourceByteCorrespondenceProven", "rightsApproved", "releaseAuthorized")), "no authority")
    need(d["repository"] == "rust-lang/llvm-project" and d["commit"] == "1b9c0d5ff9bbe7634aead059efe6b11a7eeba145" and
         d["tree"] == "9a6c21823a2dd558efa938c1074aa28e352bc92d", "exact source revision")
    rows = {v["path"]: v for v in d["rows"]}
    need(len(rows) == len(d["rows"]) == 23 and sum(x["size"] for x in rows.values()) == d["rawSourceBytes"] == 103282, "exact candidate inventory")
    need(len({v["sha256"] for v in rows.values()}) == 23, "distinct raw candidates")
    for path, row in rows.items():
        need(path.startswith(PREFIX) and all(x not in ("", ".", "..") for x in path.split("/")) and
             row["url"] == "https://raw.githubusercontent.com/rust-lang/llvm-project/" + d["commit"] + "/" + path, "scoped exact path")
        if object_dirs:
            found = [p / row["sha256"] for p in object_dirs if (p / row["sha256"]).is_file()]
            need(len(found) == 1, "one retained raw source candidate")
            exact_object(found[0].read_bytes(), row)
    edge = d["includeEdges"]
    local = [x for x in edge if "resolved" in x]
    excluded = [x for x in edge if "targetExcludedConditional" in x or "targetExcludedGuardEvidence" in x]
    system = [x for x in edge if x.get("systemHeaderNotRetrieved")]
    need(len(edge) == 58 and len(local) == 21 and len(excluded) == 26 and len(system) == 24, "exact include classifications")
    need(all(x["from"] in rows for x in edge) and all(x["resolved"] in rows for x in local), "local include candidate availability")
    need(sorted({x["include"] for x in system}) == d["systemHeadersNotRetrieved"] and len(d["systemHeadersNotRetrieved"]) == 21, "external headers not fetched")
    old = json.loads(previous)
    prev = old["compilerRtSourceCandidate"]
    need(prev["revision"] == d["commit"] and not prev["primarySourceAndRecursiveLocalIncludesAcquired"], "historical receipt unchanged")
    selected = old["androidRawNativeMemberObservation"]["rows"]
    mapping = [mapped_source(x["target"], m["memberName"]) for x in selected for m in x["nativeObjectMembers"]]
    need(len(mapping) == prev["actualNativeMemberCount"] == 29 and sorted(set(mapping)) == sorted(prev["primaryPaths"]) and set(mapping) <= rows.keys(), "six candidates for prior exact 29 native members")
    with zipfile.ZipFile(license_zip) as z:
        license_row = d["retainedLicense"]
        name = license_row["sha256"]
        need(z.namelist().count(name) == 1, "one prior retained license object")
        exact_object(z.read(name), license_row)
    return d
if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--object-dir", type=Path, action="append", default=[])
    a = ap.parse_args()
    validate((HERE / RECEIPT).read_bytes(), (HERE / PREVIOUS).read_bytes(), HERE / LICENSE_ARCHIVE, a.object_dir)
    print("FINITE_COMPILER_RT_SOURCE_CANDIDATES_MATCH_RELEASE_BLOCKED")
