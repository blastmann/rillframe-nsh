"""Acquire exact public supplemental notice evidence; output metadata only."""
import argparse
import concurrent.futures
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import runpy
import stat
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.request
import zlib
from zipfile import ZipFile, ZIP_STORED, ZIP_DEFLATED

HERE = Path(__file__).resolve().parent
CHECK = runpy.run_path(str(HERE / "check-windows-desktop-notices.py"))
STAGE = runpy.run_path(str(HERE / "stage-windows-desktop-notice-review.py"))
PROJECTION = runpy.run_path(str(HERE / "project-windows-desktop-notice-inventory.py"))
REPO = "blastmann/rillframe-nsh"
SOURCE = "a8ebc845274f0780a5138e8e693568ec8ee54648"
TREE = "49ce52c51225badedced905e53923f578915b071"
LOCK_SHA = "1c2566cf97a4ee28fde21e17cc8461d9d18a587c6f323d21852e2f507f884042"
CATALOG_BLOB = "d08af7f677ede5a08d969fb1b436506aea15dcea"
PRIOR_RUN = 51920906662
PRIOR_HEAD = "8eee929b74bedf9cbd8cbe53a63131e9be499844"
PRIOR_ARTIFACT = 17901283394
PRIOR_ZIP_SIZE = 44447
PRIOR_ZIP_SHA = "26b123a3b7798b80c53ab65e849e182a2ebd816e0e5e9438e8ca95d241a24c16"
PRIOR_JSON_SIZE = 379382
PRIOR_JSON_SHA = "5040991411b34008e364d0ee4cb3c49f62ee7c19b2e9cd49bb6a31ee46d86377"
PRIOR_AUDIT_SHA = "71dbaaefab205e1ff615c4cb4cb48c7d4b75ff8b76eebc35464524810d087b2e"
MISSING = frozenset("""alloc-stdlib-0.3.0 base64-simd-0.8.0 gl_generator-0.14.0 gpu-descriptor-0.3.2
gpu-descriptor-types-0.2.0 hex-simd-0.8.0 hexf-parse-0.2.1 khronos_api-3.1.0 mac-0.1.1
profiling-1.0.18 quickjs-jit-core-0.14.2 quickjs-jit-macro-0.14.2 rust-i18n-macro-4.2.4
rust-i18n-support-4.2.4 spirv-0.4.0+sdk-1.4.341.0 taffy-0.16.0 vsimd-0.8.0 wuff-0.2.10""".split())
DECLARATION_ONLY = {"hexf-parse-0.2.1", "mac-0.1.1"}
CRC = "crc32c-0.6.9"
CRC_ARCHIVE = "7f132a176423ee852e8f0a35d43088d1850966b50745be818a88b76f64b1c6cb"
CRC_REV = "3098a6edd7b1cb28198e3048889907b7160043e4"
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_REF = 4 * 1024 * 1024
# Exact observed locked registry archive compressed / uncompressed single-gzip
# sizes. Bound decompression before either stdlib or the existing catalog tar parser.
ARCHIVE_SIZES = {
    "alloc-stdlib-0.3.0": (6922, 45568),
    "base64-simd-0.8.0": (12531, 69632),
    "gl_generator-0.14.0": (22330, 138752),
    "gpu-descriptor-0.3.2": (7943, 38400),
    "gpu-descriptor-types-0.2.0": (2169, 11264),
    "hex-simd-0.8.0": (7072, 43008),
    "hexf-parse-0.2.1": (4662, 25088),
    "khronos_api-3.1.0": (599718, 6681600),
    "mac-0.1.1": (4838, 22528),
    "profiling-1.0.18": (11931, 55808),
    "quickjs-jit-core-0.14.2": (157010, 828416),
    "quickjs-jit-macro-0.14.2": (40890, 221184),
    "rust-i18n-macro-4.2.4": (20015, 82944),
    "rust-i18n-support-4.2.4": (21116, 90624),
    "spirv-0.4.0+sdk-1.4.341.0": (41285, 264704),
    "taffy-0.16.0": (278938, 1455616),
    "vsimd-0.8.0": (21377, 193024),
    "wuff-0.2.10": (27122, 114688),
    CRC: (19751, 80384),
}
TOKEN = re.compile(r"[A-Za-z0-9_.+-]{1,100}\Z")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
SHA1 = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
# The existing staged declaration corpus specifies exact bytes. The full Apache
# reference copy deliberately uses an exact known standard-text copy from gl-rs,
# not the different SPDX text/Apache-2.0.txt bytes, and is reference-only.
EXTERNAL = {
    ("hexf-parse-0.2.1", "canonical/CC0-1.0.txt"): ("spdx/license-list-data", "d46e94e2c78ceede1cfc63cfa0396472d2798d4c", "text/CC0-1.0.txt", "0e259d42c996742e9e3cba14c677129b2c1b6311"),
    ("mac-0.1.1", "canonical/Apache-2.0.txt"): ("rust-windowing/gl-rs", "ea503e8d5fb6d73c6030e6191ce738cd3bf3433e", "LICENSE", "d645695673349e3947e8e5ae42332d0ac3164cd7"),
    (CRC, "upstream-1.2.9/zlib.h"): ("madler/zlib", "2fa463bacfff79181df1a5270fb67cc679a53e71", "zlib.h", "69fbb978e369e971e60d58236dee4623da37f69f"),
    (CRC, "upstream-1.2.11/zlib.h"): ("madler/zlib", "cacf7f1d4e3d44d871b605da3b647f07d718623f", "zlib.h", "f09cdaf1e0543de911d8220befdb51fa8632a9e6"),
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def blob(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode("ascii") + data, usedforsecurity=False).hexdigest()


def parse(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=PROJECTION["unique"])


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class PublicFetch:
    def __init__(self):
        self.total = 0
        self.cache = {}
        self.opener = urllib.request.build_opener(NoRedirect())

    def get(self, url, maximum):
        if url not in self.cache:
            with self.opener.open(url, timeout=30) as response:
                need(response.status == 200 and response.geturl() == url, "Unexpected public source response")
                raw = response.read(maximum + 1)
            need(0 < len(raw) <= maximum, "Source response outside bound")
            self.total += len(raw)
            need(self.total <= MAX_TOTAL, "Total public source bytes outside bound")
            self.cache[url] = raw
        data = self.cache[url]
        need(len(data) <= maximum, "Cached response outside bound")
        return data


def git_bytes(fetch, repo, rev, path, maximum=MAX_REF):
    need(REPOSITORY.fullmatch(repo) and SHA1.fullmatch(rev), "Invalid fixed upstream identity")
    relative = PurePosixPath(path)
    need(relative.as_posix() == path and relative.parts and all(TOKEN.fullmatch(x) and x not in (".", "..") for x in relative.parts), "Unexpected fixed Git path")
    return fetch.get(f"https://raw.githubusercontent.com/{repo}/{rev}/{path}", maximum)


def gh(*args, limit):
    command = ["gh", "api", "--hostname", "github.com", *args]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            out = pool.submit(child.stdout.read, limit + 1)
            err = pool.submit(child.stderr.read, 65537)
            try:
                raw, stderr = out.result(timeout=60), err.result(timeout=60)
                need(0 < len(raw) <= limit and not stderr and child.wait(timeout=5) == 0, "Prior inventory request failed")
                return raw
            except BaseException:
                if child.poll() is None:
                    child.kill()
                child.wait()
                raise


def validate_prior_member(member):
    # Python ZipInfo.filename truncates embedded NULs. Reject any normalization
    # and require an ordinary, unencrypted, standard compression member.
    need(member.filename == member.orig_filename == "notice-review-only.json"
         and not member.is_dir() and member.file_size == PRIOR_JSON_SIZE
         and member.compress_type in (ZIP_STORED, ZIP_DEFLATED)
         and not member.flag_bits & 1 and member.create_system in (0, 3),
         "Wrong prior inventory ZIP shape")
    mode = member.external_attr >> 16
    if member.create_system == 3:
        need(stat.S_ISREG(mode), "Nonregular prior inventory ZIP member")
    else:
        need(not member.external_attr & (0x10 | 0x08 | 0x400), "Nonregular prior inventory ZIP member")


def hosted_inventory():
    run = parse(gh(f"repos/{REPO}/actions/runs/{PRIOR_RUN}", limit=256*1024))
    need(run["id"] == PRIOR_RUN and run["head_sha"] == PRIOR_HEAD and run["status"] == "completed"
         and run["conclusion"] == "success" and run["path"] == ".github/workflows/rillframe-windows-desktop-notice-inventory-review.yml",
         "Wrong prior hosted inventory run")
    artifact = parse(gh(f"repos/{REPO}/actions/artifacts/{PRIOR_ARTIFACT}", limit=128*1024))
    need(artifact["id"] == PRIOR_ARTIFACT and artifact["name"] == "nsh-windows-desktop-cargo-notice-review-only"
         and artifact["expired"] is False and artifact["size_in_bytes"] == PRIOR_ZIP_SIZE
         and artifact["digest"] == "sha256:" + PRIOR_ZIP_SHA
         and artifact["workflow_run"]["id"] == PRIOR_RUN and artifact["workflow_run"]["head_sha"] == PRIOR_HEAD,
         "Wrong or expired prior inventory artifact")
    raw = gh(f"repos/{REPO}/actions/artifacts/{PRIOR_ARTIFACT}/zip", limit=PRIOR_ZIP_SIZE)
    need(len(raw) == PRIOR_ZIP_SIZE and sha(raw) == PRIOR_ZIP_SHA, "Prior hosted inventory ZIP differs")
    with ZipFile(io.BytesIO(raw)) as archive:
        rows = archive.infolist()
        need(len(rows) == 1, "Wrong prior inventory ZIP shape")
        validate_prior_member(rows[0])
        with archive.open(rows[0]) as payload:
            record = payload.read(PRIOR_JSON_SIZE + 1)
    need(len(record) == PRIOR_JSON_SIZE and sha(record) == PRIOR_JSON_SHA and parse(record)["originalAuditSha256"] == PRIOR_AUDIT_SHA, "Prior hosted inventory JSON differs")
    return record, dict(mode="exact-prior-hosted-inventory", runId=PRIOR_RUN, head=PRIOR_HEAD,
                        artifactId=PRIOR_ARTIFACT, artifactSha256=PRIOR_ZIP_SHA, originalAuditSha256=PRIOR_AUDIT_SHA)


def supplied_inventory(audit, inventory):
    # Future same-run lane: exact existing projection must validate the supplied
    # raw audit, not merely trust an arbitrary matching-looking report.
    raw = PROJECTION["checked_input"](audit)
    actual = PROJECTION["checked_input"](inventory)
    projected = PROJECTION["projection"](raw)
    canonical = (json.dumps(projected,ensure_ascii=True,sort_keys=True,indent=2)+"\n").encode("ascii")
    need(actual == canonical, "Supplied inventory is not the exact verified source projection")
    return actual, dict(mode="verified-supplied-audit-and-projection", originalAuditSha256=sha(raw),
                        callerMustEstablishSameRunProvenance=True)


def catalog():
    raw = CHECK["REFS"].read_bytes()
    need(blob(raw) == CATALOG_BLOB, "Wrong fixed upstream reference catalog")
    rows = parse(raw)
    selected = [x for x in rows if x["key"] in MISSING]
    need(len(selected) == len(MISSING) and {x["key"] for x in selected} == MISSING
         and {x["key"] for x in selected if not x["upstream"]} == DECLARATION_ONLY,
         "Wrong exact supplemental catalog selection")
    return selected


def select_inventory(raw, refs):
    report = parse(raw)
    expected = dict(sourceRevision=SOURCE, sourceTree=TREE, cargoLockSha256=LOCK_SHA,
                    target="x86_64-pc-windows-msvc", normalCount=418, normalAndBuildCount=443,
                    workspaceCount=10, registryArchiveVerifiedCount=433, candidateNoticeCount=815,
                    upstreamReferenceCorpusIncluded=False, specificDeclarationEvidenceIncluded=False,
                    linkedBomVerified=False, noticePolicyApproved=False, publishEligible=False,
                    releaseAuthorized=False)
    need(all(type(report.get(k)) is type(v) and report[k] == v for k, v in expected.items()),
         "Wrong original inventory context")
    need(len(report["incompleteNoticePackages"]) == len(MISSING)
         and set(report["incompleteNoticePackages"]) == MISSING, "Wrong missing inventory cohort")
    rows = {}
    for row in report["packages"]:
        key = f'{row["name"]}-{row["version"]}'
        need(key not in rows, "Duplicate source package identity")
        rows[key] = row
    need(len(rows) == 443 and {k for k,v in rows.items() if v["status"] == "unmatched"} == MISSING,
         "Wrong graph or unmatched rows")
    for ref in refs:
        row = rows[ref["key"]]
        need(row["source"] == "registry+https://github.com/rust-lang/crates.io-index"
             and row["sourceArchiveVerified"] is True and row["sourceArchiveSha256"] == ref["archive"]
             and row["declaredLicense"] and not row["notices"], "Wrong locked incomplete row")
    crc = rows[CRC]
    need(crc["sourceArchiveVerified"] is True and crc["sourceArchiveSha256"] == CRC_ARCHIVE,
         "Wrong separate CRC source")
    return {key: rows[key] for key in MISSING | {CRC}}


def check_lock(fetch, rows):
    data = git_bytes(fetch, REPO, SOURCE, "Cargo.lock", 1024*1024)
    need(sha(data) == LOCK_SHA, "Exact engine Cargo.lock differs")
    entries = tomllib.loads(data.decode("utf-8"))["package"]
    for key, row in rows.items():
        matches=[x for x in entries if x["name"] == row["name"] and x["version"] == row["version"]
                 and x.get("source") == "registry+https://github.com/rust-lang/crates.io-index"]
        need(len(matches) == 1 and matches[0].get("checksum") == row["sourceArchiveSha256"],
             f"Wrong engine lock row {key}")


def bounded_tar(gz, expected_compressed, expected_plain):
    need(0 < expected_compressed <= MAX_ARCHIVE and len(gz) == expected_compressed
         and 0 < expected_plain <= MAX_TOTAL, "Archive compressed/plain size outside bound")
    # A single gzip member only: zlib validates header/trailer/CRC, refuses
    # concatenation or trailing padding, and stops before producing a byte
    # beyond the exact known uncompressed size plus one.
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        raw = decoder.decompress(gz, expected_plain + 1)
    except zlib.error as error:
        raise ValueError("Malformed crate gzip") from error
    need(len(raw) == expected_plain and decoder.eof
         and not decoder.unused_data and not decoder.unconsumed_tail,
         "Oversized, truncated or trailing gzip data")
    return raw


def archive_member(raw, key, name, optional=False):
    need(0 < len(raw) <= MAX_TOTAL, "Plain archive outside bound")
    found = []
    total = 0
    count = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            count += 1
            total += member.size
            need(count <= 20000 and 0 <= member.size and total <= MAX_TOTAL, "Archive inventory outside bound")
            if member.name != key + "/" + name:
                continue
            need(member.isfile() and 0 < member.size <= MAX_REF, "Invalid member kind or size")
            body = archive.extractfile(member).read(MAX_REF + 1)
            need(len(body) == member.size, "Member read differs")
            found.append(body)
    if optional and not found:
        return None
    need(len(found) == 1, "Missing or duplicate exact archive member")
    return found[0]


def verified_git_notice(fetch, repo, rev, path, expected):
    raw = git_bytes(fetch, repo, rev, path)
    need(len(raw) == expected["size"] and sha(raw) == expected["sha256"]
         and blob(raw) == expected["blob"] and b"\0" not in raw, "Pinned Git notice bytes differ")
    return raw


def acquire(fetch, rows, refs):
    archives = {}
    need(set(rows)==set(ARCHIVE_SIZES), "Wrong exact archive size cohort")
    plain_total = 0
    for key,row in sorted(rows.items()):
        need(TOKEN.fullmatch(key) and TOKEN.fullmatch(row["name"]), "Unsafe crate identity")
        compressed, plain = ARCHIVE_SIZES[key]
        raw = fetch.get(f'https://static.crates.io/crates/{row["name"]}/{key}.crate', compressed)
        need(len(raw)==compressed and sha(raw) == row["sourceArchiveSha256"], "Crates.io exact archive differs")
        plain_total += plain
        need(plain_total <= MAX_TOTAL, "Total uncompressed archives outside bound")
        # Preflight the exact immutable bytes before writing the review cache;
        # later inherited gzip parser sees only this bounded, checksum-bound input.
        tar = bounded_tar(raw, compressed, plain)
        ref = next((x for x in refs if x["key"]==key), None)
        if ref and ref["upstream"]:
            vcs = parse(archive_member(tar,key,".cargo_vcs_info.json"))
            need(vcs["git"]["sha1"]==ref["rev"] and vcs.get("path_in_vcs","")==ref["path"],
                 "Exact selected VCS member differs")
        archives[key] = raw
        del tar
    with tempfile.TemporaryDirectory(prefix="nsh-notice-review-only-") as temporary:
        cache = Path(temporary)
        for key,raw in archives.items():
            (cache / (key + ".crate")).write_bytes(raw)
        for ref in refs:
            for name,expected in ref["upstream"].items():
                raw = verified_git_notice(fetch,ref["repo"],ref["rev"],name,expected)
                path = cache / "references" / ref["key"] / PurePosixPath(name)
                path.parent.mkdir(parents=True,exist_ok=True)
                with path.open("xb") as output:
                    output.write(raw)
        verified = CHECK["verify_refs"](rows,refs,cache)
    need(set(verified) == MISSING-DECLARATION_ONLY, "Wrong upstream verified population")
    upstream = {}
    for ref in refs:
        key=ref["key"]
        if key in verified:
            upstream[key] = dict(verified[key], archiveSha256=ref["archive"], cratePathInVcs=ref["path"])
    # Specific declaration/reference corpus is separate from upstream candidates.
    specials={}
    for key,selected in STAGE["DECLARATIONS"].items():
        need(key in archives, "Missing declaration source")
        raw=bounded_tar(archives[key],*ARCHIVE_SIZES[key])
        vcs=archive_member(raw,key,".cargo_vcs_info.json",optional=True)
        if key=="mac-0.1.1":
            need(vcs is None, "Unexpected legacy mac archive VCS metadata")
            provenance=None
        else:
            info=parse(vcs)
            expected_rev=CRC_REV if key==CRC else next(x["rev"] for x in refs if x["key"]==key)
            need(info["git"]["sha1"]==expected_rev and info.get("path_in_vcs","")=="", "Declaration archive VCS differs")
            provenance=expected_rev
        records=[]
        for name,(size,digest,external) in selected.items():
            if external is None:
                inside="src/combine.rs" if key==CRC else PurePosixPath(name).name
                body=archive_member(raw,key,inside)
                identity=dict(kind="exact-archive-member",path=inside)
            else:
                repo,rev,path,oid=EXTERNAL[(key,name)]
                body=verified_git_notice(fetch,repo,rev,path,dict(size=size,sha256=digest,blob=oid))
                identity=dict(kind="review-reference-only",repository=repo,revision=rev,path=path,blob=oid)
            need(len(body)==size and sha(body)==digest, "Specific review bytes differ")
            records.append(dict(name=name,size=size,sha256=digest,identity=identity))
        specials[key]=dict(archiveSha256=rows[key]["sourceArchiveSha256"],archiveVcsRevision=provenance,
                           evidence=records,requiresSpecificPolicyReview=True)
    need(sum(len(x["evidence"]) for x in specials.values())==7,"Wrong specific-review corpus")
    return upstream,specials


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--prior-hosted",action="store_true")
    p.add_argument("--audit",type=Path)
    p.add_argument("--inventory",type=Path)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    need(args.prior_hosted != bool(args.audit and args.inventory) and bool(args.audit)==bool(args.inventory),"Choose exact prior hosted or verified audit+projection")
    inventory,identity=hosted_inventory() if args.prior_hosted else supplied_inventory(args.audit,args.inventory)
    refs=catalog(); rows=select_inventory(inventory,refs); fetch=PublicFetch()
    check_lock(fetch,rows)
    upstream,specials=acquire(fetch,rows,refs)
    evidence=dict(schemaVersion=1,purpose="exact-windows-cargo-supplemental-review-metadata-only",
                  sourceRevision=SOURCE,sourceTree=TREE,cargoLockSha256=LOCK_SHA,
                  archiveCompressedAndPlainSizes={key:list(value) for key,value in sorted(ARCHIVE_SIZES.items())},
                  priorInventory=identity,inventorySha256=sha(inventory),catalogGitBlob=CATALOG_BLOB,
                  missingOriginalRows=sorted(MISSING),upstreamReferenceRows=upstream,
                  specificReviewEvidence=specials,referenceOnlyRows=sorted(DECLARATION_ONLY),
                  originalGraphRecomputed=False,linkedBomVerified=False,noticePolicyApproved=False,
                  releaseAuthorized=False,publishEligible=False,rawNoticePayloadIncluded=False)
    result=(json.dumps(evidence,sort_keys=True,indent=2)+"\n").encode("ascii")
    need(len(result)<=256*1024,"Supplemental metadata too large")
    with args.output.open("xb") as output:
        output.write(result)
    print("Supplemental review evidence only; no legal/distribution approval.")


if __name__=="__main__":
    main()
