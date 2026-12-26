"""Recreate the exact locked notice-review corpus in hosted scratch, metadata only."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import tarfile
import tempfile
import urllib.request
import zlib

HERE = Path(__file__).resolve().parent
SUP = runpy.run_path(str(HERE / "project-windows-desktop-notice-supplement.py"))
STAGE = SUP["STAGE"]
need = SUP["need"]
sha = SUP["sha"]
parse = SUP["parse"]
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_PLAIN = 128 * 1024 * 1024
MAX_ALL_ARCHIVES = 96 * 1024 * 1024
MAX_ALL_PLAIN = 512 * 1024 * 1024
MAX_NETWORK = 128 * 1024 * 1024
MAX_MEMBERS = 100000
MAX_NOTICE = SUP["MAX_REF"]
MAX_STAGE = 16 * 1024 * 1024
WORKSPACE = frozenset("nsh-base nsh-core nsh-engine nsh-gpu nsh-i18n nsh-js nsh-macros nsh-package nsh-platform-windows nsh-updater".split())
EXTRA = "quickjs-jit-sys-0.14.2"


class SequentialFetch:
    """Do not retain hundreds of archive bodies (or an unbounded raw corpus)."""
    def __init__(self):
        self.total = 0
        self.opener = urllib.request.build_opener(SUP["NoRedirect"]())

    def get(self, url, maximum):
        need(0 < maximum <= MAX_ARCHIVE, "Request outside bound")
        remaining=min(maximum,MAX_NETWORK-self.total)
        need(remaining>0, "Public source network budget exhausted before request")
        with self.opener.open(url, timeout=30) as response:
            need(response.status == 200 and response.geturl() == url, "Unexpected public source response")
            # A single extra byte detects an oversized response; never accept it
            # into the aggregate byte budget or allow it into staging.
            raw = response.read(remaining+1)
        need(0 < len(raw) <= remaining, "Public source response outside remaining bound")
        self.total += len(raw)
        return raw


def all_rows(inventory):
    refs = SUP["catalog"]()
    SUP["select_inventory"](inventory, refs)
    report = parse(inventory)
    rows = {f'{row["name"]}-{row["version"]}': row for row in report["packages"]}
    workspace = {key: row for key, row in rows.items() if row["source"] is None}
    registry = {key: row for key, row in rows.items() if row["source"] is not None}
    need(len(workspace)==10 and {row["name"] for row in workspace.values()}==WORKSPACE
         and len(registry)==433, "Wrong locked graph populations")
    need(sum(len(row["notices"]) for row in rows.values())==815, "Wrong locked candidate count")
    # Same pinned catalog plus the previously already-matched QuickJS sys
    # upstream reference. Its embedded quickjs/LICENSE remains a distinct row.
    catalog_raw=SUP["CHECK"]["REFS"].read_bytes()
    need(SUP["blob"](catalog_raw)==SUP["CATALOG_BLOB"], "Exact extended catalog changed")
    all_refs = parse(catalog_raw)
    all_refs = {x["key"]: x for x in all_refs if x["key"] != "crc32c-0.6.8"}
    need(set(all_refs)==SUP["MISSING"]|{EXTRA}
         and all_refs[EXTRA]["archive"]==registry[EXTRA]["sourceArchiveSha256"]
         and len(registry[EXTRA]["notices"])==1 and "quickjs/LICENSE" in registry[EXTRA]["notices"],
         "Wrong extended reference catalog")
    need(sum(len(x["upstream"]) for x in all_refs.values())==22, "Wrong upstream reference count")
    return report,workspace,registry,all_refs


def bounded_plain(gz, expected_sha, remaining):
    need(18 <= len(gz) <= MAX_ARCHIVE and sha(gz)==expected_sha, "Registry archive size/digest differs")
    # ISIZE is only a preflight bound, never proof by itself. Exact archive
    # digest, single gzip EOF/CRC, no trailing members and actual decoded size
    # must all match before a tar parser sees the plain bytes.
    declared=int.from_bytes(gz[-4:],"little")
    need(0 < declared <= min(MAX_PLAIN,remaining), "Archive plain size budget exceeded")
    decoder=zlib.decompressobj(16+zlib.MAX_WBITS)
    try:
        raw=decoder.decompress(gz,declared+1)
    except zlib.error as exc:
        raise ValueError("Malformed registry gzip") from exc
    need(len(raw)==declared and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
         "Oversized, truncated or trailing registry gzip")
    return raw


def select_members(plain, key, required, optional):
    need(0 < len(plain) <= MAX_PLAIN and not set(required)&set(optional), "Invalid tar selection")
    wanted={key+"/"+name: name for name in set(required)|set(optional)}
    found={}
    count=total=0
    with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as archive:
        for member in archive:
            count+=1
            total+=member.size
            need(count<=MAX_MEMBERS and 0<=member.size and total<=MAX_PLAIN, "Registry tar inventory outside bound")
            if member.name not in wanted:
                continue
            name=wanted[member.name]
            need(name not in found and member.type in (tarfile.REGTYPE,tarfile.AREGTYPE)
                 and member.sparse is None and 0<member.size<=MAX_NOTICE, "Invalid selected tar member")
            body=archive.extractfile(member).read(member.size+1)
            need(len(body)==member.size, "Selected tar member read differs")
            found[name]=body
    need(set(required)<=set(found), "Selected tar member absent")
    return found


def workspace_stage(fetch, workspace, stage, normal):
    license_bytes=SUP["git_bytes"](fetch,SUP["REPO"],SUP["SOURCE"],"LICENSE-APACHE")
    need(SUP["blob"](license_bytes)=="abbb0695da8ff8f9e963098c0dc756f31d231234", "Wrong workspace license Git blob")
    for key,row in sorted(workspace.items()):
        manifest=SUP["git_bytes"](fetch,SUP["REPO"],SUP["SOURCE"],f'crates/{row["name"]}/Cargo.toml')
        need(sha(manifest)==row["manifestSha256"] and list(row["notices"])==["LICENSE-APACHE"],
             f"Wrong workspace manifest or candidate for {key}")
        STAGE["stage_record"](stage,key,"LICENSE-APACHE",license_bytes,row["notices"]["LICENSE-APACHE"],
                              "exact-workspace",normal[key])


def stage_registry(fetch, registry, refs, stage, normal, specials, *, archive_sink=None):
    source_sizes={}
    compressed_total=plain_total=0
    declaration_specs=STAGE["DECLARATIONS"]
    for key,row in sorted(registry.items()):
        need(SUP["TOKEN"].fullmatch(key) and SUP["TOKEN"].fullmatch(row["name"])
             and row["sourceArchiveVerified"] is True, "Invalid registry row")
        remaining=min(MAX_ARCHIVE,MAX_ALL_ARCHIVES-compressed_total)
        need(remaining>0, "Registry archive byte budget exhausted before request")
        gz=fetch.get(f'https://static.crates.io/crates/{row["name"]}/{key}.crate',remaining)
        need(0<len(gz)<=remaining, "Registry archive outside remaining byte budget")
        compressed_total+=len(gz)
        plain=bounded_plain(gz,row["sourceArchiveSha256"],MAX_ALL_PLAIN-plain_total)
        plain_total+=len(plain)
        source_sizes[key]=dict(compressedBytes=len(gz),plainBytes=len(plain),sha256=row["sourceArchiveSha256"])
        if archive_sink is not None:
            # Optional in-process quarantine only; default metadata stage retains nothing.
            archive_sink(key,gz,source_sizes[key])
        ref=refs.get(key)
        declaration=declaration_specs.get(key,{})
        embedded={name: "src/combine.rs" if key==SUP["CRC"] else name.rsplit("/",1)[-1]
                  for name,(_,_,external) in declaration.items() if external is None}
        required=set(row["notices"])|set(embedded.values())
        needs_vcs=bool(ref and ref["upstream"]) or bool(declaration and key!="mac-0.1.1")
        optional=set()
        if needs_vcs:
            required.add(".cargo_vcs_info.json")
        elif key=="mac-0.1.1":
            optional.add(".cargo_vcs_info.json")
        members=select_members(plain,key,required,optional)
        del plain,gz
        if needs_vcs:
            vcs=parse(members[".cargo_vcs_info.json"])
            revision=SUP["CRC_REV"] if key==SUP["CRC"] else ref["rev"]
            crate_path="" if key==SUP["CRC"] else ref["path"]
            need(vcs["git"]["sha1"]==revision and vcs.get("path_in_vcs","")==crate_path,
                 "Exact selected registry VCS identity differs")
        elif key=="mac-0.1.1":
            need(".cargo_vcs_info.json" not in members,"Unexpected legacy mac archive VCS metadata")
        for name,observed in sorted(row["notices"].items()):
            STAGE["stage_record"](stage,key,name,members[name],observed,"locked-registry-archive",normal[key])
        if ref and ref["upstream"]:
            need(ref["archive"]==row["sourceArchiveSha256"],"Reference archive pin differs")
            for name,observed in sorted(ref["upstream"].items()):
                body=SUP["verified_git_notice"](fetch,ref["repo"],ref["rev"],name,observed)
                STAGE["stage_record"](stage,key,"upstream/"+name,body,observed,"exact-upstream",normal[key])
        if declaration:
            specials[key]=[]
            for name,(size,digest,external) in declaration.items():
                observed=dict(size=size,sha256=digest)
                if external is None:
                    body=members[embedded[name]]
                else:
                    repo,rev,path,oid=SUP["EXTERNAL"][(key,name)]
                    body=SUP["verified_git_notice"](fetch,repo,rev,path,dict(observed,blob=oid))
                STAGE["stage_record"](stage,key,name,body,observed,"requires-specific-policy-review",specials[key])
    return source_sizes,compressed_total,plain_total


def preflight_stage(workspace,registry,refs,expected_count=844):
    # The exact expected bytes and count are known from the verified inventory,
    # catalog and specific-review declarations. Reject before any private stage
    # files are written, not just after rehashing actual output.
    count=total=0
    sizes=[]
    for row in list(workspace.values())+list(registry.values()):
        sizes.extend(record["size"] for record in row["notices"].values())
    for ref in refs.values():
        sizes.extend(record["size"] for record in ref["upstream"].values())
    for declaration in STAGE["DECLARATIONS"].values():
        sizes.extend(size for size,_,_ in declaration.values())
    for size in sizes:
        need(type(size) is int and 0<size<=MAX_NOTICE,"Invalid expected notice size")
        count+=1
        total+=size
        need(count<=expected_count and total<=MAX_STAGE,"Expected notice stage outside bound")
    need(count==expected_count,"Wrong expected notice stage population")
    return total


def validate_private_stage(stage, normal, specials, expected_count=844):
    all_records=[row for table in (normal,specials) for records in table.values() for row in records]
    expected={row["reviewPath"]:row for row in all_records}
    need(len(expected)==len(all_records)==expected_count, "Wrong or duplicate staged record population")
    expected_dirs={str(parent).replace("\\","/") for name in expected for parent in Path(name).parents if str(parent)!="."}
    observed_dirs=set()
    total=0
    observed=set()
    for parent,dirs,files in os.walk(stage,followlinks=False):
        for name in dirs:
            path=Path(parent)/name
            info=path.lstat()
            rel=path.relative_to(stage).as_posix()
            need(rel in expected_dirs and rel not in observed_dirs, "Unaccounted stage directory")
            observed_dirs.add(rel)
            need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                 and not getattr(info,"st_file_attributes",0)&1024, "Unexpected stage directory")
        for name in files:
            path=Path(parent)/name
            rel=path.relative_to(stage).as_posix()
            need(rel in expected and rel not in observed, "Unaccounted staged review file")
            row=expected[rel]
            info=path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and not getattr(info,"st_file_attributes",0)&1024
                 and info.st_size==row["size"] and 0<info.st_size<=MAX_NOTICE, "Wrong staged review file")
            with path.open("rb") as stream:
                raw=stream.read(info.st_size+1)
            need(len(raw)==info.st_size and sha(raw)==row["sha256"] and b"\0" not in raw,
                 "Actual staged review bytes differ")
            observed.add(rel)
            total+=info.st_size
            need(total<=MAX_STAGE,"Notice review stage outside size bound")
    need(observed==set(expected) and observed_dirs==expected_dirs, "Missing staged review files or directories")
    digest=lambda rows: sha((json.dumps(sorted(rows,key=lambda r:r["reviewPath"]),sort_keys=True,separators=(",",":"))+"\n").encode("ascii"))
    packages={k:dict(normalCount=len(v),specificReviewCount=len(specials.get(k,[])),
                    inventorySha256=digest(v+specials.get(k,[]))) for k,v in sorted(normal.items())}
    return total,digest(all_records),packages


def proof(inventory, identity, output):
    report,workspace,registry,refs=all_rows(inventory)
    expected_stage_bytes=preflight_stage(workspace,registry,refs)
    fetch=SequentialFetch()
    SUP["check_lock"](fetch,registry)
    normal={key:[] for key in workspace|registry}
    specials={}
    with tempfile.TemporaryDirectory(prefix="nsh-review-stage-") as tmp:
        stage=Path(tmp)/"stage";stage.mkdir()
        workspace_stage(fetch,workspace,stage,normal)
        archives,compressed,plain=stage_registry(fetch,registry,refs,stage,normal,specials)
        need(len(archives)==433 and sum(len(v) for v in normal.values())==837
             and sum(len(v) for v in specials.values())==7 and set(specials)==set(STAGE["DECLARATIONS"]),
             "Exact staged corpus differs")
        no_candidate=sorted(k for k,v in normal.items() if not v)
        need(set(no_candidate)==SUP["DECLARATION_ONLY"],"Wrong declaration-only rows")
        stage_bytes,stage_digest,package_receipts=validate_private_stage(stage,normal,specials)
        need(stage_bytes==expected_stage_bytes,"Actual private stage differs from preflight size")
        # Stage is destroyed by the owning TemporaryDirectory before metadata
        # is written. No raw notice, archive or binaries enter output.
    result=dict(schemaVersion=1,purpose="windows-desktop-private-notice-stage-review-metadata-only",
                sourceRevision=SUP["SOURCE"],sourceTree=SUP["TREE"],cargoLockSha256=SUP["LOCK_SHA"],
                referenceCatalogGitBlob=SUP["CATALOG_BLOB"],inventoryIdentity=identity,
                inventorySha256=sha(inventory),
                priorSupplementReview=dict(runId=51922489622,jobId=160532818517,
                    head="72937e82b517c225059afb3a18189e9dab1f35af",
                    tree="3cb49b4a5d4064d8d0b4837a727ad9591f101023",
                    artifactId=17901124476,artifactBytes=4425,
                    artifactSha256="d600587f6916281b4eadb0c12f2891263f39a66be64879fa9828b10d8505a045",
                    jsonBytes=15378,jsonSha256="77b1eb2418e0ca71443576c65d5ce29306836d5e5f70535b952c72edce334c1e",
                    historicalReviewReferenceOnly=True,rawSourceReacquiredInCurrentRun=True),
                graphRows=443,workspaceRows=10,registryRows=433,
                originalCandidateCount=815,upstreamReferenceCount=22,normalReviewFiles=837,
                specificReviewFiles=7,allStagedReviewFiles=844,normalCandidateRows=441,
                referenceOnlyRows=no_candidate,specificReviewRows=sorted(specials),
                stageBytes=stage_bytes,stagedInventorySha256=stage_digest,
                registryArchiveCompressedBytes=compressed,registryArchivePlainBytes=plain,
                registryArchives=archives,packages=package_receipts,
                originalGraphRecomputed=False,privateStageRecreatedAndRehashed=True,
                rawStageRetained=False,rawNoticePayloadIncluded=False,linkedBomVerified=False,
                noticePolicyApproved=False,publishEligible=False,releaseAuthorized=False,
                outstandingReasons=report["additionalNativeEvidenceRequired"]+[
                    "hexf-parse and mac remain declaration/reference-only; no upstream candidate acquired",
                    "specific declaration, standard-reference and CRC derivative context needs policy review",
                    "exact final distributable notices, linked runtime/native and system import scope not established"])
    data=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode("ascii")
    need(len(data)<=512*1024,"Review metadata outside bound")
    with output.open("xb") as file:
        file.write(data)
    print("Exact private notice review corpus staged and discarded; metadata only; no legal/release approval.")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--prior-hosted",action="store_true")
    p.add_argument("--audit",type=Path)
    p.add_argument("--inventory",type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    need(a.prior_hosted!=bool(a.audit and a.inventory) and bool(a.audit)==bool(a.inventory),"Choose prior hosted or verified supplied audit+projection")
    raw,identity=SUP["hosted_inventory"]() if a.prior_hosted else SUP["supplied_inventory"](a.audit,a.inventory)
    proof(raw,identity,a.output)


if __name__=="__main__":
    main()
